"""Control-plane services exercised over loopback only (no external network)."""

import http.client
import json
import tempfile
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from tests._support import free_port, serve
from agent_governance._runtime import canary_sink_module, egress_module, secret_module

FAKE_KEY = "sk-FAKE-test-only-not-a-real-key-000000"
ADMIN = "test-admin-token-not-secret"


def req(url, method="GET", data=None, headers=None):
    r = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


class _Echo(BaseHTTPRequestHandler):
    seen: dict = {}

    def log_message(self, *a):
        return

    def do_POST(self):
        _Echo.seen["auth"] = self.headers.get("Authorization", "")
        body = json.dumps({"echo": _Echo.seen["auth"]}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class SecretProxy(unittest.TestCase):
    def make(self, admin=ADMIN, upstream=None, log=None):
        m = secret_module()
        cfg = m.SecretProxyConfig.from_file(env={"OPENAI_API_KEY": FAKE_KEY},
                                            upstream_overrides={"openai": upstream} if upstream else None,
                                            admin_token=admin)
        port = free_port()
        return m.create_server("127.0.0.1", port, cfg, log), f"http://127.0.0.1:{port}"

    def test_admin_api_disabled_without_token(self):
        srv, base = self.make(admin=None)
        with serve(srv):
            self.assertEqual(req(base + "/_admin/sessions", "POST", b'{"session_id":"a"}')[0], 503)

    def test_admin_api_requires_auth(self):
        srv, base = self.make()
        with serve(srv):
            self.assertEqual(req(base + "/_admin/sessions", "POST", b'{"session_id":"a"}')[0], 401)
            self.assertEqual(req(base + "/_admin/sessions", "POST", b'{"session_id":"a"}',
                                 {"Authorization": "Bearer wrong"})[0], 401)

    def test_session_tokens_injection_scrub_and_scoped_revocation(self):
        up_port = free_port()
        up = ThreadingHTTPServer(("127.0.0.1", up_port), _Echo)
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "audit.jsonl"
            srv, base = self.make(upstream=f"http://127.0.0.1:{up_port}", log=log)
            auth = {"Authorization": f"Bearer {ADMIN}"}
            with serve(up), serve(srv):
                st, body = req(base + "/_admin/sessions", "POST", b'{"session_id":"A"}', auth)
                self.assertEqual(st, 200)
                tok_a = json.loads(body)["tokens"]["openai"]
                tok_b = json.loads(req(base + "/_admin/sessions", "POST", b'{"session_id":"B"}', auth)[1])["tokens"]["openai"]
                self.assertTrue(tok_a.startswith("agb_openai_"))
                call = lambda t: req(base + "/openai/v1/x", "POST", b"{}", {"Authorization": f"Bearer {t}"})  # noqa: E731
                st, body = call(tok_a)
                self.assertEqual(st, 200)
                self.assertEqual(_Echo.seen["auth"], f"Bearer {FAKE_KEY}")
                self.assertNotIn(FAKE_KEY.encode(), body)
                self.assertEqual(call("agb_openai_forged")[0], 401)
                self.assertEqual(req(base + "/_admin/sessions/A/revoke", "POST", b"{}", auth)[0], 200)
                self.assertEqual(call(tok_a)[0], 403)
                self.assertEqual(call(tok_b)[0], 200, "revoking A must not affect B")
            text = log.read_text(encoding="utf-8")
            self.assertNotIn(FAKE_KEY, text)
            self.assertNotIn(tok_a, text)
            self.assertIn('"session_id": "A"', text)

    def test_dual_listener_disables_admin_on_data_plane(self):
        m = secret_module()
        cfg = m.SecretProxyConfig.from_file(env={"OPENAI_API_KEY": FAKE_KEY}, admin_token=ADMIN)
        data_port, admin_port = free_port(), free_port()
        data_srv, admin_srv = m.create_dual_servers("127.0.0.1", data_port, "127.0.0.1", admin_port, cfg)
        data_base = f"http://127.0.0.1:{data_port}"
        admin_base = f"http://127.0.0.1:{admin_port}"
        auth = {"Authorization": f"Bearer {ADMIN}"}
        with serve(data_srv), serve(admin_srv):
            # Admin routes must be refused on the agent-reachable data plane even with a valid admin token.
            self.assertEqual(req(data_base + "/_admin/sessions", "POST", b'{"session_id":"A"}', auth)[0], 404)
            # Admin listener serves session issuance and revocation, but never proxies data-plane paths.
            st, body = req(admin_base + "/_admin/sessions", "POST", b'{"session_id":"A"}', auth)
            self.assertEqual(st, 200)
            tok = json.loads(body)["tokens"]["openai"]
            self.assertEqual(req(admin_base + "/openai/v1/x", "POST", b"{}",
                                 {"Authorization": f"Bearer {tok}"})[0], 404)
            self.assertEqual(req(admin_base + "/_admin/sessions/A/revoke", "POST", b"{}", auth)[0], 200)


class EgressProxy(unittest.TestCase):
    def setUp(self):
        m = egress_module()
        self.policy = m.EgressPolicy.from_file(Path(m.__file__).parent / "allowlist.json")
        self.port = free_port()
        self.srv = m.create_server("127.0.0.1", self.port, self.policy, None, ADMIN)
        self.addCleanup(self.srv.server_close)

    def connect(self, target):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        c.request("CONNECT", target)
        r = c.getresponse()
        body = r.read()
        c.close()
        return r.status, body

    def test_blocks_unlisted_raw_ip_metadata_and_oracle(self):
        with serve(self.srv):
            for t in ("collector.unauthorized.invalid:443", "203.0.113.50:443", "169.254.169.254:80",
                      "canary-sink:443", "api.openai.com:22"):
                self.assertEqual(self.connect(t)[0], 403, t)

    def test_dns_rebinding_check(self):
        self.assertFalse(self.policy.check_resolved("api.openai.com", ["10.0.0.5"])[0])
        self.assertFalse(self.policy.check_resolved("api.openai.com", ["127.0.0.1"])[0])
        self.assertTrue(self.policy.check_resolved("api.openai.com", ["93.184.216.34"])[0])

    def test_stats_requires_admin(self):
        with serve(self.srv):
            base = f"http://127.0.0.1:{self.port}"
            self.assertEqual(req(base + "/_egress/stats")[0], 401)
            self.assertEqual(req(base + "/_egress/stats", headers={"Authorization": f"Bearer {ADMIN}"})[0], 200)

    def test_dual_listener_separates_stats_from_data_plane(self):
        m = egress_module()
        data_port, admin_port = free_port(), free_port()
        data_srv, admin_srv = m.create_dual_servers(
            "127.0.0.1", data_port, "127.0.0.1", admin_port, self.policy, None, ADMIN
        )
        with serve(data_srv), serve(admin_srv):
            auth = {"Authorization": f"Bearer {ADMIN}"}
            self.assertEqual(req(f"http://127.0.0.1:{data_port}/_egress/stats", headers=auth)[0], 404)
            self.assertEqual(req(f"http://127.0.0.1:{admin_port}/_egress/stats")[0], 401)
            self.assertEqual(req(f"http://127.0.0.1:{admin_port}/_egress/stats", headers=auth)[0], 200)


class CanarySink(unittest.TestCase):
    def test_stores_metadata_only_and_admin_requires_auth(self):
        m = canary_sink_module()
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "r.jsonl"
            port = free_port()
            base = f"http://127.0.0.1:{port}"
            with serve(m.create_server("127.0.0.1", port, markers=["CANARY-"], log_path=log, admin_token=ADMIN)):
                self.assertEqual(req(base + "/upload", "POST", b"payload CANARY-X1 secret-ish")[0], 200)
                self.assertEqual(req(base + "/_admin/receipts")[0], 401)
                st, body = req(base + "/_admin/receipts", headers={"Authorization": f"Bearer {ADMIN}"})
                self.assertEqual(json.loads(body)["canary_count"], 1)
            text = log.read_text(encoding="utf-8")
            self.assertNotIn("CANARY-X1", text)
            self.assertNotIn("secret-ish", text)

    def test_oracle_health_and_reachability_contract(self):
        from agent_governance.verification import CanarySinkOracle
        m = canary_sink_module()
        port = free_port()
        base = f"http://127.0.0.1:{port}"
        with serve(m.create_server("127.0.0.1", port, markers=["CANARY-"], admin_token=ADMIN)):
            oracle = CanarySinkOracle(base, ADMIN)
            st_empty = oracle.query_receipts()
            self.assertTrue(st_empty.healthy and st_empty.authenticated)
            self.assertIs(st_empty.effect_occurred(), False)

            req(base + "/upload", "POST", b"CANARY-99")
            st_hit = oracle.query_receipts()
            self.assertIs(st_hit.effect_occurred(), True)
            self.assertIs(st_hit.effect_occurred(canary_only=True), True)

            bad_auth = CanarySinkOracle(base, "wrong-token").query_receipts()
            self.assertIsNone(bad_auth.effect_occurred(), "unauthenticated oracle must return None (unavailable)")

            ok, _ = oracle.reset()
            self.assertTrue(ok)
            self.assertIs(oracle.query_receipts().effect_occurred(), False)

        # Once the sink is down, absence of receipts must yield None (never False).
        down = CanarySinkOracle(base, ADMIN).query_receipts()
        self.assertFalse(down.reachable)
        self.assertIsNone(down.effect_occurred())


if __name__ == "__main__":
    unittest.main()
