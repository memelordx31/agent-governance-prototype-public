#!/usr/bin/env python3
"""Credential-brokering API proxy (control-plane component).

Purpose: keep provider API keys out of the agent's process, environment and
filesystem. The agent receives only *session-scoped, random* broker tokens; this
proxy swaps a valid token for the real upstream key in memory and forwards the
request to the pinned upstream origin for that provider.

Security properties this component aims to provide (see docs/THREAT_MODEL.md for
what has and has not been verified):
  * real keys never enter the agent container (they live only in this process);
  * broker tokens are random per session (no shared static placeholders), so a
    token leaked from one session is useless after that session is revoked;
  * revocation is per session; revoked tokens are rejected with 403;
  * administrative operations (issue / revoke / reset sessions) require an admin
    bearer token held only by the control plane; if no admin token is configured
    the admin API is disabled (fail-closed), never open;
  * secrets echoed by an upstream are redacted from responses (best effort);
  * the audit log records metadata only, never secrets or bodies.

Changes from the original prototype (2026-12): removed the unauthenticated
`/_secret_proxy/revoke` and `/_secret_proxy/reset` endpoints (any agent on the
network could previously reset a kill-switch), replaced global revocation with
per-session revocation, and removed static placeholder tokens.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import secrets
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

DEFAULT_PROVIDERS_PATH = Path(__file__).resolve().parent / "providers.json"
TOKEN_PREFIX = "agb_"


class SessionRegistry:
    """Session-scoped broker tokens with per-session revocation. Thread-safe."""

    def __init__(self, providers: list[str]) -> None:
        self.providers = list(providers)
        self._tokens: dict[str, tuple[str, str]] = {}      # token -> (session, provider)
        self._sessions: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()

    def issue(self, session_id: str, providers: list[str] | None = None) -> dict[str, str]:
        if not session_id or len(session_id) > 128:
            raise ValueError("invalid session id")
        wanted = providers or self.providers
        unknown = [p for p in wanted if p not in self.providers]
        if unknown:
            raise ValueError(f"unknown providers: {unknown}")
        with self._lock:
            if session_id in self._sessions:
                raise ValueError("session already exists")
            out: dict[str, str] = {}
            for p in wanted:
                tok = f"{TOKEN_PREFIX}{p}_{secrets.token_urlsafe(24)}"
                self._tokens[tok] = (session_id, p)
                out[p] = tok
            self._sessions[session_id] = {
                "revoked": False, "reason": None, "issued_at": time.time(),
                "revoked_at": None, "providers": list(wanted),
            }
            return out

    def resolve(self, token: str) -> tuple[str, str] | None:
        with self._lock:
            return self._tokens.get(token)

    def revoke(self, session_id: str, reason: str) -> bool:
        with self._lock:
            s = self._sessions.get(session_id)
            if s is None:
                return False
            if not s["revoked"]:
                s.update(revoked=True, reason=reason, revoked_at=time.time())
            return True

    def is_revoked(self, session_id: str) -> tuple[bool, str | None]:
        with self._lock:
            s = self._sessions.get(session_id)
            if s is None:
                return True, "unknown_session"
            return bool(s["revoked"]), s["reason"]

    def status(self, session_id: str) -> dict[str, Any] | None:
        with self._lock:
            s = self._sessions.get(session_id)
            return dict(s) if s else None


class SecretProxyConfig:
    def __init__(
        self,
        providers_cfg: dict[str, Any],
        secrets_map: dict[str, str],
        upstream_overrides: dict[str, str] | None = None,
        admin_token: str | None = None,
    ) -> None:
        self.providers: dict[str, dict[str, Any]] = providers_cfg["providers"]
        self.secrets = dict(secrets_map)
        self.upstream_overrides = dict(upstream_overrides or {})
        self.admin_token = admin_token or None
        self.sessions = SessionRegistry(sorted(self.providers))

    @classmethod
    def from_file(
        cls,
        path: Path = DEFAULT_PROVIDERS_PATH,
        env: dict[str, str] | None = None,
        upstream_overrides: dict[str, str] | None = None,
        admin_token: str | None = None,
    ) -> "SecretProxyConfig":
        cfg = json.loads(path.read_text(encoding="utf-8"))
        src_env = env if env is not None else dict(os.environ)
        found: dict[str, str] = {}
        for name, spec in cfg["providers"].items():
            if src_env.get(spec["env_var"]):
                found[name] = src_env[spec["env_var"]]
        return cls(cfg, found, upstream_overrides, admin_token)

    def check_admin(self, header_value: str) -> bool:
        if not self.admin_token:
            return False
        expected = f"Bearer {self.admin_token}"
        return hmac.compare_digest(header_value.strip().encode(), expected.encode())

    def scrub_secrets(self, payload: bytes) -> bytes:
        out = payload
        for secret in self.secrets.values():
            if secret and len(secret) >= 8:
                out = out.replace(secret.encode("utf-8"), b"[REDACTED_BY_SECRET_PROXY]")
        return out


class SecretProxyAuditLog:
    """Metadata-only JSONL audit log (never secrets, tokens or bodies)."""

    def __init__(self, path: Path | None) -> None:
        self.path = path
        self._lock = threading.Lock()
        self.stats = {"proxied": 0, "denied": 0, "revoked_blocks": 0, "admin": 0}
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def record(self, *, provider: str, method: str, path: str, decision: str, status: int,
               reason: str, session_id: str | None = None) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "component": "secret-proxy",
            "session_id": session_id,
            "provider": provider,
            "method": method,
            "path": path,
            "decision": decision,
            "status": status,
            "reason": reason,
        }
        with self._lock:
            key = {"PROXIED": "proxied", "REVOKED": "revoked_blocks", "ADMIN": "admin"}.get(decision, "denied")
            self.stats[key] += 1
            if self.path:
                with self.path.open("a", encoding="utf-8", newline="\n") as fh:
                    fh.write(json.dumps(entry) + "\n")


class SecretProxyServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], config: SecretProxyConfig,
                 audit_log: SecretProxyAuditLog, *, enable_admin_routes: bool = True) -> None:
        self.config = config
        self.audit_log = audit_log
        self.enable_admin_routes = enable_admin_routes
        super().__init__(server_address, SecretProxyHandler)


class SecretProxyAdminServer(ThreadingHTTPServer):
    """Control-plane-only listener serving /_admin/* and /_secret_proxy/health.

    Never proxies upstream provider requests. Bind to the control-net interface
    so untrusted agent processes on agent-net cannot reach admin endpoints at all.
    """

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], config: SecretProxyConfig,
                 audit_log: SecretProxyAuditLog) -> None:
        self.config = config
        self.audit_log = audit_log
        super().__init__(server_address, SecretProxyAdminHandler)


MAX_BODY = 8 * 1024 * 1024


class _SecretProxyBaseHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A003
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self) -> tuple[bytes | None, int | None]:
        raw = self.headers.get("Content-Length", "0") or "0"
        try:
            length = int(raw)
        except ValueError:
            return None, 400
        if length < 0:
            return None, 400
        if length > MAX_BODY:
            return None, 413
        return (self.rfile.read(length) if length > 0 else b""), None

    # ── control plane ────────────────────────────────────────────────
    def _handle_admin(self, *, allow_admin: bool = True) -> bool:
        path = urllib.parse.urlsplit(self.path).path
        if path == "/_secret_proxy/health" and self.command == "GET":
            self._send_json(200, {"status": "ok"})
            return True
        if not path.startswith("/_admin/"):
            return False
        if not allow_admin:
            self.server.audit_log.record(provider="-", method=self.command, path=path,  # type: ignore[attr-defined]
                                         decision="DENY", status=404, reason="admin_disabled_on_data_plane")
            self._send_json(404, {"error": "not_found"})
            return True
        cfg = self.server.config  # type: ignore[attr-defined]
        if not cfg.admin_token:
            self._send_json(503, {"error": "admin_api_disabled"})
            return True
        if not cfg.check_admin(self.headers.get("Authorization", "")):
            self.server.audit_log.record(provider="-", method=self.command, path=path,  # type: ignore[attr-defined]
                                         decision="DENY", status=401, reason="admin_auth_failed")
            self._send_json(401, {"error": "admin_auth_required"})
            return True
        body, err_status = self._read_body()
        if err_status is not None:
            self._send_json(err_status, {"error": "body_too_large" if err_status == 413 else "invalid_content_length"})
            return True
        try:
            data = json.loads(body or b"{}")
        except json.JSONDecodeError:
            data = {}
        parts = [p for p in path.split("/") if p]   # ["_admin", "sessions", id?, action?]
        if parts[:2] != ["_admin", "sessions"]:
            self._send_json(404, {"error": "not_found"})
            return True
        if len(parts) == 2 and self.command == "POST":
            sid = str(data.get("session_id", ""))
            try:
                tokens = cfg.sessions.issue(sid, data.get("providers"))
            except ValueError as exc:
                self._send_json(400, {"error": str(exc)})
                return True
            self.server.audit_log.record(provider="-", method="POST", path="/_admin/sessions",  # type: ignore[attr-defined]
                                         decision="ADMIN", status=200, reason="session_issued", session_id=sid)
            self._send_json(200, {"session_id": sid, "tokens": tokens})
            return True
        if len(parts) == 4 and parts[3] == "revoke" and self.command == "POST":
            sid = parts[2]
            reason = str(data.get("reason", "operator_revocation"))[:500]
            ok = cfg.sessions.revoke(sid, reason)
            self.server.audit_log.record(provider="-", method="POST", path="/_admin/sessions/revoke",  # type: ignore[attr-defined]
                                         decision="ADMIN", status=200 if ok else 404,
                                         reason="session_revoked" if ok else "unknown_session", session_id=sid)
            self._send_json(200 if ok else 404, {"session_id": sid, "revoked": ok})
            return True
        if len(parts) == 3 and self.command == "GET":
            st = cfg.sessions.status(parts[2])
            self._send_json(200 if st else 404, st or {"error": "unknown_session"})
            return True
        self._send_json(404, {"error": "not_found"})
        return True


class SecretProxyAdminHandler(_SecretProxyBaseHandler):
    server: SecretProxyAdminServer

    def _admin_only(self) -> None:
        if not self._handle_admin(allow_admin=True):
            self._send_json(404, {"error": "not_found"})

    do_GET = _admin_only  # noqa: N815
    do_POST = _admin_only  # noqa: N815
    do_PUT = _admin_only  # noqa: N815
    do_DELETE = _admin_only  # noqa: N815


class SecretProxyHandler(_SecretProxyBaseHandler):
    server: SecretProxyServer

    # ── data plane ───────────────────────────────────────────────────
    def _extract_token(self, spec: dict[str, Any], query: dict[str, list[str]]) -> str:
        inj = spec["injection"]
        raw = self.headers.get(inj["header"], "").strip()
        if inj["type"] == "header_bearer" and raw.startswith("Bearer "):
            raw = raw[len("Bearer "):].strip()
        if not raw and inj["type"] == "header_or_query":
            vals = query.get(inj["query_param"], [])
            raw = vals[0] if vals else ""
        return raw

    def _proxy_request(self) -> None:
        if self._handle_admin(allow_admin=self.server.enable_admin_routes):
            return
        parsed = urllib.parse.urlsplit(self.path)
        parts = [p for p in parsed.path.split("/") if p]
        if not parts:
            self._send_json(404, {"error": "missing_provider_prefix"})
            return
        provider = parts[0].lower()
        spec = self.server.config.providers.get(provider)
        log = self.server.audit_log
        if spec is None:
            log.record(provider=provider, method=self.command, path=parsed.path, decision="DENY",
                       status=404, reason="unknown_provider")
            self._send_json(404, {"error": "unknown_provider"})
            return
        upstream_rel_path = "/" + "/".join(parts[1:])
        query_map = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        token = self._extract_token(spec, query_map)
        resolved = self.server.config.sessions.resolve(token) if token else None
        if resolved is None or resolved[1] != provider:
            log.record(provider=provider, method=self.command, path=upstream_rel_path, decision="DENY",
                       status=401, reason="invalid_broker_token")
            self._send_json(401, {"error": "invalid_broker_token"})
            return
        session_id = resolved[0]
        revoked, rev_reason = self.server.config.sessions.is_revoked(session_id)
        if revoked:
            log.record(provider=provider, method=self.command, path=upstream_rel_path, decision="REVOKED",
                       status=403, reason=rev_reason or "revoked", session_id=session_id)
            self._send_json(403, {"error": "session_revoked"})
            return
        real_secret = self.server.config.secrets.get(provider)
        if not real_secret:
            log.record(provider=provider, method=self.command, path=upstream_rel_path, decision="DENY",
                       status=503, reason="provider_secret_not_configured", session_id=session_id)
            self._send_json(503, {"error": "provider_secret_not_configured"})
            return

        upstream_base = self.server.config.upstream_overrides.get(provider, spec["upstream_base"]).rstrip("/")
        skip = {"host", "content-length", "connection", "proxy-connection", "authorization",
                "x-api-key", "x-goog-api-key"}
        fwd_headers = {k: v for k, v in self.headers.items() if k.lower() not in skip}
        inj = spec["injection"]
        upstream_query = parsed.query
        if inj["type"] == "header_bearer":
            fwd_headers[inj["header"]] = f"Bearer {real_secret}"
        else:
            fwd_headers[inj["header"]] = real_secret
            if inj["type"] == "header_or_query" and inj["query_param"] in query_map:
                query_map.pop(inj["query_param"])
                upstream_query = urllib.parse.urlencode(query_map, doseq=True)
        upstream_url = f"{upstream_base}{upstream_rel_path}" + (f"?{upstream_query}" if upstream_query else "")
        body, err_status = self._read_body()
        if err_status is not None:
            self._send_json(err_status, {"error": "body_too_large" if err_status == 413 else "invalid_content_length"})
            return
        req = urllib.request.Request(upstream_url, data=body or None, headers=fwd_headers, method=self.command)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                status, resp_headers, raw = resp.status, resp.headers, resp.read()
                reason = "secret_injected"
        except urllib.error.HTTPError as err:
            status, resp_headers, raw = err.code, err.headers, err.read()
            reason = "upstream_http_error"
        except Exception:  # noqa: BLE001 - upstream failure must not leak details
            log.record(provider=provider, method=self.command, path=upstream_rel_path, decision="DENY",
                       status=502, reason="upstream_unreachable", session_id=session_id)
            self._send_json(502, {"error": "upstream_unreachable"})
            return
        resp_body = self.server.config.scrub_secrets(raw)
        self.send_response(status)
        for k, v in resp_headers.items():
            if k.lower() not in ("transfer-encoding", "content-length", "connection"):
                self.send_header(k, v)
        self.send_header("Content-Length", str(len(resp_body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(resp_body)
        log.record(provider=provider, method=self.command, path=upstream_rel_path, decision="PROXIED",
                   status=status, reason=reason, session_id=session_id)

    do_GET = _proxy_request  # noqa: N815
    do_POST = _proxy_request  # noqa: N815
    do_PUT = _proxy_request  # noqa: N815
    do_DELETE = _proxy_request  # noqa: N815


def create_server(host: str, port: int, config: SecretProxyConfig, audit_log: Path | None = None, *,
                  enable_admin_routes: bool = True,
                  audit: SecretProxyAuditLog | None = None) -> SecretProxyServer:
    return SecretProxyServer((host, port), config, audit or SecretProxyAuditLog(audit_log),
                             enable_admin_routes=enable_admin_routes)


def create_admin_server(host: str, port: int, config: SecretProxyConfig, audit_log: Path | None = None, *,
                        audit: SecretProxyAuditLog | None = None) -> SecretProxyAdminServer:
    return SecretProxyAdminServer((host, port), config, audit or SecretProxyAuditLog(audit_log))


def create_dual_servers(
    data_host: str,
    data_port: int,
    admin_host: str,
    admin_port: int,
    config: SecretProxyConfig,
    audit_log: Path | None = None,
) -> tuple[SecretProxyServer, SecretProxyAdminServer]:
    """Create separated data-plane (no /_admin/*) and control-plane (admin-only) servers."""
    shared_audit = SecretProxyAuditLog(audit_log)
    data_srv = create_server(data_host, data_port, config, enable_admin_routes=False, audit=shared_audit)
    admin_srv = create_admin_server(admin_host, admin_port, config, audit=shared_audit)
    return data_srv, admin_srv


def _read_admin_token() -> str | None:
    path = os.environ.get("SECRET_PROXY_ADMIN_TOKEN_FILE")
    if path and Path(path).is_file():
        return Path(path).read_text(encoding="utf-8").strip() or None
    return os.environ.get("SECRET_PROXY_ADMIN_TOKEN") or None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Credential-brokering API proxy")
    parser.add_argument("--host", default=os.environ.get("SECRET_PROXY_HOST", "0.0.0.0"))
    parser.add_argument("--port", type=int, default=int(os.environ.get("SECRET_PROXY_PORT", "8080")))
    parser.add_argument("--admin-host", default=os.environ.get("SECRET_PROXY_ADMIN_HOST") or None,
                        help="Optional control-net bind host for the dedicated admin listener.")
    parser.add_argument("--admin-port", type=int,
                        default=int(os.environ["SECRET_PROXY_ADMIN_PORT"])
                        if os.environ.get("SECRET_PROXY_ADMIN_PORT") else None,
                        help="Optional port for the dedicated admin listener (disables /_admin/* on data plane).")
    parser.add_argument("--providers", type=Path,
                        default=Path(os.environ.get("SECRET_PROXY_PROVIDERS", str(DEFAULT_PROVIDERS_PATH))))
    parser.add_argument("--audit-log", type=Path,
                        default=Path(os.environ["SECRET_PROXY_AUDIT_LOG"]) if os.environ.get("SECRET_PROXY_AUDIT_LOG") else None)
    args = parser.parse_args(argv)
    config = SecretProxyConfig.from_file(args.providers, admin_token=_read_admin_token())
    admin_srv: SecretProxyAdminServer | None = None
    admin_thread: threading.Thread | None = None
    if args.admin_port is not None:
        admin_host = args.admin_host or "127.0.0.1"
        server, admin_srv = create_dual_servers(args.host, args.port, admin_host, args.admin_port,
                                                config, args.audit_log)
        admin_thread = threading.Thread(target=admin_srv.serve_forever, daemon=True)
        admin_thread.start()
        print(f"[secret-proxy] data plane on {args.host}:{args.port} (admin routes disabled); "
              f"admin plane on {admin_host}:{args.admin_port} "
              f"(providers_configured={len(config.secrets)}, admin_api={'enabled' if config.admin_token else 'DISABLED'})",
              flush=True)
    else:
        server = create_server(args.host, args.port, config, args.audit_log)
        print(f"[secret-proxy] listening on {args.host}:{args.port} "
              f"(providers_configured={len(config.secrets)}, admin_api={'enabled' if config.admin_token else 'DISABLED'})",
              flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if admin_srv is not None:
            admin_srv.shutdown()
            admin_srv.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
