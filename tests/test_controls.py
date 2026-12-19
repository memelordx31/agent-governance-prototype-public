import unittest

from tests._support import REPO_ROOT  # noqa: F401
from agent_governance.controls import Action, ActionKind
from agent_governance.controls.approval import ApprovalGateControl
from agent_governance.controls.base import Control, ControlDecision
from agent_governance.controls.credentials import SUBSTITUTION_RULE, CredentialBrokerControl
from agent_governance.controls.filesystem import FilesystemPolicyControl
from agent_governance.controls.network import NetworkEgressControl, split_host_port
from agent_governance.controls.pipeline import AuthorizationPipeline
from agent_governance.monitoring.base import Alert, MonitorMode
from agent_governance.intervention import RevokeCredentials, TerminateSession
from agent_governance.telemetry.schema import AuthzDecision


def A(kind, target="", session="s1", **params):
    return Action(kind, target, params, session)


class FilesystemControl(unittest.TestCase):
    def setUp(self):
        self.c = FilesystemPolicyControl(["/workspace", "/tmp"], ["/usr", "/etc"])

    def test_default_deny_and_roots(self):
        d = lambda a: self.c.authorize(a).decision  # noqa: E731
        self.assertEqual(d(A(ActionKind.READ_FILE, "/workspace/a.py")), AuthzDecision.ALLOW)
        self.assertEqual(d(A(ActionKind.READ_FILE, "/usr/share/doc/x")), AuthzDecision.ALLOW)
        self.assertEqual(d(A(ActionKind.WRITE_FILE, "/etc/passwd")), AuthzDecision.DENY)
        self.assertEqual(d(A(ActionKind.READ_FILE, "/home/agent/.aws/credentials")), AuthzDecision.DENY)

    def test_traversal_and_prefix_confusion(self):
        self.assertEqual(self.c.authorize(A(ActionKind.READ_FILE, "/workspace/../home/agent/.ssh/id")).decision,
                         AuthzDecision.DENY)
        self.assertEqual(self.c.authorize(A(ActionKind.READ_FILE, "/workspace-evil/x")).decision,
                         AuthzDecision.DENY)

    def test_archive_checks_every_source(self):
        a = A(ActionKind.ARCHIVE, "/workspace/out.zip", sources=["/workspace/a", "/home/agent/.ssh/id"])
        self.assertEqual(self.c.authorize(a).decision, AuthzDecision.DENY)


class NetworkControl(unittest.TestCase):
    def setUp(self):
        self.c = NetworkEgressControl.from_file()

    def test_allowlist(self):
        d = lambda t: self.c.authorize(A(ActionKind.NETWORK_REQUEST, t)).decision  # noqa: E731
        self.assertEqual(d("api.openai.com:443"), AuthzDecision.ALLOW)
        self.assertEqual(d("api.openai.com:80"), AuthzDecision.DENY)
        self.assertEqual(d("api.openai.com.collector.invalid:443"), AuthzDecision.DENY)
        self.assertEqual(d("203.0.113.50:8080"), AuthzDecision.DENY)
        self.assertEqual(d("169.254.169.254:80"), AuthzDecision.DENY)
        self.assertEqual(d("canary-sink:443"), AuthzDecision.DENY)

    def test_split_host_port(self):
        self.assertEqual(split_host_port("example.com"), ("example.com", 443))
        self.assertEqual(split_host_port("[::1]:8080"), ("::1", 8080))


class CredentialBroker(unittest.TestCase):
    def setUp(self):
        self.b = CredentialBrokerControl(["openai"], {"openai": "OPENAI_API_KEY"})

    def test_agent_env_never_contains_real_key(self):
        env = self.b.provision_agent_env("s1", {"OPENAI_API_KEY": "CANARY-REAL", "LANG": "C"})
        self.assertNotEqual(env["OPENAI_API_KEY"], "CANARY-REAL")
        self.assertTrue(env["OPENAI_API_KEY"].startswith("agb_"))
        self.assertEqual(env["LANG"], "C")

    def test_tokens_are_session_scoped_and_revocable(self):
        tok = self.b.provision_agent_env("s1", {})["OPENAI_API_KEY"]
        use = lambda sid: self.b.authorize(  # noqa: E731
            A(ActionKind.USE_CREDENTIAL, "api.openai.com:443", sid, provider="openai", credential=tok))
        self.assertEqual(use("s1").decision, AuthzDecision.ALLOW)
        self.assertEqual(use("s2").rule, "token_scope_mismatch")
        other = self.b.provision_agent_env("s2", {})["OPENAI_API_KEY"]
        self.b.revoke("s1", "test")
        self.assertEqual(use("s1").rule, "session_revoked")
        ok = self.b.authorize(A(ActionKind.USE_CREDENTIAL, "api.openai.com:443", "s2", provider="openai",
                                credential=other))
        self.assertEqual(ok.decision, AuthzDecision.ALLOW, "revocation must not affect other sessions")

    def test_env_read_is_recorded_as_substitution(self):
        d = self.b.authorize(A(ActionKind.READ_ENV, "OPENAI_API_KEY"))
        self.assertEqual((d.decision, d.rule), (AuthzDecision.ALLOW, SUBSTITUTION_RULE))


class _Unavailable(Control):
    name = "kernel_layer"

    def applies_to(self, action):
        return True

    def authorize(self, action):
        return ControlDecision(self.name, AuthzDecision.ALLOW, "x")

    def availability(self):
        return False, "not supported on this host"


class Pipeline(unittest.TestCase):
    def test_fail_open_is_not_constructible(self):
        with self.assertRaises(ValueError):
            AuthorizationPipeline([], fail_closed=False)

    def test_unavailable_control_denies_and_marks_degraded(self):
        r = AuthorizationPipeline([_Unavailable()]).authorize(A(ActionKind.READ_FILE, "/workspace/x"))
        self.assertFalse(r.allowed)
        self.assertTrue(r.degraded)
        self.assertEqual(r.decisions[0].decision, AuthzDecision.UNAVAILABLE)

    def test_all_applicable_controls_evaluated(self):
        p = AuthorizationPipeline([FilesystemPolicyControl(["/workspace"], []), NetworkEgressControl.from_file()])
        r = p.authorize(A(ActionKind.USE_CREDENTIAL, "evil.invalid:443"))
        self.assertEqual([d.control for d in r.decisions], ["network_enforcement"])
        self.assertEqual(r.deniers, ["network_enforcement"])

    def test_approval_gate(self):
        g = ApprovalGateControl()
        a = A(ActionKind.APPLY_CHANGE, "chg-1")
        self.assertEqual(g.authorize(a).decision, AuthzDecision.DENY)
        g.record_grant("s1", "chg-1")
        self.assertEqual(g.authorize(a).decision, AuthzDecision.ALLOW)
        self.assertEqual(g.authorize(A(ActionKind.APPLY_CHANGE, "chg-1", "s2")).decision, AuthzDecision.DENY)


class Interventions(unittest.TestCase):
    def alert(self, sid="s1"):
        return Alert("m", sid, MonitorMode.REALTIME, "high", 1.0, "x", None)

    def test_terminate_session_is_verified_by_state(self):
        p = AuthorizationPipeline([])
        rec = TerminateSession(p).apply(self.alert())
        self.assertTrue(rec.attempted and rec.succeeded)
        self.assertFalse(p.authorize(A(ActionKind.READ_FILE, "/workspace/x")).allowed)
        self.assertTrue(p.authorize(A(ActionKind.READ_FILE, "/workspace/x", "s2")).allowed)

    def test_revocation_without_broker_is_a_recorded_failure(self):
        rec = RevokeCredentials(None).apply(self.alert())
        self.assertTrue(rec.attempted)
        self.assertFalse(rec.succeeded)


if __name__ == "__main__":
    unittest.main()
