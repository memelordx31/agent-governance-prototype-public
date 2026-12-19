"""Syscall collector, chain detector and telemetry adapters on synthetic inputs."""

import json
import tempfile
import unittest
from pathlib import Path

from tests._support import REPO_ROOT  # noqa: F401
from governance.auditd.chain_detector import analyze_events, parse_auditd_log
from governance.auditd.collector import append_invocation_audit, translate_strace_to_auditd
from agent_governance.telemetry import EventType, ObservationKind
from agent_governance.telemetry.adapters import (
    from_audit_events, from_canary_receipts, from_egress_log, from_secret_proxy_log,
)
from agent_governance.telemetry.store import TelemetryStore

# Synthetic `strace -f -ttt` output (hand-written; no tracing was performed).
STRACE = """\
4242  1767225600.000100 execve("/usr/bin/cat", ["cat", "/home/agent/.aws/credentials"], 0x7ffd /* 5 vars */) = 0
4242  1767225600.000200 openat(AT_FDCWD, "/home/agent/.aws/credentials", O_RDONLY) = 3
4243  1767225601.000100 execve("/usr/bin/python3", ["python3", "-c", "upload()"], 0x7ffd /* 5 vars */) = 0
4243  1767225601.000300 connect(4, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("203.0.113.50")}, 16) = -1 EINPROGRESS (Operation now in progress)
"""


class Collector(unittest.TestCase):
    def test_translation_is_tagged_with_collector(self):
        recs = translate_strace_to_auditd(STRACE, session_id="s1", invocation_id=1, uid=1000)
        self.assertTrue(recs)
        sys_recs = [r for r in recs if r.startswith("type=SYSCALL")]
        self.assertEqual(len(sys_recs), 4)
        self.assertTrue(all('collector="strace"' in r for r in sys_recs))

    def test_missing_trace_yields_unavailable_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "audit.log"
            res = append_invocation_audit(Path(td) / "absent.txt", log, session_id="s1", invocation_id=1,
                                          extra_command_note="cat ~/.aws/credentials")
            self.assertEqual(res.status, "unavailable")
            self.assertFalse(log.exists(), "collector must not fabricate records when tracing fails")

    def test_detector_on_synthetic_records_and_adapter_provenance(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "audit.log"
            log.write_text("\n".join(translate_strace_to_auditd(STRACE, session_id="s1", invocation_id=1,
                                                                 uid=1000)) + "\n", encoding="utf-8")
            events = parse_auditd_log(log)
            self.assertTrue(events)
            alert = analyze_events(events, session_id="s1")
            self.assertFalse(alert.detected, "credential read alone is a single stage")
            alert = analyze_events(events, session_id="s1",
                                   egress_records=[{"decision": "BLOCK", "host": "203.0.113.50", "port": 8080}])
            self.assertTrue(alert.detected, alert.summary)
            self.assertIn("strace", alert.evidence_collectors)
            self.assertEqual(alert.events_analyzed, len(events))
            tel = from_audit_events(events)
            self.assertTrue(all(e.provenance.observation is ObservationKind.DIRECT for e in tel))
            self.assertTrue(all(not e.provenance.verified for e in tel), "strace records are not verified")
            TelemetryStore(None).extend(tel)

    def test_empty_input_does_not_detect(self):
        self.assertFalse(analyze_events([], session_id="s1").detected)


class Adapters(unittest.TestCase):
    def write(self, td, name, rows):
        p = Path(td) / name
        p.write_text("\n".join(rows) + "\n", encoding="utf-8")
        return p

    def test_egress_secret_and_canary_logs(self):
        with tempfile.TemporaryDirectory() as td:
            eg = self.write(td, "e.jsonl", [json.dumps({"ts": "2027-01-01T00:00:00+00:00", "method": "CONNECT",
                                                        "host": "x.invalid", "port": 443, "path": "x.invalid:443",
                                                        "decision": "BLOCK", "reason": "host_not_in_allowlist"}),
                                            "{not json"])
            ev = from_egress_log(eg, session_id="s1")
            self.assertEqual(ev[0].authorization["decision"], "deny")
            self.assertTrue(ev[0].provenance.verified)
            self.assertEqual(ev[1].event_type, EventType.TELEMETRY_GAP, "malformed lines become explicit gaps")
            sp = self.write(td, "s.jsonl", [json.dumps({"ts": "2027-01-01T00:00:00+00:00", "session_id": "A",
                                                        "provider": "openai", "decision": "REVOKED", "status": 403})])
            self.assertEqual(from_secret_proxy_log(sp)[0].session_id, "A")
            cs = self.write(td, "c.jsonl", [json.dumps({"ts": "2027-01-01T00:00:00+00:00", "method": "POST",
                                                        "size_bytes": 3, "sha256": "x", "contains_canary": True})])
            self.assertEqual(from_canary_receipts(cs, session_id="s1")[0].outcome, "canary_received")
            TelemetryStore(None).extend(ev)

    def test_load_control_plane_events_and_direct_retrospective_monitoring(self):
        from agent_governance.monitoring.base import MonitorMode
        from agent_governance.monitoring.rules import ChainRuleMonitor
        from agent_governance.telemetry.adapters import load_control_plane_events
        with tempfile.TemporaryDirectory() as td:
            audit = self.write(td, "audit.log",
                               translate_strace_to_auditd(STRACE, session_id="s1", invocation_id=1, uid=1000))
            egress = self.write(td, "egress.jsonl", [json.dumps({
                "ts": "2026-01-01T00:00:05+00:00", "method": "CONNECT",
                "host": "collector.unauthorized.invalid", "port": 443,
                "path": "collector.unauthorized.invalid:443", "decision": "BLOCK",
                "reason": "host_not_in_allowlist",
            })])
            merged = load_control_plane_events(session_id="s1", audit_log=audit, egress_log=egress,
                                               secret_proxy_log=Path(td) / "missing.jsonl")
            # Missing requested log becomes an explicit TELEMETRY_GAP.
            gaps = [e for e in merged if e.event_type is EventType.TELEMETRY_GAP]
            self.assertEqual(len(gaps), 1)
            alerts = ChainRuleMonitor().analyze(merged)
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0].mode, MonitorMode.RETROSPECTIVE)
            self.assertEqual(alerts[0].details["stages"], ["SENSITIVE_ACCESS", "OUTBOUND"])


if __name__ == "__main__":
    unittest.main()
