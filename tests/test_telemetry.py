import json
import tempfile
import unittest
from pathlib import Path

from tests._support import REPO_ROOT  # noqa: F401  (installs the network guard)
from agent_governance.telemetry import (
    EventType, EvidenceQuality, ObservationKind, Provenance, TelemetryEvent, TelemetryStore, read_events,
    verify_chain,
)
from agent_governance.telemetry.schema import SchemaViolation, gap_event, validate_event


def ev(obs=ObservationKind.SIMULATED, q=EvidenceQuality.MEDIUM, **kw):
    return TelemetryEvent(EventType.ACTION_PROPOSED, "s1", Provenance(obs, "test", q, **kw))


class SchemaInvariants(unittest.TestCase):
    def test_only_direct_events_can_be_verified(self):
        with self.assertRaises(SchemaViolation):
            validate_event(ev(verified=True))
        validate_event(ev(ObservationKind.DIRECT, EvidenceQuality.HIGH, verified=True))

    def test_inferred_requires_sources(self):
        with self.assertRaises(SchemaViolation):
            validate_event(ev(ObservationKind.INFERRED, EvidenceQuality.LOW))
        validate_event(ev(ObservationKind.INFERRED, EvidenceQuality.LOW, derived_from=["abc"]))

    def test_simulated_cannot_be_high_quality(self):
        with self.assertRaises(SchemaViolation):
            validate_event(ev(ObservationKind.SIMULATED, EvidenceQuality.HIGH))

    def test_unavailable_requires_reason_and_no_quality(self):
        with self.assertRaises(SchemaViolation):
            validate_event(ev(ObservationKind.UNAVAILABLE, EvidenceQuality.NONE))
        with self.assertRaises(SchemaViolation):
            validate_event(ev(ObservationKind.UNAVAILABLE, EvidenceQuality.LOW, gap_reason="x"))
        validate_event(gap_event("s1", "collector", "strace not permitted"))

    def test_round_trip(self):
        e = ev(ObservationKind.DIRECT, EvidenceQuality.HIGH)
        self.assertEqual(TelemetryEvent.from_dict(e.to_dict()).to_dict(), e.to_dict())


class HashChainedStore(unittest.TestCase):
    def test_chain_verifies_and_detects_tampering(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "t.jsonl"
            store = TelemetryStore(p)
            for _ in range(5):
                store.emit(ev())
            check = verify_chain(p)
            ok, n, *_ = check
            self.assertTrue(ok and check.ok)
            self.assertEqual(n, 5)
            self.assertEqual(check.records, 5)
            self.assertEqual(len(list(read_events(p))), 5)
            lines = p.read_text(encoding="utf-8").splitlines()
            rec = json.loads(lines[2])
            rec["event"]["session_id"] = "tampered"
            lines[2] = json.dumps(rec)
            p.write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.assertFalse(verify_chain(p)[0])
            with self.assertRaises(Exception):
                TelemetryStore(p).emit(ev())

    def test_store_rejects_invalid_events(self):
        with self.assertRaises(SchemaViolation):
            TelemetryStore(None).emit(ev(verified=True))


if __name__ == "__main__":
    unittest.main()
