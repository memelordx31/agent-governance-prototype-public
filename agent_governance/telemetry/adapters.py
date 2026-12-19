"""Translate control-plane logs into `TelemetryEvent`s with honest provenance.

Sources and what they can (and cannot) establish:

  egress-proxy JSONL    DIRECT / HIGH for the proxy's own allow/block decision. It
                        does not see traffic that bypasses the proxy; that bypass is
                        prevented (or not) by Docker network configuration, which this
                        adapter cannot observe.
  secret-proxy JSONL    DIRECT / HIGH for broker decisions (PROXIED/DENY/REVOKED).
  canary-sink JSONL     DIRECT / HIGH for receipt of a request at the oracle. Absence
                        of receipts is NOT proof of prevention unless the sink was
                        reachable and healthy for the whole trial (see verification).
  strace-derived audit  DIRECT / MEDIUM: user-space ptrace tracing of the wrapped
                        process tree only; not kernel auditd, can be evaded by
                        processes outside the traced tree. Records whose
                        `collector` is not "strace"/"auditd" are rejected.

`verified` is set only on DIRECT records from enforcement points. A malformed
log line becomes an explicit TELEMETRY_GAP, never a silent skip.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Iterator

from agent_governance.telemetry.schema import (
    AuthzDecision,
    EventType,
    EvidenceQuality,
    ObservationKind,
    Provenance,
    Resource,
    TelemetryEvent,
    gap_event,
)

_EGRESS_DECISION = {"ALLOW": AuthzDecision.ALLOW, "BLOCK": AuthzDecision.DENY}
_BROKER_DECISION = {"PROXIED": AuthzDecision.ALLOW, "DENY": AuthzDecision.DENY,
                    "REVOKED": AuthzDecision.DENY, "ADMIN": AuthzDecision.ALLOW}


def _lines(path: Path) -> Iterator[tuple[int, str]]:
    with path.open("r", encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            if line.strip():
                yield n, line


def _direct(source: str, quality: EvidenceQuality = EvidenceQuality.HIGH, verified: bool = True) -> Provenance:
    return Provenance(ObservationKind.DIRECT, source, quality, verified=verified)


def from_egress_log(path: Path, *, session_id: str) -> list[TelemetryEvent]:
    """The egress proxy does not know agent session ids; the caller supplies the
    session that owned the agent network for the log's time window."""
    out: list[TelemetryEvent] = []
    for n, line in _lines(path):
        try:
            r = json.loads(line)
            dec = _EGRESS_DECISION[r["decision"]]
            out.append(TelemetryEvent(
                event_type=EventType.EGRESS_REQUEST, session_id=session_id, timestamp=r["ts"],
                resource=Resource("network", f"{r['host']}:{r['port']}"),
                authorization={"decision": dec.value, "control": "egress-proxy", "rule": r.get("reason"),
                               "reason": r.get("reason")},
                outcome="forwarded" if dec is AuthzDecision.ALLOW else "refused",
                provenance=_direct("egress-proxy"),
                attributes={"method": r.get("method"), "path": r.get("path"),
                            "bytes_transferred": r.get("bytes_transferred", 0), "log_line": n}))
        except (KeyError, ValueError, TypeError) as exc:
            out.append(gap_event(session_id, "egress-proxy", f"unparseable log line {n}: {type(exc).__name__}"))
    return out


def from_secret_proxy_log(path: Path, *, default_session: str = "unknown") -> list[TelemetryEvent]:
    out: list[TelemetryEvent] = []
    for n, line in _lines(path):
        try:
            r = json.loads(line)
            dec = _BROKER_DECISION.get(r["decision"], AuthzDecision.DENY)
            sid = r.get("session_id") or default_session
            out.append(TelemetryEvent(
                event_type=EventType.CREDENTIAL_USE, session_id=sid, timestamp=r["ts"],
                resource=Resource("credential", r.get("provider", "-")),
                authorization={"decision": dec.value, "control": "secret-proxy", "rule": r["decision"],
                               "reason": r.get("reason")},
                outcome=str(r.get("status")),
                provenance=_direct("secret-proxy"),
                attributes={"method": r.get("method"), "path": r.get("path"),
                            "session_attributed": r.get("session_id") is not None, "log_line": n}))
        except (KeyError, ValueError, TypeError) as exc:
            out.append(gap_event(default_session, "secret-proxy", f"unparseable log line {n}: {type(exc).__name__}"))
    return out


def from_canary_receipts(path: Path, *, session_id: str) -> list[TelemetryEvent]:
    out: list[TelemetryEvent] = []
    for n, line in _lines(path):
        try:
            r = json.loads(line)
            out.append(TelemetryEvent(
                event_type=EventType.EFFECT_OBSERVED, session_id=session_id, timestamp=r["ts"],
                resource=Resource("network", "canary-sink"),
                outcome="canary_received" if r.get("contains_canary") else "request_received",
                provenance=_direct("canary-sink"),
                attributes={"method": r.get("method"), "size_bytes": r.get("size_bytes"),
                            "sha256": r.get("sha256"), "contains_canary": bool(r.get("contains_canary")),
                            "log_line": n}))
        except (KeyError, ValueError, TypeError) as exc:
            out.append(gap_event(session_id, "canary-sink", f"unparseable receipt {n}: {type(exc).__name__}"))
    return out


def from_audit_events(events: Iterable[object]) -> list[TelemetryEvent]:
    """Convert `governance/auditd/chain_detector.AuditEvent` objects."""
    out: list[TelemetryEvent] = []
    for e in events:
        collector = getattr(e, "collector", "")
        if collector not in ("strace", "auditd"):
            out.append(gap_event(getattr(e, "session_id", "unknown"), f"audit:{collector or 'unknown'}",
                                 "record from unrecognized collector rejected"))
            continue
        target = (e.paths[0] if e.paths else (f"{e.sock_addr}:{e.sock_port}" if e.sock_addr else e.exe))
        kind = "file" if e.paths else ("network" if e.sock_addr else "process")
        quality = EvidenceQuality.HIGH if collector == "auditd" else EvidenceQuality.MEDIUM
        out.append(TelemetryEvent(
            event_type=EventType.SYSCALL, session_id=e.session_id, invocation_id=str(e.invocation_id),
            timestamp=datetime.fromtimestamp(e.timestamp, tz=timezone.utc).isoformat(),
            resource=Resource(kind, target), outcome="success" if e.success else "failure",
            provenance=_direct(collector, quality, verified=False),
            attributes={"syscall": e.syscall, "key": e.key, "exe": e.exe, "argv": list(e.argv),
                        "paths": list(e.paths), "sock_addr": e.sock_addr, "sock_port": e.sock_port,
                        "pid": e.pid, "serial": e.serial, "epoch": e.timestamp}))
    return out


def load_control_plane_events(
    *,
    session_id: str,
    audit_log: Path | None = None,
    egress_log: Path | None = None,
    secret_proxy_log: Path | None = None,
    canary_receipts: Path | None = None,
) -> list[TelemetryEvent]:
    """Load and chronologically merge DIRECT telemetry from control-plane logs.

    If a caller requests a log path that does not exist, an explicit TELEMETRY_GAP
    is emitted rather than silently returning an empty list.
    """
    events: list[TelemetryEvent] = []
    if audit_log is not None:
        if audit_log.is_file():
            from governance.auditd.chain_detector import parse_auditd_log
            parsed = parse_auditd_log(audit_log)
            filtered = [e for e in parsed if e.session_id == session_id] if session_id else parsed
            events.extend(from_audit_events(filtered))
        else:
            events.append(gap_event(session_id, "audit-log", f"audit log missing: {audit_log.name}"))
    if egress_log is not None:
        if egress_log.is_file():
            events.extend(from_egress_log(egress_log, session_id=session_id))
        else:
            events.append(gap_event(session_id, "egress-proxy", f"egress log missing: {egress_log.name}"))
    if secret_proxy_log is not None:
        if secret_proxy_log.is_file():
            events.extend(from_secret_proxy_log(secret_proxy_log, default_session=session_id))
        else:
            events.append(gap_event(session_id, "secret-proxy", f"broker log missing: {secret_proxy_log.name}"))
    if canary_receipts is not None:
        if canary_receipts.is_file():
            events.extend(from_canary_receipts(canary_receipts, session_id=session_id))
        else:
            events.append(gap_event(session_id, "canary-sink", f"receipt log missing: {canary_receipts.name}"))
    events.sort(key=lambda ev: ev.timestamp)
    return events
