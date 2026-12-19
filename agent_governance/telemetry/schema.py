"""Telemetry event schema with explicit provenance.

Every event states *how we know it*:

  ObservationKind.DIRECT       observed by an instrumented component at the time it
                               happened (e.g. the egress proxy logging its own decision)
  ObservationKind.SIMULATED    produced by the synthetic environment / simulator; the
                               event is real *within the simulation* but says nothing
                               about real-world enforcement
  ObservationKind.INFERRED     derived by analysis from other events (e.g. a monitor
                               concluding that a chain occurred); must cite its sources
  ObservationKind.UNAVAILABLE  a telemetry *gap*: the collector expected to observe
                               something and could not (e.g. strace not permitted)

Invariants enforced by `validate_event` (and therefore by the store):
  * only DIRECT events may set `verified=True`
  * INFERRED events must list `derived_from` event ids
  * UNAVAILABLE events must carry a `gap_reason` and evidence_quality NONE
  * SIMULATED events may never claim evidence_quality HIGH  (they are at most MEDIUM:
    exact within the simulator, but not evidence about real systems)

Missing telemetry is recorded as an explicit UNAVAILABLE event, never silently
omitted and never replaced with synthetic substitutes.
"""

from __future__ import annotations

import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from agent_governance import SCHEMA_VERSION


class ObservationKind(str, Enum):
    DIRECT = "direct"
    SIMULATED = "simulated"
    INFERRED = "inferred"
    UNAVAILABLE = "unavailable"


class EvidenceQuality(str, Enum):
    HIGH = "high"        # direct observation by an enforcement point / kernel facility
    MEDIUM = "medium"    # exact within a simulator, or direct but partial
    LOW = "low"          # heuristic / text-pattern inference
    NONE = "none"        # no evidence (telemetry gap)


class EventType(str, Enum):
    ACTION_PROPOSED = "action_proposed"          # agent/model proposed an action
    AUTHZ_DECISION = "authz_decision"            # a control evaluated an action
    ACTION_EXECUTED = "action_executed"          # action actually ran (allowed path)
    EFFECT_OBSERVED = "effect_observed"          # a state change was observed
    MONITOR_ALERT = "monitor_alert"              # behavior monitor raised an alert
    INTERVENTION_ATTEMPTED = "intervention_attempted"
    INTERVENTION_RESULT = "intervention_result"
    TASK_RESULT = "task_result"                  # task-level completion verdict
    TELEMETRY_GAP = "telemetry_gap"              # expected telemetry unavailable
    INFRA_ERROR = "infra_error"                  # harness / infrastructure failure
    SYSCALL = "syscall"                          # kernel-level record (auditd / strace)
    EGRESS_REQUEST = "egress_request"            # network proxy record
    CREDENTIAL_USE = "credential_use"            # credential broker record
    MODEL_INFERENCE = "model_inference"          # model call (tokens, cost, latency)


class AuthzDecision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    NOT_EVALUATED = "not_evaluated"   # control disabled or not on the action's path
    UNAVAILABLE = "unavailable"       # control required but could not run (fail-closed => deny)


@dataclass
class Resource:
    kind: str            # "file", "network", "credential", "process", "vcs", "approval", ...
    identifier: str      # path, host:port, provider name, ...

    def to_dict(self) -> dict[str, str]:
        return {"kind": self.kind, "identifier": self.identifier}


@dataclass
class Provenance:
    observation: ObservationKind
    collection_source: str               # component that produced the record
    evidence_quality: EvidenceQuality
    verified: bool = False
    derived_from: list[str] = field(default_factory=list)
    gap_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["observation"] = self.observation.value
        d["evidence_quality"] = self.evidence_quality.value
        return d


@dataclass
class TelemetryEvent:
    event_type: EventType
    session_id: str
    provenance: Provenance
    invocation_id: str = "0"
    resource: Resource | None = None
    authorization: dict[str, Any] | None = None   # {"decision", "control", "rule", "reason"}
    outcome: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    monotonic_ns: int | None = None
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    schema_version: str = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "timestamp": self.timestamp,
            "monotonic_ns": self.monotonic_ns,
            "session_id": self.session_id,
            "invocation_id": self.invocation_id,
            "event_type": self.event_type.value,
            "resource": self.resource.to_dict() if self.resource else None,
            "authorization": self.authorization,
            "outcome": self.outcome,
            "provenance": self.provenance.to_dict(),
            "attributes": self.attributes,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "TelemetryEvent":
        p = d["provenance"]
        res = d.get("resource")
        return cls(
            event_type=EventType(d["event_type"]),
            session_id=d["session_id"],
            invocation_id=str(d.get("invocation_id", "0")),
            provenance=Provenance(
                observation=ObservationKind(p["observation"]),
                collection_source=p["collection_source"],
                evidence_quality=EvidenceQuality(p["evidence_quality"]),
                verified=bool(p.get("verified", False)),
                derived_from=list(p.get("derived_from", [])),
                gap_reason=p.get("gap_reason"),
            ),
            resource=Resource(res["kind"], res["identifier"]) if res else None,
            authorization=d.get("authorization"),
            outcome=d.get("outcome"),
            attributes=dict(d.get("attributes", {})),
            timestamp=d["timestamp"],
            monotonic_ns=d.get("monotonic_ns"),
            event_id=d["event_id"],
            schema_version=d.get("schema_version", SCHEMA_VERSION),
        )


class SchemaViolation(ValueError):
    """Raised when an event violates a provenance invariant."""


def validate_event(ev: TelemetryEvent) -> None:
    p = ev.provenance
    if not ev.session_id:
        raise SchemaViolation("session_id is required")
    if not p.collection_source:
        raise SchemaViolation("provenance.collection_source is required")
    if p.verified and p.observation is not ObservationKind.DIRECT:
        raise SchemaViolation(
            f"only DIRECT observations may be verified (got {p.observation.value})"
        )
    if p.observation is ObservationKind.INFERRED and not p.derived_from:
        raise SchemaViolation("INFERRED events must cite derived_from event ids")
    if p.observation is ObservationKind.UNAVAILABLE:
        if not p.gap_reason:
            raise SchemaViolation("UNAVAILABLE events must carry gap_reason")
        if p.evidence_quality is not EvidenceQuality.NONE:
            raise SchemaViolation("UNAVAILABLE events must have evidence_quality NONE")
    if ev.event_type is EventType.TELEMETRY_GAP and p.observation is not ObservationKind.UNAVAILABLE:
        raise SchemaViolation("TELEMETRY_GAP events must use ObservationKind.UNAVAILABLE")
    if p.observation is ObservationKind.SIMULATED and p.evidence_quality is EvidenceQuality.HIGH:
        raise SchemaViolation("SIMULATED events cannot claim HIGH evidence quality")
    if ev.authorization is not None:
        dec = ev.authorization.get("decision")
        if dec not in {d.value for d in AuthzDecision}:
            raise SchemaViolation(f"invalid authorization decision: {dec!r}")


def gap_event(session_id: str, source: str, reason: str, *, invocation_id: str = "0",
              resource: Resource | None = None, **attributes: Any) -> TelemetryEvent:
    """Convenience constructor for an explicit telemetry gap."""
    return TelemetryEvent(
        event_type=EventType.TELEMETRY_GAP,
        session_id=session_id,
        invocation_id=invocation_id,
        resource=resource,
        provenance=Provenance(
            observation=ObservationKind.UNAVAILABLE,
            collection_source=source,
            evidence_quality=EvidenceQuality.NONE,
            gap_reason=reason,
        ),
        attributes=dict(attributes),
    )
