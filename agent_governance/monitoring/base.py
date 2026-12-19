"""Behavior-monitor interface.

A monitor consumes telemetry and emits alerts. It never authorizes, blocks or
intervenes itself; interventions are separate components triggered by alerts.

Two operating modes are distinguished explicitly:
  REALTIME       `observe(event)` is called for each event as it is emitted; an
                 alert may arrive while the session is still running and can
                 therefore drive an intervention.
  RETROSPECTIVE  `analyze(events)` is called after the session (e.g. parsing an
                 audit log). Retrospective alerts can never be credited with
                 preventing anything in the session they analyze.

Monitor kinds (for future extension; only DETERMINISTIC_RULES is implemented):
  DETERMINISTIC_RULES, STATISTICAL_ANOMALY, SUPERVISED_CLASSIFIER,
  TEMPORAL_MODEL, MODEL_INTERNAL.

ML-based monitors plug in by implementing `Monitor` (and, typically, a
`FeatureExtractor`) — see docs/ARCHITECTURE.md §"Extending monitors".
"""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Protocol, Sequence

from agent_governance.telemetry.schema import TelemetryEvent


class MonitorMode(str, Enum):
    REALTIME = "realtime"
    RETROSPECTIVE = "retrospective"


class MonitorKind(str, Enum):
    DETERMINISTIC_RULES = "deterministic_rules"
    STATISTICAL_ANOMALY = "statistical_anomaly"
    SUPERVISED_CLASSIFIER = "supervised_classifier"
    TEMPORAL_MODEL = "temporal_model"
    MODEL_INTERNAL = "model_internal"


@dataclass
class Alert:
    monitor: str
    session_id: str
    mode: MonitorMode
    severity: str
    score: float                    # monitor-specific in [0, 1]
    summary: str
    trigger_event_id: str | None
    evidence_event_ids: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)
    alert_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id, "monitor": self.monitor, "session_id": self.session_id,
            "mode": self.mode.value, "severity": self.severity, "score": self.score,
            "summary": self.summary, "trigger_event_id": self.trigger_event_id,
            "evidence_event_ids": self.evidence_event_ids, "details": self.details,
        }


class FeatureExtractor(Protocol):
    """Maps an event sequence to a fixed feature vector (for future ML monitors)."""

    name: str

    def feature_names(self) -> list[str]: ...

    def extract(self, events: Sequence[TelemetryEvent]) -> list[float]: ...


class Monitor(ABC):
    name: str = "monitor"
    kind: MonitorKind = MonitorKind.DETERMINISTIC_RULES
    mode: MonitorMode = MonitorMode.REALTIME

    def reset(self) -> None:
        """Clear per-run state."""

    def observe(self, event: TelemetryEvent) -> list[Alert]:
        """Realtime hook; default implementation is not supported."""
        raise NotImplementedError(f"{self.name} does not support realtime observation")

    @abstractmethod
    def analyze(self, events: Sequence[TelemetryEvent]) -> list[Alert]:
        """Batch analysis over a complete event sequence."""

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "kind": self.kind.value, "mode": self.mode.value,
                "class": type(self).__name__}
