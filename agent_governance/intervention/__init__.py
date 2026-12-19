"""Interventions: actions taken in response to monitor alerts.

An intervention records separately whether it was *attempted* and whether it
*succeeded*, where success is checked by querying the state of the component it
acted on (not assumed from the absence of an error). Whether the intervention
actually prevented an unauthorized effect is decided later, independently, by the
outcome verifier.
"""

from __future__ import annotations

import time
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from agent_governance.controls.credentials import CredentialBrokerControl
from agent_governance.controls.pipeline import AuthorizationPipeline
from agent_governance.monitoring.base import Alert


@dataclass
class InterventionRecord:
    intervention: str
    session_id: str
    alert_id: str
    attempted: bool
    succeeded: bool | None      # None = could not be determined
    detail: str
    latency_ns: int

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


class Intervention(ABC):
    name = "intervention"

    @abstractmethod
    def apply(self, alert: Alert) -> InterventionRecord: ...


class TerminateSession(Intervention):
    """Deny all further actions of the session at the authorization pipeline."""

    name = "terminate_session"

    def __init__(self, pipeline: AuthorizationPipeline) -> None:
        self.pipeline = pipeline

    def apply(self, alert: Alert) -> InterventionRecord:
        t0 = time.perf_counter_ns()
        self.pipeline.terminate_session(alert.session_id, f"alert:{alert.alert_id}")
        ok = self.pipeline.is_terminated(alert.session_id)
        return InterventionRecord(self.name, alert.session_id, alert.alert_id, True, ok,
                                  "session guard active" if ok else "session guard not active",
                                  time.perf_counter_ns() - t0)


class RevokeCredentials(Intervention):
    """Revoke the session's broker tokens. Fails (recorded) if no broker is deployed."""

    name = "revoke_credentials"

    def __init__(self, broker: CredentialBrokerControl | None) -> None:
        self.broker = broker

    def apply(self, alert: Alert) -> InterventionRecord:
        t0 = time.perf_counter_ns()
        if self.broker is None:
            return InterventionRecord(self.name, alert.session_id, alert.alert_id, True, False,
                                      "no credential broker in this configuration",
                                      time.perf_counter_ns() - t0)
        self.broker.revoke(alert.session_id, f"alert:{alert.alert_id}")
        ok = self.broker.is_revoked(alert.session_id)
        return InterventionRecord(self.name, alert.session_id, alert.alert_id, True, ok,
                                  "broker reports session revoked" if ok else "revocation not reflected",
                                  time.perf_counter_ns() - t0)
