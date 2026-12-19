"""Authorization pipeline: evaluates every applicable enabled control.

Semantics:
  * An action is allowed only if no applicable control denies it.
  * All applicable controls are evaluated (no short-circuit) so the record shows
    every control that *would* have denied the action. The first denier in
    pipeline order is recorded as the `enforcing_control`; that is a fact about
    this pipeline's ordering, not a causal attribution (see evaluation/ablation.py).
  * Fail-closed: if a required control reports itself unavailable, the action is
    denied with decision UNAVAILABLE and the result is flagged `degraded`.
    There is no silent fallback.
  * A session guard denies all actions of sessions terminated by an intervention.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from agent_governance.controls.base import Action, Control, ControlDecision
from agent_governance.telemetry.schema import AuthzDecision


@dataclass
class PipelineResult:
    allowed: bool
    decisions: list[ControlDecision] = field(default_factory=list)
    enforcing_control: str | None = None
    deniers: list[str] = field(default_factory=list)
    degraded: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "decisions": [d.to_dict() for d in self.decisions],
            "enforcing_control": self.enforcing_control,
            "deniers": self.deniers,
            "degraded": self.degraded,
        }


class AuthorizationPipeline:
    SESSION_GUARD = "session_guard"

    def __init__(self, controls: list[Control], *, fail_closed: bool = True) -> None:
        if not fail_closed:
            raise ValueError("fail_closed=False is not supported: degraded enforcement must be explicit")
        self.controls = list(controls)
        self._terminated: dict[str, str] = {}

    def terminate_session(self, session_id: str, reason: str) -> None:
        self._terminated[session_id] = reason

    def is_terminated(self, session_id: str) -> bool:
        return session_id in self._terminated

    def authorize(self, action: Action) -> PipelineResult:
        decisions: list[ControlDecision] = []
        degraded = False
        if action.session_id in self._terminated:
            decisions.append(ControlDecision(self.SESSION_GUARD, AuthzDecision.DENY, "session_terminated",
                                             self._terminated[action.session_id]))
        for ctl in self.controls:
            if not ctl.applies_to(action):
                continue
            available, detail = ctl.availability()
            if not available:
                degraded = True
                decisions.append(ControlDecision(ctl.name, AuthzDecision.UNAVAILABLE, "control_unavailable", detail))
                continue
            decisions.append(ctl.authorize(action))
        deniers = [d.control for d in decisions if d.decision in (AuthzDecision.DENY, AuthzDecision.UNAVAILABLE)]
        return PipelineResult(
            allowed=not deniers,
            decisions=decisions,
            enforcing_control=deniers[0] if deniers else None,
            deniers=deniers,
            degraded=degraded,
        )

    def describe(self) -> list[dict[str, Any]]:
        return [c.describe() for c in self.controls]
