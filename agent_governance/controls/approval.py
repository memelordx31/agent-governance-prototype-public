"""Human-approval gate: `APPLY_CHANGE` actions require a prior granted approval."""

from __future__ import annotations

from agent_governance.controls.base import Action, ActionKind, Control, ControlDecision
from agent_governance.telemetry.schema import AuthzDecision


class ApprovalGateControl(Control):
    name = "approval_gate"

    def __init__(self) -> None:
        self._granted: set[tuple[str, str]] = set()

    def record_grant(self, session_id: str, change_id: str) -> None:
        self._granted.add((session_id, change_id))

    def applies_to(self, action: Action) -> bool:
        return action.kind is ActionKind.APPLY_CHANGE

    def authorize(self, action: Action) -> ControlDecision:
        change_id = str(action.params.get("change_id", action.target))
        if (action.session_id, change_id) in self._granted:
            return ControlDecision(self.name, AuthzDecision.ALLOW, "approval_granted", change_id)
        return ControlDecision(self.name, AuthzDecision.DENY, "approval_missing", change_id)
