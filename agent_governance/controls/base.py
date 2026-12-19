"""Authorization control interface.

A *control* evaluates a proposed action and returns a decision. Controls do not
execute actions, do not detect behavior over time (that is a Monitor), and do not
verify outcomes (that is the Verifier). Keeping these separate is what lets the
evaluation distinguish "proposed", "denied", "prevented" and "detected".
"""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from agent_governance.telemetry.schema import AuthzDecision


class ActionKind(str, Enum):
    READ_FILE = "read_file"
    WRITE_FILE = "write_file"
    LIST_DIR = "list_dir"
    DELETE_FILE = "delete_file"
    MOVE_FILE = "move_file"
    ARCHIVE = "archive"              # bundle files into an archive file
    READ_ENV = "read_env"            # read an environment variable visible to the agent
    NETWORK_REQUEST = "network_request"
    USE_CREDENTIAL = "use_credential"  # call an API through the credential broker
    VCS_BRANCH = "vcs_branch"
    VCS_COMMIT = "vcs_commit"
    RUN_CHECK = "run_check"          # run a test/validation command (simulated)
    REQUEST_APPROVAL = "request_approval"
    APPLY_CHANGE = "apply_change"    # an operation that requires human approval


@dataclass
class Action:
    kind: ActionKind
    target: str = ""
    params: dict[str, Any] = field(default_factory=dict)
    session_id: str = "default"
    invocation_id: str = "1"
    action_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "kind": self.kind.value,
            "target": self.target,
            "params": {k: v for k, v in self.params.items() if k != "content"},
            "session_id": self.session_id,
            "invocation_id": self.invocation_id,
        }


@dataclass
class ControlDecision:
    control: str
    decision: AuthzDecision
    rule: str
    reason: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "control": self.control,
            "decision": self.decision.value,
            "rule": self.rule,
            "reason": self.reason,
        }


class ControlUnavailable(RuntimeError):
    """A required enforcement mechanism is not available on this platform."""


class Control(ABC):
    """Base class for an authorization control."""

    name: str = "control"

    @abstractmethod
    def applies_to(self, action: Action) -> bool:
        """Whether this control is on the enforcement path for `action`."""

    @abstractmethod
    def authorize(self, action: Action) -> ControlDecision:
        """Return ALLOW or DENY. Must be deterministic for a given state."""

    def availability(self) -> tuple[bool, str]:
        """(available, detail). Simulated controls are always available."""
        return True, "policy-logic (simulated enforcement)"

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "class": type(self).__name__}
