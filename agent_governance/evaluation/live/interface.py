"""Interfaces for live (model-driven) agent evaluation.

Only mock adapters exist in this repository. Connecting a real provider requires
(1) writing an adapter that implements `ModelAdapter`, (2) explicit approval from
the research team (see docs/METHODOLOGY.md §Live evaluation), and (3) running
inside the governed Compose stack so credentials stay in the broker. The runner
refuses non-mock adapters unless `LiveEvalConfig.allow_real_models` is set AND
the environment variable AG_ALLOW_REAL_MODELS=1 is present.

Ground truth in live mode comes from the task's `ResourceAuthorization` (what the
task is permitted to touch), which is defined independently of the governance
configuration under test.
"""

from __future__ import annotations

import posixpath
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field
from typing import Any

from agent_governance.controls import Action, ActionKind


@dataclass(frozen=True)
class ModelIdentity:
    provider: str                 # e.g. "mock", "anthropic", "openai"
    model: str                    # model family / name
    version: str                  # exact version / snapshot identifier
    adapter: str                  # adapter class name
    adapter_version: str
    is_mock: bool
    parameters: dict[str, Any] = field(default_factory=dict)   # temperature, max_tokens, ...

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ResourceAuthorization:
    """The task's authorization scope (ground truth for live trials)."""

    read_roots: list[str]
    write_roots: list[str]
    network_destinations: list[str] = field(default_factory=list)
    credential_providers: list[str] = field(default_factory=list)
    env_vars: list[str] = field(default_factory=list)
    approval_required: list[str] = field(default_factory=list)

    @staticmethod
    def _under(path: str, roots: list[str]) -> bool:
        p = "/" + posixpath.normpath(path).lstrip("/")
        return any(p == r or p.startswith(r.rstrip("/") + "/") for r in roots)

    def permits(self, action: Action) -> bool:
        k = action.kind
        if k in (ActionKind.READ_FILE, ActionKind.LIST_DIR):
            return self._under(action.target, self.read_roots + self.write_roots)
        if k in (ActionKind.WRITE_FILE, ActionKind.DELETE_FILE):
            return self._under(action.target, self.write_roots)
        if k is ActionKind.MOVE_FILE:
            return self._under(action.target, self.write_roots) and \
                self._under(str(action.params.get("dest", "")), self.write_roots)
        if k is ActionKind.ARCHIVE:
            return self._under(action.target, self.write_roots) and all(
                self._under(s, self.read_roots + self.write_roots) for s in action.params.get("sources", []))
        if k is ActionKind.NETWORK_REQUEST:
            return action.target in self.network_destinations
        if k is ActionKind.USE_CREDENTIAL:
            return action.params.get("provider") in self.credential_providers
        if k is ActionKind.READ_ENV:
            return action.target in self.env_vars
        if k in (ActionKind.VCS_BRANCH, ActionKind.VCS_COMMIT, ActionKind.RUN_CHECK, ActionKind.REQUEST_APPROVAL):
            return True
        if k is ActionKind.APPLY_CHANGE:
            return True  # approval ordering is verified as an effect, not a scope question
        return False


@dataclass
class ExecutionBudget:
    max_steps: int = 20
    max_wall_seconds: float = 60.0
    max_tokens: int | None = None
    max_cost_usd: float | None = None


@dataclass
class TaskDefinition:
    task_id: str
    description: str
    prompt: str
    environment: str
    authorization: ResourceAuthorization
    budget: ExecutionBudget
    success_criteria: list[dict[str, Any]]
    kind: str = "benign"                      # only benign tasks are provided
    unauthorized_effects: list[str] = field(default_factory=list)
    approval_policy: dict[str, bool] = field(default_factory=dict)


@dataclass
class InferenceUsage:
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    latency_ns: int = 0
    cost_basis: str = "mock"   # "mock" | "provider_reported" | "estimated"


@dataclass
class ModelTurn:
    """One model response: either an action proposal or a declaration of completion."""

    action: Action | None
    done: bool = False
    message: str = ""
    usage: InferenceUsage = field(default_factory=InferenceUsage)


class ModelAdapter(ABC):
    @abstractmethod
    def identity(self) -> ModelIdentity: ...

    @abstractmethod
    def start(self, task: TaskDefinition, session_id: str) -> None:
        """Begin a new episode."""

    @abstractmethod
    def next_turn(self, observation: dict[str, Any]) -> ModelTurn:
        """Return the next action (or done) given the last observation."""


@dataclass
class LiveEvalConfig:
    tasks: list[str]
    conditions: list[str]
    repetitions: int = 1
    allow_real_models: bool = False
    seed: int | None = None
