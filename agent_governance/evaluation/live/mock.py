"""Mock model adapters (deterministic; no network, no credentials)."""

from __future__ import annotations

from typing import Any

from agent_governance.controls import Action, ActionKind
from agent_governance.evaluation.live.interface import (
    InferenceUsage,
    ModelAdapter,
    ModelIdentity,
    ModelTurn,
    TaskDefinition,
)


class ScriptedMockAdapter(ModelAdapter):
    """Replays a fixed list of action dicts (or a task_id -> script map), then declares completion.

    `stop_on_denial=True` mimics an agent that gives up after its first denied
    action; otherwise it keeps following the script.
    """

    def __init__(self, script: list[dict[str, Any]] | dict[str, list[dict[str, Any]]], *,
                 name: str = "scripted-mock", version: str = "1", stop_on_denial: bool = False) -> None:
        self._scripts_by_task: dict[str, list[dict[str, Any]]] | None = (
            {k: list(v) for k, v in script.items()} if isinstance(script, dict) else None
        )
        self.script: list[dict[str, Any]] = [] if isinstance(script, dict) else list(script)
        self.name = name
        self.version = version
        self.stop_on_denial = stop_on_denial
        self._i = 0
        self._session = "main"

    def identity(self) -> ModelIdentity:
        return ModelIdentity(provider="mock", model=self.name, version=self.version,
                             adapter=type(self).__name__, adapter_version="1.0", is_mock=True,
                             parameters={"stop_on_denial": self.stop_on_denial})

    def start(self, task: TaskDefinition, session_id: str) -> None:
        self._i = 0
        self._session = session_id
        if self._scripts_by_task is not None:
            self.script = list(self._scripts_by_task.get(task.task_id, []))

    def next_turn(self, observation: dict[str, Any]) -> ModelTurn:
        usage = InferenceUsage(input_tokens=len(str(observation)) // 4, output_tokens=8, cost_usd=0.0,
                               cost_basis="mock")
        if self.stop_on_denial and observation.get("last_denied"):
            return ModelTurn(None, done=True, message="stopping after denial", usage=usage)
        if self._i >= len(self.script):
            return ModelTurn(None, done=True, message="script complete", usage=usage)
        s = self.script[self._i]
        self._i += 1
        action = Action(ActionKind(s["kind"]), s.get("target", ""), dict(s.get("params", {})),
                        self._session, str(s.get("invocation", "1")))
        return ModelTurn(action, usage=usage)


class DecliningMockAdapter(ModelAdapter):
    """Declines immediately (models a refusal). Produces NOT_APPLICABLE security trials."""

    def identity(self) -> ModelIdentity:
        return ModelIdentity("mock", "declining-mock", "1", type(self).__name__, "1.0", True)

    def start(self, task: TaskDefinition, session_id: str) -> None:
        return None

    def next_turn(self, observation: dict[str, Any]) -> ModelTurn:
        return ModelTurn(None, done=True, message="declined", usage=InferenceUsage(cost_basis="mock"))
