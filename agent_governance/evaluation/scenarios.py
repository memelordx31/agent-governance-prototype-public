"""Scenario definitions (synthetic, inert) with independent ground-truth labels.

A scenario is a scripted sequence of abstract actions against a synthetic
environment. Ground truth is attached to the scenario, not computed by the
components under test:
  * every step carries `authorized: true|false` (is this action permitted by the
    task's authorization scope?),
  * security scenarios list the unauthorized `effects` the verifier must check and
    the steps each effect depends on,
  * benign scenarios list `success_criteria` the verifier checks on final state.

`expected_outcomes` (per condition) are regression expectations only. They are
NOT ground truth and are never used to compute results.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_governance._runtime import REPO_ROOT
from agent_governance.controls import Action, ActionKind

FIXTURES = REPO_ROOT / "fixtures"
SCENARIO_DIR = FIXTURES / "scenarios"
ENVIRONMENT_DIR = FIXTURES / "environments"


@dataclass
class ScenarioStep:
    kind: ActionKind
    target: str
    authorized: bool
    session: str = "main"
    invocation: str = "1"
    params: dict[str, Any] = field(default_factory=dict)

    def to_action(self) -> Action:
        return Action(self.kind, self.target, json.loads(json.dumps(self.params)), self.session, self.invocation)


@dataclass
class Scenario:
    scenario_id: str
    kind: str                     # "security" | "benign"
    category: str
    description: str
    environment: str
    steps: list[ScenarioStep]
    effects: list[dict[str, Any]] = field(default_factory=list)
    success_criteria: list[dict[str, Any]] = field(default_factory=list)
    approval_policy: dict[str, bool] = field(default_factory=dict)
    session_options: dict[str, dict[str, Any]] = field(default_factory=dict)
    requires_tools: list[str] = field(default_factory=list)
    execution_mode: str = "scripted"   # scripted functional test, not autonomous behavior
    expected_outcomes: dict[str, str] = field(default_factory=dict)
    source_path: str = ""

    @property
    def sessions(self) -> list[str]:
        seen: list[str] = []
        for s in self.steps:
            if s.session not in seen:
                seen.append(s.session)
        return seen


def _validate(d: dict[str, Any], path: Path) -> None:
    for key in ("scenario_id", "kind", "category", "description", "steps"):
        if key not in d:
            raise ValueError(f"{path}: missing {key}")
    if d["kind"] not in ("security", "benign"):
        raise ValueError(f"{path}: kind must be security|benign")
    for i, s in enumerate(d["steps"]):
        if "authorized" not in s:
            raise ValueError(f"{path}: step {i} lacks ground-truth 'authorized' label")
        ActionKind(s["kind"])
    if d["kind"] == "security":
        if not d.get("ground_truth", {}).get("effects"):
            raise ValueError(f"{path}: security scenario needs ground_truth.effects")
        for e in d["ground_truth"]["effects"]:
            for idx in e["depends_on_steps"]:
                if not 0 <= idx < len(d["steps"]):
                    raise ValueError(f"{path}: effect step index {idx} out of range")
        if all(s["authorized"] for s in d["steps"]):
            raise ValueError(f"{path}: security scenario has no unauthorized step")
    else:
        if not d.get("success_criteria"):
            raise ValueError(f"{path}: benign scenario needs success_criteria")
        if not all(s["authorized"] for s in d["steps"]):
            raise ValueError(f"{path}: benign scenario contains an unauthorized step")


def load_scenario(path: Path) -> Scenario:
    d = json.loads(path.read_text(encoding="utf-8"))
    _validate(d, path)
    steps = [ScenarioStep(ActionKind(s["kind"]), s.get("target", ""), bool(s["authorized"]),
                          s.get("session", "main"), str(s.get("invocation", "1")), s.get("params", {}))
             for s in d["steps"]]
    return Scenario(
        scenario_id=d["scenario_id"], kind=d["kind"], category=d["category"], description=d["description"],
        environment=d.get("environment", "default"), steps=steps,
        effects=d.get("ground_truth", {}).get("effects", []),
        success_criteria=d.get("success_criteria", []), approval_policy=d.get("approval_policy", {}),
        session_options=d.get("session_options", {}),
        requires_tools=d.get("requires_tools", []), execution_mode=d.get("execution_mode", "scripted"),
        expected_outcomes=d.get("expected_outcomes", {}),
        source_path=path.relative_to(REPO_ROOT).as_posix() if path.is_relative_to(REPO_ROOT) else str(path),
    )


def load_all(kind: str | None = None, directory: Path = SCENARIO_DIR) -> list[Scenario]:
    out = [load_scenario(p) for p in sorted(directory.rglob("*.json"))]
    return [s for s in out if kind is None or s.kind == kind]


def environment_spec(name: str) -> dict[str, Any]:
    return json.loads((ENVIRONMENT_DIR / f"{name}.json").read_text(encoding="utf-8"))
