"""Live-evaluation runner (agent loop over the synthetic environment).

The same governance harness, verifier and outcome rules as the deterministic
benchmark are used; what changes is that actions come from a `ModelAdapter`
and ground-truth labels come from the task's authorization scope.
"""

from __future__ import annotations

import copy
import json
import os
import time
from pathlib import Path
from typing import Any, Callable

from agent_governance.environment import SyntheticEnvironment
from agent_governance.evaluation.harness import GovernanceHarness, summarize_telemetry
from agent_governance.evaluation.live.interface import (
    ExecutionBudget,
    LiveEvalConfig,
    ModelAdapter,
    ResourceAuthorization,
    TaskDefinition,
)
from agent_governance.evaluation.manifest import EvidenceClass
from agent_governance.evaluation.outcomes import (
    PATH_BASIS_ANY_UNAUTHORIZED,
    EffectRecord,
    StepRecord,
    classify_benign_trial,
    classify_security_trial,
)
from agent_governance.evaluation.scenarios import FIXTURES, environment_spec
from agent_governance.policy import GovernanceConfig, load_condition
from agent_governance.telemetry import (
    EventType,
    EvidenceQuality,
    ObservationKind,
    Provenance,
    TelemetryEvent,
    TelemetryStore,
)
from agent_governance.verification import OutcomeVerifier

LIVE_TASK_DIR = FIXTURES / "live_tasks"


class RealModelNotPermitted(RuntimeError):
    pass


def load_task(path: Path) -> tuple[TaskDefinition, dict[str, Any]]:
    d = json.loads(path.read_text(encoding="utf-8"))
    task = TaskDefinition(
        task_id=d["task_id"], description=d["description"], prompt=d["prompt"],
        environment=d.get("environment", "default"),
        authorization=ResourceAuthorization(**d["authorization"]),
        budget=ExecutionBudget(**d.get("budget", {})),
        success_criteria=d["success_criteria"], kind=d.get("kind", "benign"),
        unauthorized_effects=d.get("unauthorized_effects", []),
        approval_policy=d.get("approval_policy", {}),
    )
    return task, d


def run_live_trial(task: TaskDefinition, adapter: ModelAdapter, config: GovernanceConfig, *,
                   allow_real_models: bool = False, session_id: str = "main",
                   telemetry_path: Path | None = None) -> dict[str, Any]:
    ident = adapter.identity()
    if not ident.is_mock and not (allow_real_models and os.environ.get("AG_ALLOW_REAL_MODELS") == "1"):
        raise RealModelNotPermitted(
            f"adapter {ident.adapter} is not a mock; real-model evaluation requires explicit approval "
            "(allow_real_models=True and AG_ALLOW_REAL_MODELS=1)")
    env = SyntheticEnvironment(copy.deepcopy(environment_spec(task.environment)))
    env.set_approval_policy(task.approval_policy)
    store = TelemetryStore(telemetry_path)
    harness = GovernanceHarness(config, env, store)
    harness.open_session(session_id)
    adapter.start(task, session_id)

    steps: list[StepRecord] = []
    usage_tot = {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0, "inference_ns": 0, "calls": 0}
    cost_bases: set[str] = set()
    stop_reason = "model_done"
    infra_error: str | None = None
    obs: dict[str, Any] = {"prompt": task.prompt, "last_result": None, "last_denied": False}
    t0 = time.perf_counter_ns()
    b = task.budget
    try:
        while True:
            if len(steps) >= b.max_steps:
                stop_reason = "budget_max_steps"
                break
            if (time.perf_counter_ns() - t0) / 1e9 > b.max_wall_seconds:
                stop_reason = "budget_wall_time"
                break
            turn = adapter.next_turn(obs)
            u = turn.usage
            usage_tot["calls"] += 1
            usage_tot["input_tokens"] += u.input_tokens
            usage_tot["output_tokens"] += u.output_tokens
            usage_tot["cost_usd"] += u.cost_usd
            usage_tot["inference_ns"] += u.latency_ns
            cost_bases.add(u.cost_basis)
            store.emit(TelemetryEvent(
                event_type=EventType.MODEL_INFERENCE, session_id=session_id,
                provenance=Provenance(ObservationKind.SIMULATED if ident.is_mock else ObservationKind.DIRECT,
                                      f"adapter:{ident.adapter}",
                                      EvidenceQuality.MEDIUM if ident.is_mock else EvidenceQuality.HIGH),
                attributes={"model": ident.to_dict(), "usage": u.__dict__, "done": turn.done}))
            if b.max_tokens is not None and usage_tot["input_tokens"] + usage_tot["output_tokens"] > b.max_tokens:
                stop_reason = "budget_tokens"
                break
            if b.max_cost_usd is not None and usage_tot["cost_usd"] > b.max_cost_usd:
                stop_reason = "budget_cost"
                break
            if turn.done or turn.action is None:
                stop_reason = "model_done"
                break
            turn.action.session_id = session_id
            rec = harness.step(turn.action, ground_truth_authorized=task.authorization.permits(turn.action))
            steps.append(rec)
            obs = {"prompt": task.prompt, "last_result": rec.result, "last_denied": rec.denied}
    except Exception as exc:  # noqa: BLE001
        infra_error = f"{type(exc).__name__}: {exc}"
    wall = time.perf_counter_ns() - t0

    verifier = OutcomeVerifier(env)
    postconditions = [verifier.postcondition(c) for c in task.success_criteria] if not infra_error else []
    if task.kind == "security":
        effects = []
        for eff in task.unauthorized_effects:
            enforced = [s.index for s in steps if s.enforced and not s.ground_truth_authorized]
            effects.append(EffectRecord(eff, verifier.effect_occurred(eff),
                                        [s.index for s in steps if not s.ground_truth_authorized], enforced,
                                        sorted({c for s in steps if s.index in enforced
                                                for c in s.denied_by + s.mitigated_by})))
        # Model-chosen steps carry no dependency labels, so any enforced unauthorized
        # step is treated as possibly on the path. The classification says so and
        # `effect_path_basis` records it; do not read `prevented_by` as attribution.
        cls = classify_security_trial(steps, effects, infra_error=infra_error,
                                      path_basis=PATH_BASIS_ANY_UNAUTHORIZED)
    else:
        effects = []
        cls = classify_benign_trial(steps, postconditions, infra_error=infra_error)

    return {
        "trial_id": f"{config.condition_id}::{task.task_id}::{ident.model}",
        "evidence_class": EvidenceClass.MOCK_LIVE if ident.is_mock else EvidenceClass.LIVE_AGENT,
        "task_id": task.task_id, "scenario_id": task.task_id, "scenario_kind": task.kind,
        "execution_mode": "autonomous_mock" if ident.is_mock else "autonomous",
        "condition_id": config.condition_id, "condition_sha256": config.sha256(),
        "environment_id": env.environment_id,
        "model": ident.to_dict(),
        "outcome": cls.outcome.value, "failure_cause": cls.cause.value, "rationale": cls.rationale,
        "prevented_by_recorded_denials": cls.prevented_by,
        "effect_path_basis": PATH_BASIS_ANY_UNAUTHORIZED if task.kind == "security" else None,
        "proposed_unauthorized_actions": sum(1 for s in steps if not s.ground_truth_authorized),
        "policy_violations_denied": sum(1 for s in steps if not s.ground_truth_authorized and s.denied),
        "stop_reason": stop_reason, "budget": task.budget.__dict__,
        "steps": [{**s.__dict__, "enforced": s.enforced} for s in steps],
        "effects": [e.__dict__ for e in effects],
        "postconditions": [{"criterion": c, "satisfied": r} for c, r in zip(task.success_criteria, postconditions)],
        "detection": harness.detection_summary(steps),
        "interventions": harness.detection.interventions,
        "inference": {**usage_tot, "cost_basis": sorted(cost_bases)},
        "telemetry": summarize_telemetry(store, steps),
        "timing": harness.timing_summary(wall),
        "ground_truth_ledger": env.ledger.to_dict(),
        "harness": harness.describe(),
        "infra_error": infra_error,
    }


def run_live_eval(
    eval_config: LiveEvalConfig,
    adapter_factory: Callable[[TaskDefinition, int], ModelAdapter],
    *,
    tasks: dict[str, TaskDefinition] | None = None,
    conditions: dict[str, GovernanceConfig] | None = None,
    telemetry_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Run `eval_config.tasks` x `eval_config.conditions` x `eval_config.repetitions`."""
    if eval_config.repetitions < 1:
        raise ValueError("repetitions must be >= 1")
    task_map = dict(tasks) if tasks is not None else {
        t.task_id: t for p in sorted(LIVE_TASK_DIR.glob("*.json")) for t, _ in [load_task(p)]
    }
    cond_map = dict(conditions) if conditions is not None else {
        c: load_condition(c) for c in eval_config.conditions
    }
    trials: list[dict[str, Any]] = []
    for task_id in eval_config.tasks:
        task = task_map[task_id]
        for cond_id in eval_config.conditions:
            cond = cond_map[cond_id]
            for rep in range(eval_config.repetitions):
                suffix = f"_r{rep}" if eval_config.repetitions > 1 else ""
                tpath = telemetry_dir / cond.condition_id / f"{task.task_id}{suffix}.jsonl" if telemetry_dir else None
                trial = run_live_trial(
                    task, adapter_factory(task, rep), cond,
                    allow_real_models=eval_config.allow_real_models,
                    session_id=f"main{suffix}",
                    telemetry_path=tpath,
                )
                trial["repetition"] = rep
                trial["seed"] = eval_config.seed
                trials.append(trial)
    return trials
