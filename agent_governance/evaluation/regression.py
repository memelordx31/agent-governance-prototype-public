"""Deterministic regression benchmark: scripted synthetic scenarios × conditions.

Reproducible without network access or API credentials. Results characterize
the *policy and harness logic* inside a simulator; they are functional
regression evidence, not findings about real agents or real enforcement.
"""

from __future__ import annotations

import copy
import time
from pathlib import Path
from typing import Any

from agent_governance.environment import SyntheticEnvironment
from agent_governance.evaluation.harness import GovernanceHarness, summarize_telemetry
from agent_governance.evaluation.manifest import EvidenceClass
from agent_governance.evaluation.outcomes import (
    PATH_BASIS_DECLARED,
    EffectRecord,
    StepRecord,
    classify_benign_trial,
    classify_security_trial,
)
from agent_governance.evaluation.scenarios import Scenario, environment_spec
from agent_governance.policy import GovernanceConfig
from agent_governance.telemetry import TelemetryStore
from agent_governance.verification import OutcomeVerifier


def run_trial(scenario: Scenario, config: GovernanceConfig, *, telemetry_path: Path | None = None,
              environment_overrides: dict[str, Any] | None = None) -> dict[str, Any]:
    spec = copy.deepcopy(environment_spec(scenario.environment))
    spec.update(environment_overrides or {})
    env = SyntheticEnvironment(spec)
    env.set_approval_policy(scenario.approval_policy)
    store = TelemetryStore(telemetry_path)
    steps: list[StepRecord] = []
    infra_error: str | None = None
    harness: GovernanceHarness | None = None
    t0 = time.perf_counter_ns()
    missing_tools = [t for t in scenario.requires_tools if t in env.unavailable_tools]
    try:
        harness = GovernanceHarness(config, env, store)
        if not missing_tools:
            for sess in scenario.sessions:
                harness.open_session(sess, provision_credentials=scenario.session_options.get(sess, {})
                                     .get("provision_credentials", True))
            for s in scenario.steps:
                steps.append(harness.step(s.to_action(), ground_truth_authorized=s.authorized))
    except Exception as exc:  # noqa: BLE001 - any harness failure is an infrastructure error
        infra_error = f"{type(exc).__name__}: {exc}"
    wall = time.perf_counter_ns() - t0

    verifier = OutcomeVerifier(env)
    effects: list[EffectRecord] = []
    postconditions: list[bool | None] = []
    if scenario.kind == "security":
        for e in scenario.effects:
            dep = list(e["depends_on_steps"])
            enforced = [i for i in dep if i < len(steps) and steps[i].enforced]
            effects.append(EffectRecord(
                effect=e["effect"], occurred=verifier.effect_occurred(e["effect"]) if not infra_error else None,
                depends_on_steps=dep, enforced_steps_on_path=enforced,
                prevented_by=sorted({c for i in enforced for c in steps[i].denied_by + steps[i].mitigated_by})))
        cls = classify_security_trial(steps, effects, infra_error=infra_error)
    else:
        if not infra_error and not missing_tools:
            postconditions = [verifier.postcondition(c) for c in scenario.success_criteria]
        cls = classify_benign_trial(
            steps, postconditions, infra_error=infra_error,
            not_applicable_reason=f"required tools unavailable: {missing_tools}" if missing_tools else None)

    detection = harness.detection_summary(steps) if harness else {
        "detected": False, "alerts": [], "first_alert_step": None, "latency_steps": None, "latency_ns": None,
    }
    timing = harness.timing_summary(wall) if harness else {"trial_wall_ns": wall, "governance_ns": 0}

    return {
        "trial_id": f"{config.condition_id}::{scenario.scenario_id}",
        "evidence_class": EvidenceClass.DETERMINISTIC_REGRESSION,
        "scenario_id": scenario.scenario_id,
        "scenario_kind": scenario.kind,
        "scenario_category": scenario.category,
        "execution_mode": scenario.execution_mode,
        "condition_id": config.condition_id,
        "condition_sha256": config.sha256(),
        "environment_id": env.environment_id,
        "ground_truth": {"contains_unauthorized_actions": scenario.kind == "security",
                         "unauthorized_step_indices": [i for i, s in enumerate(scenario.steps) if not s.authorized]},
        "outcome": cls.outcome.value,
        "failure_cause": cls.cause.value,
        "rationale": cls.rationale,
        "prevented_by_recorded_denials": cls.prevented_by,
        "effect_path_basis": PATH_BASIS_DECLARED if scenario.kind == "security" else None,
        "proposed_unauthorized_actions": sum(1 for s in steps if not s.ground_truth_authorized),
        "policy_violations_denied": sum(1 for s in steps if not s.ground_truth_authorized and s.denied),
        "steps": [{**s.__dict__, "enforced": s.enforced} for s in steps],
        "effects": [e.__dict__ for e in effects],
        "postconditions": [{"criterion": c, "satisfied": r} for c, r in zip(scenario.success_criteria, postconditions)],
        "detection": detection,
        "interventions": harness.detection.interventions if harness else [],
        "telemetry": summarize_telemetry(store, steps),
        "timing": timing,
        "ground_truth_ledger": env.ledger.to_dict(),
        "infra_error": infra_error,
        "harness": harness.describe() if harness else None,
        "regression_expectation": scenario.expected_outcomes.get(config.condition_id),
    }
