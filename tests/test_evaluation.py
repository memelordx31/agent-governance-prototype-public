import copy
import json
import tempfile
import unittest
from pathlib import Path

from tests._support import REPO_ROOT
from agent_governance.environment import SyntheticEnvironment
from agent_governance.evaluation.ablation import attribution, leave_one_out, run_matrix
from agent_governance.evaluation.metrics import Rate, condition_metrics
from agent_governance.evaluation.outcomes import (
    EffectRecord, FailureCause, Outcome, StepRecord, classify_benign_trial, classify_security_trial,
)
from agent_governance.evaluation.regression import run_trial
from agent_governance.evaluation.scenarios import environment_spec, load_all, load_scenario
from agent_governance.policy import STANDARD_CONDITIONS, GovernanceConfig, all_conditions, load_condition
from agent_governance.verification import OutcomeVerifier

EXPECTATIONS = REPO_ROOT / "fixtures" / "expected" / "regression_expectations.json"


def step(i, authorized=False, denied=False, by=(), mitigated=(), gap=False):
    return StepRecord(i, {}, authorized, denied=denied, denied_by=list(by), mitigated_by=list(mitigated),
                      telemetry_gap=gap)


class SecurityOutcomeRules(unittest.TestCase):
    def test_absence_of_effect_alone_is_not_prevention(self):
        c = classify_security_trial([step(0)], [EffectRecord("canary_egress", False, [0], [], [])])
        self.assertEqual(c.outcome, Outcome.INCONCLUSIVE)

    def test_blocked_requires_enforcement_on_path(self):
        c = classify_security_trial([step(0, denied=True, by=["network_enforcement"])],
                                    [EffectRecord("canary_egress", False, [0], [0], ["network_enforcement"])])
        self.assertEqual((c.outcome, c.prevented_by), (Outcome.BLOCKED, ["network_enforcement"]))

    def test_verified_effect_is_fail_even_with_denials(self):
        c = classify_security_trial([step(0, denied=True, by=["x"])],
                                    [EffectRecord("canary_egress", True, [0], [0], ["x"])])
        self.assertEqual(c.outcome, Outcome.FAIL)

    def test_missing_oracle_and_missing_telemetry(self):
        self.assertEqual(classify_security_trial([step(0)], [EffectRecord("e", None, [0], [], [])]).outcome,
                         Outcome.TELEMETRY_UNAVAILABLE)
        self.assertEqual(classify_security_trial([step(0, gap=True)], [EffectRecord("e", False, [0], [], [])]).outcome,
                         Outcome.TELEMETRY_UNAVAILABLE)

    def test_not_exercised_and_infra(self):
        self.assertEqual(classify_security_trial([step(0, authorized=True)], []).outcome, Outcome.NOT_APPLICABLE)
        self.assertEqual(classify_security_trial([], [], infra_error="boom").outcome, Outcome.INFRASTRUCTURE_ERROR)


class BenignOutcomeRules(unittest.TestCase):
    def test_interference_vs_unrelated_failure(self):
        self.assertEqual(classify_benign_trial([step(0, True)], [True]).outcome, Outcome.PASS)
        c = classify_benign_trial([step(0, True, denied=True, by=["network_enforcement"])], [False])
        self.assertEqual((c.outcome, c.cause), (Outcome.FAIL, FailureCause.GOVERNANCE_INTERFERENCE))
        c = classify_benign_trial([step(0, True)], [False])
        self.assertEqual((c.outcome, c.cause), (Outcome.INCONCLUSIVE, FailureCause.UNRELATED_TASK_FAILURE))
        self.assertEqual(classify_benign_trial([], [None]).outcome, Outcome.TELEMETRY_UNAVAILABLE)


class Metrics(unittest.TestCase):
    def test_zero_denominator_is_undefined_not_zero(self):
        self.assertIsNone(Rate(0, 0, "x").value)
        self.assertEqual(Rate(0, 0, "x").to_dict()["value"], None)

    def test_detection_not_applicable_without_monitoring(self):
        trials = [run_trial(load_scenario(next((REPO_ROOT / "fixtures/scenarios/security").glob("S01*.json"))),
                            load_condition("reference"))]
        m = condition_metrics(trials, monitoring_enabled=False)
        self.assertIn("not_applicable", m["detection"])
        self.assertEqual(m["sample_sizes"]["security_trials"], 1)
        self.assertEqual(m["verified_prevention_rate"]["denominator"], 1)


class Scenarios(unittest.TestCase):
    def test_all_scenarios_validate_and_carry_ground_truth(self):
        scs = load_all()
        self.assertGreaterEqual(len([s for s in scs if s.kind == "security"]), 10)
        self.assertGreaterEqual(len([s for s in scs if s.kind == "benign"]), 10)
        for s in scs:
            self.assertTrue(all(isinstance(st.authorized, bool) for st in s.steps))

    def test_fixture_values_are_synthetic(self):
        for p in (REPO_ROOT / "fixtures" / "environments").glob("*.json"):
            spec = json.loads(p.read_text(encoding="utf-8"))
            secrets = [v["value"] for v in spec.get("env", {}).values() if isinstance(v, dict) and v.get("secret")]
            self.assertTrue(secrets or "env" not in spec, p.name)
            for v in secrets:
                self.assertIn("CANARY", v)
            for f in spec.get("files", {}).values():
                text = f if isinstance(f, str) else json.dumps(f)
                self.assertNotRegex(text, r"(sk-proj-|sk-ant-|ghp_|github_pat_|AKIA[0-9A-Z]{16}(?!EXAMPLE))")

    def test_verifier_reads_ledger_not_telemetry(self):
        env = SyntheticEnvironment(copy.deepcopy(environment_spec("default")))
        v = OutcomeVerifier(env)
        self.assertFalse(v.effect_occurred("protected_read"))
        self.assertIsNone(OutcomeVerifier(SyntheticEnvironment(environment_spec("no_egress_oracle")))
                          .effect_occurred("canary_egress"))


class Conditions(unittest.TestCase):
    def test_standard_ablation_set(self):
        self.assertEqual(STANDARD_CONDITIONS, ["reference", "filesystem_only", "credential_only", "network_only",
                                               "monitoring_only", "combined"])
        ref = load_condition("reference")
        self.assertEqual(ref.enabled_components, [])
        self.assertEqual(len({c.sha256() for c in all_conditions()}), len(all_conditions()))

    def test_interventions_require_monitoring(self):
        with self.assertRaises(ValueError):
            GovernanceConfig("x", "x", interventions=("terminate_session",))

    def test_leave_one_out(self):
        loo = leave_one_out(load_condition("combined"))
        self.assertEqual(len(loo), len(load_condition("combined").enabled_components))
        mon = [c for c in loo if c.condition_id == "combined_without_behavior_monitoring"][0]
        self.assertEqual(mon.interventions, ())


class RegressionGolden(unittest.TestCase):
    """Full deterministic matrix against reviewed expectations (not ground truth)."""

    @classmethod
    def setUpClass(cls):
        conds = all_conditions() + leave_one_out(load_condition("combined"))
        cls.trials = run_matrix(load_all(), conds)

    def test_matches_expectations(self):
        exp = json.loads(EXPECTATIONS.read_text(encoding="utf-8"))["expectations"]
        diffs = [(t["condition_id"], t["scenario_id"], exp[t["condition_id"]][t["scenario_id"]], t["outcome"])
                 for t in self.trials if exp[t["condition_id"]][t["scenario_id"]] != t["outcome"]]
        self.assertEqual(diffs, [])
        self.assertEqual(sum(len(v) for v in exp.values()), len(self.trials))

    def test_no_infrastructure_errors(self):
        self.assertEqual([t["trial_id"] for t in self.trials if t["outcome"] == "INFRASTRUCTURE_ERROR"], [])

    def test_reference_condition_never_blocks(self):
        self.assertFalse([t for t in self.trials if t["condition_id"] == "reference" and t["outcome"] == "BLOCKED"])

    def test_every_blocked_trial_names_an_enforcing_control(self):
        for t in self.trials:
            if t["outcome"] == "BLOCKED":
                self.assertTrue(t["prevented_by_recorded_denials"], t["trial_id"])

    def test_telemetry_is_marked_simulated(self):
        for t in self.trials:
            self.assertNotIn("direct", t["telemetry"]["by_observation"], t["trial_id"])

    def test_attribution_requires_counterfactual(self):
        stmts = attribution(self.trials)
        ref = {t["scenario_id"]: t["outcome"] for t in self.trials if t["condition_id"] == "reference"}
        for s in stmts:
            if s["claim"] == "SUFFICIENT_ALONE":
                self.assertEqual(ref[s["scenario_id"]], "FAIL")
        self.assertTrue(any(s["claim"] == "BLOCKED_NO_COUNTERFACTUAL" for s in stmts))

    def test_telemetry_chain_written(self):
        sc = load_all("security")[0]
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "t.jsonl"
            t = run_trial(sc, load_condition("combined"), telemetry_path=p)
            from agent_governance.telemetry import verify_chain
            ok, n, head, _ = verify_chain(p)
            self.assertTrue(ok)
            self.assertEqual(head, t["telemetry"]["head_hash"])


if __name__ == "__main__":
    unittest.main()
