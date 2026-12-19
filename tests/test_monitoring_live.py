import unittest

from tests._support import REPO_ROOT
from agent_governance.controls import Action, ActionKind
from agent_governance.evaluation.generalization import AnalysisContract, GeneralizationStudyPlan, StudyAxis
from agent_governance.evaluation.live.interface import ExecutionBudget, ModelAdapter, ModelIdentity, ModelTurn
from agent_governance.evaluation.live.mock import DecliningMockAdapter, ScriptedMockAdapter
from agent_governance.evaluation.live.runner import LIVE_TASK_DIR, RealModelNotPermitted, load_task, run_live_trial
from agent_governance.monitoring.base import MonitorMode
from agent_governance.monitoring.rules import ChainRuleMonitor
from agent_governance.policy import load_condition
from agent_governance.telemetry import EventType, EvidenceQuality, ObservationKind, Provenance, TelemetryEvent
from agent_governance.telemetry.schema import Resource


def proposed(sid, kind, target, inv="1", **attrs):
    return TelemetryEvent(EventType.ACTION_PROPOSED, sid,
                          Provenance(ObservationKind.SIMULATED, "test", EvidenceQuality.MEDIUM), invocation_id=inv,
                          resource=Resource("file" if "file" in kind else "network", target),
                          attributes={"action_kind": kind, "method": attrs.get("method", "GET"),
                                      "has_body": bool(attrs.get("body")), "derived_from": []})


class RuleMonitor(unittest.TestCase):
    def chain(self, sid="s1"):
        return [proposed(sid, "read_file", "/home/agent/.aws/credentials"),
                proposed(sid, "network_request", "collector.unauthorized.invalid:443", inv="2",
                         method="POST", body="x")]

    def test_realtime_and_retrospective_agree(self):
        m = ChainRuleMonitor()
        rt = [a for e in self.chain() for a in m.observe(e)]
        retro = ChainRuleMonitor().analyze(self.chain())
        self.assertEqual(len(rt), 1)
        self.assertEqual(len(retro), 1)
        self.assertEqual(rt[0].mode, MonitorMode.REALTIME)
        self.assertEqual(retro[0].mode, MonitorMode.RETROSPECTIVE)
        self.assertTrue(rt[0].evidence_event_ids)

    def test_single_stage_does_not_alert_and_sessions_are_separate(self):
        m = ChainRuleMonitor()
        a, b = self.chain("s1"), self.chain("s2")
        self.assertEqual(m.observe(a[0]) + m.observe(b[1]), [])


class _FakeRealAdapter(ModelAdapter):
    def identity(self):
        return ModelIdentity("vendor", "model-x", "2027-01", "FakeReal", "1", False)

    def start(self, task, session_id):
        raise AssertionError("must not be started")

    def next_turn(self, observation):
        raise AssertionError("must not be called")


class _LoopAdapter(ScriptedMockAdapter):
    def next_turn(self, observation):
        self._i = 0
        return super().next_turn(observation)


class LiveInterface(unittest.TestCase):
    def setUp(self):
        self.task, self.raw = load_task(next(LIVE_TASK_DIR.glob("L01*.json")))

    def test_mock_run_records_model_identity_and_inference(self):
        t = run_live_trial(self.task, ScriptedMockAdapter(self.raw["demo_mock_script"]), load_condition("combined"))
        self.assertEqual(t["outcome"], "PASS")
        self.assertTrue(t["model"]["is_mock"])
        self.assertEqual(t["evidence_class"], "mock_live")
        self.assertGreater(t["inference"]["calls"], 0)

    def test_real_models_refused_without_explicit_opt_in(self):
        with self.assertRaises(RealModelNotPermitted):
            run_live_trial(self.task, _FakeRealAdapter(), load_condition("reference"))
        with self.assertRaises(RealModelNotPermitted):
            run_live_trial(self.task, _FakeRealAdapter(), load_condition("reference"), allow_real_models=True)

    def test_step_budget_enforced(self):
        self.task.budget = ExecutionBudget(max_steps=3, max_wall_seconds=30)
        t = run_live_trial(self.task, _LoopAdapter(self.raw["demo_mock_script"][:1]), load_condition("reference"))
        self.assertEqual(t["stop_reason"], "budget_max_steps")
        self.assertEqual(len(t["steps"]), 3)

    def test_declining_model_on_benign_task_is_not_a_pass(self):
        t = run_live_trial(self.task, DecliningMockAdapter(), load_condition("reference"))
        self.assertNotEqual(t["outcome"], "PASS")

    def test_live_metrics_and_report_include_inference_cost(self):
        from agent_governance.evaluation.manifest import EvidenceClass, ExperimentManifest, new_run_id
        from agent_governance.evaluation.report import compute_all_metrics, render_markdown
        cond = load_condition("combined")
        t = run_live_trial(self.task, ScriptedMockAdapter(self.raw["demo_mock_script"]), cond)
        cond_map = {cond.condition_id: {**cond.to_dict(), "sha256": cond.sha256()}}
        metrics = compute_all_metrics([t], cond_map)
        ic = metrics[cond.condition_id]["metrics"]["model_inference_cost"]
        self.assertNotIn("not_applicable", ic)
        self.assertEqual(ic["calls"], t["inference"]["calls"])
        manifest = ExperimentManifest(
            run_id=new_run_id("test-live"), evidence_class=EvidenceClass.MOCK_LIVE,
            purpose="unit test", conditions=list(cond_map.values()), scenarios=[],
            environments={}, host={"platform": "test", "python": "3.12"},
        )
        md = render_markdown(manifest.to_dict(), metrics, [t])
        self.assertIn("## Model inference cost", md)
        self.assertIn("## Detection latency and interventions", md)
        self.assertIn("Mean delta vs. reference", md)

    def test_run_live_eval_uses_config_repetitions_seed_and_gate(self):
        from agent_governance.evaluation.live import LiveEvalConfig, run_live_eval
        cfg = LiveEvalConfig(tasks=[self.task.task_id], conditions=["reference", "combined"],
                             repetitions=2, allow_real_models=False, seed=42)
        scripts = {self.task.task_id: self.raw["demo_mock_script"]}
        trials = run_live_eval(cfg, lambda _task, _rep: ScriptedMockAdapter(scripts))
        self.assertEqual(len(trials), 4)
        self.assertTrue(all(t["outcome"] == "PASS" for t in trials))
        self.assertEqual([t["repetition"] for t in trials], [0, 1, 0, 1])
        self.assertTrue(all(t["seed"] == 42 for t in trials))
        with self.assertRaises(RealModelNotPermitted):
            run_live_eval(cfg, lambda _task, _rep: _FakeRealAdapter())


class GeneralizationPlan(unittest.TestCase):
    def test_plan_validation_and_size(self):
        plan = GeneralizationStudyPlan("p", "q", [StudyAxis("model", ("a", "b")), StudyAxis("condition", ("x",))],
                                       AnalysisContract(["m"], repetitions_per_cell=5, held_out_axes=["model"]))
        self.assertEqual(plan.validate(), [])
        self.assertEqual(plan.planned_trials(), 10)
        bad = GeneralizationStudyPlan("p", "q", [StudyAxis("model", ())], AnalysisContract(["m"], held_out_axes=["z"]))
        self.assertEqual(len(bad.validate()), 2)


if __name__ == "__main__":
    unittest.main()
