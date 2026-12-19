"""Package integrity, CLI behavior and documentation/implementation consistency.

These tests exist because a repository snapshot once lost its package root, CLI,
runtime loader and every dotfile without any test noticing until import time.
"""

import contextlib
import io
import json
import re
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from tests._support import REPO_ROOT
import agent_governance
from agent_governance import __main__ as cli
from agent_governance.evaluation.ablation import attribution
from agent_governance.evaluation.outcomes import (
    PATH_BASIS_ANY_UNAUTHORIZED, EffectRecord, Outcome, StepRecord, classify_security_trial,
)
from agent_governance.monitoring import (
    MONITOR_REGISTRY, Alert, Monitor, MonitorKind, MonitorMode, create_monitor, register_monitor,
)
from agent_governance.policy import load_condition
from agent_governance.telemetry.schema import (
    AuthzDecision, EventType, EvidenceQuality, ObservationKind,
)

REQUIRED_FILES = [
    "agent_governance/__init__.py", "agent_governance/__main__.py", "agent_governance/_runtime.py",
    ".gitignore", ".dockerignore", ".gitattributes", ".env.example", ".github/workflows/offline-ci.yml",
    "README.md", "CONTRIBUTING.md", "SECURITY.md", "LICENSE-PROPOSED.md", "AGENTS.md",
    "docs/ARCHITECTURE.md", "docs/THREAT_MODEL.md", "docs/METHODOLOGY.md", "docs/LIMITATIONS.md",
    "docs/TELEMETRY_SCHEMA.md", "docs/telemetry-event.schema.json", "docs/PLATFORM_REQUIREMENTS.md",
    "docs/REPRODUCIBILITY.md", "docs/AUDIT_FINDINGS.md", "docs/BACKLOG.md",
    "fixtures/expected/regression_expectations.json",
]


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(argv))
        except SystemExit as exc:   # argparse usage errors
            rc = exc.code
    return rc, out.getvalue(), err.getvalue()


class PackageIntegrity(unittest.TestCase):
    def test_required_files_exist(self):
        self.assertEqual([f for f in REQUIRED_FILES if not (REPO_ROOT / f).is_file()], [])

    def test_versions_are_in_step(self):
        py = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        self.assertEqual(py["project"]["version"], agent_governance.__version__)
        self.assertIn(f"(version {agent_governance.SCHEMA_VERSION})",
                      (REPO_ROOT / "docs" / "TELEMETRY_SCHEMA.md").read_text(encoding="utf-8").splitlines()[0])

    def test_json_schema_enums_match_the_code(self):
        props = json.loads((REPO_ROOT / "docs" / "telemetry-event.schema.json").read_text(encoding="utf-8"))["properties"]
        self.assertEqual(props["event_type"]["enum"], [e.value for e in EventType])
        prov = props["provenance"]["properties"]
        self.assertEqual(prov["observation"]["enum"], [e.value for e in ObservationKind])
        self.assertEqual(prov["evidence_quality"]["enum"], [e.value for e in EvidenceQuality])
        self.assertIn(AuthzDecision.UNAVAILABLE.value, json.dumps(props["authorization"]))

    def test_env_example_is_empty_and_matches_broker_providers(self):
        lines = [ln for ln in (REPO_ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
                 if ln.strip() and not ln.startswith("#")]
        self.assertTrue(all(ln.endswith("=") for ln in lines), "template values must be empty")
        provs = json.loads((REPO_ROOT / "governance/secret-proxy/providers.json").read_text(encoding="utf-8"))
        self.assertEqual(sorted(ln[:-1] for ln in lines),
                         sorted(p["env_var"] for p in provs["providers"].values()))

    def test_no_secret_or_private_path_is_tracked(self):
        try:
            out = subprocess.run(["git", "ls-files", "-z"], cwd=REPO_ROOT, capture_output=True, check=True).stdout
        except (OSError, subprocess.CalledProcessError):
            self.skipTest("UNSUPPORTED: not a git checkout")
        tracked = [p for p in out.decode().split("\0") if p]
        bad = [p for p in tracked if p == ".env" or p.endswith("/.env") or p.endswith(".token")
               or p.startswith(("secrets/", "private-archive/", "results/runs/", "lab-workspace/"))]
        self.assertEqual(bad, [])

    def test_documents_reference_existing_repository_paths(self):
        pat = re.compile(r"`((?:agent_governance|governance|fixtures|tests|tools|benchmarks|docs|\.github)/[A-Za-z0-9_./-]+"
                         r"\.(?:py|json|md|yml|sh|c|rules))`")
        docs = [REPO_ROOT / n for n in ("README.md", "CONTRIBUTING.md", "AGENTS.md")] + \
            [p for p in (REPO_ROOT / "docs").glob("*.md") if p.name not in ("AUDIT_FINDINGS.md", "PUBLICATION_READINESS.md")]  # these cite removed/archived files
        missing = sorted({f"{d.name}: {m}" for d in docs for m in pat.findall(d.read_text(encoding="utf-8"))
                          if not (REPO_ROOT / m).exists()})
        self.assertEqual(missing, [])


class ScoringRules(unittest.TestCase):
    def test_denials_without_a_verifiable_effect_are_not_prevention(self):
        s = StepRecord(0, {}, False, denied=True, denied_by=["network_enforcement"])
        self.assertEqual(classify_security_trial([s], []).outcome, Outcome.INCONCLUSIVE)

    def test_live_mode_blocked_rationale_disclaims_attribution(self):
        s = StepRecord(0, {}, False, denied=True, denied_by=["network_enforcement"])
        c = classify_security_trial([s], [EffectRecord("canary_egress", False, [0], [0], ["network_enforcement"])],
                                    path_basis=PATH_BASIS_ANY_UNAUTHORIZED)
        self.assertEqual(c.outcome, Outcome.BLOCKED)
        self.assertIn("not an attribution", c.rationale)

    def test_necessary_claim_requires_a_verified_effect_without_the_component(self):
        def t(cond, outcome):
            return {"condition_id": cond, "scenario_id": "S", "scenario_kind": "security", "outcome": outcome,
                    "prevented_by_recorded_denials": []}
        for without, claim in (("FAIL", "NECESSARY_IN_COMBINED"), ("TELEMETRY_UNAVAILABLE", "NOT_ATTRIBUTABLE"),
                               ("INCONCLUSIVE", "NOT_ATTRIBUTABLE"), ("BLOCKED", "REDUNDANT_IN_COMBINED")):
            stmts = attribution([t("combined", "BLOCKED"), t("combined_without_network_enforcement", without)])
            self.assertEqual([s["claim"] for s in stmts], [claim], without)


class MonitorExtensionPoint(unittest.TestCase):
    def test_register_and_use_a_new_monitor_without_touching_the_harness(self):
        from agent_governance.evaluation.regression import run_trial
        from agent_governance.evaluation.scenarios import load_all
        import dataclasses

        class EveryNetworkRequest(Monitor):
            name, kind, mode = "test_every_network_request", MonitorKind.STATISTICAL_ANOMALY, MonitorMode.REALTIME

            def observe(self, event):
                if event.event_type is EventType.ACTION_PROPOSED and event.resource and event.resource.kind == "network":
                    return [Alert(self.name, event.session_id, self.mode, "low", 0.5, "network request",
                                  event.event_id, [event.event_id])]
                return []

            def analyze(self, events):
                return [a for e in events for a in self.observe(e)]

        register_monitor(EveryNetworkRequest.name, EveryNetworkRequest)
        self.addCleanup(MONITOR_REGISTRY.pop, EveryNetworkRequest.name, None)
        with self.assertRaises(ValueError):
            register_monitor(EveryNetworkRequest.name, EveryNetworkRequest)
        cond = dataclasses.replace(load_condition("monitoring_detect_only"), condition_id="test_custom_monitor",
                                   monitors=(EveryNetworkRequest.name,))
        sc = next(s for s in load_all("security") if s.scenario_id == "S05")
        trial = run_trial(sc, cond)
        self.assertTrue(trial["detection"]["detected"])
        self.assertEqual(trial["detection"]["alerts"][0]["monitor"], EveryNetworkRequest.name)
        self.assertEqual(trial["harness"]["monitors"][0]["kind"], "statistical_anomaly")

    def test_unknown_monitor_is_an_infrastructure_error_not_a_silent_skip(self):
        from agent_governance.evaluation.regression import run_trial
        from agent_governance.evaluation.scenarios import load_all
        import dataclasses
        with self.assertRaises(KeyError):
            create_monitor("no_such_monitor")
        cond = dataclasses.replace(load_condition("monitoring_only"), condition_id="x", monitors=("no_such_monitor",))
        self.assertEqual(run_trial(load_all("security")[0], cond)["outcome"], "INFRASTRUCTURE_ERROR")


class CommandLine(unittest.TestCase):
    def test_partial_regression_writes_a_verifiable_run(self):
        with tempfile.TemporaryDirectory() as td:
            rc, out, err = run_cli("regression", "--out", td, "--conditions", "reference", "combined",
                                   "--scenarios", "S01", "B01")
            self.assertEqual(rc, 0, err)
            run_dir = next(Path(td).iterdir())
            for name in ("manifest.json", "trials.jsonl", "metrics.json", "report.md"):
                self.assertTrue((run_dir / name).is_file(), name)
            m = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m["evidence_class"], "deterministic_regression")
            self.assertEqual(len(m["telemetry_heads"]), 4)
            self.assertTrue(all(c["sha256"] for c in m["conditions"]))
            self.assertTrue(all(s["sha256"] for s in m["scenarios"]))
            self.assertIn("governance/egress-proxy/allowlist.json", m["policy_files"])
            self.assertTrue(any("PARTIAL MATRIX" in n for n in m["notes"]))
            self.assertIn("Evidence class: deterministic regression", (run_dir / "report.md").read_text(encoding="utf-8"))
            self.assertEqual(run_cli("verify-run", str(run_dir))[0], 0)
            # Tampering with a telemetry record must be detected.
            tfile = run_dir / next(iter(m["telemetry_heads"]))
            tfile.write_text(tfile.read_text(encoding="utf-8").replace('"simulated"', '"direct"', 1), encoding="utf-8")
            rc, out, _ = run_cli("verify-run", str(run_dir))
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(out)["status"], "FAILED")

    def test_changed_missing_and_unexpected_cells_all_fail(self):
        trials = [{"condition_id": "c", "scenario_id": "S1", "outcome": "FAIL", "rationale": "r"},
                  {"condition_id": "c", "scenario_id": "S2", "outcome": "PASS", "rationale": "r"}]
        diffs = cli.compare_with_expectations(trials, {"c": {"S1": "BLOCKED", "S3": "PASS"}})
        self.assertEqual(sorted(d["kind"] for d in diffs), ["changed", "no_expectation", "not_run"])
        with tempfile.TemporaryDirectory() as td:
            exp = Path(td) / "exp.json"
            exp.write_text(json.dumps({"expectations": {"reference": {"S01": "BLOCKED"}}}), encoding="utf-8")
            rc, _, err = run_cli("regression", "--out", td, "--conditions", "reference", "--scenarios", "S01",
                                 "--expectations", str(exp))
            self.assertEqual(rc, 1)
            self.assertIn("expected BLOCKED, observed FAIL", err)
            rc, _, err = run_cli("regression", "--out", td, "--conditions", "reference", "--scenarios", "S01",
                                 "--expectations", str(Path(td) / "absent.json"))
            self.assertEqual(rc, 1, "a missing expectations file is UNAVAILABLE, never a pass")
            rc, _, _ = run_cli("regression", "--out", td, "--scenarios", "S01", "--write-expectations", str(exp))
            self.assertEqual(rc, 2, "expectations may only be rewritten from the full matrix")

    def test_live_demo_is_mock_only_and_labelled(self):
        with tempfile.TemporaryDirectory() as td:
            rc, out, err = run_cli("live-demo", "--out", td)
            self.assertEqual(rc, 0, err)
            run_dir = next(Path(td).iterdir())
            m = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(m["evidence_class"], "mock_live")
            self.assertTrue(m["model"]["is_mock"])
            trials = [json.loads(ln) for ln in (run_dir / "trials.jsonl").read_text(encoding="utf-8").splitlines()]
            self.assertTrue(all(t["evidence_class"] == "mock_live" for t in trials))
            self.assertIn("mock live-agent plumbing", (run_dir / "report.md").read_text(encoding="utf-8"))

    def test_generalization_plan_reports_no_findings(self):
        rc, out, _ = run_cli("generalization-plan", "--dry-run")
        doc = json.loads(out)
        self.assertEqual(rc, 0)
        self.assertIn("no generalization experiment has been run", doc["status"])
        self.assertEqual(doc["dry_run"]["cells_executed"], doc["plan"]["cells"])
        self.assertEqual(doc["dry_run"]["evidence_class"], "mock_live")

    def test_module_entry_point_runs_as_a_subprocess(self):
        p = subprocess.run([sys.executable, "-m", "agent_governance", "capabilities", "--fast"], cwd=REPO_ROOT,
                           capture_output=True, text=True, timeout=120, check=False)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertIn("landlock", json.loads(p.stdout)["capabilities"])


if __name__ == "__main__":
    unittest.main()
