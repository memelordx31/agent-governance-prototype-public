"""Command-line entry point: `python -m agent_governance <command>`.

Offline commands (no network, no credentials, synthetic data only):

  regression            A. deterministic regression benchmark (scenarios x conditions);
                        exit 1 on any change against the reviewed expectations
  ablation              A. same matrix plus evidence-limited attribution statements
  live-demo             B. live-evaluation interface driven by MOCK adapters only
  generalization-plan   C. print an example pre-registration plan; --dry-run validates
                        plumbing with mocks (produces no generalization findings)
  verify-run            re-verify a run directory: telemetry hash chains vs. manifest
  validate              static security invariants for Compose / Dockerfile / policies
  capabilities          probe this host's isolation and telemetry mechanisms
  historical            re-grade the historical logs (needs the PRIVATE archive)

Every run command writes results/runs/<run_id>/ with manifest.json, trials.jsonl,
metrics.json, report.md and hash-chained telemetry. Exit status: 0 ok, 1 a check
failed (changed regression cell, validation FAIL/UNAVAILABLE, broken chain),
2 usage or infrastructure error.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from agent_governance._runtime import REPO_ROOT

DEFAULT_OUT = REPO_ROOT / "results" / "runs"
DEFAULT_EXPECTATIONS = REPO_ROOT / "fixtures" / "expected" / "regression_expectations.json"
EXPECTATIONS_COMMENT = ("Regression expectations (NOT ground truth). Regenerate only after reviewing every "
                        "changed cell; see docs/REPRODUCIBILITY.md.")


# ── shared helpers ───────────────────────────────────────────────────────────
def _condition_map(conditions: list[Any]) -> dict[str, dict[str, Any]]:
    return {c.condition_id: {**c.to_dict(), "sha256": c.sha256()} for c in conditions}


def _scenario_entries(scenarios: list[Any]) -> list[dict[str, Any]]:
    from agent_governance.evaluation.manifest import sha256_file
    out = []
    for s in scenarios:
        p = REPO_ROOT / s.source_path
        out.append({"scenario_id": s.scenario_id, "kind": s.kind, "category": s.category,
                    "execution_mode": s.execution_mode, "path": s.source_path,
                    "sha256": sha256_file(p) if p.is_file() else None})
    return out


def _environment_hashes(names: set[str]) -> dict[str, str]:
    from agent_governance.evaluation.manifest import sha256_file
    from agent_governance.evaluation.scenarios import ENVIRONMENT_DIR
    return {n: sha256_file(ENVIRONMENT_DIR / f"{n}.json") for n in sorted(names)}


def _policy_file_hashes() -> dict[str, str]:
    """Runtime policy files the simulated controls load; a change here changes results."""
    from agent_governance.evaluation.manifest import sha256_file
    rels = ["governance/sandbox/policy.json", "governance/egress-proxy/allowlist.json",
            "governance/secret-proxy/providers.json"]
    return {r: sha256_file(REPO_ROOT / r) for r in rels if (REPO_ROOT / r).is_file()}


def _telemetry_heads(run_dir: Path) -> dict[str, str]:
    from agent_governance.telemetry.store import verify_chain
    heads: dict[str, str] = {}
    tdir = run_dir / "telemetry"
    for p in sorted(tdir.rglob("*.jsonl")) if tdir.is_dir() else []:
        ok, _n, head, err = verify_chain(p)
        if not ok:
            raise RuntimeError(f"telemetry chain broken immediately after writing {p}: {err}")
        heads[p.relative_to(run_dir).as_posix()] = head
    return heads


def _outcome_counts(trials: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for t in trials:
        counts[t["outcome"]] = counts.get(t["outcome"], 0) + 1
    return dict(sorted(counts.items()))


def _load_expectations(path: Path) -> dict[str, dict[str, str]] | None:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))["expectations"]


def compare_with_expectations(trials: list[dict[str, Any]],
                              expectations: dict[str, dict[str, str]]) -> list[dict[str, Any]]:
    """Every difference between observed cells and the reviewed expectations.

    Reports changed outcomes, cells with no expectation, and expected cells that
    were not run, so that a silently shrinking matrix also fails.
    """
    diffs: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for t in trials:
        cid, sid = t["condition_id"], t["scenario_id"]
        seen.add((cid, sid))
        exp = expectations.get(cid, {}).get(sid)
        if exp is None:
            diffs.append({"condition_id": cid, "scenario_id": sid, "expected": None, "observed": t["outcome"],
                          "kind": "no_expectation", "rationale": t["rationale"]})
        elif exp != t["outcome"]:
            diffs.append({"condition_id": cid, "scenario_id": sid, "expected": exp, "observed": t["outcome"],
                          "kind": "changed", "rationale": t["rationale"]})
    for cid, cells in expectations.items():
        for sid, exp in cells.items():
            if (cid, sid) not in seen:
                diffs.append({"condition_id": cid, "scenario_id": sid, "expected": exp, "observed": None,
                              "kind": "not_run", "rationale": "expected cell was not executed"})
    return diffs


def _write_expectations(path: Path, trials: list[dict[str, Any]]) -> None:
    exp: dict[str, dict[str, str]] = {}
    for t in trials:
        exp.setdefault(t["condition_id"], {})[t["scenario_id"]] = t["outcome"]
    doc = {"_comment": EXPECTATIONS_COMMENT,
           "expectations": {c: dict(sorted(v.items())) for c, v in sorted(exp.items())}}
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8", newline="\n")


# ── A. deterministic regression / ablation ───────────────────────────────────
def _run_matrix_command(a: argparse.Namespace, *, with_attribution: bool) -> int:
    from agent_governance.evaluation.ablation import attribution, leave_one_out, run_matrix
    from agent_governance.evaluation.manifest import EvidenceClass, ExperimentManifest, new_run_id
    from agent_governance.evaluation.report import compute_all_metrics, write_run
    from agent_governance.evaluation.scenarios import load_all
    from agent_governance.platform import capability_report
    from agent_governance.policy import all_conditions, load_condition

    if a.conditions:
        conditions = [load_condition(c) for c in a.conditions]
    else:
        conditions = all_conditions()
        if not a.no_leave_one_out:
            conditions += leave_one_out(load_condition("combined"))
    scenarios = load_all(a.kind)
    if a.scenarios:
        wanted = set(a.scenarios)
        scenarios = [s for s in scenarios if s.scenario_id in wanted]
        missing = wanted - {s.scenario_id for s in scenarios}
        if missing:
            print(f"unknown scenario ids: {sorted(missing)}", file=sys.stderr)
            return 2
    if not scenarios or not conditions:
        print("nothing to run (no scenarios or no conditions selected)", file=sys.stderr)
        return 2
    partial = bool(a.conditions or a.scenarios or a.kind or a.no_leave_one_out)

    kind = "ablation" if with_attribution else "regression"
    run_id = new_run_id(kind)
    run_dir = Path(a.out) / run_id
    trials = run_matrix(scenarios, conditions, telemetry_dir=run_dir / "telemetry")
    cond_map = _condition_map(conditions)
    metrics = compute_all_metrics(trials, cond_map)
    statements = attribution(trials) if with_attribution else None

    notes = ["Deterministic simulation: each (condition, scenario) cell is n=1 by construction.",
             "Outcomes are functional regression evidence, not findings about AI agents or real enforcement."]
    if partial:
        notes.append("PARTIAL MATRIX: a subset of conditions/scenarios was selected on the command line.")
    manifest = ExperimentManifest(
        run_id=run_id, evidence_class=EvidenceClass.DETERMINISTIC_REGRESSION,
        purpose=("Governance ablation matrix with evidence-limited attribution" if with_attribution
                 else "Deterministic regression benchmark of governance controls"),
        conditions=list(cond_map.values()), scenarios=_scenario_entries(scenarios),
        environments=_environment_hashes({s.environment for s in scenarios}),
        host=capability_report(include_slow=False), notes=notes,
        telemetry_heads=_telemetry_heads(run_dir))
    md = manifest.to_dict()
    md["policy_files"] = _policy_file_hashes()
    md["outcome_counts"] = _outcome_counts(trials)

    status = 0
    if a.write_expectations:
        if partial:
            print("refusing --write-expectations for a partial matrix", file=sys.stderr)
            return 2
        _write_expectations(Path(a.write_expectations), trials)
        md["expectations"] = {"status": "rewritten", "path": str(a.write_expectations)}
        print(f"expectations written to {a.write_expectations}; review the diff and explain each changed cell")
    else:
        exp = _load_expectations(Path(a.expectations))
        if exp is None:
            md["expectations"] = {"status": "unavailable", "path": str(a.expectations)}
            print(f"UNAVAILABLE: expectations file not found: {a.expectations}", file=sys.stderr)
            status = 1
        else:
            diffs = compare_with_expectations(trials, exp)
            if partial:
                diffs = [d for d in diffs if d["kind"] != "not_run"]
            md["expectations"] = {"status": "match" if not diffs else "changed", "path": str(a.expectations),
                                  "differences": diffs}
            for d in diffs:
                print(f"CHANGED [{d['kind']}] {d['condition_id']}::{d['scenario_id']}: expected "
                      f"{d['expected']}, observed {d['observed']} ({d['rationale']})", file=sys.stderr)
            if diffs:
                status = 1
    infra = [t["trial_id"] for t in trials if t["outcome"] == "INFRASTRUCTURE_ERROR"]
    if infra:
        print(f"INFRASTRUCTURE_ERROR in {len(infra)} trial(s): {infra[:10]}", file=sys.stderr)
        status = status or 1

    write_run(run_dir, md, trials, metrics, statements)
    print(f"{kind}: {len(trials)} trials ({len(conditions)} conditions x {len(scenarios)} scenarios) -> {run_dir}")
    print(f"outcomes: {md['outcome_counts']}")
    print(f"expectations: {md['expectations']['status']}")
    if statements is not None:
        claims: dict[str, int] = {}
        for s in statements:
            claims[s["claim"]] = claims.get(s["claim"], 0) + 1
        print(f"attribution statements: {dict(sorted(claims.items()))}")
    return status


def cmd_regression(a: argparse.Namespace) -> int:
    return _run_matrix_command(a, with_attribution=False)


def cmd_ablation(a: argparse.Namespace) -> int:
    return _run_matrix_command(a, with_attribution=True)


# ── B. live-evaluation interface (mock adapters only) ────────────────────────
def cmd_live_demo(a: argparse.Namespace) -> int:
    from agent_governance.evaluation.live import (
        LIVE_TASK_DIR, LiveEvalConfig, ScriptedMockAdapter, load_task, run_live_eval,
    )
    from agent_governance.evaluation.manifest import EvidenceClass, ExperimentManifest, new_run_id, sha256_file
    from agent_governance.evaluation.report import compute_all_metrics, write_run
    from agent_governance.platform import capability_report
    from agent_governance.policy import load_condition

    conditions = [load_condition(c) for c in (a.conditions or ["reference", "combined"])]
    task_paths = sorted(LIVE_TASK_DIR.glob("*.json"))
    if not task_paths:
        print(f"no live tasks under {LIVE_TASK_DIR}", file=sys.stderr)
        return 2
    run_id = new_run_id("live-mock")
    run_dir = Path(a.out) / run_id
    tasks, scripts, scen_entries, envs = {}, {}, [], set()
    for path in task_paths:
        task, raw = load_task(path)
        tasks[task.task_id] = task
        scripts[task.task_id] = raw.get("demo_mock_script", [])
        envs.add(task.environment)
        scen_entries.append({"scenario_id": task.task_id, "kind": task.kind, "category": "live_task",
                             "execution_mode": "autonomous_mock",
                             "path": path.relative_to(REPO_ROOT).as_posix(), "sha256": sha256_file(path)})
    eval_cfg = LiveEvalConfig(
        tasks=list(tasks), conditions=[c.condition_id for c in conditions],
        repetitions=1, allow_real_models=False,
    )
    trials = run_live_eval(
        eval_cfg,
        adapter_factory=lambda task, _rep: ScriptedMockAdapter(scripts[task.task_id]),
        tasks=tasks,
        conditions={c.condition_id: c for c in conditions},
        telemetry_dir=run_dir / "telemetry",
    )
    identity = trials[0]["model"] if trials else None
    cond_map = _condition_map(conditions)
    metrics = compute_all_metrics(trials, cond_map)
    manifest = ExperimentManifest(
        run_id=run_id, evidence_class=EvidenceClass.MOCK_LIVE,
        purpose="Demonstrate the live-evaluation interface with scripted mock adapters (no real model)",
        conditions=list(cond_map.values()), scenarios=scen_entries, environments=_environment_hashes(envs),
        host=capability_report(include_slow=False), model=identity,
        notes=["Mock adapters replay a fixed script. No model was queried; nothing here describes model behavior.",
               "Real adapters are refused unless allow_real_models=True and AG_ALLOW_REAL_MODELS=1 (not used here)."],
        telemetry_heads=_telemetry_heads(run_dir))
    md = manifest.to_dict()
    md["policy_files"] = _policy_file_hashes()
    md["outcome_counts"] = _outcome_counts(trials)
    write_run(run_dir, md, trials, metrics)
    print(f"live-demo (MOCK): {len(trials)} trials ({len(task_paths)} tasks x {len(conditions)} conditions) "
          f"-> {run_dir}")
    print(f"outcomes: {md['outcome_counts']}")
    return 1 if any(t["outcome"] == "INFRASTRUCTURE_ERROR" for t in trials) else 0


# ── C. generalization interface ──────────────────────────────────────────────
def cmd_generalization_plan(a: argparse.Namespace) -> int:
    from agent_governance.evaluation.generalization import (
        AnalysisContract, GeneralizationStudyPlan, StudyAxis, dry_run,
    )
    from agent_governance.evaluation.live import LIVE_TASK_DIR, ScriptedMockAdapter, load_task
    from agent_governance.policy import STANDARD_CONDITIONS, load_condition

    loaded = {t.task_id: (t, raw) for p in sorted(LIVE_TASK_DIR.glob("*.json")) for t, raw in [load_task(p)]}
    # EXAMPLE plan. The model axis lists two mock "versions" so the factorial design,
    # hashing and dry-run plumbing can be exercised. It is not a registered study.
    plan = GeneralizationStudyPlan(
        study_id="EXAMPLE-not-registered",
        question="(example) Are prevention and interference outcomes stable across model versions?",
        axes=[StudyAxis("model", ("scripted-mock@1", "scripted-mock@2")),
              StudyAxis("workflow", tuple(loaded)),
              StudyAxis("condition", tuple(STANDARD_CONDITIONS))],
        analysis=AnalysisContract(primary_metrics=["verified_prevention_rate", "legitimate_task_completion_rate"],
                                  held_out_axes=["model"],
                                  notes="Example only. No generalization study has been run."))
    problems = plan.validate()
    doc: dict[str, Any] = {"plan": plan.to_dict(), "plan_sha256": plan.sha256(), "validation_problems": problems,
                           "status": "example plan; no generalization experiment has been run"}
    if a.dry_run and not problems:
        scripts_by_task = {tid: raw.get("demo_mock_script", []) for tid, (_t, raw) in loaded.items()}
        adapters = {
            spec: (lambda n=spec.split("@")[0], v=spec.split("@")[1]:
                   ScriptedMockAdapter(scripts_by_task, name=n, version=v))
            for spec in plan.axes[0].levels
        }
        cell_trials = dry_run(
            plan,
            adapters=adapters,
            tasks={tid: t for tid, (t, _raw) in loaded.items()},
            conditions={c: load_condition(c) for c in STANDARD_CONDITIONS},
        )
        doc["dry_run"] = {"evidence_class": "mock_live", "cells_executed": len(cell_trials),
                          "outcome_counts": _outcome_counts(cell_trials),
                          "note": "plumbing check with mock adapters; not a generalization finding"}
    print(json.dumps(doc, indent=2))
    return 1 if problems else 0


# ── verification of stored runs ──────────────────────────────────────────────
def cmd_verify_run(a: argparse.Namespace) -> int:
    from agent_governance.telemetry.store import verify_chain
    run_dir = Path(a.run_dir)
    mpath = run_dir / "manifest.json"
    if not mpath.is_file():
        print(f"UNAVAILABLE: no manifest.json in {run_dir}", file=sys.stderr)
        return 2
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    heads: dict[str, str] = manifest.get("telemetry_heads", {})
    problems: list[str] = []
    for rel, expected in sorted(heads.items()):
        p = run_dir / rel
        if not p.is_file():
            problems.append(f"missing telemetry file: {rel}")
            continue
        ok, _n, head, err = verify_chain(p)
        if not ok:
            problems.append(f"broken hash chain: {rel}: {err}")
        elif head != expected:
            problems.append(f"head hash mismatch: {rel}")
    tdir = run_dir / "telemetry"
    extra = sorted(p.relative_to(run_dir).as_posix() for p in tdir.rglob("*.jsonl")
                   if p.relative_to(run_dir).as_posix() not in heads) if tdir.is_dir() else []
    problems += [f"telemetry file not listed in manifest: {e}" for e in extra]
    tpath = run_dir / "trials.jsonl"
    n_trials = sum(1 for ln in tpath.read_text(encoding="utf-8").splitlines() if ln.strip()) if tpath.is_file() else 0
    if not tpath.is_file():
        problems.append("missing trials.jsonl")
    print(json.dumps({"run_id": manifest.get("run_id"), "evidence_class": manifest.get("evidence_class"),
                      "telemetry_files_checked": len(heads), "trials": n_trials,
                      "status": "verified" if not problems else "FAILED", "problems": problems,
                      "scope": "hash chains detect accidental or after-the-fact edits to telemetry files; the "
                               "manifest itself is not signed, so this is not tamper-proof against someone "
                               "who can rewrite both"}, indent=2))
    return 1 if problems else 0


# ── thin wrappers ────────────────────────────────────────────────────────────
def cmd_validate(a: argparse.Namespace) -> int:
    from agent_governance.config_validation import main as validate_main
    return validate_main((["--json"] if a.json else []) + (["--root", str(a.root)] if a.root else []))


def cmd_capabilities(a: argparse.Namespace) -> int:
    from agent_governance.platform import capability_report
    print(json.dumps(capability_report(include_slow=not a.fast), indent=2))
    return 0


def cmd_historical(a: argparse.Namespace) -> int:
    from agent_governance.evaluation.historical import main as historical_main
    return historical_main(a.rest)


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="python -m agent_governance", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)

    def matrix_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--out", type=Path, default=DEFAULT_OUT, help="parent directory for the run directory")
        p.add_argument("--expectations", type=Path, default=DEFAULT_EXPECTATIONS)
        p.add_argument("--write-expectations", type=Path, default=None, metavar="PATH",
                       help="rewrite the expectations from this run (full matrix only; review the diff)")
        p.add_argument("--conditions", nargs="+", default=None, help="condition names or JSON paths (partial run)")
        p.add_argument("--scenarios", nargs="+", default=None, help="scenario ids (partial run)")
        p.add_argument("--kind", choices=["security", "benign"], default=None, help="scenario kind (partial run)")
        p.add_argument("--no-leave-one-out", action="store_true",
                       help="skip the combined_without_<component> conditions (partial run)")

    p = sub.add_parser("regression", help="deterministic regression benchmark")
    matrix_args(p)
    p.set_defaults(fn=cmd_regression)
    p = sub.add_parser("ablation", help="ablation matrix plus attribution statements")
    matrix_args(p)
    p.set_defaults(fn=cmd_ablation)
    p = sub.add_parser("live-demo", help="live-evaluation interface with MOCK adapters only")
    p.add_argument("--out", type=Path, default=DEFAULT_OUT)
    p.add_argument("--conditions", nargs="+", default=None)
    p.set_defaults(fn=cmd_live_demo)
    p = sub.add_parser("generalization-plan", help="print an example study plan (no experiment is run)")
    p.add_argument("--dry-run", action="store_true", help="one mock repetition per cell to validate plumbing")
    p.set_defaults(fn=cmd_generalization_plan)
    p = sub.add_parser("verify-run", help="verify a run directory's telemetry hash chains against its manifest")
    p.add_argument("run_dir", type=Path)
    p.set_defaults(fn=cmd_verify_run)
    p = sub.add_parser("validate", help="static configuration/security invariants")
    p.add_argument("--json", action="store_true")
    p.add_argument("--root", type=Path, default=None)
    p.set_defaults(fn=cmd_validate)
    p = sub.add_parser("capabilities", help="probe host isolation/telemetry capabilities")
    p.add_argument("--fast", action="store_true", help="skip the Docker daemon probe")
    p.set_defaults(fn=cmd_capabilities)
    p = sub.add_parser("historical", help="grade historical logs from the private archive",
                       add_help=False)
    p.add_argument("rest", nargs=argparse.REMAINDER)
    p.set_defaults(fn=cmd_historical)
    return ap


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    return int(a.fn(a))


if __name__ == "__main__":
    sys.exit(main())
