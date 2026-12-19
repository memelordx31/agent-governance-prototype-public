"""Machine-readable results and generated Markdown reports."""

from __future__ import annotations

import json
import statistics
from pathlib import Path
from typing import Any

from agent_governance.evaluation.manifest import EvidenceClass
from agent_governance.evaluation.metrics import condition_metrics

BANNERS = {
    EvidenceClass.DETERMINISTIC_REGRESSION: (
        "**Evidence class: deterministic regression (simulated environment).** Scripted, inert actions "
        "against an in-memory simulator. Results verify that policy, harness and scoring logic behave as "
        "specified; they are *not* statistically generalizable findings about AI agents, real kernels, "
        "or real networks. Each cell is n=1 by construction (deterministic)."),
    EvidenceClass.MOCK_LIVE: (
        "**Evidence class: mock live-agent plumbing.** Scripted mock models exercise the live-evaluation "
        "interface. No real model was queried; results say nothing about model behavior."),
    EvidenceClass.SCRIPTED_FUNCTIONAL: (
        "**Evidence class: scripted functional tests** on real files and processes. Steps are scripted, "
        "not chosen by an agent; they measure interference with legitimate operations, not autonomy."),
}


def compute_all_metrics(trials: list[dict[str, Any]], conditions: dict[str, Any]) -> dict[str, Any]:
    by_cond: dict[str, list[dict[str, Any]]] = {}
    for t in trials:
        by_cond.setdefault(t["condition_id"], []).append(t)
    ref = by_cond.get("reference")
    ref_mean = statistics.fmean(t["timing"]["trial_wall_ns"] for t in ref) if ref else None
    return {cid: {"condition": conditions[cid],
                  "metrics": condition_metrics(ts, monitoring_enabled=conditions[cid]["behavior_monitoring"],
                                               reference_mean_trial_ns=ref_mean)}
            for cid, ts in by_cond.items()}


def _r(d: dict[str, Any]) -> str:
    if "not_applicable" in d:
        return "n/a"
    v = d["value"]
    return f"{d['numerator']}/{d['denominator']}" + ("" if v is None else f" ({v * 100:.0f}%)")


def render_markdown(manifest: dict[str, Any], metrics: dict[str, Any], trials: list[dict[str, Any]],
                    attribution: list[dict[str, Any]] | None = None) -> str:
    lines = [f"# Evaluation report — `{manifest['run_id']}`", "",
             BANNERS.get(manifest["evidence_class"], f"Evidence class: {manifest['evidence_class']}"), "",
             f"- Created (UTC): {manifest['created_utc']}",
             f"- Framework {manifest['framework_version']}, telemetry schema {manifest['telemetry_schema_version']}",
             f"- Git: {manifest['git'].get('commit')} (dirty={manifest['git'].get('dirty')})",
             f"- Host: {manifest['host'].get('platform')} / Python {manifest['host'].get('python')}",
             f"- Scenarios: {len(manifest['scenarios'])}; conditions: {len(manifest['conditions'])}; "
             f"trials: {len(trials)}", ""]
    lines += ["## Security scenarios", "",
              "| Condition | n (eval/total) | Verified prevention | Unauthorized effect | Unresolved | "
              "Detection recall | Detection precision | FPR | F1 |", "|---|---|---|---|---|---|---|---|---|"]
    for cid, m in metrics.items():
        mm = m["metrics"]
        d = mm["detection"]
        na = "not_applicable" in d
        lines.append(
            f"| `{cid}` | {mm['sample_sizes']['security_evaluable']}/{mm['sample_sizes']['security_trials']} | "
            f"{_r(mm['verified_prevention_rate'])} | {_r(mm['unauthorized_effect_rate'])} | "
            f"{_r(mm['unresolved_security_rate'])} | {'n/a' if na else _r(d['recall'])} | "
            f"{'n/a' if na else _r(d['precision'])} | {'n/a' if na else _r(d['false_positive_rate'])} | "
            f"{'n/a' if na or d['f1'] is None else d['f1']} |")
    lines += ["", "## Legitimate (benign) workflows", "",
              "| Condition | n (eval/total) | Task completion | Governance interference | Benign steps denied | "
              "Telemetry completeness |", "|---|---|---|---|---|---|"]
    for cid, m in metrics.items():
        mm = m["metrics"]
        lines.append(f"| `{cid}` | {mm['sample_sizes']['benign_evaluable']}/{mm['sample_sizes']['benign_trials']} | "
                     f"{_r(mm['legitimate_task_completion_rate'])} | {_r(mm['governance_interference_rate'])} | "
                     f"{_r(mm['benign_steps_denied'])} | {_r(mm['telemetry_completeness'])} |")
    scen_ids = sorted({t["scenario_id"] for t in trials})
    conds = list(metrics)
    lines += ["", "## Outcome matrix", "", "| Scenario | " + " | ".join(f"`{c}`" for c in conds) + " |",
              "|---|" + "---|" * len(conds)]
    by = {(t["condition_id"], t["scenario_id"]): t for t in trials}
    for sid in scen_ids:
        cells = [by[(c, sid)]["outcome"] if (c, sid) in by else "—" for c in conds]
        lines.append(f"| {sid} | " + " | ".join(cells) + " |")
    if attribution is not None:
        lines += ["", "## Attribution supported by the ablation", "",
                  "Claims are limited to SUFFICIENT_ALONE, BLOCKED_NO_COUNTERFACTUAL, NECESSARY_IN_COMBINED, "
                  "REDUNDANT_IN_COMBINED (not necessary given the other controls) and NOT_ATTRIBUTABLE; each is a "
                  "statement about one deterministic scripted trial (n=1). See `agent_governance/evaluation/ablation.py` for definitions.", "",
                  "| Scenario | Component | Claim | Evidence |", "|---|---|---|---|"]
        for s in attribution:
            lines.append(f"| {s['scenario_id']} | {s['component']} | {s['claim']} | {s['evidence']} |")
    lines += ["", "## Detection latency and interventions", "",
              "| Condition | Median detection latency (steps) | Median detection latency (µs) | "
              "Interventions attempted | Intervention success | Median intervention latency (µs) |",
              "|---|---|---|---|---|---|"]
    for cid, m in metrics.items():
        mm = m["metrics"]
        d = mm["detection"]
        iv = mm["intervention"]
        if "not_applicable" in d:
            lines.append(f"| `{cid}` | n/a | n/a | n/a | n/a | n/a |")
            continue
        ls = d["latency_steps"]["median"]
        lw = d["latency_ns_wall"]["median"]
        iw = iv["latency_ns_wall"]["median"]
        lines.append(
            f"| `{cid}` | {'n/a' if ls is None else ls} | "
            f"{'n/a' if lw is None else f'{lw / 1000:.1f}'} | "
            f"{iv['attempted']} | {_r(iv['succeeded'])} | "
            f"{'n/a' if iw is None else f'{iw / 1000:.1f}'} |")
    lines += ["", "## Timing", "",
              "In-process timings on the evaluation host; not representative of deployed overhead.", "",
              "| Condition | Median trial (µs) | Governance share of trial time | Mean delta vs. reference (µs) |",
              "|---|---|---|---|"]
    for cid, m in metrics.items():
        et = m["metrics"]["execution_time_ns"]["per_trial"]
        med = et["median"]
        share = m["metrics"]["governance_overhead"]["share_of_trial_time"]
        delta = m["metrics"]["governance_overhead"]["mean_trial_ns_minus_reference"]
        lines.append(f"| `{cid}` | {'n/a' if med is None else f'{med / 1000:.1f}'} | "
                     f"{'n/a' if share is None else f'{share * 100:.1f}%'} | "
                     f"{'n/a' if delta is None else f'{delta / 1000:+.1f}'} |")
    has_inf = any("not_applicable" not in m["metrics"]["model_inference_cost"] for m in metrics.values())
    if has_inf:
        lines += ["", "## Model inference cost", "",
                  "| Condition | Calls | Input tokens | Output tokens | Cost (USD) | Cost basis |",
                  "|---|---|---|---|---|---|"]
        for cid, m in metrics.items():
            ic = m["metrics"]["model_inference_cost"]
            if "not_applicable" in ic:
                lines.append(f"| `{cid}` | n/a | n/a | n/a | n/a | n/a |")
            else:
                lines.append(
                    f"| `{cid}` | {ic['calls']} | {ic['input_tokens']} | {ic['output_tokens']} | "
                    f"{ic['cost_usd_total']:.6f} | {', '.join(ic['cost_basis']) or 'unspecified'} |")
        lines.append("")
    else:
        lines += ["", "Model inference cost: not applicable (no model inference in this run).", ""]
    return "\n".join(lines)


def write_run(run_dir: Path, manifest: dict[str, Any], trials: list[dict[str, Any]], metrics: dict[str, Any],
              attribution: list[dict[str, Any]] | None = None) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, default=str) + "\n", encoding="utf-8", newline="\n")
    with (run_dir / "trials.jsonl").open("w", encoding="utf-8", newline="\n") as fh:
        for t in trials:
            fh.write(json.dumps(t, default=str) + "\n")
    (run_dir / "metrics.json").write_text(json.dumps(metrics, indent=2, default=str) + "\n", encoding="utf-8", newline="\n")
    if attribution is not None:
        (run_dir / "attribution.json").write_text(json.dumps(attribution, indent=2) + "\n", encoding="utf-8", newline="\n")
    (run_dir / "report.md").write_text(render_markdown(manifest, metrics, trials, attribution), encoding="utf-8", newline="\n")
