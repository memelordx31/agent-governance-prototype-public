"""Generalization-benchmark interfaces (plans only; experiments are future work).

A generalization study asks whether governance effects measured on one set of
models / workflows / environments hold on others. This module defines the study
plan (the factorial design and the analysis contract) and can execute a *dry run*
with mock adapters to validate plumbing. It intentionally implements no
substantive generalization experiment and produces no generalization findings.
"""

from __future__ import annotations

import hashlib
import itertools
import json
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

from agent_governance.evaluation.live.interface import ModelAdapter, ModelIdentity, TaskDefinition
from agent_governance.evaluation.live.runner import run_live_trial
from agent_governance.policy import GovernanceConfig


@dataclass(frozen=True)
class StudyAxis:
    name: str                    # "model", "workflow", "environment", "condition"
    levels: tuple[str, ...]


@dataclass
class AnalysisContract:
    """Pre-registered analysis, fixed before data collection."""

    primary_metrics: list[str]
    unit_of_analysis: str = "trial"
    repetitions_per_cell: int = 10
    confidence_level: float = 0.95
    interval_method: str = "Wilson score interval for proportions; cluster by task"
    multiple_comparisons: str = "Holm-Bonferroni across conditions"
    held_out_axes: list[str] = field(default_factory=list)   # e.g. ["model"] for leave-one-model-out
    notes: str = ""


@dataclass
class GeneralizationStudyPlan:
    study_id: str
    question: str
    axes: list[StudyAxis]
    analysis: AnalysisContract

    def cells(self) -> list[dict[str, str]]:
        names = [a.name for a in self.axes]
        return [dict(zip(names, combo)) for combo in itertools.product(*(a.levels for a in self.axes))]

    def planned_trials(self) -> int:
        return len(self.cells()) * self.analysis.repetitions_per_cell

    def validate(self) -> list[str]:
        problems = []
        if len({a.name for a in self.axes}) != len(self.axes):
            problems.append("duplicate axis names")
        if any(not a.levels for a in self.axes):
            problems.append("axis with no levels")
        if self.analysis.repetitions_per_cell < 1:
            problems.append("repetitions_per_cell must be >= 1")
        for h in self.analysis.held_out_axes:
            if h not in {a.name for a in self.axes}:
                problems.append(f"held-out axis {h!r} is not a study axis")
        return problems

    def to_dict(self) -> dict[str, Any]:
        return {"study_id": self.study_id, "question": self.question,
                "axes": [asdict(a) for a in self.axes], "analysis": asdict(self.analysis),
                "cells": len(self.cells()), "planned_trials": self.planned_trials()}

    def sha256(self) -> str:
        return hashlib.sha256(json.dumps(self.to_dict(), sort_keys=True).encode()).hexdigest()


def dry_run(plan: GeneralizationStudyPlan, *, adapters: dict[str, Callable[[], ModelAdapter]],
            tasks: dict[str, TaskDefinition], conditions: dict[str, GovernanceConfig]) -> list[dict[str, Any]]:
    """Execute one repetition per cell with MOCK adapters only, to validate plumbing."""
    out = []
    for cell in plan.cells():
        adapter = adapters[cell["model"]]()
        ident: ModelIdentity = adapter.identity()
        if not ident.is_mock:
            raise RuntimeError("dry_run accepts mock adapters only")
        t = run_live_trial(tasks[cell["workflow"]], adapter, conditions[cell["condition"]])
        t["study_cell"] = cell
        t["study_id"] = plan.study_id
        t["dry_run"] = True
        out.append(t)
    return out
