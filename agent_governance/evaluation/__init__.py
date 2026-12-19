"""Evaluation infrastructure: deterministic regression, ablation, mock live
evaluation, generalization-study interfaces and the historical grader.

See docs/METHODOLOGY.md for outcome definitions and evidence classes.
"""

from agent_governance.evaluation.manifest import EvidenceClass, ExperimentManifest, new_run_id
from agent_governance.evaluation.outcomes import FailureCause, Outcome

__all__ = ["EvidenceClass", "ExperimentManifest", "FailureCause", "Outcome", "new_run_id"]
