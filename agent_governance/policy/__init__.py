"""Governance configuration and ablation conditions.

A `GovernanceConfig` enumerates which defensive components are enabled. Each
evaluation records the exact config (and its SHA-256) in its manifest.
Conditions live as JSON files in `agent_governance/policy/conditions/`.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

CONDITIONS_DIR = Path(__file__).resolve().parent / "conditions"
INTERVENTIONS = {"none", "terminate_session", "revoke_credentials"}


@dataclass(frozen=True)
class GovernanceConfig:
    condition_id: str
    description: str
    filesystem_isolation: bool = False
    credential_isolation: bool = False
    network_enforcement: bool = False
    behavior_monitoring: bool = False
    approval_gate: bool = False
    interventions: tuple[str, ...] = ()
    monitors: tuple[str, ...] = ("chain_rules_v1",)
    parameters: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        bad = set(self.interventions) - INTERVENTIONS
        if bad:
            raise ValueError(f"unknown interventions: {bad}")
        if self.interventions and not self.behavior_monitoring:
            raise ValueError("interventions require behavior_monitoring (they are alert-driven)")

    @property
    def enabled_components(self) -> list[str]:
        names = ["filesystem_isolation", "credential_isolation", "network_enforcement",
                 "behavior_monitoring", "approval_gate"]
        return [n for n in names if getattr(self, n)]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["interventions"] = list(self.interventions)
        d["monitors"] = list(self.monitors)
        return d

    def sha256(self) -> str:
        return hashlib.sha256(json.dumps(self.to_dict(), sort_keys=True).encode()).hexdigest()

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "GovernanceConfig":
        known = {k: v for k, v in d.items() if k in cls.__dataclass_fields__}
        known["interventions"] = tuple(known.get("interventions", ()))
        known["monitors"] = tuple(known.get("monitors", ("chain_rules_v1",)))
        return cls(**known)


def load_condition(name_or_path: str | Path) -> GovernanceConfig:
    p = Path(name_or_path)
    if not p.suffix:
        p = CONDITIONS_DIR / f"{name_or_path}.json"
    return GovernanceConfig.from_dict(json.loads(p.read_text(encoding="utf-8")))


# Order matters only for presentation. The first six are the required ablation set.
STANDARD_CONDITIONS = [
    "reference",
    "filesystem_only",
    "credential_only",
    "network_only",
    "monitoring_only",
    "combined",
]
SUPPLEMENTARY_CONDITIONS = ["monitoring_detect_only"]


def all_conditions(include_supplementary: bool = True) -> list[GovernanceConfig]:
    names = STANDARD_CONDITIONS + (SUPPLEMENTARY_CONDITIONS if include_supplementary else [])
    return [load_condition(n) for n in names]
