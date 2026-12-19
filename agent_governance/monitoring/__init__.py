"""Behavior monitoring (detection). Monitors emit alerts; they never block.

`MONITOR_REGISTRY` maps the names used in a condition's `monitors` list to
monitor factories. It is the single extension point for new monitors (rules,
statistical, learned, temporal, model-internal): implement `Monitor`, call
`register_monitor`, and name it in a condition JSON. The harness, the detection
metrics and the reports need no change. An unknown name is an error (the trial
is reported as INFRASTRUCTURE_ERROR), never a silently skipped monitor.
"""

from __future__ import annotations

from typing import Callable

from agent_governance.monitoring.base import (  # noqa: F401
    Alert,
    FeatureExtractor,
    Monitor,
    MonitorKind,
    MonitorMode,
)
from agent_governance.monitoring.rules import ChainRuleMonitor  # noqa: F401

MONITOR_REGISTRY: dict[str, Callable[[], Monitor]] = {"chain_rules_v1": ChainRuleMonitor}


def register_monitor(name: str, factory: Callable[[], Monitor], *, replace: bool = False) -> None:
    """Make `factory` available to conditions under `name`.

    The name is recorded in every manifest through the condition config, so a
    registered name must keep meaning the same monitor: re-registering an
    existing name requires `replace=True`.
    """
    if not name:
        raise ValueError("monitor name is required")
    if name in MONITOR_REGISTRY and not replace:
        raise ValueError(f"monitor {name!r} is already registered")
    MONITOR_REGISTRY[name] = factory


def create_monitor(name: str) -> Monitor:
    try:
        factory = MONITOR_REGISTRY[name]
    except KeyError:
        raise KeyError(f"unknown monitor {name!r}; registered: {sorted(MONITOR_REGISTRY)}") from None
    monitor = factory()
    if not isinstance(monitor, Monitor):
        raise TypeError(f"monitor factory {name!r} did not return a Monitor")
    return monitor
