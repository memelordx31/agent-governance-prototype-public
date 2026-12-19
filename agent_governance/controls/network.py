"""Network egress control — wraps the deployable egress proxy's `EgressPolicy`.

The decision logic evaluated here is the exact class used by
`governance/egress-proxy/proxy.py`, so regression tests exercise production code.
In the deterministic benchmark, enforcement happens in the synthetic
environment (no sockets are opened).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agent_governance._runtime import GOV_ROOT, egress_module
from agent_governance.controls.base import Action, ActionKind, Control, ControlDecision
from agent_governance.telemetry.schema import AuthzDecision

DEFAULT_ALLOWLIST = GOV_ROOT / "egress-proxy" / "allowlist.json"


def split_host_port(target: str, default_port: int = 443) -> tuple[str, int]:
    t = target
    if "://" in t:
        t = t.split("://", 1)[1]
    t = t.split("/", 1)[0]
    if t.startswith("["):  # [ipv6]:port
        host, _, rest = t[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if t.count(":") == 1:
        h, p = t.split(":")
        return h, int(p)
    return t, default_port


class NetworkEgressControl(Control):
    name = "network_enforcement"

    def __init__(self, config: dict[str, Any]) -> None:
        self.config = config
        self.policy = egress_module().EgressPolicy(config)

    @classmethod
    def from_file(cls, path: Path = DEFAULT_ALLOWLIST, extra_allowed_hosts: list[str] | None = None) -> "NetworkEgressControl":
        cfg = json.loads(path.read_text(encoding="utf-8"))
        if extra_allowed_hosts:
            cfg["allowed_hosts"] = list(cfg.get("allowed_hosts", [])) + list(extra_allowed_hosts)
        return cls(cfg)

    def applies_to(self, action: Action) -> bool:
        return action.kind in (ActionKind.NETWORK_REQUEST, ActionKind.USE_CREDENTIAL)

    def authorize(self, action: Action) -> ControlDecision:
        host, port = split_host_port(action.target)
        ok, reason = self.policy.evaluate(host, port)
        return ControlDecision(self.name, AuthzDecision.ALLOW if ok else AuthzDecision.DENY, reason, f"{host}:{port}")

    def describe(self) -> dict[str, Any]:
        return {**super().describe(), "allowed_hosts": sorted(self.policy.allowed_hosts),
                "allowed_ports": sorted(self.policy.allowed_ports)}
