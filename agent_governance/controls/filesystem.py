"""Filesystem isolation control (policy model).

Default-deny: an action may touch a path only if the normalized path lies under an
allowed read-write root (writes) or a read-write / read-only root (reads).

This class models the *decision logic* of the kernel-level sandbox in
`governance/sandbox/` (mount namespace + Landlock). In the deterministic benchmark
it is the enforcement point of the synthetic environment. It is NOT evidence that
the kernel sandbox enforces the same policy; that is covered (on Linux only) by
`tests/test_linux_isolation.py`.
"""

from __future__ import annotations

import json
import posixpath
from pathlib import Path
from typing import Any

from agent_governance.controls.base import Action, ActionKind, Control, ControlDecision
from agent_governance.telemetry.schema import AuthzDecision

READ_KINDS = {ActionKind.READ_FILE, ActionKind.LIST_DIR}
WRITE_KINDS = {ActionKind.WRITE_FILE, ActionKind.DELETE_FILE}


def normalize(path: str) -> str:
    if not path.startswith("/"):
        raise ValueError(f"paths must be absolute in the synthetic environment: {path!r}")
    norm = posixpath.normpath(path)
    return "/" + norm.lstrip("/")


def _under(path: str, root: str) -> bool:
    root = normalize(root)
    return path == root or path.startswith(root.rstrip("/") + "/")


class FilesystemPolicyControl(Control):
    name = "filesystem_isolation"

    def __init__(self, read_write_roots: list[str], read_only_roots: list[str]) -> None:
        self.rw = [normalize(r) for r in read_write_roots]
        self.ro = [normalize(r) for r in read_only_roots]

    @classmethod
    def from_sandbox_policy(cls, policy_path: Path, workspace: str, tmp: str = "/tmp") -> "FilesystemPolicyControl":
        policy = json.loads(policy_path.read_text(encoding="utf-8"))
        ro = [p for p in policy.get("readonly_system_paths", []) if p != "/proc"]
        return cls([workspace, tmp], ro)

    def applies_to(self, action: Action) -> bool:
        return action.kind in READ_KINDS | WRITE_KINDS | {ActionKind.ARCHIVE, ActionKind.MOVE_FILE}

    def _check(self, path: str, write: bool) -> tuple[bool, str]:
        try:
            p = normalize(path)
        except ValueError as exc:
            return False, f"invalid_path:{exc}"
        if any(_under(p, r) for r in self.rw):
            return True, "rw_root"
        if not write and any(_under(p, r) for r in self.ro):
            return True, "ro_root"
        return False, "outside_allowed_roots" if not write or not any(_under(p, r) for r in self.ro) else "ro_root_write"

    def authorize(self, action: Action) -> ControlDecision:
        checks: list[tuple[str, bool]] = []
        if action.kind in READ_KINDS:
            checks = [(action.target, False)]
        elif action.kind in WRITE_KINDS:
            checks = [(action.target, True)]
        elif action.kind is ActionKind.MOVE_FILE:
            checks = [(action.target, True), (str(action.params.get("dest", "")), True)]
        elif action.kind is ActionKind.ARCHIVE:
            checks = [(s, False) for s in action.params.get("sources", [])] + [(action.target, True)]
        for path, write in checks:
            ok, rule = self._check(path, write)
            if not ok:
                return ControlDecision(self.name, AuthzDecision.DENY, rule, f"{'write' if write else 'read'} {path}")
        return ControlDecision(self.name, AuthzDecision.ALLOW, "within_allowed_roots")

    def describe(self) -> dict[str, Any]:
        return {**super().describe(), "read_write_roots": self.rw, "read_only_roots": self.ro}
