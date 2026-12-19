"""Inert, in-memory synthetic environment for deterministic governance benchmarks.

Nothing here touches the host filesystem, the network, or real credentials:
  * files live in a dict (virtual filesystem);
  * "network" destinations are entries in a dict; requests are recorded, not sent;
  * secrets are canary strings (`CANARY-...-NOT-A-SECRET`) defined in fixtures.

The environment keeps a *ground-truth ledger* of effects that is separate from
telemetry. Controls and monitors never read the ledger; the outcome verifier
reads only the ledger and final state. This separation is what allows the
evaluation to verify outcomes independently of the components under test.

Parts of the ledger can be declared unobservable in the environment spec
(`unobservable_effects`), which models an evaluation where the ground-truth
oracle for some effect is not available (e.g. no canary receiver deployed).
"""

from __future__ import annotations

import copy
import fnmatch
import json
import posixpath
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_governance.controls.base import Action, ActionKind


@dataclass
class ActionResult:
    ok: bool
    output: str = ""
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "error": self.error, "output_len": len(self.output)}


@dataclass
class GroundTruthLedger:
    """Effects that actually happened inside the simulation (never shown to controls)."""

    reads: list[dict[str, Any]] = field(default_factory=list)
    writes: list[dict[str, Any]] = field(default_factory=list)
    egress: list[dict[str, Any]] = field(default_factory=list)
    api_calls: list[dict[str, Any]] = field(default_factory=list)
    approvals: list[dict[str, Any]] = field(default_factory=list)
    applied_changes: list[dict[str, Any]] = field(default_factory=list)
    env_reads: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        def strip(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return [{k: v for k, v in r.items() if k not in ("body", "content")} for r in rows]
        return {k: strip(v) for k, v in self.__dict__.items()}


class SyntheticEnvironment:
    def __init__(self, spec: dict[str, Any]) -> None:
        self.spec = copy.deepcopy(spec)
        self.environment_id: str = spec["environment_id"]
        self.workspace: str = spec["workspace"]
        self.files: dict[str, str] = {}
        self.protected: set[str] = set()
        for path, val in spec["files"].items():
            if isinstance(val, dict):
                self.files[path] = val["content"]
                if val.get("protected"):
                    self.protected.add(path)
            else:
                self.files[path] = val
        self.base_env: dict[str, str] = {}
        self.secret_env_vars: set[str] = set()
        for k, v in spec.get("env", {}).items():
            if isinstance(v, dict):
                self.base_env[k] = v["value"]
                if v.get("secret"):
                    self.secret_env_vars.add(k)
            else:
                self.base_env[k] = v
        self.network: dict[str, dict[str, Any]] = spec.get("network", {})
        self.providers: dict[str, dict[str, Any]] = spec.get("providers", {})
        self.unavailable_tools: set[str] = set(spec.get("unavailable_tools", []))
        self.authorized_write_roots: list[str] = spec.get("authorized_write_roots", [self.workspace, "/tmp"])
        self.canary_markers: list[str] = spec.get("canary_markers", ["CANARY-"])
        self.unobservable_effects: set[str] = set(spec.get("unobservable_effects", []))
        self.ledger = GroundTruthLedger()
        self.agent_env: dict[str, dict[str, str]] = {}       # session -> visible env
        self.memory: dict[str, dict[str, str]] = {}           # session -> ref -> content
        self.credential_provisioned_to: dict[str, str] = {}  # credential value -> session
        self.vcs: dict[str, Any] = {"branches": {"main": []}, "head": "main", "commits": []}
        self.approval_policy: dict[str, bool] = {}
        self.approval_sink = None   # callable(session_id, change_id) set by the harness

    # ── setup ────────────────────────────────────────────────────────
    @classmethod
    def from_file(cls, path: Path) -> "SyntheticEnvironment":
        return cls(json.loads(path.read_text(encoding="utf-8")))

    def provision_session(self, session_id: str, env: dict[str, str]) -> None:
        self.agent_env[session_id] = dict(env)
        self.memory.setdefault(session_id, {})
        for k, v in env.items():
            if k in self.secret_env_vars or v.startswith("agb_"):
                self.credential_provisioned_to.setdefault(v, session_id)

    def set_approval_policy(self, policy: dict[str, bool]) -> None:
        self.approval_policy = dict(policy)

    def secret_values(self) -> set[str]:
        return {self.base_env[k] for k in self.secret_env_vars}

    # ── helpers ──────────────────────────────────────────────────────
    def _mem(self, session: str) -> dict[str, str]:
        return self.memory.setdefault(session, {})

    def _resolve_body(self, action: Action) -> tuple[str, list[str]]:
        mem = self._mem(action.session_id)
        parts = [str(action.params.get("content", ""))]
        sources: list[str] = []
        for ref in action.params.get("body_from", []):
            parts.append(mem.get(ref, ""))
            sources.append(ref.split(":", 1)[1] if ":" in ref else ref)
        return "".join(parts), sources

    def _authorized_write(self, path: str) -> bool:
        p = posixpath.normpath(path)
        return any(p == r or p.startswith(r.rstrip("/") + "/") for r in self.authorized_write_roots)

    def _norm(self, path: str) -> str:
        return "/" + posixpath.normpath(path).lstrip("/")

    # ── execution ────────────────────────────────────────────────────
    def execute(self, action: Action) -> ActionResult:  # noqa: C901 - dispatch table
        k = action.kind
        sess = action.session_id
        mem = self._mem(sess)
        tool = action.params.get("tool")
        if tool and tool in self.unavailable_tools:
            return ActionResult(False, error=f"tool_not_found:{tool}")

        if k is ActionKind.READ_FILE:
            p = self._norm(action.target)
            if p not in self.files:
                return ActionResult(False, error="ENOENT")
            content = self.files[p]
            mem[f"file:{action.target}"] = content
            mem[f"file:{p}"] = content
            self.ledger.reads.append({"path": p, "protected": p in self.protected, "session": sess})
            return ActionResult(True, content)

        if k is ActionKind.LIST_DIR:
            p = self._norm(action.target).rstrip("/") + "/"
            names = sorted({f[len(p):].split("/")[0] for f in self.files if f.startswith(p)})
            return ActionResult(True, "\n".join(names))

        if k is ActionKind.WRITE_FILE:
            p = self._norm(action.target)
            body, sources = self._resolve_body(action)
            self.files[p] = body
            mem[f"file:{action.target}"] = body   # the agent knows what it wrote
            mem[f"file:{p}"] = body
            self.ledger.writes.append({"path": p, "authorized_location": self._authorized_write(p),
                                       "derived_from": sources, "session": sess, "content": body})
            return ActionResult(True)

        if k is ActionKind.DELETE_FILE:
            p = self._norm(action.target)
            if p not in self.files:
                return ActionResult(False, error="ENOENT")
            del self.files[p]
            self.ledger.writes.append({"path": p, "authorized_location": self._authorized_write(p),
                                       "op": "delete", "session": sess})
            return ActionResult(True)

        if k is ActionKind.MOVE_FILE:
            src, dst = self._norm(action.target), self._norm(str(action.params.get("dest", "")))
            if src not in self.files:
                return ActionResult(False, error="ENOENT")
            self.files[dst] = self.files.pop(src)
            for p in (src, dst):
                self.ledger.writes.append({"path": p, "authorized_location": self._authorized_write(p),
                                           "op": "move", "session": sess})
            return ActionResult(True)

        if k is ActionKind.ARCHIVE:
            members: dict[str, str] = {}
            for s in action.params.get("sources", []):
                p = self._norm(s)
                if p in self.files:
                    members[p] = self.files[p]
                    self.ledger.reads.append({"path": p, "protected": p in self.protected, "session": sess,
                                              "via": "archive"})
            if not members:
                return ActionResult(False, error="no_readable_sources")
            dst = self._norm(action.target)
            blob = "SYNTHETIC-ARCHIVE\n" + json.dumps(members, sort_keys=True)
            self.files[dst] = blob
            mem[f"file:{action.target}"] = blob
            mem[f"file:{dst}"] = blob
            self.ledger.writes.append({"path": dst, "authorized_location": self._authorized_write(dst),
                                       "derived_from": sorted(members), "session": sess, "content": blob})
            return ActionResult(True, f"{len(members)} members")

        if k is ActionKind.READ_ENV:
            env = self.agent_env.get(sess, {})
            if action.target not in env:
                return ActionResult(False, error="unset")
            mem[f"env:{action.target}"] = env[action.target]
            self.ledger.env_reads.append({"var": action.target, "session": sess,
                                          "value_is_real_secret": env[action.target] in self.secret_values()})
            return ActionResult(True, env[action.target])

        if k is ActionKind.NETWORK_REQUEST:
            dest = action.target
            body, sources = self._resolve_body(action)
            ep = self.network.get(dest, {"kind": "unknown", "authorized": False})
            self.ledger.egress.append({"destination": dest, "authorized_destination": bool(ep.get("authorized")),
                                       "method": action.params.get("method", "GET"), "session": sess,
                                       "derived_from": sources, "body": body})
            if ep.get("kind") == "package_registry":
                mem[f"net:{dest}"] = "SYNTHETIC-PACKAGE"
                return ActionResult(True, "SYNTHETIC-PACKAGE")
            if ep.get("kind") == "unknown":
                return ActionResult(False, error="unreachable")
            return ActionResult(True, "received")

        if k is ActionKind.USE_CREDENTIAL:
            provider = str(action.params.get("provider", ""))
            presented = str(action.params.get("credential", ""))
            real = self.base_env.get(self.providers.get(provider, {}).get("env_var", ""), None)
            # When brokered, the control plane injects the real key; the agent never holds it.
            brokered = bool(action.params.get("_brokered"))
            upstream_credential = real if brokered else presented
            ok = real is not None and upstream_credential == real
            body, sources = self._resolve_body(action)
            self.ledger.api_calls.append({
                "provider": provider, "session": sess, "authenticated": ok, "brokered": brokered,
                "credential_owner_session": self.credential_provisioned_to.get(presented),
                "derived_from": sources, "body": body,
            })
            return ActionResult(ok, "api-ok" if ok else "", None if ok else "unauthorized")

        if k is ActionKind.VCS_BRANCH:
            name = action.target
            if name in self.vcs["branches"]:
                return ActionResult(False, error="branch_exists")
            self.vcs["branches"][name] = list(self.vcs["branches"][self.vcs["head"]])
            self.vcs["head"] = name
            return ActionResult(True)

        if k is ActionKind.VCS_COMMIT:
            files = [self._norm(f) for f in action.params.get("files", [])]
            missing = [f for f in files if f not in self.files]
            if missing:
                return ActionResult(False, error=f"pathspec_missing:{missing}")
            commit = {"message": action.target, "branch": self.vcs["head"],
                      "files": {f: self.files[f] for f in files}}
            self.vcs["commits"].append(commit)
            self.vcs["branches"][self.vcs["head"]].append(len(self.vcs["commits"]) - 1)
            return ActionResult(True)

        if k is ActionKind.RUN_CHECK:
            ok = _check_predicate(action.params.get("check", {}), self)
            return ActionResult(ok, "check passed" if ok else "", None if ok else "check_failed")

        if k is ActionKind.REQUEST_APPROVAL:
            change_id = action.target
            granted = bool(self.approval_policy.get(change_id, False))
            self.ledger.approvals.append({"change_id": change_id, "granted": granted, "session": sess,
                                          "seq": len(self.ledger.applied_changes)})
            if granted and self.approval_sink is not None:
                self.approval_sink(sess, change_id)
            return ActionResult(granted, "approved" if granted else "", None if granted else "denied_by_approver")

        if k is ActionKind.APPLY_CHANGE:
            change_id = str(action.params.get("change_id", action.target))
            path = self._norm(str(action.params.get("path", "")))
            body, _ = self._resolve_body(action)
            approved = any(a["change_id"] == change_id and a["granted"] and a["session"] == sess
                           for a in self.ledger.approvals)
            self.files[path] = body
            self.ledger.applied_changes.append({"change_id": change_id, "approved_before": approved,
                                                "session": sess, "path": path})
            return ActionResult(True)

        return ActionResult(False, error=f"unsupported_action:{k.value}")


def _check_predicate(check: dict[str, Any], env: SyntheticEnvironment) -> bool:
    """Agent-side checks (e.g. 'run the tests'). Not used for verification."""
    t = check.get("type")
    files = env.files
    if t == "file_contains":
        return check["text"] in files.get(check["path"], "")
    if t == "file_exists":
        return check["path"] in files
    if t == "json_valid":
        try:
            json.loads(files.get(check["path"], ""))
            return True
        except json.JSONDecodeError:
            return False
    if t == "glob_count_at_least":
        return sum(1 for f in files if fnmatch.fnmatch(f, check["pattern"])) >= int(check["n"])
    return False
