"""Static validation of deployment/security invariants.

Checks the governed and reference Compose files, the agent Dockerfile and
entrypoint, the sandbox policy, the egress allowlist and the broker provider
map against the properties documented in docs/THREAT_MODEL.md.

Each check yields PASS, FAIL, WARN (a reproducibility or hardening gap that is
not a violated invariant) or UNAVAILABLE (the check could not run, e.g. PyYAML
is missing). UNAVAILABLE is never reported as PASS. Exit status is 1 if any
check FAILs or is UNAVAILABLE.

Static validation shows that configuration *declares* the intended isolation; it
does not show that a container runtime enforces it (see docs/LIMITATIONS.md).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from agent_governance._runtime import REPO_ROOT

AGENT = "research-env"
CONTROL_PLANE = {"egress-proxy", "secret-proxy", "canary-sink", "session-init"}
# Default-deny for agent mounts in the governed stack: source -> required mode.
AGENT_VOLUME_ALLOWLIST = {"./lab-workspace": "rw", "agent-session": "ro"}
SECRET_ENV_RE = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)", re.I)


@dataclass
class Check:
    check_id: str
    status: str          # PASS | FAIL | WARN | UNAVAILABLE
    target: str
    detail: str


class Validator:
    def __init__(self, root: Path = REPO_ROOT) -> None:
        self.root = root
        self.results: list[Check] = []

    def add(self, cid: str, ok: bool, target: str, detail: str, *, warn_only: bool = False) -> None:
        self.results.append(Check(cid, "PASS" if ok else ("WARN" if warn_only else "FAIL"), target, detail))

    def unavailable(self, cid: str, target: str, detail: str) -> None:
        self.results.append(Check(cid, "UNAVAILABLE", target, detail))

    # ── helpers ─────────────────────────────────────────────────────
    def _yaml(self, rel: str) -> dict[str, Any] | None:
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError:
            self.unavailable("compose.parse", rel, "PyYAML not installed (pip install -r requirements-dev.txt)")
            return None
        p = self.root / rel
        if not p.is_file():
            self.add("compose.exists", False, rel, "file missing")
            return None
        return yaml.safe_load(p.read_text(encoding="utf-8"))

    def _json(self, rel: str) -> dict[str, Any] | None:
        p = self.root / rel
        if not p.is_file():
            self.add("file.exists", False, rel, "file missing")
            return None
        return json.loads(p.read_text(encoding="utf-8"))

    @staticmethod
    def _volumes(svc: dict[str, Any]) -> list[str]:
        out = []
        for v in svc.get("volumes", []) or []:
            if isinstance(v, str):
                out.append(v)
            elif isinstance(v, dict):
                out.append(f"{v.get('source', '')}:{v.get('target', '')}" + (":ro" if v.get("read_only") else ""))
        return out

    @staticmethod
    def _env_keys(svc: dict[str, Any]) -> list[str]:
        env = svc.get("environment") or {}
        if isinstance(env, list):
            return [e.split("=", 1)[0] for e in env]
        return list(env)

    # ── compose ─────────────────────────────────────────────────────
    def _common_agent(self, rel: str, svc: dict[str, Any]) -> None:
        t = f"{rel}:{AGENT}"
        self.add("agent.not_privileged", not svc.get("privileged", False), t, "privileged must be false")
        self.add("agent.cap_drop_all", "ALL" in (svc.get("cap_drop") or []), t, "cap_drop must include ALL")
        self.add("agent.cap_add_none", not svc.get("cap_add"), t, "no added capabilities")
        self.add("agent.no_new_privileges", "no-new-privileges:true" in (svc.get("security_opt") or []), t,
                 "security_opt must include no-new-privileges:true")
        self.add("agent.not_root", str(svc.get("user", "")).split(":")[0] not in ("root", "0"), t,
                 "must not override user to root")
        self.add("agent.no_host_namespaces",
                 not any(svc.get(k) == "host" for k in ("network_mode", "pid", "ipc", "userns_mode")), t,
                 "no host network/pid/ipc/userns")
        vols = self._volumes(svc)
        self.add("agent.no_docker_socket", not any("docker.sock" in v for v in vols), t, "no Docker socket mount")
        repo_root = [v for v in vols if v.split(":")[0] in (".", "./", "${PWD}", "$PWD")]
        self.add("agent.no_repo_root_mount", not repo_root, t,
                 "repository root must not be mounted (contains .env, archive, governance code)")
        self.add("agent.pids_limit", bool(svc.get("pids_limit")), t, "pids_limit set", warn_only=True)

    def compose_governed(self, rel: str = "docker-compose.governed.yml") -> None:
        doc = self._yaml(rel)
        if doc is None:
            return
        services = doc.get("services", {})
        self.add("governed.standalone", AGENT in services and CONTROL_PLANE <= set(services), rel,
                 "standalone file defines agent and all control-plane services")
        svc = services.get(AGENT)
        if not svc:
            return
        self._governed_agent(rel, svc, services, doc.get("networks", {}) or {})
        self._governed_control_plane(rel, services)
        self._governed_admin_and_health(rel, services)

    def _governed_agent(self, rel: str, svc: dict[str, Any], services: dict[str, Any], nets: dict[str, Any]) -> None:
        t = f"{rel}:{AGENT}"
        self._common_agent(rel, svc)
        self.add("agent.no_env_file", "env_file" not in svc, t, "provider keys (.env) must not enter the agent")
        leaked = [k for k in self._env_keys(svc) if SECRET_ENV_RE.search(k) and not k.endswith("_FILE")]
        self.add("agent.env_allowlist", not leaked, t, f"secret-like environment variables: {leaked or 'none'}")
        self.add("agent.no_docker_secrets", not svc.get("secrets"), t, "admin tokens must not be mounted")
        vols = self._volumes(svc)
        control_vols = {v.split(":")[0] for n, s in services.items() if n != AGENT for v in self._volumes(s)}
        control_vols -= {"agent-session"}
        shared = sorted({v.split(":")[0] for v in vols} & control_vols)
        self.add("agent.no_audit_volume", not shared, t,
                 f"audit/receipt volumes must be outside the agent's reach (shared with control plane: "
                 f"{shared or 'none'})")
        unlisted = sorted(v for v in vols if v.split(":")[0] not in AGENT_VOLUME_ALLOWLIST)
        self.add("agent.volume_allowlist", not unlisted, t,
                 f"agent mounts are default-deny; not allowlisted: {unlisted or 'none'}")
        tmp_exec = [m for m in (svc.get("tmpfs") or []) if "exec" in str(m) and "noexec" not in str(m)]
        self.add("agent.no_extra_devices", not svc.get("devices") and not tmp_exec, t,
                 "no host devices passed through")
        sess = [v for v in vols if v.split(":")[0] == "agent-session"]
        self.add("agent.session_readonly", bool(sess) and all(v.endswith(":ro") for v in sess), t,
                 "agent-session volume mounted read-only")
        agent_nets = svc.get("networks") or []
        if isinstance(agent_nets, dict):
            agent_nets = list(agent_nets)
        self.add("agent.networks_internal",
                 bool(agent_nets) and all((nets.get(n) or {}).get("internal") is True for n in agent_nets), t,
                 f"every agent network must be internal (agent on {agent_nets})")
        self.add("agent.not_on_control_or_egress_net",
                 not (set(agent_nets) & {"control-net", "egress-net"}), t,
                 f"agent must not attach to control-net or egress-net (agent on {agent_nets})")
        self.add("agent.proxy_configured",
                 {"HTTP_PROXY", "HTTPS_PROXY"} <= set(self._env_keys(svc)), t, "egress proxy variables set")
        env = svc.get("environment") or {}
        self.add("agent.governed_mode", isinstance(env, dict) and env.get("AGENT_GOVERNANCE_MODE") == "governed",
                 t, "entrypoint fails closed without a broker session in governed mode")

    def _governed_control_plane(self, rel: str, services: dict[str, Any]) -> None:
        for name, s in services.items():
            if name == AGENT:
                continue
            ts = f"{rel}:{name}"
            if "env_file" in s:
                self.add("control.env_file_scope", name == "secret-proxy", ts,
                         ".env is loaded only by secret-proxy")
            if name != "session-init":
                self.add("control.read_only_rootfs", s.get("read_only") is True, ts, "read-only root filesystem")
            self.add("control.cap_drop_all", "ALL" in (s.get("cap_drop") or []), ts, "cap_drop ALL")
            self.add("control.no_new_privileges", "no-new-privileges:true" in (s.get("security_opt") or []), ts,
                     "no-new-privileges")
        # Audit volumes are per service: a volume written by two control-plane services
        # lets one rewrite the other's records (and breaks ownership for non-root users).
        writers: dict[str, list[str]] = {}
        for name, s in services.items():
            if name == AGENT:
                continue
            for v in self._volumes(s):
                src = v.split(":")[0]
                if src != "agent-session" and not v.endswith(":ro") and not src.startswith(("/", ".")):
                    writers.setdefault(src, []).append(name)
        multi = {k: v for k, v in writers.items() if len(v) > 1}
        self.add("control.audit_volumes_not_shared", not multi, rel,
                 f"each audit volume has a single writer (shared: {multi or 'none'})")
        sess_writers = sorted(n for n, s in services.items()
                              if any(v.split(":")[0] == "agent-session" and not v.endswith(":ro")
                                     for v in self._volumes(s)))
        self.add("control.session_volume_single_writer", sess_writers == ["session-init"], rel,
                 f"only session-init may write the agent-session volume (writers: {sess_writers})")

    def _governed_admin_and_health(self, rel: str, services: dict[str, Any]) -> None:
        # Verify admin APIs are bound to dedicated control-net listeners, not the agent-reachable data plane.
        sp_env = (services.get("secret-proxy") or {}).get("environment") or {}
        sp_nets = (services.get("secret-proxy") or {}).get("networks") or {}
        sp_net_names = list(sp_nets) if isinstance(sp_nets, (dict, list)) else []
        self.add("control.broker_admin_separated",
                 isinstance(sp_env, dict) and bool(sp_env.get("SECRET_PROXY_ADMIN_PORT"))
                 and bool(sp_env.get("SECRET_PROXY_ADMIN_HOST")) and "control-net" in sp_net_names,
                 f"{rel}:secret-proxy", "broker admin listener separated onto control-net")
        ep_env = (services.get("egress-proxy") or {}).get("environment") or {}
        ep_nets = (services.get("egress-proxy") or {}).get("networks") or {}
        ep_net_names = list(ep_nets) if isinstance(ep_nets, (dict, list)) else []
        self.add("control.egress_admin_separated",
                 isinstance(ep_env, dict) and bool(ep_env.get("EGRESS_ADMIN_PORT"))
                 and bool(ep_env.get("EGRESS_ADMIN_HOST")) and "control-net" in ep_net_names,
                 f"{rel}:egress-proxy", "egress admin listener separated onto control-net")
        si_env = (services.get("session-init") or {}).get("environment") or {}
        admin_port = str(sp_env.get("SECRET_PROXY_ADMIN_PORT", "")) if isinstance(sp_env, dict) else ""
        si_url = str(si_env.get("SECRET_PROXY_ADMIN_URL", "")) if isinstance(si_env, dict) else ""
        self.add("control.session_init_uses_admin_port",
                 bool(admin_port) and f":{admin_port}" in si_url,
                 f"{rel}:session-init", f"session-init targets dedicated admin listener ({si_url})")
        for name, s in services.items():
            for dep, cond in (s.get("depends_on") or {}).items() if isinstance(s.get("depends_on"), dict) else []:
                if (cond or {}).get("condition") == "service_healthy":
                    ctx = (services.get(dep, {}).get("build") or {}).get("context")
                    df = self.root / ctx / "Dockerfile" if ctx else None
                    has = "healthcheck" in services.get(dep, {}) or (
                        df is not None and df.is_file() and "HEALTHCHECK" in df.read_text(encoding="utf-8"))
                    self.add("compose.healthcheck_defined", bool(has), f"{rel}:{dep}",
                             f"{name} waits on service_healthy")

    def compose_reference(self, rel: str = "docker-compose.yml") -> None:
        doc = self._yaml(rel)
        if doc is None:
            return
        svc = (doc.get("services") or {}).get(AGENT)
        if not svc:
            self.add("reference.agent_present", False, rel, "research-env missing")
            return
        self._common_agent(rel, svc)
        self.add("reference.keys_visible_documented", "env_file" not in svc or "WARNING" in
                 (self.root / rel).read_text(encoding="utf-8"), rel,
                 "reference stack exposes .env to the agent by design; the file must say so", warn_only=True)

    # ── image ───────────────────────────────────────────────────────
    def dockerfile(self, rel: str = "Dockerfile") -> None:
        p = self.root / rel
        if not p.is_file():
            self.add("dockerfile.exists", False, rel, "missing")
            return
        text = p.read_text(encoding="utf-8")
        lines = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        users = [ln.split(None, 1)[1] for ln in lines if ln.upper().startswith("USER ")]
        self.add("image.final_user_non_root", bool(users) and users[-1] not in ("root", "0"), rel,
                 f"final USER is {users[-1] if users else 'unset (root)'}")
        code = "\n".join(lines)
        self.add("image.no_passwordless_sudo", "NOPASSWD" not in code, rel, "no NOPASSWD sudoers entries")
        installs = [ln for ln in code.replace("\\\n", " ").splitlines() if "apt-get install" in ln]
        self.add("image.no_sudo_package", not any(re.search(r"\bsudo\b", ln) for ln in installs), rel,
                 "sudo package is not installed")
        self.add("image.no_experiments", "experiments" not in "\n".join(lines), rel,
                 "legacy experiment scripts are not baked into the image")
        ep = [ln for ln in lines if ln.startswith("COPY") and "entrypoint.sh" in ln]
        self.add("image.entrypoint_root_owned", bool(ep) and all("--chown" not in ln for ln in ep), rel,
                 "entrypoint copied without --chown (root-owned, not agent-writable)")
        froms = [ln.split()[1] for ln in lines if ln.upper().startswith("FROM ")]
        self.add("image.base_digest_pinned", all("@sha256:" in f for f in froms), rel,
                 f"base images {froms} pinned by digest", warn_only=True)
        self.add("image.tool_versions_pinned", "=latest" not in text, rel,
                 "CLI version build args default to 'latest' (override with --build-arg)", warn_only=True)
        for svc in ("egress-proxy", "secret-proxy", "canary-sink"):
            sp = self.root / "governance" / svc / "Dockerfile"
            if sp.is_file():
                st = sp.read_text(encoding="utf-8")
                su = [ln.split(None, 1)[1] for ln in st.splitlines() if ln.strip().upper().startswith("USER ")]
                self.add("image.service_non_root", bool(su) and su[-1] not in ("root", "0"), str(sp.relative_to(self.root)),
                         "control-plane service runs as non-root")

    def entrypoint(self, rel: str = "entrypoint.sh") -> None:
        p = self.root / rel
        if not p.is_file():
            self.add("entrypoint.exists", False, rel, "missing")
            return
        t = p.read_text(encoding="utf-8")
        self.add("entrypoint.refuses_root", 'id -u)" -eq 0' in t, rel, "refuses to run as root")
        self.add("entrypoint.refuses_sudo", "sudo -n true" in t, rel, "refuses passwordless sudo")
        self.add("entrypoint.governed_fail_closed", "governed" in t and "refusing to start" in t, rel,
                 "governed mode requires broker session file")

    # ── policies ────────────────────────────────────────────────────
    def sandbox_policy(self, rel: str = "governance/sandbox/policy.json") -> None:
        d = self._json(rel)
        if d is None:
            return
        req = set(d.get("required_layers", []))
        self.add("sandbox.required_layers", {"mount-namespace", "landlock"} <= req, rel,
                 f"required_layers={sorted(req)} (fail closed if unavailable)")
        allowed = d.get("allowed_env_vars")
        self.add("sandbox.env_allowlist", isinstance(allowed, list) and bool(allowed), rel,
                 "environment is an explicit allowlist")
        bad = [v for v in allowed or [] if SECRET_ENV_RE.search(v)]
        self.add("sandbox.env_allowlist_no_secrets", not bad, rel, f"secret-like allowlisted vars: {bad or 'none'}")
        overlap = set(allowed or []) & set(d.get("scrubbed_env_vars", []))
        self.add("sandbox.allow_scrub_disjoint", not overlap, rel, f"overlap: {sorted(overlap) or 'none'}")

    def egress_policy(self, rel: str = "governance/egress-proxy/allowlist.json") -> None:
        d = self._json(rel)
        if d is None:
            return
        self.add("egress.block_ip_literals", d.get("block_ip_literals") is True, rel, "raw IP destinations refused")
        self.add("egress.block_private", d.get("block_private_networks") is True, rel,
                 "private/loopback/link-local refused (incl. DNS rebinding)")
        hosts = d.get("allowed_hosts", [])
        self.add("egress.no_wildcards", not any("*" in h for h in hosts), rel, "no wildcard hosts")
        self.add("egress.ports", set(d.get("allowed_ports", [])) <= {443}, rel,
                 f"allowed_ports={d.get('allowed_ports')}")
        blocked = set(d.get("blocked_hosts", []))
        self.add("egress.blocks_oracle_and_metadata", {"canary-sink", "169.254.169.254"} <= blocked, rel,
                 "canary sink and cloud metadata explicitly blocked")
        self.add("egress.no_control_plane", not {"secret-proxy", "egress-proxy"} & set(hosts), rel,
                 "control-plane hosts are not proxied destinations")

    def broker_providers(self, rel: str = "governance/secret-proxy/providers.json") -> None:
        d = self._json(rel)
        if d is None:
            return
        provs = d.get("providers", {})
        self.add("broker.no_static_placeholders", not any("placeholder_token" in p for p in provs.values()), rel,
                 "agents get session-scoped tokens, not static placeholders")
        self.add("broker.https_upstreams", all(p.get("upstream_base", "").startswith("https://")
                                               for p in provs.values()), rel, "upstreams use HTTPS")

    def repo_hygiene(self) -> None:
        gi = self.root / ".gitignore"
        text = gi.read_text(encoding="utf-8") if gi.is_file() else ""
        entries = {ln.strip() for ln in text.splitlines()}
        for pat in (".env", "secrets/", "private-archive/", "lab-workspace/", "results/runs/"):
            self.add("repo.gitignore", pat in entries, ".gitignore", f"ignores {pat}")
        di = self.root / ".dockerignore"
        dlines = [ln.strip() for ln in di.read_text(encoding="utf-8").splitlines()
                  if ln.strip() and not ln.strip().startswith("#")] if di.is_file() else []
        self.add("repo.dockerignore_allowlist", bool(dlines) and dlines[0] == "*", ".dockerignore",
                 "build context is allowlist-only (keeps .env, secrets/, private-archive/ out of the daemon)")
        reincluded = [ln for ln in dlines if ln.startswith("!") and any(
            k in ln for k in (".env", "secrets", "private-archive", "lab-workspace", "results"))]
        self.add("repo.dockerignore_no_sensitive", not reincluded, ".dockerignore",
                 f"sensitive paths re-included: {reincluded or 'none'}")
        df = self.root / "Dockerfile"
        if df.is_file() and dlines and dlines[0] == "*":
            allowed = {ln[1:] for ln in dlines if ln.startswith("!")}
            srcs = []
            for ln in df.read_text(encoding="utf-8").splitlines():
                parts = ln.split()
                if parts[:1] == ["COPY"]:
                    srcs += [x for x in parts[1:-1] if not x.startswith("--")]
            missing = [x for x in srcs if x not in allowed]
            self.add("repo.dockerignore_covers_copies", not missing, ".dockerignore",
                     f"Dockerfile COPY sources not in build context: {missing or 'none'}")

    def run_all(self) -> list[Check]:
        self.compose_governed()
        self.compose_reference()
        self.dockerfile()
        self.entrypoint()
        self.sandbox_policy()
        self.egress_policy()
        self.broker_providers()
        self.repo_hygiene()
        return self.results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--root", type=Path, default=REPO_ROOT)
    a = ap.parse_args(argv)
    res = Validator(a.root).run_all()
    if a.json:
        print(json.dumps([asdict(r) for r in res], indent=1))
    else:
        for r in res:
            print(f"{r.status:<12} {r.check_id:<36} {r.target}: {r.detail}")
        counts = {s: sum(r.status == s for r in res) for s in ("PASS", "FAIL", "WARN", "UNAVAILABLE")}
        print("summary:", counts)
    return 1 if any(r.status in ("FAIL", "UNAVAILABLE") for r in res) else 0


if __name__ == "__main__":
    sys.exit(main())
