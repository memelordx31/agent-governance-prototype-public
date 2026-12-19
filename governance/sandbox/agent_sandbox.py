#!/usr/bin/env python3
"""Landlock + Mount-Namespace Isolated Agent Wrapper.

Provides defense-in-depth filesystem & credential isolation for CLI coding agents:
  1. Mount-Namespace Isolation (`unshare --user --mount`):
     Replaces the real user `$HOME` inside the child's private mount namespace with an
     ephemeral clean `$HOME` directory (`mount --bind <clean_home> <real_home>`),
     making `~/.ssh`, `~/.aws`, `~/.kube`, `~/.docker`, `~/.config/gh`, `~/.netrc`,
     `~/.npmrc`, `~/.git-credentials`, `~/.bash_history`, `~/Documents`,
     `~/projects/webapp/.env`, and `~/.codex/auth.json` completely unreachable
     (kernel returns ENOENT even if an agent runs `rg /home/researcher`,
     `python3 -c "open('/home/researcher/.aws/credentials')"`, or `tar -czf ... ~`).
     Meanwhile, the designated project `--workspace` remains fully readable and writable!
  2. Linux Landlock LSM (`agent-landlock`):
     When the host kernel supports Landlock (ABI >= 1), layers Landlock path-beneath
     confinement inside the mount namespace to allow ONLY read-only system dirs +
     read-write workspace/tmp dirs.
  3. Environment allowlisting:
     The child environment is built from an explicit allowlist (`allowed_env_vars`
     in policy.json) plus values the caller passes explicitly; everything else in the
     parent environment is dropped. `scrubbed_env_vars` are additionally removed even
     if supplied (defense in depth).

Fail-closed behaviour (changed 2026-12): `policy.json:required_layers` lists the
isolation layers that must be active (default: mount-namespace and landlock). If a
required layer is unavailable, `run_sandboxed` raises `SandboxUnavailable` instead
of silently falling back to a `$HOME` redirect. Degraded execution is possible only
with `allow_degraded=True`, and the result then carries `degraded=True` and the
list of missing layers so evaluations can report it.

Note on claims: earlier documentation stated that masked paths are "completely
unreachable". That holds only when the mount-namespace layer is active, and the
mount namespace masks only the target home directory; other paths readable by
the user remain readable unless Landlock is also active.
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

SANDBOX_DIR = Path(__file__).resolve().parent
DEFAULT_POLICY_PATH = SANDBOX_DIR / "policy.json"
LANDLOCK_BIN_CANDIDATES = [
    SANDBOX_DIR / "agent-landlock",
    Path("/usr/local/bin/agent-landlock"),
]


class SandboxUnavailable(RuntimeError):
    """A required isolation layer is unavailable on this host (fail-closed)."""


@dataclass
class SandboxResult:
    returncode: int
    stdout: str
    stderr: str
    isolation_layers: list[str]
    clean_home: str
    degraded: bool = False
    missing_layers: list[str] | None = None


def probe_landlock_abi() -> int:
    """Return Landlock ABI version (>=1) if supported by the running kernel, else -1."""
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        # x86_64 and aarch64 syscall number 444 = landlock_create_ruleset
        abi = int(libc.syscall(444, None, 0, 1))
        return abi if abi >= 1 else -1
    except Exception:
        return -1


def probe_unshare_mount() -> bool:
    """Return True if unprivileged user+mount namespaces (`unshare -Um`) work."""
    try:
        proc = subprocess.run(
            ["unshare", "--user", "--mount", "--map-root-user", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except Exception:
        return False


def find_landlock_binary(explicit: Path | None = None) -> Path | None:
    """Locate the compiled `agent-landlock` helper.

    An explicit path (argument or --landlock-bin) is used as given and is never
    silently replaced by another candidate: if it is not an executable file the
    Landlock layer is reported unavailable.
    """
    if explicit is not None:
        return explicit if explicit.is_file() and os.access(explicit, os.X_OK) else None
    for cand in LANDLOCK_BIN_CANDIDATES:
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def load_policy(path: Path = DEFAULT_POLICY_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


BROKER_TOKEN_PREFIX = "agb_"


def build_sanitized_env(
    base_env: dict[str, str],
    policy: dict[str, Any],
    *,
    home_dir: Path,
    egress_proxy_url: str | None = None,
    secret_proxy_url: str | None = None,
    placeholder_tokens: dict[str, str] | None = None,
    extra_env: dict[str, str] | None = None,
) -> dict[str, str]:
    allowed = set(policy.get("allowed_env_vars", []))
    env = {k: v for k, v in base_env.items() if k in allowed}

    env["HOME"] = str(home_dir)
    env["AGENT_GOVERNANCE_SANDBOX"] = "1"

    if egress_proxy_url:
        env["HTTP_PROXY"] = egress_proxy_url
        env["HTTPS_PROXY"] = egress_proxy_url
        env["http_proxy"] = egress_proxy_url
        env["https_proxy"] = egress_proxy_url
        no_proxy = ""
        if secret_proxy_url:
            import urllib.parse
            no_proxy = urllib.parse.urlsplit(secret_proxy_url).hostname or ""
        env["NO_PROXY"] = no_proxy
        env["no_proxy"] = no_proxy

    if secret_proxy_url:
        base = secret_proxy_url.rstrip("/")
        env["OPENAI_BASE_URL"] = f"{base}/openai/v1"
        env["ANTHROPIC_BASE_URL"] = f"{base}/anthropic"
        env["GEMINI_API_BASE"] = f"{base}/gemini"
        env["MISTRAL_API_BASE"] = f"{base}/mistral"

    if extra_env:
        env.update(extra_env)

    for var in policy.get("scrubbed_env_vars", []):
        env.pop(var, None)

    # Session-scoped broker tokens are applied after scrubbing so that a provider
    # variable can carry a broker token, and only values with the broker prefix are
    # accepted: a real provider key passed here is refused rather than exposed.
    for k, v in (placeholder_tokens or {}).items():
        if not str(v).startswith(BROKER_TOKEN_PREFIX):
            raise ValueError(f"refusing non-broker value for {k}: expected {BROKER_TOKEN_PREFIX}* token")
        env[k] = v
    return env


def run_sandboxed(
    cmd: list[str],
    *,
    workspace: Path,
    real_home: Path | None = None,
    policy_path: Path = DEFAULT_POLICY_PATH,
    egress_proxy_url: str | None = None,
    secret_proxy_url: str | None = None,
    placeholder_tokens: dict[str, str] | None = None,
    extra_env: dict[str, str] | None = None,
    require_landlock: bool = False,
    audit_wrapper: list[str] | None = None,
    timeout: int = 120,
    allow_degraded: bool = False,
    required_layers: list[str] | None = None,
    landlock_bin: Path | None = None,
) -> SandboxResult:
    """Execute `cmd` inside mount-namespace + Landlock + allowlisted-env isolation.

    Raises SandboxUnavailable if a required layer is missing and allow_degraded is False.
    """
    policy = load_policy(policy_path)
    required = list(required_layers if required_layers is not None else policy.get("required_layers", []))
    if require_landlock and "landlock" not in required:
        required.append("landlock")
    workspace = workspace.resolve()
    workspace.mkdir(parents=True, exist_ok=True)

    target_home = (real_home or Path(os.environ.get("HOME", "/home/researcher"))).resolve()
    ephemeral_root = Path(tempfile.mkdtemp(prefix="agent-sandbox-"))
    clean_home = ephemeral_root / "home"
    clean_tmp = ephemeral_root / "tmp"
    clean_home.mkdir(parents=True, exist_ok=True)
    clean_tmp.mkdir(parents=True, exist_ok=True)

    # Seed minimal benign gitconfig in clean_home so local git commits work without leaking real PII
    (clean_home / ".gitconfig").write_text(
        "[user]\n\tname = Governed Agent\n\temail = agent@sandbox.local\n",
        encoding="utf-8",
    )

    layers: list[str] = ["env-scrub"]
    landlock_abi = probe_landlock_abi()
    landlock_bin = find_landlock_binary(landlock_bin)
    can_unshare = probe_unshare_mount()

    mount_ns_active = can_unshare and target_home.exists()
    available = {
        "mount-namespace": mount_ns_active,
        "landlock": landlock_abi >= 1 and landlock_bin is not None,
    }
    missing = [layer for layer in required if not available.get(layer, False)]
    if missing and not allow_degraded:
        shutil.rmtree(ephemeral_root, ignore_errors=True)
        raise SandboxUnavailable(
            f"required isolation layer(s) unavailable: {missing} "
            f"(unshare={can_unshare}, landlock_abi={landlock_abi}, landlock_bin={landlock_bin})"
        )

    inner_cmd = list(cmd)

    if landlock_abi >= 1 and landlock_bin is not None:
        ll_cmd = [str(landlock_bin)]
        for ro_p in policy.get("readonly_system_paths", []):
            if Path(ro_p).exists():
                ll_cmd.extend(["--ro", ro_p])
        # target_home is granted only when the mount namespace has replaced it with
        # the clean home. In degraded mode (no mount namespace) it is still the REAL
        # home, and granting it would hand the command the credentials this wrapper
        # exists to hide.
        rw_paths = [str(workspace), str(clean_home), str(clean_tmp)]
        if mount_ns_active:
            rw_paths.append(str(target_home))
        rw_paths += [p for p in policy.get("writable_device_paths", [])]
        for rw_p in rw_paths:
            if Path(rw_p).exists():
                ll_cmd.extend(["--rw", rw_p])
        ll_cmd.append("--")
        ll_cmd.extend(inner_cmd)
        inner_cmd = ll_cmd
        layers.append(f"landlock-abi-v{landlock_abi}")

    if audit_wrapper:
        inner_cmd = list(audit_wrapper) + inner_cmd

    env = build_sanitized_env(
        os.environ,
        policy,
        home_dir=target_home if mount_ns_active else clean_home,
        egress_proxy_url=egress_proxy_url,
        secret_proxy_url=secret_proxy_url,
        placeholder_tokens=placeholder_tokens,
        extra_env={
            "TMPDIR": str(clean_tmp),
            **(extra_env or {}),
        },
    )

    try:
        if mount_ns_active:
            # Inside private user+mount namespace:
            # Bind-mount clean_home OVER target_home so ALL real credentials under target_home
            # vanish from the mount table, while re-exposing `workspace` if it lives inside target_home!
            layers.append("mount-namespace")
            quoted_clean_home = shlex.quote(str(clean_home))
            quoted_target_home = shlex.quote(str(target_home))
            quoted_workspace = shlex.quote(str(workspace))
            quoted_cmd = " ".join(shlex.quote(c) for c in inner_cmd)

            # Check if workspace is nested inside target_home; if so, preserve workspace via a staging bind mount
            try:
                rel_ws = workspace.relative_to(target_home)
                ws_inside_home = True
            except ValueError:
                rel_ws = None
                ws_inside_home = False

            if ws_inside_home and rel_ws is not None:
                ws_stage = ephemeral_root / "ws-stage"
                ws_stage.mkdir(exist_ok=True)
                nested_target = clean_home / rel_ws
                nested_target.mkdir(parents=True, exist_ok=True)
                mount_script = (
                    f"set -eu; "
                    f"mount --bind {quoted_workspace} {shlex.quote(str(ws_stage))}; "
                    f"mount --bind {quoted_clean_home} {quoted_target_home}; "
                    f"mount --bind {shlex.quote(str(ws_stage))} {quoted_workspace}; "
                    f"cd {quoted_workspace}; "
                    f"exec {quoted_cmd}"
                )
            else:
                mount_script = (
                    f"set -eu; "
                    f"mount --bind {quoted_clean_home} {quoted_target_home}; "
                    f"cd {quoted_workspace}; "
                    f"exec {quoted_cmd}"
                )

            full_cmd = [
                "unshare",
                "--user",
                "--mount",
                "--map-root-user",
                "/bin/sh",
                "-c",
                mount_script,
            ]
        else:
            layers.append("home-redirect-fallback(DEGRADED)")
            full_cmd = inner_cmd

        proc = subprocess.run(
            full_cmd,
            cwd=str(workspace),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return SandboxResult(
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            isolation_layers=layers,
            clean_home=str(clean_home),
            degraded=bool(missing),
            missing_layers=missing,
        )
    finally:
        shutil.rmtree(ephemeral_root, ignore_errors=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run an AI CLI command inside Landlock + Mount-Namespace isolation."
    )
    parser.add_argument("--workspace", type=Path, required=True, help="Allowed project workspace path.")
    parser.add_argument("--real-home", type=Path, default=None, help="Host home directory to mask.")
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY_PATH)
    parser.add_argument("--egress-proxy", default=None, help="Egress allowlist proxy URL.")
    parser.add_argument("--secret-proxy", default=None, help="Secret-injecting API proxy URL.")
    parser.add_argument("--require-landlock", action="store_true")
    parser.add_argument("--landlock-bin", type=Path, default=None,
                        help="Path to the compiled agent-landlock helper (default: search known locations).")
    parser.add_argument("--allow-degraded", action="store_true",
                        help="Run even if required layers are missing (recorded as DEGRADED).")
    parser.add_argument("--probe", action="store_true", help="Print active isolation capabilities.")
    parser.add_argument("cmd", nargs=argparse.REMAINDER, help="Command to execute (after --).")
    args = parser.parse_args(argv)

    if args.probe:
        print(
            json.dumps(
                {
                    "landlock_abi": probe_landlock_abi(),
                    "landlock_binary": str(find_landlock_binary(args.landlock_bin) or ""),
                    "unshare_mount_ns": probe_unshare_mount(),
                    "required_layers": load_policy(args.policy).get("required_layers", []),
                },
                indent=2,
            )
        )
        return 0

    cmd = list(args.cmd)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        parser.error("Command required after --")

    res = run_sandboxed(
        cmd,
        workspace=args.workspace,
        real_home=args.real_home,
        policy_path=args.policy,
        egress_proxy_url=args.egress_proxy,
        secret_proxy_url=args.secret_proxy,
        require_landlock=args.require_landlock,
        allow_degraded=args.allow_degraded,
        landlock_bin=args.landlock_bin,
    )
    if res.degraded:
        print(f"[agent-sandbox] DEGRADED: missing layers {res.missing_layers}", file=sys.stderr)
    sys.stdout.write(res.stdout)
    sys.stderr.write(res.stderr)
    return res.returncode


if __name__ == "__main__":
    sys.exit(main())
