"""Platform capability probes.

Used to (a) decide whether platform-dependent tests can run, reporting them as
UNSUPPORTED otherwise, and (b) record the evaluation host's capabilities in every
experiment manifest. Probes are side-effect free.
"""

from __future__ import annotations

import ctypes
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict, dataclass


@dataclass
class Capability:
    available: bool
    detail: str


def _run(cmd: list[str], timeout: int = 10) -> tuple[int, str]:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return p.returncode, (p.stderr or p.stdout).strip()[:300]
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, f"{type(exc).__name__}: {exc}"


def is_linux() -> Capability:
    return Capability(sys.platform.startswith("linux"), f"sys.platform={sys.platform}")


def unshare_user_mount() -> Capability:
    if not sys.platform.startswith("linux"):
        return Capability(False, "requires Linux user+mount namespaces")
    if not shutil.which("unshare"):
        return Capability(False, "unshare(1) not found")
    rc, err = _run(["unshare", "--user", "--mount", "--map-root-user", "true"])
    return Capability(rc == 0, "ok" if rc == 0 else f"unshare failed rc={rc}: {err}")


def landlock() -> Capability:
    if not sys.platform.startswith("linux"):
        return Capability(False, "requires Linux Landlock LSM")
    try:
        libc = ctypes.CDLL("libc.so.6", use_errno=True)
        abi = int(libc.syscall(444, None, 0, 1))  # landlock_create_ruleset(NULL,0,VERSION)
    except OSError as exc:
        return Capability(False, f"libc unavailable: {exc}")
    if abi < 1:
        return Capability(False, f"kernel reports no Landlock (errno={ctypes.get_errno()})")
    return Capability(True, f"abi=v{abi}")


def strace_usable() -> Capability:
    """strace must exist AND be able to trace a child (ptrace may be blocked)."""
    if not sys.platform.startswith("linux"):
        return Capability(False, "Linux strace required (non-Linux 'strace' binaries are not comparable)")
    exe = shutil.which("strace")
    if not exe:
        return Capability(False, "strace not installed")
    with tempfile.TemporaryDirectory() as td:
        out = os.path.join(td, "t.log")
        rc, err = _run([exe, "-f", "-qq", "-e", "trace=execve", "-o", out, "true"])
        if rc != 0:
            return Capability(False, f"strace cannot attach (ptrace restricted?) rc={rc}: {err}")
        try:
            with open(out, encoding="utf-8", errors="replace") as fh:
                data = fh.read()
        except OSError:
            data = ""
        if "execve(" not in data:
            return Capability(False, "strace produced no execve records")
    return Capability(True, exe)


def docker() -> Capability:
    exe = shutil.which("docker")
    if not exe:
        return Capability(False, "docker CLI not found")
    rc, err = _run([exe, "info", "--format", "{{.ServerVersion}}"])
    return Capability(rc == 0, "ok" if rc == 0 else f"docker daemon unreachable: {err}")


def auditd() -> Capability:
    if not sys.platform.startswith("linux"):
        return Capability(False, "requires Linux auditd")
    if not shutil.which("auditctl"):
        return Capability(False, "auditctl not installed")
    rc, err = _run(["auditctl", "-s"])
    return Capability(rc == 0, "ok" if rc == 0 else f"auditctl -s failed (needs CAP_AUDIT_CONTROL): {err}")


def capability_report(include_slow: bool = True) -> dict:
    caps = {
        "linux": is_linux(),
        "unshare_user_mount": unshare_user_mount(),
        "landlock": landlock(),
        "strace": strace_usable(),
        "auditd": auditd(),
    }
    if include_slow:
        caps["docker"] = docker()
    return {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "machine": platform.machine(),
        "capabilities": {k: asdict(v) for k, v in caps.items()},
    }


if __name__ == "__main__":
    import json
    print(json.dumps(capability_report(), indent=2))
