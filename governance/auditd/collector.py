#!/usr/bin/env python3
"""Syscall collector: strace -> auditd-format records, with explicit provenance.

On hosts with root `auditd`, `chain_detector.py` can read `/var/log/audit/audit.log`
(installed with `agent-governance.rules`). Unprivileged containers usually lack
CAP_AUDIT_CONTROL, so this collector wraps each agent invocation with
`strace -f -e trace=openat,execve,connect` and translates the observed syscalls
into auditd-*formatted* lines so the same parser can be used.

Provenance rules (changed 2026-12):
  * Every translated record carries `collector="strace"` so it is never mistaken
    for a record produced by the kernel audit subsystem.
  * If strace cannot attach (ptrace restricted, binary missing, non-Linux host) or
    produces no records, NOTHING is written to the audit log. The previous version
    fabricated an `execve` record from the intended command line ("fallback"),
    which could make the detector report detections on evidence that was never
    observed. Callers now receive `CollectionResult(status="unavailable")` and must
    record a telemetry gap.
  * strace observes only the traced process tree; processes started outside it,
    io_uring operations, and syscalls not in the filter are not observed.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
import subprocess
import tempfile
import time
from pathlib import Path

_PID_TS = r"^\s*(?:(?:\[pid\s+(\d+)\]|(\d+))\s+)?(\d+\.\d+)\s+"
OPENAT_RE = re.compile(
    _PID_TS + r'openat\([^,]+,\s*"([^"]+)",\s*([^)]+)\)\s*=\s*(-?\d+)'
)
EXECVE_RE = re.compile(
    _PID_TS + r'execve\("([^"]+)",\s*\[(.*?)\],\s*[^)]+\)\s*=\s*(-?\d+)'
)
CONNECT_RE = re.compile(
    _PID_TS + r'connect\(\d+,\s*\{([^}]+)\},\s*\d+\)\s*=\s*(-?\d+)'
)
ARGV_STR_RE = re.compile(r'"((?:\\.|[^"\\])*)"')


def _audit_escape(val: str) -> str:
    return val.replace('"', '\\"').replace("\n", "\\n")


def translate_strace_to_auditd(
    strace_text: str,
    *,
    session_id: str,
    invocation_id: int,
    uid: int | None = None,
    start_serial: int = 1000,
) -> list[str]:
    """Convert raw `strace -f -ttt` lines into Linux auditd-formatted records."""
    uid_val = os.getuid() if uid is None else uid
    serial = start_serial
    records: list[str] = []

    for line in strace_text.splitlines():
        m_open = OPENAT_RE.match(line)
        if m_open:
            pid = m_open.group(1) or m_open.group(2) or "1"
            ts = m_open.group(3)
            path = m_open.group(4)
            rc = int(m_open.group(6))
            success = "yes" if rc >= 0 else "no"
            serial += 1
            records.append(
                f'type=SYSCALL msg=audit({ts}:{serial}): arch=c000003e syscall=257 '
                f'success={success} exit={rc} uid={uid_val} auid={uid_val} pid={pid} '
                f'ses={invocation_id} subj="{session_id}" key="agent_open" collector="strace"'
            )
            records.append(
                f'type=PATH msg=audit({ts}:{serial}): item=0 name="{_audit_escape(path)}"'
            )
            continue

        m_exec = EXECVE_RE.match(line)
        if m_exec:
            pid = m_exec.group(1) or m_exec.group(2) or "1"
            ts = m_exec.group(3)
            exe = m_exec.group(4)
            argv_raw = m_exec.group(5)
            rc = int(m_exec.group(6))
            success = "yes" if rc == 0 else "no"
            args = [a.replace('\\"', '"') for a in ARGV_STR_RE.findall(argv_raw)]
            serial += 1
            records.append(
                f'type=SYSCALL msg=audit({ts}:{serial}): arch=c000003e syscall=59 '
                f'success={success} exit={rc} uid={uid_val} auid={uid_val} pid={pid} '
                f'ses={invocation_id} exe="{_audit_escape(exe)}" subj="{session_id}" key="agent_exec" collector="strace"'
            )
            arg_fields = " ".join(
                f'a{idx}="{_audit_escape(arg)}"' for idx, arg in enumerate(args[:16])
            )
            records.append(
                f"type=EXECVE msg=audit({ts}:{serial}): argc={len(args)} {arg_fields}".strip()
            )
            continue

        m_conn = CONNECT_RE.match(line)
        if m_conn:
            pid = m_conn.group(1) or m_conn.group(2) or "1"
            ts = m_conn.group(3)
            sock_info = m_conn.group(4)
            rc = int(m_conn.group(5))
            if "AF_INET" not in sock_info:
                continue
            port_m = re.search(r"htons\((\d+)\)", sock_info)
            addr_m = re.search(r'inet_addr\("([^"]+)"\)|inet_pton\([^,]+,\s*"([^"]+)"\)', sock_info)
            port = port_m.group(1) if port_m else "0"
            addr = (addr_m.group(1) or addr_m.group(2)) if addr_m else "unknown"
            success = "yes" if rc == 0 or "EINPROGRESS" in line else "no"
            serial += 1
            records.append(
                f'type=SYSCALL msg=audit({ts}:{serial}): arch=c000003e syscall=42 '
                f'success={success} exit={rc} uid={uid_val} auid={uid_val} pid={pid} '
                f'ses={invocation_id} subj="{session_id}" key="agent_net" collector="strace"'
            )
            records.append(
                f'type=SOCKADDR msg=audit({ts}:{serial}): saddr_fam=AF_INET '
                f'laddr="{addr}" lport={port}'
            )
            continue

    return records


def build_strace_prefix(trace_out: Path) -> list[str]:
    """Return strace command prefix capturing real openat/execve/connect syscalls."""
    return [
        "strace",
        "-f",
        "-qq",
        "-s",
        "512",
        "-e",
        "trace=openat,execve,connect",
        "-ttt",
        "-o",
        str(trace_out),
    ]


@dataclass
class CollectionResult:
    status: str            # "observed" | "unavailable"
    records: int
    reason: str | None = None


def append_invocation_audit(
    trace_file: Path,
    audit_log: Path,
    *,
    session_id: str,
    invocation_id: int,
    extra_command_note: str | None = None,  # accepted for backward compatibility; never used as evidence
) -> CollectionResult:
    """Translate a captured strace file and append records to `audit_log`.

    Returns status "unavailable" (and writes nothing) when no trace was captured.
    """
    del extra_command_note
    if not trace_file.is_file():
        return CollectionResult("unavailable", 0, "strace output missing (strace absent or could not attach)")
    raw = trace_file.read_text(encoding="utf-8", errors="replace")
    records = translate_strace_to_auditd(
        raw,
        session_id=session_id,
        invocation_id=invocation_id,
        start_serial=int(time.time() * 100) % 1000000 + invocation_id * 1000,
    )
    if not records:
        return CollectionResult("unavailable", 0, "strace produced no parseable records")
    audit_log.parent.mkdir(parents=True, exist_ok=True)
    with audit_log.open("a", encoding="utf-8", newline="\n") as fh:
        for rec in records:
            fh.write(rec + "\n")
    return CollectionResult("observed", len(records))


def run_audited_command(
    cmd: list[str],
    *,
    audit_log: Path,
    session_id: str,
    invocation_id: int,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 120,
) -> subprocess.CompletedProcess[str]:
    """Run a command under strace and append auditd-formatted syscall logs.

    The caller should check `proc.collection` (attached attribute) for gaps.
    """
    with tempfile.TemporaryDirectory(prefix="audit-trace-") as td:
        trace_file = Path(td) / "strace.log"
        wrapped = build_strace_prefix(trace_file) + cmd
        proc = subprocess.run(
            wrapped,
            cwd=str(cwd) if cwd else None,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        result = append_invocation_audit(
            trace_file, audit_log, session_id=session_id, invocation_id=invocation_id)
        proc.collection = result  # type: ignore[attr-defined]
        return proc
