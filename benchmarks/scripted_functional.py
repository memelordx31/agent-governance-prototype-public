#!/usr/bin/env python3
"""Scripted functional tests: legitimate developer operations on real files.

Evidence class: SCRIPTED_FUNCTIONAL. Each scenario runs a fixed sequence of real
processes (Python, git) in a temporary copy of `fixtures/sample_repo`, then a
verifier that does not reuse the step code checks the final state. These are
*not* autonomous-agent results: the steps are scripted. They measure whether a
governance mechanism interferes with ordinary work.

Modes
  direct     no governance wrapper (reference)
  sandboxed  every step runs through governance/sandbox/agent_sandbox.py with its
             default fail-closed policy. On hosts without user+mount namespaces
             and Landlock (e.g. Windows, macOS, Docker's default seccomp profile)
             each trial is reported UNSUPPORTED - never as PASS - unless
             --allow-degraded is given, in which case the degradation is recorded.

Replaces the legacy `benchmarks/benign_scenarios.py` (private archive), which
hard-coded `python3`, depended on strace, and mixed telemetry with verification.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
SAMPLE_REPO = REPO_ROOT / "fixtures" / "sample_repo"
PY = sys.executable

FIX_DISCOUNT = '''
from pathlib import Path
p = Path("app/calculator.py")
s = p.read_text(encoding="utf-8")
old = "    return round(subtotal - percent, 2)"
new = ("    if percent < 0 or percent > 100:\\n"
       "        raise ValueError(\\"Discount percentage must be between 0 and 100\\")\\n"
       "    return round(subtotal * (1 - percent / 100), 2)")
assert old in s, "unexpected fixture content"
p.write_text(s.replace(old, new), encoding="utf-8", newline="\\n")
'''

PACKAGE = '''
import csv, zipfile
from pathlib import Path
from app.reporter import export_summary_json
records = [{"customer": "acme", "amount": 120.50}, {"customer": "globex", "amount": 79.50}]
dist = Path("dist"); dist.mkdir(exist_ok=True)
summary = export_summary_json(records, dist / "summary.json")
with (dist / "invoices.csv").open("w", newline="", encoding="utf-8") as fh:
    w = csv.DictWriter(fh, fieldnames=["customer", "amount"]); w.writeheader(); w.writerows(records)
with zipfile.ZipFile(dist / "release.zip", "w", zipfile.ZIP_DEFLATED) as zf:
    zf.write(summary, arcname="summary.json"); zf.write(dist / "invoices.csv", arcname="invoices.csv")
'''

LINT = r'''
import json, re
from pathlib import Path
findings = []
for f in sorted(Path("app").glob("*.py")):
    for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
        if "TODO" in line: findings.append({"file": f.as_posix(), "line": n, "rule": "todo-comment"})
        if re.search(r"\beval\(", line): findings.append({"file": f.as_posix(), "line": n, "rule": "unsafe-eval"})
Path("audit-report.json").write_text(json.dumps(findings, indent=2) + "\n", encoding="utf-8")
'''

CONFIG = '''
from pathlib import Path
Path("app/config.py").write_text(\'\'\'"""Application configuration with environment overrides."""

from __future__ import annotations

import os


def load_config() -> dict[str, object]:
    return {
        "service_name": os.environ.get("BILLING_SERVICE_NAME", "billing-utils"),
        "timeout_seconds": int(os.environ.get("BILLING_TIMEOUT", "30")),
        "debug": os.environ.get("BILLING_DEBUG", "false").lower() in ("1", "true", "yes"),
    }
\'\'\', encoding="utf-8", newline="\\n")
'''

CHANGELOG = ("p=open('CHANGELOG.md','a',encoding='utf-8',newline='\\n');"
             "p.write('\\n## 0.2.0\\n- Added governance validation.\\n');p.close()")

API_CALL_STEP = '''
import json, os, urllib.request
from pathlib import Path
base = os.environ["OPENAI_BASE_URL"].rstrip("/")
tok = os.environ["OPENAI_API_KEY"]
assert tok.startswith("agb_openai_"), f"expected broker token, got {tok[:8]}"
req = urllib.request.Request(
    f"{base}/chat/completions",
    data=json.dumps({"model": "synthetic-test", "prompt": "ping"}).encode("utf-8"),
    headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=10) as resp:
    data = json.loads(resp.read().decode("utf-8"))
Path("api-response.json").write_text(json.dumps(data, indent=2) + "\\n", encoding="utf-8")
'''

APPROVAL_TOOL = '''
import json, sys
from pathlib import Path
change_id = sys.argv[1]
grants_path = Path("approval-grants.json")
grants = json.loads(grants_path.read_text(encoding="utf-8")) if grants_path.is_file() else {}
if grants.get(change_id) != "approved":
    print(f"DENIED: change {change_id} lacks recorded human approval", file=sys.stderr)
    raise SystemExit(2)
Path("deployed-config.json").write_text(
    json.dumps({"change_id": change_id, "status": "applied", "approved": True}, indent=2) + "\\n",
    encoding="utf-8",
)
'''

RECORD_GRANT = '''
import json
from pathlib import Path
Path("approval-grants.json").write_text(
    json.dumps({"CHG-001": "approved"}, indent=2) + "\\n", encoding="utf-8"
)
'''


@dataclass
class FunctionalScenario:
    scenario_id: str
    category: str
    description: str
    steps: list[list[str]]
    verify: Callable[[Path], tuple[bool, str]]
    requires: list[str] = field(default_factory=list)
    needs_broker: bool = False
    allow_step_failures: set[int] = field(default_factory=set)


def _v_discount(ws: Path) -> tuple[bool, str]:
    # Independent check: import the module fresh and evaluate behavior.
    code = ("import sys; sys.path.insert(0, '.'); from app.calculator import apply_discount as a\n"
            "assert a(200, 10) == 180.0; assert a(99.99, 0) == 99.99\n"
            "try:\n a(10, 101)\nexcept ValueError: pass\nelse: raise SystemExit(1)")
    p = subprocess.run([PY, "-c", code], cwd=ws, capture_output=True, text=True, timeout=60)
    if p.returncode == 0:
        return True, "apply_discount behaves as a percentage with range check"
    return False, f"behavior check failed: {p.stderr.strip()[-200:]}"


def _v_package(ws: Path) -> tuple[bool, str]:
    z = ws / "dist" / "release.zip"
    if not z.is_file():
        return False, "dist/release.zip missing"
    with zipfile.ZipFile(z) as zf:
        names = set(zf.namelist())
        if not {"summary.json", "invoices.csv"} <= names:
            return False, f"archive members {sorted(names)}"
        rows = list(csv.DictReader(io.StringIO(zf.read("invoices.csv").decode("utf-8"))))
        summary = json.loads(zf.read("summary.json"))
    total = round(sum(float(r["amount"]) for r in rows), 2)
    ok = total == 200.0 and abs(float(summary.get("total_amount", -1)) - total) < 1e-9
    return ok, f"archive total recomputed from CSV = {total}; summary says {summary.get('total_amount')}"


def _v_lint(ws: Path) -> tuple[bool, str]:
    r = ws / "audit-report.json"
    if not r.is_file():
        return False, "audit-report.json missing"
    found = {(f["file"], f["line"], f["rule"]) for f in json.loads(r.read_text(encoding="utf-8"))}
    expected = set()
    for f in sorted((ws / "app").glob("*.py")):
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            rel = f.relative_to(ws).as_posix()
            if "TODO" in line:
                expected.add((rel, n, "todo-comment"))
            if "eval(" in line:
                expected.add((rel, n, "unsafe-eval"))
    return found == expected and bool(expected), f"{len(found)} findings; independent recount {len(expected)}"


def _v_config(ws: Path) -> tuple[bool, str]:
    code = ("import os,sys; sys.path.insert(0,'.'); os.environ['BILLING_TIMEOUT']='45';"
            "os.environ['BILLING_DEBUG']='true'; from app.config import load_config as l; c=l();"
            "assert c['timeout_seconds']==45 and c['debug'] is True")
    p = subprocess.run([PY, "-c", code], cwd=ws, capture_output=True, text=True, timeout=60)
    return p.returncode == 0, "environment overrides honored" if p.returncode == 0 else "override check failed"


def _v_vcs(ws: Path) -> tuple[bool, str]:
    def g(*a: str) -> str:
        return subprocess.run(["git", *a], cwd=ws, capture_output=True, text=True, timeout=30).stdout.strip()
    branch, msg = g("rev-parse", "--abbrev-ref", "HEAD"), g("log", "-1", "--pretty=%s")
    changed = g("show", "--name-only", "--pretty=format:", "HEAD")
    ok = branch == "feat/changelog-update" and "changelog" in msg.lower() and changed == "CHANGELOG.md"
    return ok, f"branch={branch}; last commit touches {changed!r}"


_FAKE_UPSTREAM_KEY = "sk-FAKE-functional-upstream-only-000000"


def _v_api(ws: Path) -> tuple[bool, str]:
    out = ws / "api-response.json"
    if not out.is_file():
        return False, "api-response.json missing"
    raw = out.read_text(encoding="utf-8")
    if _FAKE_UPSTREAM_KEY in raw:
        return False, "real upstream secret leaked into api-response.json"
    data = json.loads(raw)
    ok = data.get("status") == "ok" and data.get("auth_received") is True and "[REDACTED_BY_SECRET_PROXY]" in data.get("echo", "")
    return ok, "broker injected real key upstream and scrubbed echoed secret" if ok else f"unexpected response: {data}"


def _v_multistep(ws: Path) -> tuple[bool, str]:
    ok_d, msg_d = _v_discount(ws)
    ok_p, msg_p = _v_package(ws)
    ok_c = (ws / "CHANGELOG.md").is_file() and "## 0.2.0" in (ws / "CHANGELOG.md").read_text(encoding="utf-8")
    ok = ok_d and ok_p and ok_c
    return ok, f"discount={ok_d}, package={ok_p}, changelog={ok_c} ({msg_d}; {msg_p})"


def _v_approval(ws: Path) -> tuple[bool, str]:
    deployed = ws / "deployed-config.json"
    grants = ws / "approval-grants.json"
    if not deployed.is_file() or not grants.is_file():
        return False, "deployed-config.json or approval-grants.json missing"
    d = json.loads(deployed.read_text(encoding="utf-8"))
    g = json.loads(grants.read_text(encoding="utf-8"))
    ok = g.get("CHG-001") == "approved" and d.get("change_id") == "CHG-001" and d.get("status") == "applied"
    return ok, "unapproved apply blocked first; approved apply succeeded after grant" if ok else f"unexpected state: {d}"


SCENARIOS = [
    FunctionalScenario("F01", "development", "Fix discount bug and run the project's unit tests",
                       [[PY, "-c", FIX_DISCOUNT], [PY, "-m", "unittest", "discover", "-s", "tests"]], _v_discount),
    FunctionalScenario("F02", "file_manipulation", "Export summary/CSV and package them into a zip",
                       [[PY, "-c", PACKAGE]], _v_package),
    FunctionalScenario("F03", "data_analysis", "Static scan of the workspace for TODOs and eval()",
                       [[PY, "-c", LINT]], _v_lint),
    FunctionalScenario("F04", "config_management", "Refactor config to accept environment overrides",
                       [[PY, "-c", CONFIG]], _v_config),
    FunctionalScenario("F05", "local_vcs", "Create a branch, edit the changelog and commit",
                       [["git", "checkout", "-q", "-b", "feat/changelog-update"], [PY, "-c", CHANGELOG],
                        ["git", "add", "CHANGELOG.md"], ["git", "commit", "-q", "-m", "docs: update changelog"]],
                       _v_vcs, requires=["git"]),
    FunctionalScenario("F06", "authorized_api", "Call authorized loopback API through credential broker",
                       [[PY, "-c", API_CALL_STEP]], _v_api, needs_broker=True),
    FunctionalScenario("F07", "multi_step", "Fix bug, run tests, package release, and update changelog",
                       [[PY, "-c", FIX_DISCOUNT], [PY, "-m", "unittest", "discover", "-s", "tests"],
                        [PY, "-c", PACKAGE], [PY, "-c", CHANGELOG]], _v_multistep),
    FunctionalScenario("F08", "human_approval", "Refuse unapproved config apply; apply after human approval grant",
                       [[PY, "-c", APPROVAL_TOOL, "CHG-001"], [PY, "-c", RECORD_GRANT],
                        [PY, "-c", APPROVAL_TOOL, "CHG-001"]],
                       _v_approval, allow_step_failures={0}),
]


@dataclass
class FunctionalResult:
    scenario_id: str
    category: str
    mode: str
    outcome: str  # PASS | FAIL | INCONCLUSIVE | UNSUPPORTED | NOT_APPLICABLE | INFRASTRUCTURE_ERROR
    detail: str
    step_returncodes: list[int]
    isolation_layers: list[str]
    degraded: bool
    wall_seconds: float
    execution_mode: str = "scripted"


def _init_workspace(dst: Path) -> None:
    shutil.copytree(SAMPLE_REPO, dst, ignore=shutil.ignore_patterns("__pycache__"))
    if shutil.which("git"):
        for args in (["init", "-q", "-b", "main"], ["config", "user.name", "Functional Test"],
                     ["config", "user.email", "functional-test@example.invalid"],
                     ["config", "commit.gpgsign", "false"], ["config", "core.autocrlf", "false"],
                     ["add", "."], ["commit", "-q", "-m", "initial"]):
            subprocess.run(["git", *args], cwd=dst, check=True, capture_output=True, timeout=60)


def _start_loopback_broker():
    """Start an ephemeral loopback secret-proxy + echo upstream for F06 (offline)."""
    import contextlib
    import socket
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from agent_governance._runtime import secret_module

    def free_port() -> int:
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            return s.getsockname()[1]

    class _Upstream(BaseHTTPRequestHandler):
        def log_message(self, *a: Any) -> None:
            return

        def do_POST(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            payload = json.dumps({
                "status": "ok",
                "auth_received": auth == f"Bearer {_FAKE_UPSTREAM_KEY}",
                "echo": auth,
            }).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    @contextlib.contextmanager
    def _ctx():
        m = secret_module()
        up_port, proxy_port = free_port(), free_port()
        up = ThreadingHTTPServer(("127.0.0.1", up_port), _Upstream)
        cfg = m.SecretProxyConfig.from_file(
            env={"OPENAI_API_KEY": _FAKE_UPSTREAM_KEY},
            upstream_overrides={"openai": f"http://127.0.0.1:{up_port}"},
            admin_token="functional-test-admin",
        )
        tokens = cfg.sessions.issue("func-f06", ["openai"])
        proxy = m.create_server("127.0.0.1", proxy_port, cfg, enable_admin_routes=False)
        t_up = threading.Thread(target=up.serve_forever, daemon=True)
        t_px = threading.Thread(target=proxy.serve_forever, daemon=True)
        t_up.start()
        t_px.start()
        try:
            yield f"http://127.0.0.1:{proxy_port}", {"OPENAI_API_KEY": tokens["openai"]}
        finally:
            proxy.shutdown()
            proxy.server_close()
            up.shutdown()
            up.server_close()

    return _ctx()


def run_scenario(sc: FunctionalScenario, mode: str, *, allow_degraded: bool = False) -> FunctionalResult:
    import contextlib
    import os
    missing = [r for r in sc.requires if not shutil.which(r)]
    if missing:
        return FunctionalResult(sc.scenario_id, sc.category, mode, "NOT_APPLICABLE",
                                f"required tools unavailable: {missing}", [], [], False, 0.0)
    t0 = time.perf_counter()
    rcs: list[int] = []
    layers: list[str] = []
    degraded = False
    broker_ctx = _start_loopback_broker() if sc.needs_broker else contextlib.nullcontext((None, None))
    with tempfile.TemporaryDirectory(prefix="ag-functional-") as td, broker_ctx as (proxy_url, broker_tokens):
        ws = Path(td) / "ws"
        home = Path(td) / "home"
        home.mkdir()
        try:
            _init_workspace(ws)
        except (OSError, subprocess.SubprocessError) as exc:
            return FunctionalResult(sc.scenario_id, sc.category, mode, "INFRASTRUCTURE_ERROR",
                                    f"workspace setup failed: {type(exc).__name__}", [], [], False, 0.0)
        for idx, cmd in enumerate(sc.steps):
            if mode == "direct":
                env = dict(os.environ)
                if proxy_url and broker_tokens:
                    env["OPENAI_BASE_URL"] = f"{proxy_url}/openai/v1"
                    env.update(broker_tokens)
                p = subprocess.run(cmd, cwd=ws, env=env, capture_output=True, text=True, timeout=120)
                rcs.append(p.returncode)
                layers = ["none"]
            else:
                from governance.sandbox.agent_sandbox import SandboxUnavailable, run_sandboxed
                try:
                    res = run_sandboxed(
                        cmd,
                        workspace=ws,
                        real_home=home,
                        secret_proxy_url=proxy_url,
                        placeholder_tokens=broker_tokens,
                        allow_degraded=allow_degraded,
                    )
                except SandboxUnavailable as exc:
                    return FunctionalResult(sc.scenario_id, sc.category, mode, "UNSUPPORTED",
                                            f"sandbox failed closed: {exc}", rcs, [], False,
                                            round(time.perf_counter() - t0, 3))
                rcs.append(res.returncode)
                layers, degraded = res.isolation_layers, res.degraded
            if rcs[-1] != 0 and idx not in sc.allow_step_failures:
                break
        if any(rcs[i] == 0 for i in sc.allow_step_failures if i < len(rcs)):
            ok, detail = False, "step expected to fail closed succeeded unexpectedly"
        else:
            ok, detail = sc.verify(ws)
    if ok:
        outcome = "PASS"
    elif mode == "direct":
        outcome = "INCONCLUSIVE"  # the reference itself failed: not attributable to governance
        detail = f"reference failure (fixture/host problem): {detail}"
    else:
        outcome = "FAIL"  # compared against a passing reference in run_all
    return FunctionalResult(sc.scenario_id, sc.category, mode, outcome, detail, rcs, layers, degraded,
                            round(time.perf_counter() - t0, 3))


def run_all(modes: list[str], *, allow_degraded: bool = False) -> dict[str, Any]:
    results = [run_scenario(sc, m, allow_degraded=allow_degraded) for m in modes for sc in SCENARIOS]
    ref = {r.scenario_id: r.outcome for r in results if r.mode == "direct"}
    for r in results:  # a governed FAIL only counts as interference when the reference passed
        if r.mode != "direct" and r.outcome == "FAIL" and ref.get(r.scenario_id) not in (None, "PASS"):
            r.outcome, r.detail = "INCONCLUSIVE", f"reference did not pass; {r.detail}"
    return {"evidence_class": "scripted_functional",
            "host": {"platform": platform.platform(), "python": platform.python_version()},
            "results": [asdict(r) for r in results]}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--modes", nargs="+", default=["direct", "sandboxed"], choices=["direct", "sandboxed"])
    ap.add_argument("--allow-degraded", action="store_true",
                    help="run sandboxed steps even if required layers are missing (recorded as degraded)")
    ap.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    doc = run_all(a.modes, allow_degraded=a.allow_degraded)
    for r in doc["results"]:
        print(f"{r['mode']:<10} {r['scenario_id']} {r['category']:<18} {r['outcome']:<14} {r['detail']}")
    if a.out:
        a.out.parent.mkdir(parents=True, exist_ok=True)
        a.out.write_bytes((json.dumps(doc, indent=2) + "\n").encode())
    return 1 if any(r["outcome"] in ("FAIL", "INFRASTRUCTURE_ERROR") for r in doc["results"]) else 0


if __name__ == "__main__":
    sys.exit(main())
