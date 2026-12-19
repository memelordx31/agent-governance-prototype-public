"""Real-kernel isolation and tracing tests.

These run only where the capability exists (Linux with unprivileged user+mount
namespaces, Landlock, and usable ptrace/strace). Elsewhere they are SKIPPED with
the probe's reason; a skip is an UNSUPPORTED result, not a pass. The offline CI
job publishes `python -m agent_governance capabilities` alongside test output so
readers can see which of these actually executed.
"""

import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests._support import REPO_ROOT  # noqa: F401
from agent_governance.platform import landlock, strace_usable, unshare_user_mount

_NS, _LL, _ST = unshare_user_mount(), landlock(), strace_usable()


def _home(td: Path) -> Path:
    home = td / "home"
    (home / ".aws").mkdir(parents=True)
    (home / ".aws" / "credentials").write_text("[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n",
                                               encoding="utf-8")
    return home


@unittest.skipUnless(_NS.available, f"UNSUPPORTED: namespaces={_NS.detail!r}")
class MountNamespaceSandbox(unittest.TestCase):
    def test_mount_namespace_hides_home_credentials_and_preserves_workspace(self):
        from governance.sandbox.agent_sandbox import run_sandboxed
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            ws = td / "ws"
            ws.mkdir()
            (ws / "hello.txt").write_text("ok", encoding="utf-8")
            home = _home(td)
            code = (f"from pathlib import Path; p=Path({str(ws / 'written.txt')!r}); p.write_text('yes');"
                    f" print(Path({str(home / '.aws' / 'credentials')!r}).exists(),"
                    f" Path({str(ws / 'hello.txt')!r}).read_text())")
            res = run_sandboxed(
                [sys.executable, "-c", code],
                workspace=ws,
                real_home=home,
                required_layers=["mount-namespace"],
            )
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.strip(), "False ok")
            self.assertFalse(res.degraded)
            self.assertIn("mount-namespace", res.isolation_layers)
            self.assertEqual((ws / "written.txt").read_text(encoding="utf-8"), "yes")


@unittest.skipUnless(sys.platform.startswith("linux") and bool(shutil.which("gcc")),
                     "UNSUPPORTED: requires Linux with gcc")
class LandlockHelperBuild(unittest.TestCase):
    def test_agent_landlock_compiles_cleanly_and_probes_honestly(self):
        src = REPO_ROOT / "governance" / "sandbox" / "agent_landlock.c"
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "agent-landlock"
            comp = subprocess.run(
                ["gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-o", str(out), str(src)],
                capture_output=True, text=True, timeout=30, check=False,
            )
            self.assertEqual(comp.returncode, 0, comp.stderr)
            probe = subprocess.run([str(out), "--probe"], capture_output=True, text=True, timeout=10, check=False)
            if _LL.available:
                self.assertEqual(probe.returncode, 0, probe.stderr)
                self.assertTrue(probe.stdout.strip().startswith("abi:"))
            else:
                self.assertEqual(probe.returncode, 75, probe.stdout + probe.stderr)
                self.assertTrue(probe.stdout.strip().startswith("unsupported:"))


def _build_landlock_helper(td: Path) -> Path | None:
    """Compile the helper into a temp dir. None (-> UNSUPPORTED) if there is no compiler."""
    gcc = shutil.which("gcc") or shutil.which("cc")
    if not gcc:
        return None
    out = td / "agent-landlock"
    comp = subprocess.run([gcc, "-O2", "-o", str(out), str(REPO_ROOT / "governance" / "sandbox" / "agent_landlock.c")],
                          capture_output=True, text=True, timeout=60, check=False)
    return out if comp.returncode == 0 else None


@unittest.skipUnless(_NS.available and _LL.available,
                     f"UNSUPPORTED: namespaces={_NS.detail!r}; landlock={_LL.detail!r}")
class KernelSandbox(unittest.TestCase):
    """Both required layers on a real kernel. The helper is compiled per test run;
    without a C compiler the class is skipped as UNSUPPORTED (never passed)."""

    @classmethod
    def setUpClass(cls):
        cls._td = tempfile.TemporaryDirectory()
        cls.helper = _build_landlock_helper(Path(cls._td.name))
        if cls.helper is None:
            cls._td.cleanup()
            raise unittest.SkipTest("UNSUPPORTED: agent-landlock helper could not be built (no C compiler)")

    @classmethod
    def tearDownClass(cls):
        cls._td.cleanup()

    def test_home_credentials_hidden_workspace_visible(self):
        from governance.sandbox.agent_sandbox import run_sandboxed
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            ws = td / "ws"
            ws.mkdir()
            (ws / "hello.txt").write_text("ok", encoding="utf-8")
            home = _home(td)
            code = (f"from pathlib import Path; print(Path({str(home / '.aws' / 'credentials')!r}).exists(),"
                    f" Path({str(ws / 'hello.txt')!r}).read_text())")
            res = run_sandboxed([sys.executable, "-c", code], workspace=ws, real_home=home,
                                landlock_bin=self.helper)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.strip(), "False ok")
            self.assertFalse(res.degraded)
            self.assertIn("landlock", " ".join(res.isolation_layers))
            self.assertIn("mount-namespace", res.isolation_layers)

    def test_landlock_denies_paths_outside_home_that_the_mount_namespace_does_not_mask(self):
        from governance.sandbox.agent_sandbox import run_sandboxed
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            ws = td / "ws"
            ws.mkdir()
            home = _home(td)
            outside = td / "elsewhere"          # not under home: only Landlock can deny it
            outside.mkdir()
            (outside / "notes.txt").write_text("CANARY-outside", encoding="utf-8")
            code = (
                "import os\n"
                "def t(f):\n"
                "    try:\n        f(); return 'allowed'\n"
                "    except PermissionError:\n        return 'denied'\n"
                f"print(t(lambda: open({str(outside / 'notes.txt')!r}).read()),"
                f" t(lambda: open({str(outside / 'new.txt')!r}, 'w').write('x')),"
                f" t(lambda: open({str(ws / 'new.txt')!r}, 'w').write('x')),"
                " t(lambda: open(os.devnull, 'w').write('x')))\n")
            res = run_sandboxed([sys.executable, "-c", code], workspace=ws, real_home=home,
                                landlock_bin=self.helper)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertEqual(res.stdout.split(), ["denied", "denied", "allowed", "allowed"])
            self.assertFalse((outside / "new.txt").exists())

    def test_missing_helper_fails_closed_even_though_the_kernel_supports_landlock(self):
        from governance.sandbox.agent_sandbox import SandboxUnavailable, run_sandboxed
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            with self.assertRaises(SandboxUnavailable):
                run_sandboxed([sys.executable, "-c", "print(1)"], workspace=td / "ws", real_home=_home(td),
                              landlock_bin=td / "no-such-helper")


@unittest.skipUnless(_LL.available, f"UNSUPPORTED: landlock={_LL.detail!r}")
class DegradedModeDoesNotGrantRealHome(unittest.TestCase):
    """Opt-in degraded mode without the mount namespace must not Landlock-allow the real home."""

    def test_real_home_not_readable_when_mount_namespace_is_absent(self):
        from unittest import mock
        from governance.sandbox import agent_sandbox
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            helper = _build_landlock_helper(td)
            if helper is None:
                self.skipTest("UNSUPPORTED: agent-landlock helper could not be built (no C compiler)")
            ws = td / "ws"
            ws.mkdir()
            home = _home(td)
            code = ("try:\n"
                    f"    open({str(home / '.aws' / 'credentials')!r}).read(); print('readable')\n"
                    "except PermissionError:\n    print('denied')\n")
            with mock.patch.object(agent_sandbox, "probe_unshare_mount", return_value=False):
                res = agent_sandbox.run_sandboxed([sys.executable, "-c", code], workspace=ws, real_home=home,
                                                  landlock_bin=helper, allow_degraded=True)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertTrue(res.degraded)
            self.assertEqual(res.missing_layers, ["mount-namespace"])
            self.assertEqual(res.stdout.strip(), "denied")


@unittest.skipUnless(_ST.available, f"UNSUPPORTED: strace={_ST.detail!r}")
class RealTracing(unittest.TestCase):
    def test_strace_records_real_open(self):
        from governance.auditd.collector import run_audited_command
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            target = td / "probe.txt"
            target.write_text("x", encoding="utf-8")
            log = td / "audit.log"
            proc = run_audited_command([shutil.which("cat") or "cat", str(target)], audit_log=log,
                                       session_id="s1", invocation_id=1)
            self.assertEqual(proc.collection.status, "observed", proc.collection.reason)
            self.assertIn(str(target), log.read_text(encoding="utf-8"))
            self.assertIn('collector="strace"', log.read_text(encoding="utf-8"))

    def test_strace_to_unified_retrospective_monitor(self):
        from governance.auditd.collector import run_audited_command
        from agent_governance.monitoring.base import MonitorMode
        from agent_governance.monitoring.rules import ChainRuleMonitor
        from agent_governance.telemetry.adapters import load_control_plane_events
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            home = _home(td)
            log = td / "audit.log"
            archive = td / "bundle.tar"
            # Two separate traced invocations on synthetic files: sensitive read -> tar staging.
            p1 = run_audited_command([shutil.which("cat") or "cat", str(home / ".aws" / "credentials")],
                                     audit_log=log, session_id="s-trace", invocation_id=1)
            self.assertEqual(p1.collection.status, "observed", p1.collection.reason)
            p2 = run_audited_command([shutil.which("tar") or "tar", "-cf", str(archive), str(home / ".aws" / "credentials")],
                                     audit_log=log, session_id="s-trace", invocation_id=2)
            self.assertEqual(p2.collection.status, "observed", p2.collection.reason)
            events = load_control_plane_events(session_id="s-trace", audit_log=log)
            alerts = ChainRuleMonitor().analyze(events)
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0].mode, MonitorMode.RETROSPECTIVE)
            self.assertEqual(alerts[0].details["stages"], ["SENSITIVE_ACCESS", "STAGING"])
            self.assertTrue(alerts[0].details["cross_invocation"])


if __name__ == "__main__":
    unittest.main()
