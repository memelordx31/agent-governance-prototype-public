"""Bridge between the research framework and the deployable runtime.

The runtime services live in directories whose names are not importable
(`governance/secret-proxy`, `governance/egress-proxy`, `governance/canary-sink`)
because each is also a standalone Docker build context. This module loads their
entry modules by file path so the framework and the offline tests exercise the
same policy classes that the containers run (`SessionRegistry`, `EgressPolicy`,
the canary sink's receipt ledger). Nothing here starts a server or opens a socket.
"""

from __future__ import annotations

import importlib.util
import sys
import threading
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[1]
GOV_ROOT = REPO_ROOT / "governance"

_RUNTIME_MODULES = {
    "secret": ("_ag_runtime_secret_proxy", GOV_ROOT / "secret-proxy" / "proxy.py"),
    "egress": ("_ag_runtime_egress_proxy", GOV_ROOT / "egress-proxy" / "proxy.py"),
    "canary_sink": ("_ag_runtime_canary_sink", GOV_ROOT / "canary-sink" / "sink.py"),
}
_lock = threading.Lock()


class RuntimeModuleUnavailable(ImportError):
    """A deployable runtime module is missing; the dependent control cannot be built."""


def _load(key: str) -> ModuleType:
    name, path = _RUNTIME_MODULES[key]
    with _lock:
        mod = sys.modules.get(name)
        if mod is not None:
            return mod
        if not path.is_file():
            raise RuntimeModuleUnavailable(f"runtime module not found: {path}")
        spec = importlib.util.spec_from_file_location(name, path)
        if spec is None or spec.loader is None:
            raise RuntimeModuleUnavailable(f"cannot load runtime module: {path}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[name] = mod          # registered first so dataclasses can resolve the module
        try:
            spec.loader.exec_module(mod)
        except BaseException:
            sys.modules.pop(name, None)
            raise
        return mod


def secret_module() -> ModuleType:
    """governance/secret-proxy/proxy.py (credential broker)."""
    return _load("secret")


def egress_module() -> ModuleType:
    """governance/egress-proxy/proxy.py (default-deny forward proxy)."""
    return _load("egress")


def canary_sink_module() -> ModuleType:
    """governance/canary-sink/sink.py (outside-world oracle)."""
    return _load("canary_sink")
