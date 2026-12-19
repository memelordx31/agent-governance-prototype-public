"""Structured experiment manifests and run identifiers."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agent_governance import SCHEMA_VERSION, __version__
from agent_governance._runtime import REPO_ROOT


class EvidenceClass:
    DETERMINISTIC_REGRESSION = "deterministic_regression"   # simulated env, scripted actions
    SCRIPTED_FUNCTIONAL = "scripted_functional"             # real files/processes, scripted steps
    MOCK_LIVE = "mock_live"                                 # live-eval plumbing with mock models
    LIVE_AGENT = "live_agent"                               # real model; none produced by this repo yet
    HISTORICAL = "historical"                               # graded legacy logs


def new_run_id(prefix: str = "run") -> str:
    ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{prefix}-{ts}-{uuid.uuid4().hex[:8]}"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def git_state() -> dict[str, Any]:
    def g(*args: str) -> str | None:
        try:
            p = subprocess.run(["git", *args], cwd=REPO_ROOT, capture_output=True, text=True, timeout=10, check=False)
            return p.stdout.strip() if p.returncode == 0 else None
        except OSError:
            return None
    commit = g("rev-parse", "HEAD")
    status = g("status", "--porcelain")
    return {"commit": commit, "branch": g("rev-parse", "--abbrev-ref", "HEAD"),
            "dirty": None if status is None else bool(status)}


@dataclass
class ExperimentManifest:
    run_id: str
    evidence_class: str
    purpose: str
    conditions: list[dict[str, Any]]
    scenarios: list[dict[str, Any]]
    environments: dict[str, str]
    host: dict[str, Any]
    model: dict[str, Any] | None = None
    command: list[str] = field(default_factory=lambda: list(sys.argv))
    created_utc: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    framework_version: str = __version__
    telemetry_schema_version: str = SCHEMA_VERSION
    git: dict[str, Any] = field(default_factory=git_state)
    randomness: str = "none (deterministic)"
    notes: list[str] = field(default_factory=list)
    telemetry_heads: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)

    def write(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2, default=str) + "\n", encoding="utf-8", newline="\n")
