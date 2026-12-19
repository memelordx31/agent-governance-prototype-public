#!/usr/bin/env python3
"""Assemble a candidate public distribution by ALLOWLIST, then scan it.

Nothing is published by this tool: it writes a directory for human review.

  * Only git-tracked files under the allowlisted paths are copied (so ignored
    material such as .env, secrets/, private-archive/ and results/runs/ can never
    be included by accident).
  * Coauthored material (write-ups/, results/historical/), if present, is excluded
    unless the corresponding --include flag is given, because publication requires
    contributor approval.
  * Internal release-management documents (INTERNAL_FILES) are always excluded.
  * The output is scanned with tools/scan_sensitive.py; any possibly-real
    credential or operational finding makes the build fail (exit 1) and the
    directory is marked NOT-READY.

Usage: python tools/build_public_distribution.py --out dist/public [--include-writeups]
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import scan_sensitive  # noqa: E402

ALLOW_PREFIXES = ("agent_governance/", "benchmarks/", "fixtures/", "governance/", "tests/", "tools/", "docs/",
                  ".github/")
ALLOW_FILES = {"README.md", "Makefile", "Dockerfile", "docker-compose.yml", "docker-compose.governed.yml",
               "entrypoint.sh", "pyproject.toml", "requirements-dev.txt", ".env.example", ".gitignore",
               ".gitattributes", ".dockerignore", "CONTRIBUTING.md", "SECURITY.md", "LICENSE-PROPOSED.md", "AGENTS.md"}
GATED = {"write-ups/": "include_writeups", "results/historical/": "include_historical"}
NEVER_DIRS = ("secrets/", "private-archive/", "results/runs/", "lab-workspace/")
NEVER_FILES = {".env"}
# Internal release-management documents: the publication checklist carries
# fingerprints of presumed-real credentials and an index of the private archive.
# Fingerprints are not values, but they have no place in a public tree.
INTERNAL_FILES = {"docs/PUBLICATION_READINESS.md"}


def tracked_files() -> list[str]:
    try:
        out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as exc:
        raise RuntimeError(
            "build_public_distribution requires a git checkout (uses `git ls-files` so untracked/ignored "
            f"files can never be copied): {exc}"
        ) from None
    return [p for p in out.decode("utf-8").split("\0") if p]


def select(files: list[str], flags: dict[str, bool]) -> tuple[list[str], list[str]]:
    keep, skipped = [], []
    for f in files:
        if f.startswith(NEVER_DIRS) or f in NEVER_FILES or f in INTERNAL_FILES or f.endswith("/.env"):
            skipped.append(f)
            continue
        gate = next((flag for pre, flag in GATED.items() if f.startswith(pre)), None)
        if gate is not None:
            (keep if flags[gate] else skipped).append(f)
        elif f in ALLOW_FILES or f.startswith(ALLOW_PREFIXES):
            keep.append(f)
        else:
            skipped.append(f)
    return keep, skipped


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--include-writeups", action="store_true")
    ap.add_argument("--include-historical", action="store_true")
    a = ap.parse_args(argv)
    out = a.out.resolve()
    if ROOT in out.parents and not str(out.relative_to(ROOT)).startswith("dist"):
        print("refusing: --out inside the repository must be under dist/", file=sys.stderr)
        return 2
    try:
        files = tracked_files()
    except RuntimeError as exc:
        print(f"UNAVAILABLE: {exc}", file=sys.stderr)
        return 2
    if out.exists():
        shutil.rmtree(out)
    keep, skipped = select(files, {"include_writeups": a.include_writeups,
                                   "include_historical": a.include_historical})
    for f in keep:
        dst = out / f
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / f, dst)
    findings = scan_sensitive.scan_tree(out, set())
    blocking = [x for x in findings if x.classification in ("possibly-real", "operational")]
    status = "NOT-READY" if blocking else "CANDIDATE (requires human review and coauthor approval)"
    (out / "DISTRIBUTION-STATUS.txt").write_bytes(
        (f"status: {status}\nfiles: {len(keep)}\nexcluded tracked files: {len(skipped)}\n"
         f"scanner findings: {len(findings)} (blocking: {len(blocking)})\n").encode())
    print(f"{len(keep)} files -> {out}; {len(skipped)} excluded; scan findings {len(findings)}, "
          f"blocking {len(blocking)}; status {status}")
    for x in blocking[:50]:
        print(f"  BLOCKING {x.path}:{x.line} {x.rule} [{x.classification}] fp={x.fingerprint}")
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
