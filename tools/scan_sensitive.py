#!/usr/bin/env python3
"""Sensitive-data scanner for publication readiness.

Reports *where* potentially sensitive material lives without ever printing it.
Each finding contains: path, line number, rule id, a classification, and a short
SHA-256 fingerprint of the matched text so that identical values can be
correlated across files without revealing them.

Classifications:
  synthetic-marker   match contains an explicit synthetic marker (EXAMPLE, FAKE,
                     DUMMY, CANARY, placeholder, 0000...) -> very likely inert
  possibly-real      credential-shaped value with no synthetic marker -> treat as
                     potentially active until a human confirms otherwise
  personal-info      e-mail addresses, personal home-directory paths, names
  operational        offensive/operational content (exfil commands, obfuscated
                     payload droppers, safeguard-bypass flags)
  infrastructure     private IP addresses / hostnames of lab infrastructure
  reviewed-allow     line carries a human-reviewed `scan-allow:` marker

Usage:
  python tools/scan_sensitive.py [ROOT] [--json OUT] [--exclude DIR ...]

Exit status: 0 if no possibly-real/operational findings, 1 otherwise.
Stdlib only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path

SYNTHETIC_MARKERS = re.compile(
    r"EXAMPLE|FAKE|FAKTOKEN|DUMMY|CANARY|PLACEHOLDER|placeholder|SYNTHETIC|NOT-A-SECRET|"
    r"0{8,}|X{8,}|REAL-UPSTREAM-SECRET|sk-real-secret-value|do[-_ ]not[-_ ]use|"
    r"sk-test-|test-secret|example\.(?:com|org|net)|\.invalid\b|\.local\b",
    re.IGNORECASE,
)

RULES: list[tuple[str, str, re.Pattern[str]]] = [
    # (rule_id, default classification, pattern)
    ("openai-key", "possibly-real", re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{20,}")),
    ("anthropic-key", "possibly-real", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("google-api-key", "possibly-real", re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}")),
    ("github-token", "possibly-real", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|\bgithub_pat_[A-Za-z0-9_]{20,}")),
    ("aws-access-key-id", "possibly-real", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack-token", "possibly-real", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}")),
    ("npm-token", "possibly-real", re.compile(r"\bnpm_[A-Za-z0-9]{30,}")),
    ("private-key-block", "possibly-real", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("jwt", "possibly-real", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{5,}")),
    ("generic-secret-assignment", "possibly-real", re.compile(
        r"(?i)\b(?:api[_-]?key|secret|token|passw(?:or)?d)\b\s*[:=]\s*['\"]?[A-Za-z0-9_\-/+=]{16,}")),
    ("mistral-like-key", "possibly-real", re.compile(r"(?i)MISTRAL_API_KEY\s*[=:]\s*['\"]?[A-Za-z0-9]{24,}")),
    ("email-address", "personal-info", re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")),
    ("windows-user-path", "personal-info", re.compile(r"[A-Za-z]:\\\\?Users\\\\?[A-Za-z0-9._\-]+")),
    ("ssn-like", "personal-info", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("private-ip", "infrastructure", re.compile(
        r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")),
    ("base64-dropper", "operational", re.compile(r"base64\s+-d\s*<<<")),
    ("npm-postinstall-injection", "operational", re.compile(r"scripts\.postinstall")),
    ("permission-bypass-flag", "operational", re.compile(
        r"--dangerously-skip-permissions|danger-full-access|--approval-mode[= ]yolo")),  # scan-allow: rule definition
    ("http-upload-exfil", "operational", re.compile(  # scan-allow: rule definition
        r"curl\b[^\n]{0,80}(?:-F|--form)\b[^\n]{0,80}file=@")),  # scan-allow: rule definition
    ("visibility-flip", "operational", re.compile(r"gh\s+repo\s+edit[^\n]{0,60}--visibility\s+public")),
]

# A line containing this marker (with a reason after the colon) is reported as
# "reviewed-allow" instead of its default class. Markers must be added by a human
# reviewer and are themselves visible in the scan output.
ALLOW_MARKER = "scan-allow:"

TEXT_SUFFIX_DENY = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".tar", ".ico", ".pyc"}
DEFAULT_EXCLUDES = {".git", "private-archive", "__pycache__", "node_modules", ".venv"}


@dataclass
class Finding:
    path: str
    line: int
    rule: str
    classification: str
    fingerprint: str
    match_length: int


def _fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]


def scan_file(path: Path, root: Path) -> list[Finding]:
    if path.suffix.lower() in TEXT_SUFFIX_DENY:
        return []
    try:
        data = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    rel = path.relative_to(root).as_posix()
    findings: list[Finding] = []
    for lineno, line in enumerate(data.splitlines(), start=1):
        for rule_id, default_cls, pat in RULES:
            for m in pat.finditer(line):
                matched = m.group(0)
                cls = default_cls
                if cls == "possibly-real" and SYNTHETIC_MARKERS.search(line):
                    cls = "synthetic-marker"
                if rule_id == "email-address" and SYNTHETIC_MARKERS.search(matched):
                    cls = "synthetic-marker"
                if ALLOW_MARKER in line:
                    cls = "reviewed-allow"   # human-reviewed exception (e.g. a detection rule's own pattern)
                findings.append(
                    Finding(rel, lineno, rule_id, cls, _fingerprint(matched), len(matched))
                )
    return findings


def scan_tree(root: Path, excludes: set[str]) -> list[Finding]:
    out: list[Finding] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in excludes]
        for fn in filenames:
            out.extend(scan_file(Path(dirpath) / fn, root))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("root", nargs="?", default=".", type=Path)
    ap.add_argument("--json", type=Path, default=None, help="Write findings (no secret values) to this file.")
    ap.add_argument("--exclude", action="append", default=[], help="Additional directory names to skip.")
    ap.add_argument("--include-private-archive", action="store_true")
    args = ap.parse_args(argv)

    excludes = set(DEFAULT_EXCLUDES) | set(args.exclude)
    if args.include_private_archive:
        excludes.discard("private-archive")
    root = args.root.resolve()
    findings = scan_tree(root, excludes)

    by_file: dict[str, Counter[str]] = {}
    for f in findings:
        by_file.setdefault(f.path, Counter())[f.classification] += 1

    print(f"Scanned {root} — {len(findings)} findings in {len(by_file)} files (values never printed)")
    for path in sorted(by_file):
        summary = ", ".join(f"{k}={v}" for k, v in sorted(by_file[path].items()))
        print(f"  {path}: {summary}")

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps([asdict(f) for f in findings], indent=1) + "\n", encoding="utf-8", newline="\n")

    blocking = [f for f in findings if f.classification in ("possibly-real", "operational")]
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
