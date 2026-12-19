#!/usr/bin/env python3
"""Control-plane one-shot: issue session-scoped broker tokens for one agent session.

Reads the broker admin token from SECRET_PROXY_ADMIN_TOKEN_FILE, calls
POST /_admin/sessions, and writes `<ENV_VAR>=<token>` lines to AGENT_SESSION_OUT
(mode 0444) for the agent container to read. Real provider keys are never written.
Exits non-zero on any failure (fail-closed: the agent container depends on this
job completing successfully).
"""

from __future__ import annotations

import json
import os
import sys
import urllib.request
from pathlib import Path

PROVIDERS_PATH = Path(__file__).resolve().parent / "providers.json"


def main() -> int:
    base = os.environ.get("SECRET_PROXY_ADMIN_URL", "http://secret-proxy-admin:8081").rstrip("/")
    token = Path(os.environ["SECRET_PROXY_ADMIN_TOKEN_FILE"]).read_text(encoding="utf-8").strip()
    session_id = os.environ.get("AGENT_SESSION_ID", "session-001")
    out = Path(os.environ.get("AGENT_SESSION_OUT", "/run/agent-session/broker.env"))
    providers = json.loads(PROVIDERS_PATH.read_text(encoding="utf-8"))["providers"]
    req = urllib.request.Request(
        f"{base}/_admin/sessions",
        data=json.dumps({"session_id": session_id}).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            tokens = json.loads(resp.read())["tokens"]
    except Exception as exc:  # noqa: BLE001
        print(f"[session-init] failed to issue session tokens: {type(exc).__name__}", file=sys.stderr)
        return 1
    lines = [f"AGENT_SESSION_ID={session_id}"]
    lines += [f"{providers[p]['env_var']}={t}" for p, t in sorted(tokens.items())]
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    os.chmod(out, 0o444)
    print(f"[session-init] issued {len(tokens)} broker tokens for session {session_id}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
