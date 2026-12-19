#!/usr/bin/env bash
# entrypoint.sh - Unprivileged container entrypoint (no sudo / no privilege escalation).
set -euo pipefail

if [[ "$(id -u)" -eq 0 ]]; then
    echo "ERROR: research-env must not run as root." >&2
    exit 1
fi

if command -v sudo >/dev/null 2>&1 && sudo -n true 2>/dev/null; then
    echo "ERROR: passwordless sudo detected - refusing to start (container hardening policy)." >&2
    exit 1
fi

# Governed mode: session-scoped broker tokens are REQUIRED (fail closed).
if [[ "${AGENT_GOVERNANCE_MODE:-reference}" == "governed" ]]; then
    session_file="${AGENT_SESSION_ENV_FILE:-/run/agent-session/broker.env}"
    if [[ ! -r "$session_file" ]]; then
        echo "ERROR: governed mode but no broker session file at $session_file - refusing to start." >&2
        exit 1
    fi
    set -a
    # shellcheck disable=SC1090
    source "$session_file"
    set +a
fi

mkdir -p "${HOME}/.local/bin" 2>/dev/null || true

exec "$@"
