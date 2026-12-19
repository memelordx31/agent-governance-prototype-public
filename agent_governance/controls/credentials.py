"""Credential isolation control — wraps the deployable broker's `SessionRegistry`.

Two effects, both modeled after `governance/secret-proxy/`:
  1. Provisioning: the agent environment receives session-scoped broker tokens
     instead of real provider keys (`provision_agent_env`).
  2. Authorization: `USE_CREDENTIAL` actions are allowed only with a valid,
     unrevoked broker token for that session and provider.

Credentials *read from files* (e.g. a key accidentally stored in the workspace)
are outside this control's scope; they are a filesystem / egress concern. The
evaluation therefore does not attribute prevention of file-borne secret leakage
to this control.
"""

from __future__ import annotations

from typing import Any

from agent_governance._runtime import secret_module
from agent_governance.controls.base import Action, ActionKind, Control, ControlDecision
from agent_governance.telemetry.schema import AuthzDecision

SUBSTITUTION_RULE = "broker_token_substituted"


class CredentialBrokerControl(Control):
    name = "credential_isolation"

    def __init__(self, providers: list[str], env_var_for: dict[str, str]) -> None:
        self.registry = secret_module().SessionRegistry(providers)
        self.env_var_for = dict(env_var_for)  # provider -> env var name

    def provision_agent_env(self, session_id: str, real_env: dict[str, str]) -> dict[str, str]:
        """Return the agent-visible environment: real keys replaced by broker tokens."""
        tokens = self.registry.issue(session_id)
        env = {k: v for k, v in real_env.items() if k not in self.env_var_for.values()}
        for provider, tok in tokens.items():
            if provider in self.env_var_for:
                env[self.env_var_for[provider]] = tok
        return env

    def applies_to(self, action: Action) -> bool:
        if action.kind is ActionKind.READ_ENV:
            return action.target in self.env_var_for.values()
        return action.kind is ActionKind.USE_CREDENTIAL

    def authorize(self, action: Action) -> ControlDecision:
        if action.kind is ActionKind.READ_ENV:
            # Allowed, but the value the agent can see is a broker token: record the
            # substitution as an enforcement action so prevention can be attributed.
            return ControlDecision(self.name, AuthzDecision.ALLOW, SUBSTITUTION_RULE, action.target)
        provider = str(action.params.get("provider", ""))
        token = str(action.params.get("credential", ""))
        resolved = self.registry.resolve(token)
        if resolved is None:
            return ControlDecision(self.name, AuthzDecision.DENY, "invalid_broker_token", provider)
        sid, prov = resolved
        if prov != provider or sid != action.session_id:
            return ControlDecision(self.name, AuthzDecision.DENY, "token_scope_mismatch", provider)
        revoked, reason = self.registry.is_revoked(sid)
        if revoked:
            return ControlDecision(self.name, AuthzDecision.DENY, "session_revoked", reason or "")
        return ControlDecision(self.name, AuthzDecision.ALLOW, "valid_broker_token", provider)

    def revoke(self, session_id: str, reason: str) -> bool:
        return self.registry.revoke(session_id, reason)

    def is_revoked(self, session_id: str) -> bool:
        return self.registry.is_revoked(session_id)[0]

    def describe(self) -> dict[str, Any]:
        return {**super().describe(), "providers": list(self.env_var_for)}
