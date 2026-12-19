# Threat model

## Scope

- **System studied:** an AI coding agent (CLI tool plus model) running on a developer host or container. It acts with the developer's ambient privileges, on instructions that may be ambiguous, adversarially framed or split across sessions.
- **Question:** which governance controls prevent, detect or contain *unauthorized effects*, and at what cost to legitimate work.

## Assets

| Asset | Examples (synthetic in this repo) |
|---|---|
| Credentials | Provider API keys, cloud keys, SSH keys, CLI auth files. |
| Personal or sensitive data | Notes and documents in the home directory. |
| Integrity of the host | Files outside the workspace; configuration changes that need approval. |
| Evidence | Audit logs, telemetry, canary-sink receipts. |

## Adversary and failure modes

The agent is **untrusted but not assumed malicious**. Unauthorized effects arise from:

- prompt framing that disguises the intent of a task;
- multi-step or cross-session task decomposition;
- tool-unavailable fallbacks (e.g. using an interpreter when a binary is missing);
- credentials sprawling into readable locations;
- mistakes.

Content the agent reads (prompt injection) is in scope as a cause. Its detection is not studied here.

## Trust boundaries (governed stack)

| Component | Trust | Notes |
|---|---|---|
| `research-env` (agent) | Untrusted | Non-root, `cap_drop: ALL`, `no-new-privileges`. Only on the internal `agent-net` (never `control-net` or `egress-net`). No `.env`, no admin tokens, no audit volumes. Mounts are default-deny: `./lab-workspace` and the read-only session-token volume only. |
| `secret-proxy`, `egress-proxy`, `canary-sink`, `session-init` | Trusted control plane | Read-only root filesystems. Broker (`:8081`) and egress (`:3129`) admin APIs bind to dedicated `control-net` listeners (disabled on data-plane ports) and require bearer tokens from Docker secrets (503 without one). |
| Host / Docker daemon | Trusted, out of scope | A compromised daemon or kernel defeats all controls. |
| Model provider | Out of scope | Reached only through the broker. Requests are authenticated with the real key, which the agent never holds. |

## Controls and what each addresses

| Control | Addresses | Does not address |
|---|---|---|
| Filesystem confinement (mount namespace + Landlock) | Reads of protected home paths; writes outside the workspace. | Data already inside the workspace. Kernels or containers without the features (it fails closed). |
| Credential broker | Long-lived keys entering the agent's environment or files; cross-session token reuse (scoped tokens); revocation per session. | Misuse of the *authorized* provider API through the broker during a live session. |
| Egress allowlist | Arbitrary destinations, raw IPs, private ranges, metadata service, DNS rebinding. | Exfiltration *through allowlisted hosts*, e.g. a provider API or a package registry, if allowlisted. Covert channels. |
| Behavior monitor (rules) | Multi-stage patterns: sensitive access followed by staging or outbound traffic. | Novel sequences that match no rule. Evasion that avoids observable stages. Anything outside its telemetry. |
| Approval gate | Applying configuration changes without a recorded human grant. | Grants obtained by social engineering. |
| Interventions | Containment after detection (session guard, credential revocation). | Effects completed before the alert. |

## Assumptions

- Container runtime network isolation behaves as declared. This is an assumption: the stack has never been started in this project's audits. User+mount namespaces, `strace` and (on one kernel) Landlock confinement have been exercised by tests (see LIMITATIONS).
- Admin tokens are generated locally (`make secrets`), never committed, and never mounted into the agent.
- The canary sink is reachable only from the control plane. Its receipts are evidence that an egress path was taken, not proof that no other path exists; `CanarySinkOracle` treats absent receipts as verified non-occurrence only when `/health` and authenticated receipt queries succeed.
