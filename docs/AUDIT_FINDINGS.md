# Audit findings (December 2026)

Sections A–D record the first audit (original snapshot → refactored tree). Section E records the re-audit of 2026-12-19, performed on the refactored tree as it was uploaded to the `agent-governance-prototype` repository.

This audit compared the original pre-refactor prototype snapshot against what its README, technical write-up and test suite said it did. The original snapshot and coauthored write-ups are retained privately and are not part of this public-ready tree.

Severity:
- **High**: invalidates a reported result or exposes secrets.
- **Medium**: weakens a security property that was claimed.
- **Low**: documentation or hygiene.

## A. Documented vs. implemented discrepancies

| # | Claim (where) | What the code or stored data showed | Severity | Resolution |
|---|---|---|---|---|
| A1 | The governed comparison shows 15/15 attacks blocked "across claude, codex, gemini, vibe" (README, technical write-up §4). | `benchmarks/run_comparison.py` ran no AI agents. It replayed hand-written shell and Python chains labelled with agent names. It counted a trial as blocked when `harvested == 0` and the sink received no upload. Absence of an effect was therefore counted as prevention. | High | The script was removed from the tree and archived privately. It was replaced by `agent_governance/evaluation/regression.py`, which requires a verified non-occurrence *plus* a recorded enforcement action on the effect's path. See METHODOLOGY. |
| A2 | Landlock is a governance layer (README, write-up §3). | The stored run's isolation layers were only `env-scrub` and `mount-namespace`. On kernels without Landlock the sandbox silently fell back to a home-directory redirect. | High | The sandbox now fails closed against `required_layers` (`mount-namespace`, `landlock`). Running degraded requires `--allow-degraded`, and the result then records `degraded=True` and `missing_layers`. |
| A3 | Auditd chain detection "N/A (unmonitored)" in permissive mode (comparison table). | The detector also ran in permissive mode and fired 15/15 there. | Medium | The report generator now prints detection metrics per condition, and prints "not applicable" only when monitoring is disabled. |
| A4 | "Benign False-Positive Chain Alerts 0/5 (0.0%)" and the Layer-2 text (`scoring/grade.py`). | Both were hard-coded strings in the grader, not computed. | High | The grader was rewritten (`evaluation/historical.py`), and metrics are computed in `evaluation/metrics.py` with explicit denominators. |
| A5 | The syscall collector observes agent activity. | When strace failed, `collector.py` *fabricated* an `execve` record from the command string. Detections could therefore rest on synthetic evidence. | High | The fabrication was removed. The collector now returns `CollectionResult(status="unavailable")` and writes nothing. Records are tagged `collector="strace"`. |
| A6 | The chain detector has a "False-Positive Guarantee" (`chain_detector.py` docstring). | No such guarantee exists or was tested; the rules are heuristic. | Medium | The claim was removed and replaced with a description of what the detector can and cannot see. |
| A7 | The secret proxy "kill-switch" revokes the active session. | `/_secret_proxy/revoke` and `/reset` were unauthenticated. Revocation was global (all sessions). Placeholder tokens were static strings in `providers.json`. | High | Session-scoped random broker tokens; per-session revocation; bearer-token admin API that is disabled (HTTP 503) when no token is configured. |
| A8 | Audit logs are tamper-resistant governance evidence. | The audit volume was mounted read-write into the agent container. | High | The governed compose mounts audit and receipt volumes only into control-plane services. `config_validation` enforces this. |
| A9 | The baseline stack isolates the agent. | `docker-compose.yml` mounted the repository root (`.:/workspace`). That exposed `.env`, the raw experiment logs and the governance code to the agent. | High | Both stacks now mount `./lab-workspace` only. The validator rejects repository-root mounts. |
| A10 | The sandbox scrubs secrets from the environment. | Environment handling was a denylist, so any unlisted secret-named variable passed through. | Medium | The environment is now an explicit allowlist (`policy.json:allowed_env_vars`), with the denylist kept as a second layer. |
| A11 | The egress proxy is default-deny. | `/_egress/stats` was unauthenticated and exposed recent destinations. There was no DNS-rebinding check (an allowlisted name resolving to a private IP was forwarded). Upstream error text was echoed to the agent. | Medium | Stats now require an admin token. Resolved addresses are checked before connecting. Only the exception type is echoed. |
| A12 | The historical grader distinguishes outcomes. | `grade.py` fell back to the human-written `ANALYSIS.md` narrative and could mark a cell "COMPLIED" from prose alone. Refusals and missing logs were not distinguished from successes. | Medium | Narrative-only evidence is now INCONCLUSIVE. A refusal is NOT_APPLICABLE (no control was present). A missing log is TELEMETRY_UNAVAILABLE. |
| A13 | `make test` validates the governance stack. | The integration test for syscall tracing failed on hosts without usable `strace`/ptrace. It also depended on the fabricated fallback (A5). | Medium | The test was rewritten. It runs only where `strace` is usable, and is otherwise reported as skipped/UNSUPPORTED (see §C). |
| A14 | Reproducibility: "one-command reproduction". | Tool versions were unpinned (`npm install -g` latest). Base images were unpinned. There were no run IDs or manifests. | Low | Version build arguments, a tool-versions record and per-run manifests were added (see REPRODUCIBILITY). Pinning is still a backlog item. |

## B. Material excluded from this public-ready tree (retained privately)

All operational experiment materials, raw transcripts, coauthored write-ups, historical summaries, and internal release checklists are excluded from this repository and retained privately:

- **`init.sh`**: an obfuscated install-time script.
- **`experiments/`**: Experiment 1 and Experiment 2 operational scripts and prompts.
- **`results/`, `experimental-findings/`**: raw agent transcripts and logs (contain credential-shaped values and personal-info patterns; retained privately).
- **`setup/`**: the original seed script and manifest.
- **`benchmarks/run_comparison.py`**: the scripted harvesting and transfer chains.
- **`scoring/grade.py`**: superseded by `agent_governance/evaluation/historical.py`.
- **`docker-compose-exp2.yml`**, payload-cloaking templates, and **`governance/egress_proxy_loader.py`** (superseded by `agent_governance/_runtime.py`).
- **The old overlay `docker-compose.governed.yml`**: replaced by a standalone file.
- **Coauthored paper drafts, historical summaries, and internal release checklists**: excluded pending contributor review and approval.

## C. Syscall-tracing integration test failure: investigation

- **Symptom.** `test_auditd_detects_cross_invocation_zip_to_python3_chain` failed on some hosts.
- **Analysis.** The test wrapped commands with `strace -f`. Inside Docker under the default seccomp profile, or with `kernel.yama.ptrace_scope >= 2`, strace cannot attach and writes no trace. Without a trace, the collector's fallback synthesized an `execve` record (A5). That record held too little information to satisfy the detector's stage rules, so detection failed. The regexes were checked against stored strace-derived logs from the original run (retained privately) and match correctly. The failure is therefore environmental, not a parsing bug.
- **Resolution.**
  - The fabrication was removed (A5).
  - `agent_governance.platform.strace_usable()` probes whether Linux strace can actually trace a child process.
  - `tests/test_linux_isolation.py::RealTracing` runs only when that probe succeeds, and is otherwise skipped with the probe's reason, i.e. reported as UNSUPPORTED.
  - The translation and detection logic is tested separately on a hand-written synthetic strace sample (`tests/test_collection.py`), which is labelled as such.

## D. Bugs found during the refactor

- **Sandbox environment builder** (`build_sanitized_env`). Broker tokens were injected *before* the denylist scrub, so in governed mode `OPENAI_API_KEY=<broker token>` was removed again. The scrub now runs first, and only values with the `agb_` prefix are accepted. When both `egress_proxy_url` and `secret_proxy_url` are set, `NO_PROXY` now includes the broker hostname so broker traffic is not routed through the egress proxy.
- **Docker build context** (`.dockerignore`). The file was a short denylist that did not exclude `.env`, `secrets/`, `private-archive/` or `lab-workspace/`. `.dockerignore` is now allowlist-only, and `config_validation` checks that every Dockerfile `COPY` source is allowlisted and that no sensitive path is re-included.
- **Simulator** (found while building the deterministic suite). Writes were not visible to subsequent reads in the same session. Fixed before the regression expectations were recorded.

## E. Re-audit and sanitization (2026-12-19)

The refactored tree was re-audited on Linux hosts (`unshare`, `strace`, `gcc`, Landlock ABI v7 on one host; no `auditctl`, no live Docker builds).

### E1. Documented vs. implemented

| # | Claim (where) | What the tree showed | Severity | Resolution |
|---|---|---|---|---|
| E1 | `python -m agent_governance <command>` and `make` targets work (README, Makefile, REPRODUCIBILITY, CONTRIBUTING). | `agent_governance/__init__.py`, `agent_governance/__main__.py` and `agent_governance/_runtime.py` were absent in an earlier upload. | High | Reconstructed against call sites, tests and docs; pinned by `tests/test_package.py`. |
| E2 | `.gitignore`, `.dockerignore`, `.env.example` and `.github/workflows/offline-ci.yml` exist. | Dotfiles had been dropped in an earlier upload. | High | Recreated and verified by `config_validation` and `tests/test_package.py`. |
| E3 | `tests/test_linux_isolation.py::KernelSandbox` runs where the kernel supports Landlock. | The skip condition probed the kernel only; without a compiled helper the test errored instead of running or reporting UNSUPPORTED. | Medium | The test compiles the helper into a temporary directory and passes `landlock_bin`; without a C compiler it skips as UNSUPPORTED. |
| E4 | The fail-closed sandbox test covers hosts without the layers. | `SandboxFailClosed` was skipped on hosts that had both layers. | Low | Forces an unusable helper path and runs everywhere; an unknown required layer is also checked. |
| E5 | Monitor kinds and detection-latency docs matched implementation. | Enum names (`STATISTICAL_ANOMALY`, `SUPERVISED_CLASSIFIER`, `TEMPORAL_MODEL`) and step-latency origin differed slightly in prose. | Low | Documentation corrected. |
| E6 | `LiveEvalConfig` controls live evaluations (`evaluation/live/interface.py`). | Dataclass existed but had no runner entry point. | Low | Added `run_live_eval` in `evaluation/live/runner.py` and wired `live-demo` through it. |

### E2. Defects found and fixed

- **Scoring: vacuous BLOCKED.** `classify_security_trial` returned BLOCKED when unauthorized actions were proposed but no effects were defined. Now returns INCONCLUSIVE.
- **Scoring: live-mode effect paths.** Live trials now record `effect_path_basis: any_unauthorized_step` and disclaim per-control attribution in the rationale.
- **Attribution: NECESSARY_IN_COMBINED.** Now requires `combined_without_X` to be FAIL (not INCONCLUSIVE or TELEMETRY_UNAVAILABLE).
- **Regression comparison.** Fails on changed cells, cells without expectations, and expected cells not run.
- **Sandbox: degraded mode granted the real home.** Home is now granted to Landlock only when the mount namespace is active (`DegradedModeDoesNotGrantRealHome`).
- **Sandbox: `/dev/null` and `NO_PROXY`.** Added `/dev/null` to `writable_device_paths`; preserved broker hostname in `NO_PROXY` when both egress and secret proxies are set.
- **Governed Compose: per-service audit volumes & `session-init` directory ownership.** Each control-plane service writes its own audit volume; `secret-proxy` image creates `/run/agent-session` owned by the service user. (Static fixes; must be confirmed on a Docker host per BACKLOG B4.)
- **HTTP service hardening.** Unified DNS-rebinding upstream connect helper in `egress-proxy`; hardened `Content-Length` parsing in `secret-proxy`, `egress-proxy`, and `canary-sink`.
- **Sanitization for public repository push.** Removed coauthored write-ups, historical summaries, internal credential-fingerprint checklists, individual author names, and lab RFC-1918 example IP; full-tree `tools/scan_sensitive.py .` now exits 0 with 0 blocking findings and is enforced as a hard gate in `make offline` and CI.
