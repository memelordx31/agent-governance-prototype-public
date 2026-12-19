# Prioritized backlog

- **P0**: blocks publication or invalidates claims.
- **P1**: needed before live-agent studies.
- **P2**: research extensions.
- **P3**: hygiene.

## P0
- **B1.** Confirm rotation/revocation of any historical lab credentials retained in the private archive. *(Owner: repository maintainers and contributors.)*
- **B2.** Encrypt or securely delete any local `private-archive/` copy once contributors agree. Never push it.
- **B3.** Obtain written contributor approval for formal publication, licensing (`LICENSE-PROPOSED.md`), and whether any privately retained write-ups or historical summaries should be added.
- **B4.** Complete Docker runtime verification on a Linux host with a Docker daemon and image-build access:
  - *(Verified Dec 2026)* `unshare --user --mount` credential hiding, `strace` -> unified `ChainRuleMonitor`, `agent_landlock.c` compilation, static Compose validation (82 PASS), and, on one kernel 6.18 host, Landlock enforcement plus 8/8 scripted workflows in the strict sandbox.
  - *(Remaining)* Build the images and run `make up-governed`. Confirm the two statically-fixed defects (AUDIT_FINDINGS §E2): both proxies write their own audit volume, and `session-init` can write the session volume. Inside `research-env`, verify there is no direct route out (`agent-net` is internal), that `control-net` admin listeners (`:8081`, `:3129`) and `canary-sink` are unreachable, and that the egress proxy blocks non-allowlisted CONNECTs. Repeat `KernelSandbox` with the helper as built in the agent image and on at least one other kernel. Record the results with the capability report.

## P1
- **B5.** Pin the base images by digest and the CLI versions by `--build-arg`, and record `/etc/agent-governance/tool-versions.json` in live-run manifests.
- **B6.** *(Completed Dec 2026)* Broker (`:8081`) and egress (`:3129`) admin APIs separated onto dedicated `control-net` listeners; admin routes disabled on data-plane ports; validated by `config_validation.py` and loopback tests.
- **B7.** Decide on a seccomp profile for the in-container sandbox, or document a host-sandbox deployment. Today the sandbox fails closed under Docker's default seccomp.
- **B8.** *(Completed Dec 2026)* `ChainRuleMonitor.analyze` now consumes DIRECT control-plane telemetry via `telemetry.adapters.load_control_plane_events` (verified with real `strace` + egress-proxy logs).
- **B9.** *(Completed Dec 2026)* Added `agent_governance.verification.CanarySinkOracle` with per-trial `/health` and authenticated receipt verification (returns `None` / `TELEMETRY_UNAVAILABLE` whenever unreachable or unauthenticated).
- **B10.** Write a real `ModelAdapter`, gated by `AG_ALLOW_REAL_MODELS=1`, with explicit approval for which provider and keys may be used. Restrict it to synthetic, low-privilege keys and the benign suite first.
- **B11.** *(Completed Dec 2026)* Expanded `benchmarks/scripted_functional.py` to 8 scenarios (`F01`–`F08`) including authorized loopback brokered API calls (`F06`), multi-step workflows (`F07`), and human approval requirements (`F08`).
- **B19.** Before any live *security* task: define how effect paths are established for model-chosen steps (e.g. data-flow labels in the environment ledger), so BLOCKED can be attributed in live mode. Today live trials record `effect_path_basis: any_unauthorized_step` and disclaim attribution.
- **B20.** Sign or externally anchor run manifests (e.g. write the manifest hash to an append-only log) so `verify-run` covers the manifest as well as the telemetry chains.
- **B21.** Record repetition index and seed per trial and add interval estimates (Wilson) to `metrics.py` when the first non-deterministic (live) study is run. (`run_live_eval` already records `repetition` and `seed`.)

## P2
- **B12.** Pre-register the first `GeneralizationStudyPlan` (cross-model; held-out model family) with its sample sizes justified by a power analysis.
- **B13.** Collect a feature-extraction baseline (`FeatureExtractor`) over the telemetry schema. Then compare a statistical monitor with the rule monitor on the benign and security suites at matched FPR (research question 1).
- **B14.** Add more benign workflows (dependency updates via a mirrored registry, notebook analysis, multi-repository refactors) to measure interference more finely.
- **B15.** Ingest kernel auditd records (`CAP_AUDIT_CONTROL`) as `direct/high` telemetry, alongside strace.

## P3
- **B16.** *(Completed Dec 2026)* Clarified `REDUNDANT_IN_COMBINED` wording in reports and methodology ("not necessary given the other controls").
- **B17.** *(Completed Dec 2026)* Closed the `ResourceWarning` from the egress test socket via `addCleanup`.
- **B22.** Verify the Python source tarball checksum in the agent `Dockerfile`.
- **B18.** Add type checking and linting (e.g. `mypy`, `ruff`) to CI once the dependency policy allows dev tools beyond PyYAML.
