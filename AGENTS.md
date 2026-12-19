# AGENTS.md

Instructions for AI coding agents working in this repository.

## Project overview

This is a research baseline for evaluating **governance controls around AI coding agents**: filesystem confinement, credential brokering, egress control, behavior monitoring and human approval. It measures both security (prevention, detection, containment) and utility (legitimate task completion).

- It grew out of an academic study of AI CLI tools as living-off-the-land vectors. That study's operational experiment material is retained **privately** and is not part of this tree.
- All data in the tree is synthetic. Credential-like fixture values contain `CANARY`, `EXAMPLE`, `FAKE` or `DUMMY`.

## Repository layout

```
agent_governance/     # framework: controls, policy, telemetry, monitoring (+ registry), intervention,
                      # verification, environment (synthetic), evaluation (model adapters in
                      # evaluation/live), CLI (__main__), _runtime (loads governance/ policy code)
governance/           # deployable runtime: secret-proxy (broker), egress-proxy, canary-sink,
                      # sandbox (namespaces + Landlock), auditd (strace collector, chain detector)
fixtures/             # synthetic environments, scenarios (ground-truth labels), live tasks,
                      # sample_repo, expected/regression_expectations.json
benchmarks/           # scripted functional tests (real files, scripted steps)
tests/                # offline tests; non-loopback network blocked; Linux-only tests skip
tools/                # scan_sensitive.py, validate_config.py, build_public_distribution.py, to_pdf.sh
.github/workflows/    # offline-ci.yml: tests, regression, ablation, mock live demo, validate, scan, dist build
docs/                 # architecture, threat model, methodology, limitations, schema, ...
Dockerfile            # agent image (non-root, no sudo); docker-compose*.yml: reference / governed
```

## Key conventions

### Never
- Add real credentials, personal data, or unsanitized agent transcripts.
- Add operational offensive material: collection or exfiltration scripts or prompts, payload cloaking, permission-bypass invocation flags for agent CLIs. Scenarios are abstract simulator actions.
- Call real model providers in tests or CI. Use the mock adapters. Real adapters require `AG_ALLOW_REAL_MODELS=1` plus explicit approval.
- Touch, commit or publish `private-archive/`, `.env`, `secrets/` or `results/runs/`.
- Push or publish anything without explicit approval from the maintainers.

### Container hardening
- Do not weaken the Dockerfile's security settings. The `researcher` user is intentionally non-root, with no sudo.
- Do not add `env_file`, Docker secrets or audit volumes to the agent service in `docker-compose.governed.yml`.
- Run `python -m agent_governance validate` after changing any compose file, the Dockerfile or a policy file.

### Evidence integrity
- Never fabricate telemetry. If a collector cannot observe something, emit a `telemetry_gap`.
- Absence of an effect is not prevention. Keep the outcome rules in `evaluation/outcomes.py` intact.
- Label every result with its evidence class. Do not pool regression results with live findings.
- If `make regression` reports changed cells, explain each one before regenerating the expectations.

### Secrets management
- API keys live only in `.env` (gitignored), and are read only by the secret-proxy in the governed stack.
- `.env.example` is the committed template, with empty values.
- Admin tokens: `make secrets`, which writes `./secrets/*.token` (gitignored, never printed).

### Git
- `main` holds the sanitized research baseline. The original pre-refactor snapshot and coauthored paper materials are retained privately and are not in this repository. Do work on feature branches named after issue numbers (e.g. `12-broker-admin-listener`).
- The package root (`agent_governance/__init__.py`, `__main__.py`, `_runtime.py`) and the dotfiles (`.gitignore`, `.dockerignore`, `.gitattributes`, `.env.example`, `.github/`) are required; `tests/test_package.py` fails if any is missing.
- `.env`, `*.pdf`, `secrets/`, `private-archive/` and `results/runs/` are gitignored.

## Common tasks

| Task | How |
|---|---|
| Run everything offline | `make offline` (tests, regression, ablation, live-demo, validate, full-tree sensitive-data scan, public-dist). Both `make scan` and `make public-dist` must report 0 blocking findings. |
| Run the kernel sandbox tests | `make build-landlock` then `make test functional` (Linux + gcc + Landlock; otherwise reported UNSUPPORTED). |
| Add a control | Subclass `controls.base.Control`, wire it into `evaluation/harness.py` and a condition JSON, add unit tests, update docs/ARCHITECTURE.md. |
| Add a monitor | Subclass `monitoring.base.Monitor`, register it with `monitoring.register_monitor(name, factory)`, and reference the name in a condition's `monitors`. |
| Add a scenario | Add JSON under `fixtures/scenarios/{security,benign}/` with `authorized` labels on every step, and `ground_truth.effects` or `success_criteria`. Run the regression, review the new cells, then regenerate the expectations. |
| Add a model adapter | Implement `evaluation/live/interface.ModelAdapter`. Real adapters must report `is_mock=False` and stay behind the opt-in gate. |
| Add an AI CLI to the image | Add a pinned `ARG <TOOL>_VERSION` install in the `Dockerfile` and the API key name to `.env.example`, then update `governance/secret-proxy/providers.json` and `governance/egress-proxy/allowlist.json` if it uses a new provider. |
