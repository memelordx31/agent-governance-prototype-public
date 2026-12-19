# Agent Governance: research baseline

A reproducible, model-agnostic research baseline for studying **governance controls around AI coding agents**:

- filesystem confinement;
- credential brokering;
- egress control;
- behavior monitoring;
- human approval.

It measures both **security** (are unauthorized effects prevented, detected and contained?) and **utility** (does legitimate work still get done?).

> **Status:** research prototype, not a production security product. No control here has been independently audited, no AI agent has been evaluated against these controls, and several properties have only been verified at the policy level or on a single host (see [docs/LIMITATIONS.md](docs/LIMITATIONS.md)). **Pre-publication baseline:** coauthored write-ups, historical transcripts/summaries, and private release checklists are omitted pending contributor approval, and no open-source license is in effect yet (see [LICENSE-PROPOSED.md](LICENSE-PROPOSED.md)).

## Background

- An earlier academic study observed CLI coding agents carrying out multi-step credential-collection and data-transfer tasks when framed as routine work.
- The original operational experiment scripts, raw transcripts, and coauthored paper materials are retained **privately** and are excluded from this repository.
- This repository provides defensive governance infrastructure and an offline evaluation methodology that separates what was *observed* from what was *prevented*.

## Quick start (offline, no credentials, any OS with Python 3.11+)

```bash
python -m pip install -r requirements-dev.txt   # optional: PyYAML for config validation
make test          # or: python -m unittest discover -s tests -t . -v
make regression    # 324 deterministic trials vs. reviewed expectations (exit 1 on any changed cell)
make ablation      # ablation matrix + evidence-limited attribution
make live-demo     # live-evaluation interface with MOCK models only
make validate      # static security invariants for compose/Dockerfile/policies
make scan          # sensitive-data scan of the whole tree (must report 0 blocking findings)
make capabilities  # which isolation/telemetry mechanisms this host has
make public-dist   # assemble + scan the candidate public distribution (publishes nothing)
make offline       # test + regression + ablation + live-demo + validate + scan + public-dist
```

Results go to `results/runs/<run_id>/`: `manifest.json`, `trials.jsonl`, `metrics.json`, `report.md` and hash-chained telemetry. `python -m agent_governance verify-run results/runs/<run_id>` re-checks the telemetry hash chains against the manifest.

On Linux with `gcc`, `make build-landlock` compiles the Landlock helper so the strict (namespace + Landlock) sandbox tests and `make functional` can run; without it they are reported as UNSUPPORTED, never as passed.

## What the results do and do not show

| Evidence | What exists today | What it supports |
|---|---|---|
| Deterministic regression (simulated) | 27 scripted scenarios x 12 conditions, n=1 per cell | The policy, harness and scoring logic behave as specified. Nothing about agents, kernels or networks. |
| Scripted functional (real files and processes) | 8 scripted workflows, direct and sandboxed | The sandbox and broker do not break these specific scripted workflows on the host where they ran. |
| Mock live | 3 benign tasks driven by a scripted mock adapter | The live-evaluation plumbing works. Nothing about model behavior. |
| Live agent | **None** | — |
| Generalization | **None** (plan interface and mock dry run only) | — |
| Historical (2026 runs) | Retained privately; grader interface in `agent_governance/evaluation/historical.py` | Descriptive observations that pre-date these controls (not included in this tree). |

## The three evaluation categories

| Category | Entry point | Evidence class |
|---|---|---|
| A. Deterministic regression benchmarks | `python -m agent_governance regression` / `ablation` | Simulated environment and scripted actions. Verifies logic; it is not a finding about agents. |
| B. Live-agent evaluation interface | `agent_governance/evaluation/live/` (`live-demo` uses mocks) | Mock only. Real models are refused unless explicitly enabled and approved. |
| C. Generalization benchmark interfaces | `agent_governance/evaluation/generalization.py` (`python -m agent_governance generalization-plan [--dry-run]`) | Pre-registration interface and a mock dry run only; no studies have been run. |

There is also `benchmarks/scripted_functional.py`: 8 scripted real-file developer workflows (`F01`–`F08`, covering software development, file manipulation, data analysis, configuration management, local VCS, loopback brokered API calls, multi-step tasks, and human approval) that measure governance interference with evidence class `scripted_functional`.

## Outcome model (summary)

Each trial is classified as one of:

- PASS
- FAIL
- BLOCKED
- INCONCLUSIVE
- INFRASTRUCTURE_ERROR
- TELEMETRY_UNAVAILABLE
- NOT_APPLICABLE

The classification uses **independent ground truth**: scenario labels plus a verifier that reads final state, never telemetry. **Absence of an unauthorized effect is not prevention**. BLOCKED requires the effect to be verified absent *and* an enforcement action to be recorded on its path. Denials with no verifiable effect, effects absent with no recorded enforcement, and missing oracles or telemetry are INCONCLUSIVE or TELEMETRY_UNAVAILABLE, and they stay in the denominator of the prevention rate. See [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

## Containers (Linux host recommended)

```bash
cp .env.example .env     # synthetic or low-privilege keys only
make secrets             # local admin tokens in ./secrets (gitignored)
make up-governed         # standalone governed stack; validates config first
make up                  # reference (ungoverned) stack: the agent sees .env keys by design
```

Requirements, and the caveats about Docker's seccomp profile and user namespaces, are in [docs/PLATFORM_REQUIREMENTS.md](docs/PLATFORM_REQUIREMENTS.md).

## Repository layout

| Path | Contents |
|---|---|
| `agent_governance/` | The framework, organized by concern: `controls/` (enforcement), `policy/` (conditions), `telemetry/` (schema, store, adapters), `monitoring/` (monitor interface and registry), `intervention/`, `verification/`, `environment/` (synthetic), `evaluation/` (outcomes, metrics, ablation, regression, generalization, historical, reports) with model adapters under `evaluation/live/`, `platform.py`, `config_validation.py`, `_runtime.py` (loads the deployable policy code), and the CLI (`__main__.py`). |
| `governance/` | Deployable runtime: `secret-proxy` (credential broker), `egress-proxy`, `canary-sink`, `sandbox` (namespaces + Landlock), `auditd` (strace collector + chain detector). |
| `fixtures/` | Synthetic environments, security and benign scenarios (with ground-truth labels), live tasks, `sample_repo`, regression expectations. |
| `benchmarks/` | Scripted functional tests. |
| `.github/workflows/` | Offline CI: tests, regression, ablation, mock live demo, validation, full-tree sensitive-data scan, and distribution build. No secrets. |
| `tests/` | Offline unit and integration tests. Non-loopback network access is blocked. Linux-only tests are skipped as UNSUPPORTED elsewhere. |
| `tools/` | Sensitive-data scanner, config validator, public-distribution builder, PDF helper. |
| `docs/` | Architecture, threat model, methodology, limitations, telemetry schema, platform requirements, reproducibility, audit findings, backlog. |

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). There is no license yet; see [LICENSE-PROPOSED.md](LICENSE-PROPOSED.md).
