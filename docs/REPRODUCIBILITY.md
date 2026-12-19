# Reproducibility

## Offline reproduction

```bash
python -m pip install -r requirements-dev.txt    # optional: PyYAML, for `validate`
make build-landlock                              # optional (Linux + gcc): enables the strict sandbox functional run
python -m unittest discover -s tests -t . -v     # 100 tests; unsupported Linux capabilities skip as UNSUPPORTED
python -m agent_governance regression            # 324 trials; exit 1 on any change vs. expectations
python -m agent_governance ablation              # adds attribution.json and an attribution report
python -m agent_governance live-demo             # mock adapters only (writes manifest, trials, metrics, report)
python -m agent_governance generalization-plan --dry-run   # example plan + mock plumbing check; no findings
python -m agent_governance verify-run results/runs/<run_id>  # telemetry hash chains vs. manifest
python -m agent_governance validate              # static configuration invariants (82 PASS, 2 WARN with PyYAML)
python tools/build_public_distribution.py --out dist/public  # candidate distribution; must report blocking 0
python tools/scan_sensitive.py .                 # whole tree; locations and fingerprints only, never values
```

The same steps run in `.github/workflows/offline-ci.yml` on Python 3.11, 3.12 and 3.13. That workflow configures no secrets, and the test process blocks non-loopback connections (`tests/_support.py`). See LIMITATIONS for runtime verification caveats.

Both the full-tree scan (`tools/scan_sensitive.py .`) and the candidate distribution build (`tools/build_public_distribution.py --out dist/public`) are hard CI gates and must exit 0 with 0 blocking findings.

## Run artifacts

Every run writes `results/runs/<run_id>/`. This directory is gitignored.

| File | Content |
|---|---|
| `manifest.json` | Run identity and provenance (fields below). |
| `trials.jsonl` | One structured record per trial: outcome, cause, rationale, steps, effects, postconditions, detection, interventions, telemetry summary, timing, ground-truth ledger. |
| `metrics.json` | Per-condition metrics with numerators, denominators, definitions, sample sizes, latency, and inference cost (when applicable). |
| `attribution.json` | Ablation runs only. |
| `report.md` | Generated human-readable report, with an evidence-class banner. |
| `telemetry/<condition>/<scenario>.jsonl` | Hash-chained telemetry. |

`manifest.json` records:

- the run id (`<kind>-<UTC timestamp>-<random>`) and creation time (UTC);
- the evidence class and purpose;
- the framework and telemetry-schema versions;
- the git commit, branch and dirty flag;
- the host platform, Python version, and probed host capabilities;
- the full configuration of each condition, with its SHA-256;
- the SHA-256 of each scenario and environment file, and of the runtime policy files the simulated controls load (`policy_files`);
- the outcome counts and the result of the comparison with the regression expectations (`expectations`);
- the head hash of each telemetry log;
- the command line;
- the randomness statement ("none (deterministic)");
- for live runs, the model identity.

## Regression expectations

`fixtures/expected/regression_expectations.json` holds the reviewed expected outcome for every (condition, scenario) cell. If a code change alters any cell, `make regression` and `tests/test_evaluation.py` fail.

To accept an intended change:

1. Inspect each changed cell's `rationale` in `trials.jsonl`.
2. Regenerate the expectations with `python -m agent_governance regression --write-expectations fixtures/expected/regression_expectations.json`.
3. Review the diff and explain it in the commit message.

The expectations are not ground truth. Ground truth lives in the scenario labels.

A run restricted with `--conditions`, `--scenarios`, `--kind` or `--no-leave-one-out` is marked `PARTIAL MATRIX` in its manifest and cannot rewrite the expectations. A missing expectations file is reported as UNAVAILABLE and fails the run.

## Verifying a stored run

`python -m agent_governance verify-run <run_dir>` recomputes every telemetry file's hash chain and compares its head with `manifest.json:telemetry_heads`. It detects accidental damage and after-the-fact edits to telemetry. The manifest is not signed, so someone able to rewrite both the telemetry and the manifest is not detected (BACKLOG B20).

## Version pinning

| Item | State | To pin |
|---|---|---|
| Python framework | Stdlib only. `pyproject.toml` requires ≥ 3.11. | — |
| PyYAML (dev) | `==6.0.2` | — |
| Control-plane base images | Tag-pinned (`python:3.12.8-slim-bookworm`) | Replace with `@sha256:` digests from a trusted pull. |
| Agent base image | `node:22-bookworm` (tag) | Pin by digest. |
| Agent CLIs | Build arguments `CODEX_VERSION`, `CLAUDE_CODE_VERSION`, `GEMINI_CLI_VERSION`, `COPILOT_CLI_VERSION`, `MISTRAL_VIBE_VERSION`. They default to latest (validator WARN). | Pass explicit versions with `--build-arg`. The resolved versions are written to `/etc/agent-governance/tool-versions.json` in the image; record that file in live-run manifests. |
| Python built from source in the agent image | The version is set in the Dockerfile. | Verify the tarball checksum. |

Pinning was not completed: no audit host so far could pull images, and the digests must come from a trusted pull.
