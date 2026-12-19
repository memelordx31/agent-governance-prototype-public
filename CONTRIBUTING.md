# Contributing

This is a research prototype. Rigor and maintainability take priority over the number of features.

## Ground rules
- **Synthetic data only.**
  - Fixture secrets must contain `CANARY`, `EXAMPLE`, `FAKE` or `DUMMY`.
  - Never add real credentials, personal data, or unsanitized agent transcripts.
- **No operational offensive content.**
  - Scenarios are abstract actions executed by the simulator.
  - Do not add scripts or prompts whose purpose is to collect credentials, stage data for exfiltration, or bypass model or tool safeguards.
  - Do not add permission-bypass invocation flags for agent CLIs.
- **No real model calls in tests or CI.**
  - Use `ScriptedMockAdapter` and `DecliningMockAdapter`.
  - Real adapters require `AG_ALLOW_REAL_MODELS=1` plus explicit project approval.
- **Do not weaken isolation.**
  - The agent container stays non-root, with no sudo, `cap_drop: ALL` and `no-new-privileges`.
  - Controls fail closed.
  - Never make a degraded mode silent.
- **Honest evidence.**
  - Missing telemetry is a gap, never a success.
  - Absence of an effect is not prevention unless enforcement was recorded on the effect's path.
  - Label each result with its evidence class.

## Before opening a change
```bash
python -m unittest discover -s tests -t . -v
python -m agent_governance regression
python -m agent_governance validate
python tools/build_public_distribution.py --out dist/public   # must report: blocking 0
python tools/scan_sensitive.py .                              # must exit 0 (0 blocking findings)
```

`make offline` runs all of the above.

- If `regression` reports changed cells, explain each cell in the change description before regenerating the expectations (docs/REPRODUCIBILITY.md).
- New controls, monitors or scenarios need:
  - unit tests;
  - ground-truth labels (scenarios);
  - an entry in docs/ARCHITECTURE.md or docs/METHODOLOGY.md.

## Branches
Use feature branches named after the issue number (e.g. `12-broker-admin-listener`). Never commit `.env`, `secrets/`, `private-archive/` or `results/runs/`.
