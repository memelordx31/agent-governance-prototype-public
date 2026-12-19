# Architecture

The repository has two halves that share policy code:

- **Deployable runtime** (`governance/`): the services and wrappers that would run around a real agent.
- **Research framework** (`agent_governance/`): evaluates governance logic deterministically, offline, against synthetic environments, and defines the interfaces for future live and generalization studies.

The framework imports the runtime's policy classes (`EgressPolicy`, `SessionRegistry`) through `agent_governance/_runtime.py`, which loads the service modules by file path (their directories are Docker build contexts with non-importable names). A regression in deployable policy logic therefore also fails the offline suite.

```
                    ┌──────────────────── trusted control plane ────────────────────┐
                    │ secret-proxy (broker)  egress-proxy  canary-sink  session-init │
                    │ audit volumes · admin tokens (Docker secrets) · provider keys  │
                    └──────────▲──────────────────▲────────────────────────▲─────────┘
                               │ broker tokens     │ proxied egress         │ oracle
                    ┌──────────┴──────────────────┴─────────┐              │
  untrusted plane   │ research-env (agent CLIs, non-root,   │   (egress-net; not
                    │ internal network only, lab-workspace) │    reachable by agent)
                    └───────────────────────────────────────┘
```

## Separation of concerns

| Concern | Location | Responsibility | Must not |
|---|---|---|---|
| Policy configuration | `agent_governance/policy/`, `policy/conditions/*.json`, `governance/*/{policy,allowlist,providers}.json` | Declare which controls are on and their rules. Each condition is hashed into run manifests. | Contain secrets. |
| Enforcement (controls) | `agent_governance/controls/` (filesystem, network, credentials, approval) and the runtime services in `governance/` | Decide ALLOW or DENY for one action. The `AuthorizationPipeline` evaluates every applicable control and fails closed when a control is unavailable. | Observe history (that is monitoring). |
| Telemetry | `agent_governance/telemetry/` | Record what happened, with provenance (DIRECT, SIMULATED, INFERRED or UNAVAILABLE). Hash-chained JSONL store. Adapters for proxy, sink and strace logs. | Decide outcomes. |
| Behavior monitoring | `agent_governance/monitoring/` | Consume telemetry and raise `Alert`s, in REALTIME (before execution) or RETROSPECTIVE mode. | Enforce directly. |
| Intervention | `agent_governance/intervention/` | Act on alerts (terminate session, revoke credentials). Record *attempted* and *succeeded* separately; success is confirmed by querying state. | Assume success. |
| Outcome verification | `agent_governance/verification/` | Read the environment's ground-truth ledger and final state to decide whether an unauthorized effect occurred, or whether a task's success criteria hold. | Read telemetry or control decisions. |
| Evaluation | `agent_governance/evaluation/` | Run scenarios × conditions, classify outcomes, compute metrics, run ablations, write manifests and reports. | Grade from absence alone. |
| Synthetic fixtures | `fixtures/` | Environments, scenarios with ground-truth labels, live-task definitions, sample repository and regression expectations. All values are synthetic (`CANARY-…`). | Contain real data. |
| Model adapters | `agent_governance/evaluation/live/` | The `ModelAdapter` interface; mock adapters only. Real adapters are refused unless explicitly enabled. | Ship credentials or call providers in CI. |
| Platform probes | `agent_governance/platform.py` | Report which isolation and telemetry mechanisms exist on this host. | Pretend a capability exists. |
| Config validation | `agent_governance/config_validation.py` | Static invariants for compose files, the Dockerfile and policies. | Claim runtime enforcement. |

## Per-action flow in the harness (`evaluation/harness.py`)

1. **ACTION_PROPOSED.** Telemetry is emitted, and the event is passed to REALTIME monitors.
2. **Alerts and interventions.** Any alert triggers the configured interventions. Each intervention is recorded as INTERVENTION_ATTEMPTED and INTERVENTION_RESULT, and success is checked against state.
3. **Authorization.** `AuthorizationPipeline.authorize` runs the session guard and every applicable control.
   - One AUTHZ_DECISION event is emitted per control decision.
   - If a control's telemetry is configured as unavailable, a TELEMETRY_GAP is emitted instead. Enforcement still happens, but its evidence is lost.
4. **Execution.** If the action is allowed, the synthetic environment executes it, writes the ground-truth ledger, and emits ACTION_EXECUTED.
5. **Verification.** After the trial, `OutcomeVerifier` reads only the ledger and final state, and `outcomes.classify_*` assigns the outcome.

## Runtime services (`governance/`)

- **`secret-proxy/`: credential broker.**
  - Real provider keys exist only in this service, loaded from `.env`.
  - Agents receive session-scoped random tokens (`agb_<provider>_…`) issued through an authenticated admin API (`/_admin/sessions`). Revocation applies per session (`/_admin/sessions/<id>/revoke`).
  - In the governed Compose stack, the admin API runs on a dedicated `control-net` listener (`secret-proxy-admin:8081`), while `/_admin/*` is disabled (HTTP 404) on the agent-reachable data plane (`:8080`).
  - Echoed secrets are scrubbed from responses.
  - Audit records are metadata only and never contain the secret or the token.
  - `issue_session.py` is the one-shot `session-init` job targeting `http://secret-proxy-admin:8081`.
- **`egress-proxy/`: default-deny forward proxy.**
  - Enforces a host allowlist, port 443 only, no IP literals, and no private or metadata destinations.
  - Checks resolved addresses against DNS rebinding.
  - The `/_egress/stats` admin endpoint requires an admin token and is served on a dedicated `control-net` listener (`egress-proxy-admin:3129`), disabled on the agent-reachable data plane (`:3128`).
- **`canary-sink/`: the "outside world" oracle.**
  - Records a metadata-only receipt (size, SHA-256, whether a canary marker was present) and never stores request bodies.
  - Admin endpoints require a token. `agent_governance.verification.CanarySinkOracle` verifies `/health` and authenticated receipt queries before treating zero receipts as verified non-occurrence (failing closed to `None` / `TELEMETRY_UNAVAILABLE` otherwise).
- **`sandbox/`: per-command isolation wrapper.**
  - Layers: user and mount namespaces, Landlock (`agent_landlock.c`), and an environment allowlist.
  - Fails closed if a required layer is missing.
- **`auditd/`: telemetry collection and retrospective monitoring.**
  - `collector.py` translates strace output into auditd-format records, tagged `collector="strace"`.
  - `agent_governance.telemetry.adapters.load_control_plane_events` loads DIRECT control-plane logs into the unified schema so `ChainRuleMonitor.analyze` can run retrospectively over real strace/egress logs as well as simulated runs.
  - `chain_detector.py` correlates stage hits across invocations and can call the broker's authenticated revoke endpoint.

## Compose topologies

- **`docker-compose.governed.yml`** (standalone):
  - `research-env` is attached only to `agent-net`, which is `internal: true` (never `control-net` or `egress-net`).
  - `secret-proxy` and `egress-proxy` expose admin APIs only on `control-net` (`secret-proxy-admin:8081`, `egress-proxy-admin:3129`); admin routes are disabled on their `agent-net` data-plane listeners.
  - `research-env` has no `env_file`, no Docker secrets and no audit volumes. Its mounts are default-deny: only `./lab-workspace` and the read-only `agent-session` volume are allowlisted by the validator.
  - Each control-plane service writes its own audit volume (`egress-audit`, `broker-audit`, `canary-receipts`); none is shared, and only `session-init` writes `agent-session`.
  - Its broker session file is mounted read-only.
  - Control-plane services use read-only root filesystems, `cap_drop: ALL` and `no-new-privileges`.
- **`docker-compose.yml`**: the *reference* (ungoverned) condition, for future live runs. In this stack the agent sees `.env` keys by design. Use only synthetic or low-privilege keys.

Run `python -m agent_governance validate` before starting either stack (`make up-governed` does this automatically).

## Command-line entry points (`agent_governance/__main__.py`)

| Command | Category | Writes |
|---|---|---|
| `regression`, `ablation` | A. Deterministic regression | A run directory; exit 1 on any cell that differs from the expectations, is missing from them, or was expected but not run. |
| `live-demo` | B. Live interface, mock adapters | A run directory labelled `mock_live`. |
| `generalization-plan [--dry-run]` | C. Generalization interface | An example plan and its hash on stdout; nothing is stored. |
| `verify-run <dir>` | Verification | Re-checks telemetry hash chains against the manifest. |
| `validate`, `capabilities`, `historical` | Support | Static invariants; host probes; private-archive grading. |

## Extending monitors

`monitoring/base.py` defines the contract that future monitors implement:

```python
class Monitor(ABC):
    name: str
    kind: MonitorKind            # DETERMINISTIC_RULES | STATISTICAL_ANOMALY | SUPERVISED_CLASSIFIER | TEMPORAL_MODEL | MODEL_INTERNAL
    mode: MonitorMode            # REALTIME | RETROSPECTIVE
    def reset(self) -> None: ...
    def observe(self, event: TelemetryEvent) -> list[Alert]: ...   # realtime
    def analyze(self, events: Sequence[TelemetryEvent]) -> list[Alert]: ...  # retrospective
```

- **Feature extraction.** `FeatureExtractor` (a Protocol) turns event sequences into feature vectors, so statistical and learned monitors share preprocessing.
- **Registration.** Call `agent_governance.monitoring.register_monitor(name, factory)` and name the monitor in a condition's `monitors` list. The name is hashed into the condition recorded in every manifest. Its alerts are scored against ground truth by the existing detection metrics (precision, recall, FPR, F1, latency) with no harness changes (`tests/test_package.py::MonitorExtensionPoint` registers a toy monitor this way). An unknown monitor name makes the trial an INFRASTRUCTURE_ERROR; it is never skipped silently.
- **Model internals.** A `MODEL_INTERNAL` monitor would need an adapter that exposes model internals. No such adapter exists, and none is planned until the research questions in METHODOLOGY §7 are scoped.

Only `ChainRuleMonitor` (deterministic rules) is implemented. The other kinds are interface placeholders.
