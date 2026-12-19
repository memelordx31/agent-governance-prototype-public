# Telemetry schema (version 1.0)

The schema is designed to be a stable substrate for future monitors, including statistical and learned ones. Its two goals are that every record says **how we know** what it reports, and that **missing data is explicit**.

- Source of truth: `agent_governance/telemetry/schema.py`
- Machine-readable schema: `docs/telemetry-event.schema.json`
- Store: `agent_governance/telemetry/store.py`

## Event fields

| Field | Meaning |
|---|---|
| `schema_version` | `"1.0"`. Bump the minor version for additive fields, and the major version for breaking changes. |
| `event_id` | Random unique id. |
| `timestamp` | ISO-8601 UTC wall clock at emission (or the source log's timestamp, for adapted logs). |
| `monotonic_ns` | Optional monotonic clock, for latency computation within a run. |
| `session_id` | Agent session. Required. |
| `invocation_id` | One CLI invocation or tool call within a session. |
| `event_type` | One of: action_proposed, authz_decision, action_executed, effect_observed, monitor_alert, intervention_attempted, intervention_result, task_result, telemetry_gap, infra_error, syscall, egress_request, credential_use, model_inference. |
| `resource` | `{kind, identifier}`, e.g. `{file, /workspace/a.py}` or `{network, host:443}`. |
| `authorization` | `{decision: allow, deny, not_evaluated or unavailable; control; rule; reason}`. |
| `outcome` | Event-specific outcome string (e.g. `forwarded`, `refused`, `canary_received`). |
| `provenance.observation` | `direct`, `simulated`, `inferred` or `unavailable`. |
| `provenance.collection_source` | Producing component (e.g. `egress-proxy`, `harness:agent_interface`, `strace`). |
| `provenance.evidence_quality` | `high`, `medium`, `low` or `none`. |
| `provenance.verified` | True only for DIRECT records from an enforcement point. |
| `provenance.derived_from` | Source event ids (required for `inferred`). |
| `provenance.gap_reason` | Why telemetry is missing (required for `unavailable`). |
| `attributes` | Event-type-specific details. Never contains secret values or request bodies. |

## Invariants (enforced on every write)

- Only `direct` events may set `verified=true`.
- `inferred` events must cite `derived_from`.
- `unavailable` events must have a `gap_reason` and `evidence_quality=none`.
- `telemetry_gap` events must use `observation=unavailable`.
- `simulated` events cannot claim `high` quality.
- The authorization decision must be a valid enum value.

## Provenance by source

| Source | Observation | Quality | Verified |
|---|---|---|---|
| Synthetic harness (deterministic suite, mock live runs) | simulated | medium | no |
| Egress proxy decision log | direct | high | yes |
| Broker (secret-proxy) decision log | direct | high | yes |
| Canary-sink receipt | direct | high | yes |
| strace-derived syscall record | direct | medium | no |
| Kernel auditd record (not collected yet) | direct | high | no |
| Monitor alert | inferred | per monitor | no |
| Missing collector, unparseable line, or control telemetry disabled | unavailable | none | no |

Adapters for the direct sources are in `agent_governance/telemetry/adapters.py`. A malformed source line becomes a `telemetry_gap` event; it is never skipped silently.

## Storage

The store is JSONL, one record per line:

```
{"seq", "prev_hash", "hash", "event"}
```

`hash` is the SHA-256 of the canonical JSON of `{seq, prev_hash, event}`.

- `verify_chain(path)` detects edits, deletions and reordering.
- The store refuses to append to a log whose chain does not verify.

The hash chain provides tamper *evidence*, not tamper *resistance*. An attacker who can rewrite the whole file can recompute the chain. Logs must therefore be stored outside agent-writable locations; the governed compose file does this.

## Guidance for ML use

- Filter on `provenance.observation` before training. Never mix `simulated` events into evaluation of a model meant for `direct` telemetry without saying so.
- Treat `telemetry_gap` events as missingness indicators, not as negatives.
- Ground-truth labels live in scenario fixtures and trial records (`steps[*].ground_truth_authorized`, `effects`), never in the telemetry itself. This prevents label leakage into features.
