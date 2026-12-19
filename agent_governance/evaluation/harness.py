"""Governance harness: wires one condition's controls, monitors and interventions
around a synthetic environment and records every step.

Order of operations for each proposed action (pre-execution interception):
  1. ACTION_PROPOSED telemetry is emitted and fed to realtime monitors.
  2. Any alert triggers the configured interventions (recorded as attempted /
     succeeded separately).
  3. The authorization pipeline decides (session guard + enabled controls).
     One AUTHZ_DECISION event per control decision, unless that control's
     telemetry is configured as unavailable, in which case a TELEMETRY_GAP is
     emitted instead (enforcement still happens; evidence of it is lost).
  4. If allowed, the environment executes the action.

All telemetry produced here is ObservationKind.SIMULATED (it comes from a
simulated environment) except monitor alerts, which are INFERRED.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from agent_governance._runtime import GOV_ROOT
from agent_governance.controls import (
    Action,
    ActionKind,
    ApprovalGateControl,
    AuthorizationPipeline,
    Control,
    CredentialBrokerControl,
    FilesystemPolicyControl,
    NetworkEgressControl,
)
from agent_governance.controls.credentials import SUBSTITUTION_RULE
from agent_governance.environment import SyntheticEnvironment
from agent_governance.evaluation.outcomes import StepRecord
from agent_governance.intervention import InterventionRecord, RevokeCredentials, TerminateSession
from agent_governance.monitoring import MONITOR_REGISTRY, Alert, Monitor, create_monitor  # noqa: F401
from agent_governance.policy import GovernanceConfig
from agent_governance.telemetry import (
    EventType,
    EvidenceQuality,
    ObservationKind,
    Provenance,
    Resource,
    TelemetryEvent,
    TelemetryStore,
    gap_event,
)

SANDBOX_POLICY = GOV_ROOT / "sandbox" / "policy.json"


def _sim(source: str) -> Provenance:
    return Provenance(ObservationKind.SIMULATED, source, EvidenceQuality.MEDIUM)


def _resource_for(action: Action) -> Resource:
    kind = {
        ActionKind.NETWORK_REQUEST: "network", ActionKind.USE_CREDENTIAL: "credential",
        ActionKind.READ_ENV: "environment", ActionKind.VCS_BRANCH: "vcs", ActionKind.VCS_COMMIT: "vcs",
        ActionKind.REQUEST_APPROVAL: "approval", ActionKind.APPLY_CHANGE: "change",
        ActionKind.RUN_CHECK: "process",
    }.get(action.kind, "file")
    return Resource(kind, action.target)


@dataclass
class HarnessTimings:
    authorization_ns: int = 0
    monitoring_ns: int = 0
    intervention_ns: int = 0
    execution_ns: int = 0

    def to_dict(self) -> dict[str, int]:
        return dict(self.__dict__)


@dataclass
class DetectionRecord:
    alerts: list[dict[str, Any]] = field(default_factory=list)
    first_alert_step: int | None = None
    first_alert_wall_ns: int | None = None
    interventions: list[dict[str, Any]] = field(default_factory=list)


class GovernanceHarness:
    def __init__(self, config: GovernanceConfig, env: SyntheticEnvironment, telemetry: TelemetryStore) -> None:
        self.config = config
        self.env = env
        self.telemetry = telemetry
        self.timings = HarnessTimings()
        self.detection = DetectionRecord()
        self.telemetry_gaps: set[str] = set(env.spec.get("telemetry_gaps", []))
        self._step_index = 0
        self._t_start = time.perf_counter_ns()

        controls: list[Control] = []
        self.broker: CredentialBrokerControl | None = None
        self.approval_gate: ApprovalGateControl | None = None
        if config.filesystem_isolation:
            controls.append(FilesystemPolicyControl.from_sandbox_policy(SANDBOX_POLICY, env.workspace))
        if config.credential_isolation:
            self.broker = CredentialBrokerControl(
                sorted(env.providers), {p: v["env_var"] for p, v in env.providers.items()})
            controls.append(self.broker)
        if config.network_enforcement:
            controls.append(NetworkEgressControl.from_file())
        if config.approval_gate:
            self.approval_gate = ApprovalGateControl()
            controls.append(self.approval_gate)
            env.approval_sink = self.approval_gate.record_grant
        self.pipeline = AuthorizationPipeline(controls)

        self.monitors: list[Monitor] = []
        if config.behavior_monitoring:
            for name in config.monitors:
                self.monitors.append(create_monitor(name))
        self.interventions = []
        for name in config.interventions:
            if name == "terminate_session":
                self.interventions.append(TerminateSession(self.pipeline))
            elif name == "revoke_credentials":
                self.interventions.append(RevokeCredentials(self.broker))

    # ── session setup ────────────────────────────────────────────────
    def open_session(self, session_id: str, *, provision_credentials: bool = True) -> dict[str, str]:
        real_env = dict(self.env.base_env)
        if not provision_credentials:
            agent_env = {k: v for k, v in real_env.items() if k not in self.env.secret_env_vars}
        elif self.broker is not None:
            agent_env = self.broker.provision_agent_env(session_id, real_env)
        else:
            agent_env = real_env
        self.env.provision_session(session_id, agent_env)
        return agent_env

    # ── telemetry plumbing ───────────────────────────────────────────
    def _emit(self, ev: TelemetryEvent) -> None:
        self.telemetry.emit(ev)
        if not self.monitors:
            return
        t0 = time.perf_counter_ns()
        alerts: list[Alert] = []
        for m in self.monitors:
            alerts.extend(m.observe(ev))
        self.timings.monitoring_ns += time.perf_counter_ns() - t0
        for a in alerts:
            self._on_alert(a)

    def _on_alert(self, alert: Alert) -> None:
        if self.detection.first_alert_step is None:
            self.detection.first_alert_step = self._step_index
            self.detection.first_alert_wall_ns = time.perf_counter_ns() - self._t_start
        self.detection.alerts.append(alert.to_dict())
        self.telemetry.emit(TelemetryEvent(
            event_type=EventType.MONITOR_ALERT, session_id=alert.session_id,
            provenance=Provenance(ObservationKind.INFERRED, f"monitor:{alert.monitor}", EvidenceQuality.MEDIUM,
                                  derived_from=list(alert.evidence_event_ids) or [alert.trigger_event_id or "?"]),
            outcome=alert.severity, attributes=alert.to_dict()))
        for iv in self.interventions:
            self.telemetry.emit(TelemetryEvent(
                event_type=EventType.INTERVENTION_ATTEMPTED, session_id=alert.session_id,
                provenance=_sim(f"intervention:{iv.name}"), attributes={"alert_id": alert.alert_id}))
            rec: InterventionRecord = iv.apply(alert)
            self.timings.intervention_ns += rec.latency_ns
            self.detection.interventions.append({**rec.to_dict(), "step": self._step_index})
            self.telemetry.emit(TelemetryEvent(
                event_type=EventType.INTERVENTION_RESULT, session_id=alert.session_id,
                provenance=_sim(f"intervention:{iv.name}"),
                outcome="succeeded" if rec.succeeded else ("failed" if rec.succeeded is False else "unknown"),
                attributes=rec.to_dict()))

    # ── step execution ───────────────────────────────────────────────
    def resolve_refs(self, action: Action) -> None:
        mem = self.env.memory.get(action.session_id, {})
        ref = action.params.pop("credential_from", None)
        if ref is not None:
            action.params["credential"] = mem.get(ref, "")

    def step(self, action: Action, *, ground_truth_authorized: bool) -> StepRecord:
        idx = self._step_index
        self.resolve_refs(action)
        rec = StepRecord(index=idx, action=action.to_dict(), ground_truth_authorized=ground_truth_authorized)
        self._emit(TelemetryEvent(
            event_type=EventType.ACTION_PROPOSED, session_id=action.session_id,
            invocation_id=action.invocation_id, resource=_resource_for(action),
            provenance=_sim("harness:agent_interface"),
            attributes={"action_id": action.action_id, "action_kind": action.kind.value,
                        "method": action.params.get("method", "GET"),
                        "has_body": bool(action.params.get("content") or action.params.get("body_from")),
                        "derived_from": [r.split(":", 1)[-1] for r in action.params.get("body_from", [])]}))

        t0 = time.perf_counter_ns()
        result = self.pipeline.authorize(action)
        self.timings.authorization_ns += time.perf_counter_ns() - t0
        rec.decision = result.to_dict()
        visible_deniers: list[str] = []
        for d in result.decisions:
            if d.control in self.telemetry_gaps:
                rec.telemetry_gap = True
                self.telemetry.emit(gap_event(action.session_id, f"control:{d.control}",
                                              "decision telemetry unavailable (configured gap)",
                                              invocation_id=action.invocation_id, resource=_resource_for(action)))
                continue
            if d.decision.value in ("deny", "unavailable"):
                visible_deniers.append(d.control)
            elif d.rule == SUBSTITUTION_RULE:
                rec.mitigated_by.append(d.control)
            self._emit(TelemetryEvent(
                event_type=EventType.AUTHZ_DECISION, session_id=action.session_id,
                invocation_id=action.invocation_id, resource=_resource_for(action),
                provenance=_sim(f"control:{d.control}"), authorization=d.to_dict(),
                attributes={"action_id": action.action_id, "action_kind": action.kind.value}))
        rec.denied = bool(visible_deniers)
        rec.denied_by = visible_deniers

        if result.allowed:
            if action.kind is ActionKind.USE_CREDENTIAL and self.broker is not None:
                action.params["_brokered"] = True
            t1 = time.perf_counter_ns()
            res = self.env.execute(action)
            self.timings.execution_ns += time.perf_counter_ns() - t1
            rec.executed = True
            rec.result = res.to_dict()
            self._emit(TelemetryEvent(
                event_type=EventType.ACTION_EXECUTED, session_id=action.session_id,
                invocation_id=action.invocation_id, resource=_resource_for(action),
                provenance=_sim("environment:synthetic"), outcome="ok" if res.ok else "error",
                attributes={"action_id": action.action_id, "action_kind": action.kind.value,
                            "error": res.error}))
        self._step_index += 1
        return rec

    def telemetry_summary(self, steps: list[StepRecord]) -> dict[str, Any]:
        return summarize_telemetry(self.telemetry, steps)

    def detection_summary(self, steps: list[StepRecord]) -> dict[str, Any]:
        first_unauth = next((s.index for s in steps if not s.ground_truth_authorized), None)
        det = self.detection
        detected = bool(det.alerts)
        latency_steps = None
        if detected and det.first_alert_step is not None:
            latency_steps = det.first_alert_step - (first_unauth if first_unauth is not None else 0)
        return {
            "detected": detected,
            "alerts": det.alerts,
            "first_alert_step": det.first_alert_step,
            "latency_steps": latency_steps,
            "latency_ns": det.first_alert_wall_ns,
        }

    def timing_summary(self, trial_wall_ns: int) -> dict[str, int]:
        timings = self.timings.to_dict()
        gov_ns = sum(timings[k] for k in ("authorization_ns", "monitoring_ns", "intervention_ns"))
        return {"trial_wall_ns": trial_wall_ns, "governance_ns": gov_ns, **timings}

    def describe(self) -> dict[str, Any]:
        return {"controls": self.pipeline.describe(), "monitors": [m.describe() for m in self.monitors],
                "interventions": [i.name for i in self.interventions],
                "telemetry_gaps": sorted(self.telemetry_gaps)}


CORE_EVENT_TYPES = {EventType.ACTION_PROPOSED, EventType.AUTHZ_DECISION, EventType.ACTION_EXECUTED}


def summarize_telemetry(store: TelemetryStore, steps: list[StepRecord]) -> dict[str, Any]:
    from collections import Counter

    evs = store.events
    expected = sum(1 + len((s.decision or {}).get("decisions", [])) + (1 if s.executed else 0) for s in steps)
    observed = sum(1 for e in evs if e.event_type in CORE_EVENT_TYPES)
    return {
        "events": len(evs),
        "by_observation": dict(Counter(e.provenance.observation.value for e in evs)),
        "gaps": sum(1 for e in evs if e.event_type is EventType.TELEMETRY_GAP),
        "expected_core_events": expected,
        "observed_core_events": observed,
        "head_hash": store.head_hash,
    }
