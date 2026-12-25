"""Structured value models for the advisory Battery Policy Engine (Phase 6).

All models are immutable and JSON-serializable through ``to_dict()``. The
policy engine only produces proposals: ``execution_performed`` is always
``False`` and no system setting, device, or hardware is touched.
"""

from dataclasses import dataclass, field
from typing import Any

from batteryos.intelligence import EvidenceReference
from batteryos.policy.thresholds import PolicyThresholds

SCHEMA_VERSION = 1
SCOPE = "battery_policy_advisory_only"

PROFILE_BATTERY_SAVER = "battery_saver"
PROFILE_BALANCED = "balanced"
PROFILE_PERFORMANCE = "performance"
PROFILES = (PROFILE_BATTERY_SAVER, PROFILE_BALANCED, PROFILE_PERFORMANCE)
DEFAULT_PROFILE = PROFILE_BALANCED

ACTION_ENERGY_SAVING = "energy_saving_advisory"
ACTION_BALANCED = "balanced_advisory"
ACTION_PERFORMANCE = "performance_advisory"
ACTION_CONSERVATIVE = "conservative_caution"
ACTION_DEFER = "defer_decision"
ACTION_VERIFY = "verify_telemetry"
ACTIONS = (
    ACTION_ENERGY_SAVING,
    ACTION_BALANCED,
    ACTION_PERFORMANCE,
    ACTION_CONSERVATIVE,
    ACTION_DEFER,
    ACTION_VERIFY,
)
RECOMMENDATION_ACTIONS = (
    ACTION_ENERGY_SAVING,
    ACTION_BALANCED,
    ACTION_PERFORMANCE,
    ACTION_CONSERVATIVE,
)
ALWAYS_ALLOWED_ACTIONS = (ACTION_DEFER, ACTION_VERIFY)

DECISION_STATUS_RECOMMENDATION = "recommendation"
DECISION_STATUS_DEFERRED = "deferred"
DECISION_STATUSES = (DECISION_STATUS_RECOMMENDATION, DECISION_STATUS_DEFERRED)

PRIORITY_HIGH_TEMPERATURE = 100
PRIORITY_INVALID_TELEMETRY = 100
PRIORITY_LOW_BATTERY = 90
PRIORITY_EVIDENCE_DEFER = 80
PRIORITY_CONSTRAINT_DEFER = 80
PRIORITY_SAVER_BASE = 60
PRIORITY_BALANCED_BASE = 50
PRIORITY_PERFORMANCE_BASE = 40

TRIGGER_LOW_BATTERY = "low_battery"
TRIGGER_LOW_RUNTIME = "low_runtime"
TRIGGER_HIGH_TEMPERATURE = "high_temperature"
TRIGGER_HIGH_POWER = "high_power"
TRIGGER_BASELINE_REGRESSION = "baseline_power_regression"
TRIGGERS = (
    TRIGGER_LOW_BATTERY,
    TRIGGER_LOW_RUNTIME,
    TRIGGER_HIGH_TEMPERATURE,
    TRIGGER_HIGH_POWER,
    TRIGGER_BASELINE_REGRESSION,
)

ACTION_TITLES = {
    ACTION_ENERGY_SAVING: "Energy-saving advisory",
    ACTION_BALANCED: "Balanced-operation advisory",
    ACTION_PERFORMANCE: "Performance-priority advisory",
    ACTION_CONSERVATIVE: "Conservative caution advisory",
    ACTION_DEFER: "Defer policy recommendation",
    ACTION_VERIFY: "Verify telemetry before policy evaluation",
}
ACTION_BEHAVIOURS = {
    ACTION_ENERGY_SAVING: (
        "Favor lower discretionary energy use where the user can do so manually; "
        "BatteryOS only recommends this and changes no system settings."
    ),
    ACTION_BALANCED: (
        "Maintain balanced operation between runtime and responsiveness; no system "
        "setting is changed automatically."
    ),
    ACTION_PERFORMANCE: (
        "Prioritize performance while respecting hard safety constraints; BatteryOS "
        "only recommends this and changes no system settings."
    ),
    ACTION_CONSERVATIVE: (
        "Reduce workload and allow thermal or battery conditions to recover; this is "
        "a recommendation only and no hardware action is performed."
    ),
    ACTION_DEFER: (
        "Do not issue a profile recommendation until valid, higher-quality evidence "
        "is available; no measurement is assumed."
    ),
    ACTION_VERIFY: (
        "Re-collect and validate telemetry before making any policy recommendation."
    ),
}
ACTION_BASE_PRIORITIES = {
    ACTION_CONSERVATIVE: PRIORITY_HIGH_TEMPERATURE,
    ACTION_VERIFY: PRIORITY_INVALID_TELEMETRY,
    ACTION_DEFER: PRIORITY_EVIDENCE_DEFER,
    ACTION_ENERGY_SAVING: PRIORITY_SAVER_BASE,
    ACTION_BALANCED: PRIORITY_BALANCED_BASE,
    ACTION_PERFORMANCE: PRIORITY_PERFORMANCE_BASE,
}


@dataclass(frozen=True)
class ProfileDefinition:
    """Documented built-in policy profile."""

    profile: str
    title: str
    objectives: tuple[str, ...]
    trigger_conditions: tuple[str, ...]
    priority: int
    preferred_action: str
    default_decision_code: str
    constraints: tuple[str, ...]
    trade_offs: tuple[str, ...]
    evidence_requirements: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "title": self.title,
            "objectives": list(self.objectives),
            "trigger_conditions": list(self.trigger_conditions),
            "priority": self.priority,
            "preferred_action": self.preferred_action,
            "default_decision_code": self.default_decision_code,
            "constraints": list(self.constraints),
            "trade_offs": list(self.trade_offs),
            "evidence_requirements": list(self.evidence_requirements),
        }


@dataclass(frozen=True)
class UserPreferences:
    """User-selected profile and optional soft requests."""

    profile: str = DEFAULT_PROFILE
    battery_saver_requested: bool = False
    performance_requested: bool = False
    requested_action: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "battery_saver_requested": self.battery_saver_requested,
            "performance_requested": self.performance_requested,
            "requested_action": self.requested_action,
        }


@dataclass(frozen=True)
class OperatingConstraints:
    """Hard/soft capability and reliability constraints supplied by the caller."""

    supported_actions: tuple[str, ...] = RECOMMENDATION_ACTIONS
    supported_profiles: tuple[str, ...] = PROFILES
    require_kernel_reported_for_safety: bool = True
    performance_requires_high_evidence: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "supported_actions": list(self.supported_actions),
            "supported_profiles": list(self.supported_profiles),
            "require_kernel_reported_for_safety": self.require_kernel_reported_for_safety,
            "performance_requires_high_evidence": self.performance_requires_high_evidence,
        }


@dataclass(frozen=True)
class DecisionReason:
    """One structured reason contributing to a policy decision."""

    code: str
    message: str
    kind: str = "explanation"

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "message": self.message, "kind": self.kind}


@dataclass(frozen=True)
class RejectedAction:
    """Explicitly rejected action or preference request with a documented reason."""

    target: str
    target_type: str
    source: str
    reason_code: str
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "target_type": self.target_type,
            "source": self.source,
            "reason_code": self.reason_code,
            "reason": self.reason,
        }


@dataclass(frozen=True)
class PolicyConflict:
    """One resolved conflict between safety, evidence, profile, and preferences."""

    code: str
    severity: str
    description: str
    resolution: str
    accepted: Any = None
    rejected: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "description": self.description,
            "resolution": self.resolution,
            "accepted": self.accepted,
            "rejected": list(self.rejected),
        }


@dataclass(frozen=True)
class PolicyState:
    """Caller-carried policy state used for hysteresis and minimum persistence."""

    profile: str = DEFAULT_PROFILE
    active_action: str = ACTION_DEFER
    active_decision_code: str = "policy.evidence.insufficient"
    consecutive_active: int = 0
    active_triggers: tuple[str, ...] = ()
    source_run_id: Any = None
    stale: bool = False
    active_priority: int = 0
    active_title: str = ""
    active_behaviour: str = ""
    active_status: str = DECISION_STATUS_DEFERRED
    active_confidence: str = "insufficient"

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile": self.profile,
            "active_action": self.active_action,
            "active_decision_code": self.active_decision_code,
            "consecutive_active": self.consecutive_active,
            "active_triggers": list(self.active_triggers),
            "source_run_id": self.source_run_id,
            "stale": self.stale,
            "active_priority": self.active_priority,
            "active_title": self.active_title,
            "active_behaviour": self.active_behaviour,
            "active_status": self.active_status,
            "active_confidence": self.active_confidence,
        }


@dataclass(frozen=True)
class PolicyDecision:
    """One advisory policy recommendation with full explainability."""

    decision_code: str
    profile: str
    action_category: str
    priority: int
    title: str
    recommended_behaviour: str
    decision_status: str
    triggering_conditions: tuple[str, ...]
    constraints_applied: tuple[str, ...]
    evidence: tuple[EvidenceReference, ...]
    confidence: str
    trade_offs: tuple[str, ...]
    reasons: tuple[DecisionReason, ...]
    rejected_alternatives: tuple[RejectedAction, ...]
    limitations: tuple[str, ...]
    assumptions: tuple[str, ...]
    previous_action: Any = None
    is_change_from_previous: bool = False
    hysteresis_applied: bool = False
    persistence_held: bool = False
    pending_action: Any = None
    pending_decision_code: Any = None
    execution_performed: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision_code": self.decision_code,
            "profile": self.profile,
            "action_category": self.action_category,
            "priority": self.priority,
            "title": self.title,
            "recommended_behaviour": self.recommended_behaviour,
            "decision_status": self.decision_status,
            "triggering_conditions": list(self.triggering_conditions),
            "constraints_applied": list(self.constraints_applied),
            "evidence": [item.to_dict() for item in self.evidence],
            "confidence": self.confidence,
            "trade_offs": list(self.trade_offs),
            "reasons": [item.to_dict() for item in self.reasons],
            "rejected_alternatives": [item.to_dict() for item in self.rejected_alternatives],
            "limitations": list(self.limitations),
            "assumptions": list(self.assumptions),
            "previous_action": self.previous_action,
            "is_change_from_previous": self.is_change_from_previous,
            "hysteresis_applied": self.hysteresis_applied,
            "persistence_held": self.persistence_held,
            "pending_action": self.pending_action,
            "pending_decision_code": self.pending_decision_code,
            "execution_performed": self.execution_performed,
        }


@dataclass(frozen=True)
class StabilityAssessment:
    """Deterministic explanation of hysteresis and minimum-persistence handling."""

    previous_state_status: str
    previous_action: Any
    previous_decision_code: Any
    previous_consecutive_active: Any
    effective_action: str
    effective_decision_code: str
    consecutive_active: int
    pending_action: Any
    pending_decision_code: Any
    changed_from_previous: bool
    hysteresis_applied: bool
    persistence_held: bool
    active_triggers: tuple[str, ...]
    notes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "previous_state_status": self.previous_state_status,
            "previous_action": self.previous_action,
            "previous_decision_code": self.previous_decision_code,
            "previous_consecutive_active": self.previous_consecutive_active,
            "effective_action": self.effective_action,
            "effective_decision_code": self.effective_decision_code,
            "consecutive_active": self.consecutive_active,
            "pending_action": self.pending_action,
            "pending_decision_code": self.pending_decision_code,
            "changed_from_previous": self.changed_from_previous,
            "hysteresis_applied": self.hysteresis_applied,
            "persistence_held": self.persistence_held,
            "active_triggers": list(self.active_triggers),
            "notes": list(self.notes),
        }


@dataclass(frozen=True)
class PolicyEvaluationContext:
    """Complete input context for one deterministic policy evaluation."""

    report: Any
    preferences: UserPreferences = field(default_factory=UserPreferences)
    constraints: OperatingConstraints = field(default_factory=OperatingConstraints)
    thresholds: PolicyThresholds = field(default_factory=PolicyThresholds)
    previous_state: PolicyState | None = None

    def to_dict(self) -> dict[str, Any]:
        report_payload = (
            self.report.to_dict() if hasattr(self.report, "to_dict") else self.report
        )
        return {
            "report": report_payload,
            "preferences": self.preferences.to_dict(),
            "constraints": self.constraints.to_dict(),
            "thresholds": self.thresholds.to_dict(),
            "previous_state": (
                self.previous_state.to_dict()
                if isinstance(self.previous_state, PolicyState)
                else None
            ),
        }


@dataclass(frozen=True)
class PolicyEvaluationReport:
    """Deterministic advisory policy report; execution is never performed."""

    schema_version: int = field(default=SCHEMA_VERSION, init=False)
    scope: str = field(default=SCOPE, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    hardware_observed: bool = False
    measurement_class: str = "unknown"
    run_id: Any = None
    requested_profile: Any = None
    effective_profile: str = DEFAULT_PROFILE
    profile_definition: dict[str, Any] = field(default_factory=dict)
    decision: Any = None
    decisions: tuple[PolicyDecision, ...] = ()
    rejected_actions: tuple[RejectedAction, ...] = ()
    conflicts: tuple[PolicyConflict, ...] = ()
    stability: Any = None
    state: Any = None
    previous_state: Any = None
    preferences: dict[str, Any] = field(default_factory=dict)
    constraints: dict[str, Any] = field(default_factory=dict)
    thresholds: dict[str, Any] = field(default_factory=dict)
    intelligence_report: dict[str, Any] = field(default_factory=dict)
    known_limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "scope": self.scope,
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "hardware_observed": self.hardware_observed,
            "measurement_class": self.measurement_class,
            "run_id": self.run_id,
            "requested_profile": self.requested_profile,
            "effective_profile": self.effective_profile,
            "profile_definition": self.profile_definition,
            "decision": self.decision.to_dict()
            if hasattr(self.decision, "to_dict")
            else self.decision,
            "decisions": [
                item.to_dict() if hasattr(item, "to_dict") else item
                for item in self.decisions
            ],
            "rejected_actions": [item.to_dict() for item in self.rejected_actions],
            "conflicts": [item.to_dict() for item in self.conflicts],
            "stability": self.stability.to_dict()
            if hasattr(self.stability, "to_dict")
            else self.stability,
            "state": self.state.to_dict() if hasattr(self.state, "to_dict") else self.state,
            "previous_state": self.previous_state,
            "preferences": self.preferences,
            "constraints": self.constraints,
            "thresholds": self.thresholds,
            "intelligence_report": self.intelligence_report,
            "known_limitations": list(self.known_limitations),
        }
