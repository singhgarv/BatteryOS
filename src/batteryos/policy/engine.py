"""Deterministic, explainable advisory Battery Policy Engine (Phase 6).

Consumes a Phase 5 ``BatteryIntelligenceReport`` plus user preferences,
operating constraints, thresholds, and optional caller-carried previous state.
It produces structured policy decisions, rejected actions, conflicts, stability
information, and a deterministic report. It never executes recommendations.
"""

from dataclasses import dataclass
from typing import Any, Mapping

from batteryos.intelligence import (
    CONFIDENCE_HIGH,
    CONFIDENCE_INSUFFICIENT,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    RUNTIME_ESTIMATED,
    BatteryIntelligenceReport,
    ConditionAssessment,
    EvidenceReference,
)
from batteryos.policy.models import (
    ACTION_BALANCED,
    ACTION_BASE_PRIORITIES,
    ACTION_BEHAVIOURS,
    ACTION_CONSERVATIVE,
    ACTION_DEFER,
    ACTION_ENERGY_SAVING,
    ACTION_PERFORMANCE,
    ACTION_TITLES,
    ACTION_VERIFY,
    ACTIONS,
    ALWAYS_ALLOWED_ACTIONS,
    DECISION_STATUS_DEFERRED,
    DECISION_STATUS_RECOMMENDATION,
    DECISION_STATUSES,
    DEFAULT_PROFILE,
    PRIORITY_BALANCED_BASE,
    PRIORITY_CONSTRAINT_DEFER,
    PRIORITY_EVIDENCE_DEFER,
    PRIORITY_HIGH_TEMPERATURE,
    PRIORITY_INVALID_TELEMETRY,
    PRIORITY_LOW_BATTERY,
    PRIORITY_PERFORMANCE_BASE,
    PRIORITY_SAVER_BASE,
    PROFILE_BALANCED,
    PROFILE_BATTERY_SAVER,
    PROFILE_PERFORMANCE,
    PROFILES,
    RECOMMENDATION_ACTIONS,
    TRIGGER_BASELINE_REGRESSION,
    TRIGGER_HIGH_POWER,
    TRIGGER_HIGH_TEMPERATURE,
    TRIGGER_LOW_BATTERY,
    TRIGGER_LOW_RUNTIME,
    TRIGGERS,
    DecisionReason,
    OperatingConstraints,
    PolicyConflict,
    PolicyDecision,
    PolicyEvaluationContext,
    PolicyEvaluationReport,
    PolicyState,
    RejectedAction,
    StabilityAssessment,
    UserPreferences,
)
from batteryos.policy.profiles import BUILTIN_PROFILES
from batteryos.policy.stability import TriggerMetrics, TriggerResult, evaluate_triggers
from batteryos.policy.thresholds import PolicyThresholds

BASE_LIMITATIONS: tuple[str, ...] = (
    "Policy evaluation is advisory only; execution_performed is always false and no system setting is changed.",
    "Decisions are proposals based on the supplied Phase 5 intelligence report and caller-provided preferences and constraints.",
    "Hysteresis and minimum persistence rely only on the caller-supplied previous state; no background scheduling or clock is used.",
    "Hard safety constraints require reliable kernel_reported temperature and battery evidence; non-kernel provenance is not treated as hardware observation.",
    "A recommendation does not prove battery-life or performance improvement, and runtime estimates are not guaranteed.",
)

BASE_ASSUMPTIONS: tuple[str, ...] = (
    "Missing measurements were not replaced with assumed values.",
    "Policy evaluation is deterministic for identical inputs and does not execute any action.",
)


@dataclass(frozen=True)
class _Candidate:
    action: str
    decision_code: str
    priority: int
    title: str
    behaviour: str
    status: str
    confidence: str
    immediate: bool
    trade_offs: tuple[str, ...]
    reasons: tuple[DecisionReason, ...]
    constraints_applied: tuple[str, ...]
    triggering_conditions: tuple[str, ...]
    limitations: tuple[str, ...]


@dataclass(frozen=True)
class _StabilityOutcome:
    action: str
    decision_code: str
    priority: int
    title: str
    behaviour: str
    status: str
    confidence: str
    consecutive_active: int
    changed_from_previous: bool
    persistence_held: bool
    pending_action: Any
    pending_decision_code: Any
    hysteresis_applied: bool
    notes: tuple[str, ...]
    reasons: tuple[DecisionReason, ...]


def _finite(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if number == number and abs(number) != float("inf") else None


def _coerce_thresholds(value: Any) -> PolicyThresholds:
    if value is None:
        return PolicyThresholds()
    if not isinstance(value, PolicyThresholds):
        raise ValueError("thresholds must be a PolicyThresholds instance")
    return value


def _coerce_preferences(value: Any) -> UserPreferences:
    if value is None:
        return UserPreferences()
    if not isinstance(value, UserPreferences):
        raise ValueError("preferences must be a UserPreferences instance")
    return value


def _coerce_constraints(value: Any) -> OperatingConstraints:
    if value is None:
        return OperatingConstraints()
    if not isinstance(value, OperatingConstraints):
        raise ValueError("constraints must be an OperatingConstraints instance")
    return value


def _reject(
    rejected: list[RejectedAction],
    *,
    target: str,
    target_type: str,
    source: str,
    reason_code: str,
    reason: str,
) -> None:
    entry = RejectedAction(
        target=target,
        target_type=target_type,
        source=source,
        reason_code=reason_code,
        reason=reason,
    )
    if entry not in rejected:
        rejected.append(entry)


def _conflict(
    conflicts: list[PolicyConflict],
    *,
    code: str,
    severity: str,
    description: str,
    resolution: str,
    accepted: Any = None,
    rejected: tuple[str, ...] = (),
) -> None:
    entry = PolicyConflict(
        code=code,
        severity=severity,
        description=description,
        resolution=resolution,
        accepted=accepted,
        rejected=rejected,
    )
    if entry not in conflicts:
        conflicts.append(entry)


def _resolve_profile(
    preferences: UserPreferences,
    constraints: OperatingConstraints,
    rejected: list[RejectedAction],
    conflicts: list[PolicyConflict],
) -> str:
    raw_supported = constraints.supported_profiles
    if isinstance(raw_supported, (tuple, list)):
        supported = tuple(
            item
            for item in raw_supported
            if isinstance(item, str) and item in BUILTIN_PROFILES
        )
    else:
        supported = PROFILES
    requested = preferences.profile
    known = isinstance(requested, str) and requested in BUILTIN_PROFILES
    if known and requested in supported:
        return requested
    if not known:
        reason_code = "unsupported_profile"
        reason = (
            f"Requested profile {requested!r} is not a built-in policy profile; "
            "the request was rejected explicitly."
        )
        conflict_code = "profile.unsupported_requested"
    else:
        reason_code = "profile_not_supported_by_constraints"
        reason = (
            f"Requested profile {requested!r} is not in operating constraints "
            "supported_profiles; the request was rejected explicitly."
        )
        conflict_code = "profile.not_supported_by_constraints"
    fallback = (
        PROFILE_BALANCED
        if PROFILE_BALANCED in supported
        else (supported[0] if supported else PROFILE_BALANCED)
    )
    _reject(
        rejected,
        target=str(requested),
        target_type="profile",
        source="preference",
        reason_code=reason_code,
        reason=reason,
    )
    _conflict(
        conflicts,
        code=conflict_code,
        severity="warning",
        description=reason,
        resolution=f"fallback to built-in profile '{fallback}'",
        accepted=fallback,
        rejected=(str(requested),),
    )
    if not supported:
        _conflict(
            conflicts,
            code="profile.no_supported_profiles",
            severity="warning",
            description="Operating constraints list no supported built-in profiles.",
            resolution=f"default profile '{fallback}' used for evaluation only",
            accepted=fallback,
        )
    return fallback


def _previous_state_status(
    effective_profile: str, previous_state: Any
) -> tuple[str, bool]:
    if previous_state is None:
        return "missing", False
    if not isinstance(previous_state, PolicyState):
        return "invalid", False
    if previous_state.stale is True:
        return "stale", False
    if previous_state.profile != effective_profile:
        return "profile_changed", False
    return "applied", True


def _primary_condition(report: BatteryIntelligenceReport) -> ConditionAssessment | None:
    if isinstance(report.primary_condition, ConditionAssessment):
        return report.primary_condition
    if isinstance(report.conditions, tuple):
        for item in reversed(report.conditions):
            if isinstance(item, ConditionAssessment):
                return item
    return None


def _extract_metrics(
    report: BatteryIntelligenceReport,
    constraints: OperatingConstraints,
    thresholds: PolicyThresholds,
) -> TriggerMetrics:
    condition = _primary_condition(report)
    battery_level = _finite(condition.battery_level) if condition is not None else None
    assessment = report.assessment
    conditions = (
        assessment.conditions if isinstance(assessment.conditions, Mapping) else {}
    )
    charging = conditions.get("charging_at_start")
    charging = charging if isinstance(charging, bool) else None
    ac_connected = conditions.get("ac_connected_at_start")
    ac_connected = ac_connected if isinstance(ac_connected, bool) else None
    runtime = report.runtime
    runtime_hours = (
        _finite(runtime.runtime_hours) if runtime.status == RUNTIME_ESTIMATED else None
    )
    temperature = _finite(assessment.average_temperature_c)
    safety_reliable = bool(
        assessment.valid is True
        and report.evidence_quality != CONFIDENCE_INSUFFICIENT
        and (
            report.measurement_class == "kernel_reported"
            if constraints.require_kernel_reported_for_safety
            else True
        )
    )
    temperature_reliable = bool(safety_reliable and temperature is not None)
    average_power = _finite(assessment.average_power_w)
    baseline_regression = None
    comparison = report.comparison if isinstance(report.comparison, Mapping) else None
    if comparison is not None and (
        comparison.get("compatible") is True
        or comparison.get("status") in {"compatible", "identical"}
    ):
        metrics_map = comparison.get("metric_comparisons")
        if isinstance(metrics_map, Mapping):
            power_metric = metrics_map.get("average_power_w")
            if isinstance(power_metric, Mapping) and power_metric.get("comparable") is True:
                baseline_regression = _finite(power_metric.get("percentage_difference"))
    return TriggerMetrics(
        battery_level=battery_level,
        charging=charging,
        ac_connected=ac_connected,
        runtime_hours=runtime_hours,
        temperature_c=temperature,
        temperature_reliable=temperature_reliable,
        average_power_w=average_power,
        baseline_regression_percent=baseline_regression,
    )


def _collect_evidence(
    report: BatteryIntelligenceReport,
    metrics: TriggerMetrics,
    triggers: TriggerResult,
) -> tuple[EvidenceReference, ...]:
    assessment = report.assessment
    provenance = (
        report.measurement_class
        if isinstance(report.measurement_class, str) and report.measurement_class
        else "unknown"
    )
    evidence: list[EvidenceReference] = [
        EvidenceReference(
            "intelligence.report.evidence_quality",
            report.evidence_quality,
            None,
            "calculated_estimate",
            "Phase 5 evidence-quality classification",
        ),
        EvidenceReference(
            "intelligence.report.measurement_class",
            report.measurement_class,
            None,
            provenance,
        ),
    ]
    condition = _primary_condition(report)
    if condition is not None and metrics.battery_level is not None:
        condition_provenance = (
            condition.measurement_class
            if isinstance(condition.measurement_class, str)
            else provenance
        )
        evidence.append(
            EvidenceReference(
                "intelligence.primary_condition.battery_level",
                metrics.battery_level,
                "percent",
                condition_provenance,
            )
        )
    runtime = report.runtime
    evidence.append(
        EvidenceReference(
            "intelligence.runtime.status",
            runtime.status,
            None,
            "calculated_estimate",
        )
    )
    if metrics.runtime_hours is not None:
        evidence.append(
            EvidenceReference(
                "intelligence.runtime.runtime_hours",
                metrics.runtime_hours,
                "hours",
                "calculated_estimate",
                f"Phase 5 runtime confidence {runtime.confidence}",
            )
        )
    if metrics.temperature_c is not None:
        evidence.append(
            EvidenceReference(
                "intelligence.assessment.average_temperature_c",
                metrics.temperature_c,
                "C",
                provenance,
                f"reliable_for_policy_safety={metrics.temperature_reliable}",
            )
        )
    if metrics.average_power_w is not None:
        evidence.append(
            EvidenceReference(
                "intelligence.assessment.average_power_w",
                metrics.average_power_w,
                "W",
                assessment.power_value_class or provenance,
                f"basis={assessment.power_basis}",
            )
        )
    if metrics.baseline_regression_percent is not None:
        comparison = report.comparison if isinstance(report.comparison, Mapping) else {}
        evidence.append(
            EvidenceReference(
                "intelligence.comparison.average_power_w.percentage_difference",
                metrics.baseline_regression_percent,
                "percent",
                "calculated_estimate",
                f"comparison status {comparison.get('status')!r}",
            )
        )
    if metrics.charging is not None:
        evidence.append(
            EvidenceReference(
                "intelligence.assessment.conditions.charging_at_start",
                metrics.charging,
                None,
                provenance,
            )
        )
    if metrics.ac_connected is not None:
        evidence.append(
            EvidenceReference(
                "intelligence.assessment.conditions.ac_connected_at_start",
                metrics.ac_connected,
                None,
                provenance,
            )
        )
    if report.anomalies:
        evidence.append(
            EvidenceReference(
                "intelligence.anomalies",
                ",".join(item.code for item in report.anomalies),
                None,
                "calculated_estimate",
            )
        )
    evidence.append(
        EvidenceReference(
            "policy.triggers.active",
            ",".join(triggers.active) if triggers.active else "none",
            None,
            "calculated_estimate",
        )
    )
    return tuple(evidence)


def _trigger_reasons(
    active: tuple[str, ...],
    report: BatteryIntelligenceReport,
    metrics: TriggerMetrics,
    thresholds: PolicyThresholds,
) -> list[DecisionReason]:
    reasons: list[DecisionReason] = []
    if TRIGGER_LOW_BATTERY in active:
        if metrics.battery_level is not None:
            message = (
                f"Reported battery level {metrics.battery_level}% is at or below the "
                f"activation threshold {thresholds.low_battery_activate_percent}%."
            )
        else:
            message = (
                "Low-battery trigger retained from previous state because the current "
                "battery level is unavailable."
            )
        reasons.append(DecisionReason("trigger.low_battery", message, "trigger"))
    if TRIGGER_LOW_RUNTIME in active:
        reasons.append(
            DecisionReason(
                "trigger.low_runtime",
                f"Estimated runtime {metrics.runtime_hours} h is at or below the "
                f"activation threshold {thresholds.low_runtime_activate_hours} h "
                f"(runtime confidence {report.runtime.confidence}).",
                "trigger",
            )
        )
    if TRIGGER_HIGH_TEMPERATURE in active:
        reasons.append(
            DecisionReason(
                "trigger.high_temperature",
                f"Average temperature {metrics.temperature_c} C is at or above the "
                f"activation threshold {thresholds.high_temperature_activate_c} C "
                f"(critical threshold {thresholds.high_temperature_critical_c} C).",
                "trigger",
            )
        )
    if TRIGGER_HIGH_POWER in active:
        reasons.append(
            DecisionReason(
                "trigger.high_power",
                f"Average power {metrics.average_power_w} W is at or above the "
                f"activation threshold {thresholds.high_power_activate_w} W.",
                "trigger",
            )
        )
    if TRIGGER_BASELINE_REGRESSION in active:
        reasons.append(
            DecisionReason(
                "trigger.baseline_power_regression",
                f"Candidate average power is {metrics.baseline_regression_percent}% above "
                f"the eligible baseline (activation threshold "
                f"{thresholds.baseline_power_regression_activate_percent}%). "
                "This is an observed difference only.",
                "trigger",
            )
        )
    return reasons


def _base_limitations(
    report: BatteryIntelligenceReport, metrics: TriggerMetrics
) -> list[str]:
    limitations: list[str] = []
    if report.measurement_class != "kernel_reported":
        limitations.append(
            f"Intelligence report provenance is {report.measurement_class}; this decision "
            "is not a hardware observation and confidence is limited."
        )
    if report.evidence_quality == CONFIDENCE_LOW:
        limitations.append(
            "Evidence quality is low; the recommendation carries low confidence."
        )
    assessment = report.assessment
    if (
        assessment.average_power_w is not None
        and assessment.power_basis != "observed_samples"
    ):
        limitations.append(
            "Average power used by policy triggers is a calculated estimate rather than "
            "directly observed power."
        )
    if metrics.temperature_c is not None and not metrics.temperature_reliable:
        limitations.append(
            "Temperature reading was not treated as reliable hard-safety evidence because "
            "provenance/evidence reliability requirements were not met."
        )
    if report.runtime.status != RUNTIME_ESTIMATED:
        limitations.append(
            f"Runtime estimate status is '{report.runtime.status}'; runtime triggers were "
            "not evaluated as measured runtime."
        )
    comparison = report.comparison if isinstance(report.comparison, Mapping) else None
    if (
        isinstance(comparison, Mapping)
        and comparison.get("compatible") is not True
        and comparison.get("status") not in {"compatible", "identical"}
    ):
        limitations.append(
            "Baseline comparison was not compatible or comparable; baseline power "
            "regression trigger was not evaluated."
        )
    return limitations


def _profile_candidate(
    profile: str,
    report: BatteryIntelligenceReport,
    metrics: TriggerMetrics,
    active_triggers: tuple[str, ...],
    constraints: OperatingConstraints,
    thresholds: PolicyThresholds,
    rejected: list[RejectedAction],
    conflicts: list[PolicyConflict],
) -> _Candidate:
    profile_def = BUILTIN_PROFILES[profile]
    limitations = _base_limitations(report, metrics)
    selected_reason = DecisionReason(
        "profile.selected",
        f"Profile '{profile_def.title}' ({profile}) selected by user preferences.",
        "policy",
    )
    trigger_reasons = _trigger_reasons(active_triggers, report, metrics, thresholds)
    if profile == PROFILE_BATTERY_SAVER:
        priority = PRIORITY_SAVER_BASE + 5 * min(len(active_triggers), 4)
        return _Candidate(
            action=ACTION_ENERGY_SAVING,
            decision_code=profile_def.default_decision_code,
            priority=priority,
            title="Battery Saver recommends reducing energy consumption",
            behaviour=ACTION_BEHAVIOURS[ACTION_ENERGY_SAVING],
            status=DECISION_STATUS_RECOMMENDATION,
            confidence=report.evidence_quality,
            immediate=False,
            trade_offs=(
                "Energy saving may reduce performance or responsiveness.",
                "Lower power draw does not by itself prove battery-life improvement.",
            ),
            reasons=tuple([selected_reason] + trigger_reasons),
            constraints_applied=("profile.battery_saver",),
            triggering_conditions=active_triggers,
            limitations=tuple(limitations),
        )
    if profile == PROFILE_BALANCED:
        if report.evidence_quality not in (CONFIDENCE_MEDIUM, CONFIDENCE_HIGH):
            reason = (
                "Balanced profile requires evidence quality 'medium' or 'high'; report "
                f"evidence quality is '{report.evidence_quality}'."
            )
            _reject(
                rejected,
                target=ACTION_BALANCED,
                target_type="action",
                source="profile",
                reason_code="evidence_requirement_not_met",
                reason=reason,
            )
            _conflict(
                conflicts,
                code="conflict.evidence_requirement",
                severity="warning",
                description=reason,
                resolution=f"defer recommendation; reject action '{ACTION_BALANCED}'",
                accepted=ACTION_DEFER,
                rejected=(ACTION_BALANCED,),
            )
            return _Candidate(
                action=ACTION_DEFER,
                decision_code="policy.evidence.insufficient_for_profile",
                priority=PRIORITY_EVIDENCE_DEFER,
                title="Evidence is insufficient for the balanced profile requirement",
                behaviour=ACTION_BEHAVIOURS[ACTION_DEFER],
                status=DECISION_STATUS_DEFERRED,
                confidence=report.evidence_quality,
                immediate=True,
                trade_offs=(
                    "Balanced profile evidence requirement was not met; no balanced advisory was issued.",
                ),
                reasons=(
                    selected_reason,
                    DecisionReason("evidence.requirement_not_met", reason, "evidence"),
                ),
                constraints_applied=("profile.balanced.evidence_requirement",),
                triggering_conditions=active_triggers,
                limitations=tuple(limitations),
            )
        energy_triggers = tuple(
            trigger
            for trigger in TRIGGERS
            if trigger in active_triggers
            and trigger
            in {
                TRIGGER_LOW_BATTERY,
                TRIGGER_LOW_RUNTIME,
                TRIGGER_HIGH_POWER,
                TRIGGER_BASELINE_REGRESSION,
            }
        )
        if energy_triggers:
            return _Candidate(
                action=ACTION_ENERGY_SAVING,
                decision_code="policy.balanced.recommend_energy_saving_due_to_high_consumption",
                priority=PRIORITY_BALANCED_BASE + 20,
                title="Balanced profile recommends energy saving due to low battery or high consumption",
                behaviour=ACTION_BEHAVIOURS[ACTION_ENERGY_SAVING],
                status=DECISION_STATUS_RECOMMENDATION,
                confidence=report.evidence_quality,
                immediate=False,
                trade_offs=(
                    "Energy saving may reduce responsiveness; balanced profile biases toward energy saving only because a trigger is active.",
                ),
                reasons=tuple([selected_reason] + trigger_reasons),
                constraints_applied=("profile.balanced",),
                triggering_conditions=active_triggers,
                limitations=tuple(limitations),
            )
        return _Candidate(
            action=ACTION_BALANCED,
            decision_code=profile_def.default_decision_code,
            priority=PRIORITY_BALANCED_BASE,
            title="Balanced profile recommends balanced operation",
            behaviour=ACTION_BEHAVIOURS[ACTION_BALANCED],
            status=DECISION_STATUS_RECOMMENDATION,
            confidence=report.evidence_quality,
            immediate=False,
            trade_offs=(
                "Balanced operation targets neither maximum runtime nor maximum performance.",
            ),
            reasons=(selected_reason,),
            constraints_applied=("profile.balanced",),
            triggering_conditions=active_triggers,
            limitations=tuple(limitations),
        )
    # Performance profile
    evidence_ok = (
        report.measurement_class == "kernel_reported"
        and report.hardware_observed is True
        and (
            report.evidence_quality == CONFIDENCE_HIGH
            or (
                not constraints.performance_requires_high_evidence
                and report.evidence_quality == CONFIDENCE_MEDIUM
            )
        )
    )
    if not evidence_ok:
        expected = (
            "kernel_reported provenance and evidence quality 'high'"
            if constraints.performance_requires_high_evidence
            else "kernel_reported provenance and evidence quality 'medium' or 'high'"
        )
        reason = (
            f"Performance profile requires {expected}; report has measurement_class "
            f"'{report.measurement_class}', hardware_observed={report.hardware_observed}, "
            f"evidence_quality='{report.evidence_quality}'."
        )
        _reject(
            rejected,
            target=ACTION_PERFORMANCE,
            target_type="action",
            source="profile",
            reason_code="evidence_requirement_not_met",
            reason=reason,
        )
        _conflict(
            conflicts,
            code="conflict.evidence_requirement",
            severity="warning",
            description=reason,
            resolution=f"defer recommendation; reject action '{ACTION_PERFORMANCE}'",
            accepted=ACTION_DEFER,
            rejected=(ACTION_PERFORMANCE,),
        )
        return _Candidate(
            action=ACTION_DEFER,
            decision_code="policy.evidence.insufficient_for_performance",
            priority=PRIORITY_EVIDENCE_DEFER,
            title="Evidence is insufficient for the performance profile requirement",
            behaviour=ACTION_BEHAVIOURS[ACTION_DEFER],
            status=DECISION_STATUS_DEFERRED,
            confidence=report.evidence_quality,
            immediate=True,
            trade_offs=(
                "Performance advisory was not issued because evidence requirements were not met.",
            ),
            reasons=(
                selected_reason,
                DecisionReason("evidence.requirement_not_met", reason, "evidence"),
            ),
            constraints_applied=("profile.performance.evidence_requirement",),
            triggering_conditions=active_triggers,
            limitations=tuple(limitations),
        )
    consumptive = tuple(
        trigger
        for trigger in (
            TRIGGER_LOW_RUNTIME,
            TRIGGER_HIGH_POWER,
            TRIGGER_BASELINE_REGRESSION,
        )
        if trigger in active_triggers
    )
    trade_offs = [
        "Performance priority may increase energy consumption and heat.",
    ]
    if consumptive:
        trade_offs.append(
            "High consumption or baseline power regression was observed; performance "
            "priority may worsen that condition."
        )
    return _Candidate(
        action=ACTION_PERFORMANCE,
        decision_code=profile_def.default_decision_code,
        priority=PRIORITY_PERFORMANCE_BASE,
        title="Performance profile recommends performance priority",
        behaviour=ACTION_BEHAVIOURS[ACTION_PERFORMANCE],
        status=DECISION_STATUS_RECOMMENDATION,
        confidence=report.evidence_quality,
        immediate=False,
        trade_offs=tuple(trade_offs),
        reasons=tuple([selected_reason] + trigger_reasons),
        constraints_applied=("profile.performance",),
        triggering_conditions=active_triggers,
        limitations=tuple(limitations),
    )


def _supported_actions(constraints: OperatingConstraints) -> set[str]:
    raw = constraints.supported_actions
    if isinstance(raw, (tuple, list)):
        return {
            item
            for item in raw
            if isinstance(item, str) and item in RECOMMENDATION_ACTIONS
        }
    return set(RECOMMENDATION_ACTIONS)


def _safety_candidate(
    report: BatteryIntelligenceReport,
    metrics: TriggerMetrics,
    active_triggers: tuple[str, ...],
    thresholds: PolicyThresholds,
    *,
    high_temperature: bool,
    low_battery: bool,
) -> _Candidate:
    limitations = _base_limitations(report, metrics)
    trigger_reasons = _trigger_reasons(active_triggers, report, metrics, thresholds)
    constraints_applied = []
    if high_temperature:
        constraints_applied.append("hard_safety.temperature_guard")
    if low_battery:
        constraints_applied.append("hard_safety.low_battery_guard")
    constraints_applied.append(
        "hard_safety.kernel_reported_required"
        if report.measurement_class == "kernel_reported"
        else "hard_safety.reliability_required"
    )
    confidence = (
        CONFIDENCE_HIGH
        if report.evidence_quality == CONFIDENCE_HIGH
        else (
            CONFIDENCE_MEDIUM
            if report.evidence_quality == CONFIDENCE_MEDIUM
            else CONFIDENCE_LOW
        )
    )
    safety_reasons: list[DecisionReason] = []
    if high_temperature:
        critical = (
            metrics.temperature_c is not None
            and metrics.temperature_c >= thresholds.high_temperature_critical_c
        )
        message = (
            f"Hard thermal safety constraint applied: average temperature "
            f"{metrics.temperature_c} C is at or above activation threshold "
            f"{thresholds.high_temperature_activate_c} C"
        )
        if critical:
            message += (
                f" and at or above critical threshold "
                f"{thresholds.high_temperature_critical_c} C"
            )
        message += "."
        safety_reasons.append(
            DecisionReason("safety.high_temperature_guard", message, "constraint")
        )
        if low_battery:
            safety_reasons.append(
                DecisionReason(
                    "safety.low_battery_guard",
                    f"Hard low-battery safety constraint also applies: reported battery "
                    f"level {metrics.battery_level}% is at or below "
                    f"{thresholds.low_battery_activate_percent}% on battery power.",
                    "constraint",
                )
            )
        return _Candidate(
            action=ACTION_CONSERVATIVE,
            decision_code="policy.safety.high_temperature_caution",
            priority=PRIORITY_HIGH_TEMPERATURE,
            title="High temperature caution overrides profile recommendation",
            behaviour=ACTION_BEHAVIOURS[ACTION_CONSERVATIVE],
            status=DECISION_STATUS_RECOMMENDATION,
            confidence=confidence,
            immediate=True,
            trade_offs=(
                "Workload reduction may lower performance while thermal conditions recover; advisory only.",
                "High temperature may also increase energy consumption.",
            ),
            reasons=tuple(trigger_reasons + safety_reasons),
            constraints_applied=tuple(constraints_applied),
            triggering_conditions=active_triggers,
            limitations=tuple(limitations),
        )
    message = (
        f"Hard low-battery safety constraint applied: reported battery level "
        f"{metrics.battery_level}% is at or below activation threshold "
        f"{thresholds.low_battery_activate_percent}% on battery power."
    )
    safety_reasons.append(
        DecisionReason("safety.low_battery_guard", message, "constraint")
    )
    return _Candidate(
        action=ACTION_ENERGY_SAVING,
        decision_code="policy.safety.low_battery_energy_saving",
        priority=PRIORITY_LOW_BATTERY,
        title="Low battery caution recommends energy saving",
        behaviour=ACTION_BEHAVIOURS[ACTION_ENERGY_SAVING],
        status=DECISION_STATUS_RECOMMENDATION,
        confidence=confidence,
        immediate=True,
        trade_offs=("Energy saving may reduce performance or responsiveness.",),
        reasons=tuple(trigger_reasons + safety_reasons),
        constraints_applied=tuple(constraints_applied),
        triggering_conditions=active_triggers,
        limitations=tuple(limitations),
    )


def _apply_preference_conflicts(
    preferences: UserPreferences,
    effective_profile: str,
    candidate: _Candidate,
    constraints: OperatingConstraints,
    rejected: list[RejectedAction],
    conflicts: list[PolicyConflict],
) -> list[DecisionReason]:
    extra: list[DecisionReason] = []
    supported = _supported_actions(constraints)
    if preferences.performance_requested is True:
        if effective_profile != PROFILE_PERFORMANCE:
            message = (
                f"performance_requested conflicts with selected profile "
                f"'{effective_profile}'; the selected profile takes precedence."
            )
            _reject(
                rejected,
                target=ACTION_PERFORMANCE,
                target_type="action",
                source="preference",
                reason_code="selected_profile_precedence",
                reason=message,
            )
            _conflict(
                conflicts,
                code="preference.performance_request_rejected",
                severity="warning",
                description=f"performance_requested was set while profile '{effective_profile}' is selected.",
                resolution=f"selected profile '{effective_profile}' takes precedence over the soft performance request",
                accepted=effective_profile,
                rejected=(ACTION_PERFORMANCE,),
            )
            extra.append(
                DecisionReason(
                    "preference.performance_request_rejected", message, "preference"
                )
            )
        elif candidate.action != ACTION_PERFORMANCE:
            extra.append(
                DecisionReason(
                    "preference.performance_request_limited",
                    f"performance_requested was noted but the effective decision is "
                    f"'{candidate.action}' due to safety or evidence constraints.",
                    "preference",
                )
            )
    if preferences.battery_saver_requested is True:
        if effective_profile != PROFILE_BATTERY_SAVER:
            if candidate.action == ACTION_ENERGY_SAVING:
                extra.append(
                    DecisionReason(
                        "preference.battery_saver_aligned",
                        "battery_saver_requested aligns with the current energy-saving recommendation.",
                        "preference",
                    )
                )
            else:
                message = (
                    f"battery_saver_requested conflicts with selected profile "
                    f"'{effective_profile}' and effective recommendation "
                    f"'{candidate.action}'; the selected profile takes precedence."
                )
                _reject(
                    rejected,
                    target=ACTION_ENERGY_SAVING,
                    target_type="action",
                    source="preference",
                    reason_code="selected_profile_precedence",
                    reason=message,
                )
                _conflict(
                    conflicts,
                    code="preference.battery_saver_request_rejected",
                    severity="warning",
                    description=f"battery_saver_requested was set while profile '{effective_profile}' is selected.",
                    resolution=f"selected profile '{effective_profile}' takes precedence over the soft battery-saver request",
                    accepted=effective_profile,
                    rejected=(ACTION_ENERGY_SAVING,),
                )
                extra.append(
                    DecisionReason(
                        "preference.battery_saver_request_rejected", message, "preference"
                    )
                )
        elif candidate.action != ACTION_ENERGY_SAVING:
            extra.append(
                DecisionReason(
                    "preference.battery_saver_limited",
                    f"battery_saver_requested aligns with the profile but the effective "
                    f"decision is '{candidate.action}' due to safety or evidence constraints.",
                    "preference",
                )
            )
    if (
        preferences.battery_saver_requested is True
        and preferences.performance_requested is True
    ):
        _conflict(
            conflicts,
            code="conflict.soft_request_priority",
            severity="info",
            description="Both battery_saver_requested and performance_requested were set.",
            resolution=(
                "battery_saver_requested takes precedence over performance_requested among "
                "soft requests; the selected profile still precedes both"
            ),
            accepted=ACTION_ENERGY_SAVING,
            rejected=(ACTION_PERFORMANCE,),
        )
        extra.append(
            DecisionReason(
                "preference.soft_request_priority",
                "Both soft requests were present; battery_saver_requested has higher soft-priority than performance_requested.",
                "preference",
            )
        )
    requested = preferences.requested_action
    if requested is not None:
        allowed_request = (
            isinstance(requested, str)
            and requested in RECOMMENDATION_ACTIONS
            and requested in supported
        )
        if not allowed_request:
            supported_desc = ", ".join(sorted(supported)) if supported else "none"
            message = (
                f"Requested action {requested!r} is not a supported advisory action; "
                f"supported advisory actions: {supported_desc}."
            )
            _reject(
                rejected,
                target=str(requested),
                target_type="action",
                source="preference",
                reason_code="unsupported_action",
                reason=message,
            )
            _conflict(
                conflicts,
                code="preference.unsupported_action_requested",
                severity="warning",
                description=f"Requested action {requested!r} is unsupported.",
                resolution="request rejected explicitly; no unsupported capability is presented as available",
                accepted=None,
                rejected=(str(requested),),
            )
            extra.append(
                DecisionReason(
                    "preference.unsupported_action_requested", message, "preference"
                )
            )
        elif requested == candidate.action:
            extra.append(
                DecisionReason(
                    "preference.requested_action_aligned",
                    f"Requested action '{requested}' matches the selected recommendation.",
                    "preference",
                )
            )
        else:
            safety_applied = any(
                item.startswith("hard_safety.") for item in candidate.constraints_applied
            )
            reason_code = (
                "hard_safety_constraint" if safety_applied else "selected_profile_precedence"
            )
            precedence = (
                "hard safety constraints take precedence"
                if safety_applied
                else "the selected profile takes precedence"
            )
            message = (
                f"Requested action '{requested}' conflicts with effective decision "
                f"'{candidate.action}' ({candidate.decision_code}); {precedence}."
            )
            _reject(
                rejected,
                target=requested,
                target_type="action",
                source="preference",
                reason_code=reason_code,
                reason=message,
            )
            _conflict(
                conflicts,
                code="preference.requested_action_overridden",
                severity="warning",
                description=f"Requested action '{requested}' differs from effective decision '{candidate.action}'.",
                resolution=f"effective decision '{candidate.action}' ({candidate.decision_code}) takes precedence",
                accepted=candidate.action,
                rejected=(requested,),
            )
            extra.append(
                DecisionReason(
                    "preference.requested_action_overridden", message, "preference"
                )
            )
    return extra


def _apply_action_constraints(
    candidate: _Candidate,
    constraints: OperatingConstraints,
    rejected: list[RejectedAction],
    conflicts: list[PolicyConflict],
) -> tuple[_Candidate, list[DecisionReason]]:
    if candidate.action in ALWAYS_ALLOWED_ACTIONS:
        return candidate, []
    supported = _supported_actions(constraints)
    if candidate.action in supported:
        return candidate, []
    supported_desc = ", ".join(sorted(supported)) if supported else "none"
    reason = (
        f"Action '{candidate.action}' is not in operating constraints supported_actions: "
        f"{supported_desc}."
    )
    _reject(
        rejected,
        target=candidate.action,
        target_type="action",
        source="constraints",
        reason_code="action_not_supported_by_constraints",
        reason=reason,
    )
    _conflict(
        conflicts,
        code="constraint.action_not_supported",
        severity="warning",
        description=reason,
        resolution=f"action rejected explicitly; recommendation deferred ({ACTION_DEFER})",
        accepted=ACTION_DEFER,
        rejected=(candidate.action,),
    )
    extra = [
        DecisionReason("constraints.action_not_supported", reason, "constraint")
    ]
    return (
        _Candidate(
            action=ACTION_DEFER,
            decision_code="policy.constraints.action_not_supported",
            priority=PRIORITY_CONSTRAINT_DEFER,
            title="Recommended action is unsupported by operating constraints; decision deferred",
            behaviour=ACTION_BEHAVIOURS[ACTION_DEFER],
            status=DECISION_STATUS_DEFERRED,
            confidence=candidate.confidence,
            immediate=True,
            trade_offs=(
                "Unsupported advisory action was rejected explicitly and no capability is claimed applied.",
            ),
            reasons=(
                DecisionReason("constraints.action_not_supported", reason, "constraint"),
            ),
            constraints_applied=("constraints.supported_actions",),
            triggering_conditions=candidate.triggering_conditions,
            limitations=candidate.limitations
            + (
                "Requested advisory action is unsupported and was rejected explicitly; no capability is claimed as applied.",
            ),
        ),
        extra,
    )


def _resolve_stability(
    candidate: _Candidate,
    *,
    previous_state: Any,
    previous_status: str,
    previous_applicable: bool,
    effective_profile: str,
    thresholds: PolicyThresholds,
    trigger_result: TriggerResult,
) -> _StabilityOutcome:
    notes = list(trigger_result.notes)
    stability_reasons: list[DecisionReason] = []
    hysteresis_applied = bool(previous_applicable and trigger_result.hysteresis_applied)
    if previous_applicable and isinstance(previous_state, PolicyState):
        previous = previous_state
        if (
            candidate.action == previous.active_action
            and candidate.decision_code == previous.active_decision_code
        ):
            return _StabilityOutcome(
                action=candidate.action,
                decision_code=candidate.decision_code,
                priority=candidate.priority,
                title=candidate.title,
                behaviour=candidate.behaviour,
                status=candidate.status,
                confidence=candidate.confidence,
                consecutive_active=max(previous.consecutive_active, 0) + 1,
                changed_from_previous=False,
                persistence_held=False,
                pending_action=None,
                pending_decision_code=None,
                hysteresis_applied=hysteresis_applied,
                notes=tuple(notes),
                reasons=tuple(stability_reasons),
            )
        if candidate.action == previous.active_action:
            note = (
                f"Decision code updated from '{previous.active_decision_code}' to "
                f"'{candidate.decision_code}' while action category remained "
                f"'{candidate.action}'."
            )
            notes.append(note)
            stability_reasons.append(
                DecisionReason("stability.decision_code_updated", note, "stability")
            )
            return _StabilityOutcome(
                action=candidate.action,
                decision_code=candidate.decision_code,
                priority=candidate.priority,
                title=candidate.title,
                behaviour=candidate.behaviour,
                status=candidate.status,
                confidence=candidate.confidence,
                consecutive_active=1,
                changed_from_previous=True,
                persistence_held=False,
                pending_action=None,
                pending_decision_code=None,
                hysteresis_applied=hysteresis_applied,
                notes=tuple(notes),
                reasons=tuple(stability_reasons),
            )
        can_switch = (
            candidate.immediate
            or previous.consecutive_active >= thresholds.minimum_persistence_evaluations
        )
        if can_switch:
            note = (
                f"Recommendation changed from '{previous.active_action}' to "
                f"'{candidate.action}' ({candidate.decision_code}) after "
                f"{previous.consecutive_active} consecutive evaluation(s)."
            )
            notes.append(note)
            stability_reasons.append(
                DecisionReason("stability.changed", note, "stability")
            )
            return _StabilityOutcome(
                action=candidate.action,
                decision_code=candidate.decision_code,
                priority=candidate.priority,
                title=candidate.title,
                behaviour=candidate.behaviour,
                status=candidate.status,
                confidence=candidate.confidence,
                consecutive_active=1,
                changed_from_previous=True,
                persistence_held=False,
                pending_action=None,
                pending_decision_code=None,
                hysteresis_applied=hysteresis_applied,
                notes=tuple(notes),
                reasons=tuple(stability_reasons),
            )
        note = (
            f"Previous recommendation '{previous.active_action}' retained; candidate "
            f"'{candidate.action}' ({candidate.decision_code}) requires "
            f"{thresholds.minimum_persistence_evaluations} consecutive evaluations before "
            f"replacing it (current count {previous.consecutive_active})."
        )
        notes.append(note)
        stability_reasons.append(
            DecisionReason("stability.persistence_held", note, "stability")
        )
        return _StabilityOutcome(
            action=previous.active_action,
            decision_code=previous.active_decision_code,
            priority=previous.active_priority
            or ACTION_BASE_PRIORITIES.get(previous.active_action, candidate.priority),
            title=previous.active_title
            or f"Retained previous recommendation: {ACTION_TITLES.get(previous.active_action, previous.active_action)}",
            behaviour=previous.active_behaviour
            or ACTION_BEHAVIOURS.get(
                previous.active_action, "Retained previous advisory recommendation."
            ),
            status=previous.active_status
            if previous.active_status in DECISION_STATUSES
            else candidate.status,
            confidence=previous.active_confidence or candidate.confidence,
            consecutive_active=previous.consecutive_active + 1,
            changed_from_previous=False,
            persistence_held=True,
            pending_action=candidate.action,
            pending_decision_code=candidate.decision_code,
            hysteresis_applied=hysteresis_applied,
            notes=tuple(notes),
            reasons=tuple(stability_reasons),
        )
    notes_by_status = {
        "missing": "No previous state was supplied; fresh evaluation without hysteresis or persistence carry-over.",
        "invalid": "Previous state object was invalid; treated as missing without hysteresis or persistence carry-over.",
        "stale": "Previous state was marked stale; hysteresis and persistence were not carried over.",
    }
    if previous_status == "profile_changed" and isinstance(previous_state, PolicyState):
        note = (
            f"Previous state profile '{previous_state.profile}' differs from effective "
            f"profile '{effective_profile}'; hysteresis and persistence were not carried over."
        )
    else:
        note = notes_by_status.get(
            previous_status,
            f"Previous state status '{previous_status}'; hysteresis and persistence were not carried over.",
        )
    notes.append(note)
    changed = bool(
        isinstance(previous_state, PolicyState)
        and not previous_state.stale
        and (
            previous_state.active_action != candidate.action
            or previous_state.active_decision_code != candidate.decision_code
        )
    )
    return _StabilityOutcome(
        action=candidate.action,
        decision_code=candidate.decision_code,
        priority=candidate.priority,
        title=candidate.title,
        behaviour=candidate.behaviour,
        status=candidate.status,
        confidence=candidate.confidence,
        consecutive_active=1,
        changed_from_previous=changed,
        persistence_held=False,
        pending_action=None,
        pending_decision_code=None,
        hysteresis_applied=False,
        notes=tuple(notes),
        reasons=tuple(stability_reasons),
    )


def _gate_candidate(
    report: BatteryIntelligenceReport,
    effective_profile: str,
    evidence_quality: str,
    rejected: list[RejectedAction],
    conflicts: list[PolicyConflict],
) -> _Candidate | None:
    profile_def = BUILTIN_PROFILES[effective_profile]
    limitations: list[str] = []
    if report.measurement_class != "kernel_reported":
        limitations.append(
            f"Intelligence report provenance is {report.measurement_class}; this decision "
            "is not a hardware observation and confidence is limited."
        )
    if report.assessment.valid is not True:
        codes = ", ".join(report.assessment.validation_error_codes) or "unknown"
        reason = (
            f"Intelligence report assessment is invalid (validation error codes: {codes}); "
            "no profile recommendation was issued."
        )
        _reject(
            rejected,
            target=profile_def.preferred_action,
            target_type="action",
            source="profile",
            reason_code="invalid_telemetry",
            reason=reason,
        )
        _conflict(
            conflicts,
            code="conflict.invalid_telemetry",
            severity="warning",
            description=reason,
            resolution=(
                "verify telemetry before any profile recommendation; reject action "
                f"'{profile_def.preferred_action}'"
            ),
            accepted=ACTION_VERIFY,
            rejected=(profile_def.preferred_action,),
        )
        return _Candidate(
            action=ACTION_VERIFY,
            decision_code="policy.evidence.invalid_telemetry",
            priority=PRIORITY_INVALID_TELEMETRY,
            title="Telemetry is invalid; policy recommendation deferred",
            behaviour=ACTION_BEHAVIOURS[ACTION_VERIFY],
            status=DECISION_STATUS_DEFERRED,
            confidence=CONFIDENCE_INSUFFICIENT,
            immediate=True,
            trade_offs=("No policy recommendation was issued from invalid telemetry.",),
            reasons=(DecisionReason("evidence.invalid_telemetry", reason, "evidence"),),
            constraints_applied=("evidence.valid_telemetry_required",),
            triggering_conditions=(),
            limitations=tuple(
                limitations
                + ["Invalid telemetry was rejected; no measurement was assumed."]
            ),
        )
    if evidence_quality == CONFIDENCE_INSUFFICIENT:
        reason = (
            f"Evidence quality is '{evidence_quality}'; a profile recommendation requires "
            "usable evidence."
        )
        _reject(
            rejected,
            target=profile_def.preferred_action,
            target_type="action",
            source="profile",
            reason_code="evidence_insufficient",
            reason=reason,
        )
        _conflict(
            conflicts,
            code="conflict.evidence_insufficient",
            severity="warning",
            description=reason,
            resolution=f"defer recommendation; reject action '{profile_def.preferred_action}'",
            accepted=ACTION_DEFER,
            rejected=(profile_def.preferred_action,),
        )
        return _Candidate(
            action=ACTION_DEFER,
            decision_code="policy.evidence.insufficient",
            priority=PRIORITY_EVIDENCE_DEFER,
            title="Evidence quality is insufficient; policy recommendation deferred",
            behaviour=ACTION_BEHAVIOURS[ACTION_DEFER],
            status=DECISION_STATUS_DEFERRED,
            confidence=CONFIDENCE_INSUFFICIENT,
            immediate=True,
            trade_offs=("No profile recommendation was issued from insufficient evidence.",),
            reasons=(DecisionReason("evidence.insufficient", reason, "evidence"),),
            constraints_applied=("evidence.minimum_quality",),
            triggering_conditions=(),
            limitations=tuple(
                limitations
                + [
                    "Insufficient-quality evidence was not converted into an assumed measurement."
                ]
            ),
        )
    return None


def _report_limitations(
    report: BatteryIntelligenceReport,
    metrics: TriggerMetrics,
    evidence_quality: str,
    previous_status: str,
    rejected_actions: Any,
    constraints: OperatingConstraints,
) -> tuple[str, ...]:
    limitations = list(BASE_LIMITATIONS)
    if report.measurement_class != "kernel_reported":
        limitations.append(
            f"Intelligence report provenance is {report.measurement_class}; decisions are "
            "not hardware observations and confidence is limited."
        )
        if constraints.require_kernel_reported_for_safety:
            limitations.append(
                "Hard safety constraints require kernel_reported evidence; non-kernel "
                "measurements were not treated as reliable safety evidence."
            )
    if report.assessment.valid is not True:
        limitations.append(
            "Intelligence report assessment is invalid; profile recommendation was deferred "
            "and invalid telemetry was rejected from calculations."
        )
    if evidence_quality == CONFIDENCE_INSUFFICIENT:
        limitations.append(
            "Evidence quality is insufficient; no profile recommendation was issued."
        )
    if metrics.temperature_c is not None and not metrics.temperature_reliable:
        limitations.append(
            "Temperature reading was not treated as reliable hard-safety evidence because "
            "provenance/evidence reliability requirements were not met."
        )
    if previous_status != "applied":
        limitations.append(
            f"Previous policy state status was '{previous_status}'; hysteresis and minimum "
            "persistence were not applied."
        )
    if report.runtime.status != RUNTIME_ESTIMATED:
        limitations.append(
            f"Runtime estimate status is '{report.runtime.status}'; runtime-based triggers "
            "were not evaluated as measured runtime."
        )
    comparison = report.comparison if isinstance(report.comparison, Mapping) else None
    if (
        isinstance(comparison, Mapping)
        and comparison.get("compatible") is not True
        and comparison.get("status") not in {"compatible", "identical"}
    ):
        limitations.append(
            "Baseline comparison was not compatible or comparable; baseline power "
            "regression triggers were not evaluated."
        )
    if rejected_actions:
        limitations.append(
            "Rejected alternatives and requests are listed explicitly; no unsupported or "
            "overridden action is presented as applied."
        )
    return tuple(dict.fromkeys(limitations))


_EVIDENCE_LEVELS = (
    CONFIDENCE_INSUFFICIENT,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    CONFIDENCE_HIGH,
)


def evaluate_policy_context(context: Any) -> PolicyEvaluationReport:
    """Evaluate a prepared policy context deterministically without executing anything."""
    if not isinstance(context, PolicyEvaluationContext):
        raise ValueError("context must be a PolicyEvaluationContext instance")
    report = context.report
    if not isinstance(report, BatteryIntelligenceReport):
        raise ValueError("report must be a BatteryIntelligenceReport instance")
    preferences = _coerce_preferences(context.preferences)
    constraints = _coerce_constraints(context.constraints)
    thresholds = _coerce_thresholds(context.thresholds)
    previous_state = context.previous_state
    rejected: list[RejectedAction] = []
    conflicts: list[PolicyConflict] = []
    effective_profile = _resolve_profile(
        preferences, constraints, rejected, conflicts
    )
    previous_status, previous_applicable = _previous_state_status(
        effective_profile, previous_state
    )
    previous_triggers = (
        previous_state.active_triggers
        if previous_applicable and isinstance(previous_state, PolicyState)
        else ()
    )
    evidence_quality = (
        report.evidence_quality
        if report.evidence_quality in _EVIDENCE_LEVELS
        else CONFIDENCE_INSUFFICIENT
    )
    metrics = _extract_metrics(report, constraints, thresholds)
    trigger_result = evaluate_triggers(
        metrics,
        thresholds,
        previous_active_triggers=previous_triggers,
        previous_state_applicable=previous_applicable,
    )
    evidence = _collect_evidence(report, metrics, trigger_result)
    extra_reasons: list[DecisionReason] = []
    gate = _gate_candidate(
        report, effective_profile, evidence_quality, rejected, conflicts
    )
    if gate is not None:
        candidate = gate
    else:
        profile_candidate = _profile_candidate(
            effective_profile,
            report,
            metrics,
            trigger_result.active,
            constraints,
            thresholds,
            rejected,
            conflicts,
        )
        safety_reliable = bool(
            report.assessment.valid is True
            and evidence_quality != CONFIDENCE_INSUFFICIENT
            and (
                report.measurement_class == "kernel_reported"
                if constraints.require_kernel_reported_for_safety
                else True
            )
        )
        high_temperature = (
            safety_reliable and TRIGGER_HIGH_TEMPERATURE in trigger_result.active
        )
        low_battery = safety_reliable and TRIGGER_LOW_BATTERY in trigger_result.active
        if high_temperature or low_battery:
            safety = _safety_candidate(
                report,
                metrics,
                trigger_result.active,
                thresholds,
                high_temperature=high_temperature,
                low_battery=low_battery,
            )
            if profile_candidate.action != safety.action:
                constraints_desc = []
                if high_temperature:
                    constraints_desc.append("high temperature")
                if low_battery:
                    constraints_desc.append("low battery")
                message = (
                    f"Profile action '{profile_candidate.action}' cannot override hard "
                    f"safety constraint(s): {' and '.join(constraints_desc)}."
                )
                _reject(
                    rejected,
                    target=profile_candidate.action,
                    target_type="action",
                    source="profile",
                    reason_code="hard_safety_constraint",
                    reason=message,
                )
                _conflict(
                    conflicts,
                    code="conflict.hard_safety_precedence",
                    severity="warning",
                    description=message,
                    resolution=(
                        f"hard safety precedence selects '{safety.action}' "
                        f"({safety.decision_code})"
                    ),
                    accepted=safety.action,
                    rejected=(profile_candidate.action,),
                )
                extra_reasons.append(
                    DecisionReason("safety.profile_overridden", message, "constraint")
                )
            else:
                extra_reasons.append(
                    DecisionReason(
                        "safety.profile_aligned",
                        f"Profile action '{profile_candidate.action}' is consistent with the "
                        "hard safety constraint and was elevated by safety precedence.",
                        "constraint",
                    )
                )
            candidate = safety
        else:
            candidate = profile_candidate
    extra_reasons.extend(
        _apply_preference_conflicts(
            preferences,
            effective_profile,
            candidate,
            constraints,
            rejected,
            conflicts,
        )
    )
    candidate, constraint_reasons = _apply_action_constraints(
        candidate, constraints, rejected, conflicts
    )
    extra_reasons.extend(constraint_reasons)
    stability_outcome = _resolve_stability(
        candidate,
        previous_state=previous_state,
        previous_status=previous_status,
        previous_applicable=previous_applicable,
        effective_profile=effective_profile,
        thresholds=thresholds,
        trigger_result=trigger_result,
    )
    limitations_list = list(candidate.limitations)
    limitations_list.extend(trigger_result.notes)
    if previous_status != "applied":
        limitations_list.append(
            f"Previous policy state status was '{previous_status}'; hysteresis and minimum "
            "persistence were not applied."
        )
    limitations = tuple(dict.fromkeys(limitations_list))
    reasons = (
        tuple(candidate.reasons) + tuple(extra_reasons) + stability_outcome.reasons
    )
    previous_action = (
        previous_state.active_action if isinstance(previous_state, PolicyState) else None
    )
    previous_code = (
        previous_state.active_decision_code
        if isinstance(previous_state, PolicyState)
        else None
    )
    previous_count = (
        previous_state.consecutive_active
        if isinstance(previous_state, PolicyState)
        else None
    )
    decision = PolicyDecision(
        decision_code=stability_outcome.decision_code,
        profile=effective_profile,
        action_category=stability_outcome.action,
        priority=stability_outcome.priority,
        title=stability_outcome.title,
        recommended_behaviour=stability_outcome.behaviour,
        decision_status=stability_outcome.status,
        triggering_conditions=candidate.triggering_conditions,
        constraints_applied=candidate.constraints_applied,
        evidence=evidence,
        confidence=stability_outcome.confidence,
        trade_offs=candidate.trade_offs,
        reasons=reasons,
        rejected_alternatives=tuple(rejected),
        limitations=limitations,
        assumptions=BASE_ASSUMPTIONS
        + (f"Previous policy state status: {previous_status}.",),
        previous_action=previous_action,
        is_change_from_previous=stability_outcome.changed_from_previous,
        hysteresis_applied=stability_outcome.hysteresis_applied,
        persistence_held=stability_outcome.persistence_held,
        pending_action=stability_outcome.pending_action,
        pending_decision_code=stability_outcome.pending_decision_code,
    )
    stability = StabilityAssessment(
        previous_state_status=previous_status,
        previous_action=previous_action,
        previous_decision_code=previous_code,
        previous_consecutive_active=previous_count,
        effective_action=stability_outcome.action,
        effective_decision_code=stability_outcome.decision_code,
        consecutive_active=stability_outcome.consecutive_active,
        pending_action=stability_outcome.pending_action,
        pending_decision_code=stability_outcome.pending_decision_code,
        changed_from_previous=stability_outcome.changed_from_previous,
        hysteresis_applied=stability_outcome.hysteresis_applied,
        persistence_held=stability_outcome.persistence_held,
        active_triggers=trigger_result.active,
        notes=stability_outcome.notes,
    )
    new_state = PolicyState(
        profile=effective_profile,
        active_action=stability_outcome.action,
        active_decision_code=stability_outcome.decision_code,
        consecutive_active=stability_outcome.consecutive_active,
        active_triggers=trigger_result.active,
        source_run_id=report.run_id,
        stale=False,
        active_priority=stability_outcome.priority,
        active_title=stability_outcome.title,
        active_behaviour=stability_outcome.behaviour,
        active_status=stability_outcome.status,
        active_confidence=stability_outcome.confidence,
    )
    report_limitations = _report_limitations(
        report,
        metrics,
        evidence_quality,
        previous_status,
        rejected,
        constraints,
    )
    return PolicyEvaluationReport(
        hardware_observed=report.hardware_observed is True,
        measurement_class=(
            report.measurement_class
            if isinstance(report.measurement_class, str)
            else "unknown"
        ),
        run_id=report.run_id,
        requested_profile=preferences.profile,
        effective_profile=effective_profile,
        profile_definition=BUILTIN_PROFILES[effective_profile].to_dict(),
        decision=decision,
        decisions=(decision,),
        rejected_actions=tuple(rejected),
        conflicts=tuple(conflicts),
        stability=stability,
        state=new_state,
        previous_state=(
            previous_state.to_dict() if isinstance(previous_state, PolicyState) else None
        ),
        preferences=preferences.to_dict(),
        constraints=constraints.to_dict(),
        thresholds=thresholds.to_dict(),
        intelligence_report=report.to_dict(),
        known_limitations=report_limitations,
    )


def evaluate_policy(
    report: Any,
    *,
    preferences: UserPreferences | None = None,
    constraints: OperatingConstraints | None = None,
    thresholds: PolicyThresholds | None = None,
    previous_state: Any = None,
) -> PolicyEvaluationReport:
    """Evaluate one Phase 5 intelligence report and return an advisory policy report."""
    if not isinstance(report, BatteryIntelligenceReport):
        raise ValueError("report must be a BatteryIntelligenceReport instance")
    context = PolicyEvaluationContext(
        report=report,
        preferences=_coerce_preferences(preferences),
        constraints=_coerce_constraints(constraints),
        thresholds=_coerce_thresholds(thresholds),
        previous_state=previous_state,
    )
    return evaluate_policy_context(context)
