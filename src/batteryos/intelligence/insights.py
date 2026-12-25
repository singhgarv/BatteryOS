"""Structured advisory insight generation (Phase 5).

Insights are assembled deterministically from assessments, runtime estimation,
optional baseline comparison, and detected anomalies. Every insight carries
evidence references, confidence, limitations, and an advisory recommendation
only where one is justified.
"""

from typing import Any

from batteryos.baseline import finite_number
from batteryos.intelligence.assessment import classify_evidence_quality
from batteryos.intelligence.models import (
    CATEGORY_BASELINE,
    CATEGORY_CONDITION,
    CATEGORY_DATA_QUALITY,
    CATEGORY_PERFORMANCE,
    CATEGORY_PROVENANCE,
    CATEGORY_RUNTIME,
    CONFIDENCE_HIGH,
    CONFIDENCE_INSUFFICIENT,
    CONFIDENCE_LOW,
    CRITICAL,
    INFO,
    PROVENANCE_ESTIMATE,
    RUNTIME_ESTIMATED,
    RUNTIME_NOT_APPLICABLE,
    WARNING,
    BatteryAnomaly,
    BatteryInsight,
    BatteryPerformanceAssessment,
    ConditionAssessment,
    EvidenceReference,
    RuntimeEstimate,
)
from batteryos.intelligence.thresholds import IntelligenceThresholds

_BASE_LIMITATIONS = (
    "Advisory insight from deterministic analysis of supplied telemetry only; no system setting or hardware was modified.",
)

_RECOMMENDATIONS: dict[str, str] = {
    "telemetry.invalid": "Re-collect and validate telemetry before any battery analysis.",
    "sampling.inadequate": "Collect a longer, regularly sampled run before drawing conclusions.",
    "power.variability_high": "Repeat the run under a stable, documented workload to reduce power variability.",
    "measurement.capacity_step": "Re-check telemetry continuity and repeat the run before using capacity changes.",
    "measurement.energy_step": "Re-check telemetry continuity and repeat the run before using energy changes.",
    "measurement.inconsistent_power_state": "Verify reported charging and AC state and repeat the run.",
    "measurement.energy_increased_while_discharging": "Verify discharge-state reporting and repeat the run.",
    "measurement.energy_now_exceeds_full": "Verify reported remaining/full energy attributes and repeat the run.",
    "condition.energy_full_exceeds_design": "Verify reported full-charge and design energy attributes before using condition ratios.",
    "condition.energy_now_exceeds_full": "Verify reported remaining and full-charge energy attributes before using condition ratios.",
    "condition.health_ratio_inconsistent": "Verify battery health metadata against energy attributes; treat condition ratios as provisional.",
    "condition.low_capacity_ratio": "Treat this telemetry-derived capacity ratio as provisional; gather additional observations before any maintenance decision.",
    "condition.invalid_measurement": "Verify battery energy attributes are valid before using condition indicators.",
    "condition.measurements_unavailable": "Record full-charge, design, and remaining energy attributes to enable condition ratios.",
    "baseline.power_regression": "Review workload, background activity, and recorded conditions; repeat against a matched baseline before attributing the increase to the battery.",
    "baseline.energy_change_deviation": "Verify run boundaries and workload consistency; repeat against a matched baseline before interpreting the energy change.",
    "baseline.comparison_unavailable": "Ensure the reference baseline is eligible and candidate conditions match before relying on baseline comparisons.",
}


def _evidence(
    source: str, value: Any, provenance: str, unit: Any = None, note: Any = None
) -> EvidenceReference:
    return EvidenceReference(
        source=source, value=value, unit=unit, provenance=provenance, note=note
    )


def _insight(
    code: str,
    category: str,
    severity: str,
    title: str,
    explanation: str,
    confidence: str,
    evidence: Any,
    limitations: Any = (),
    recommendation: Any = None,
    source_anomaly: Any = None,
) -> BatteryInsight:
    return BatteryInsight(
        code=code,
        category=category,
        severity=severity,
        title=title,
        explanation=explanation,
        confidence=confidence,
        evidence=tuple(evidence),
        limitations=_BASE_LIMITATIONS + tuple(limitations),
        recommendation=recommendation,
        source_anomaly=source_anomaly,
    )


def _provenance_note(assessment: BatteryPerformanceAssessment) -> str:
    if assessment.measurement_class == "synthetic_fixture":
        return "Inputs are synthetic fixtures, not hardware observations."
    if assessment.measurement_class != "kernel_reported":
        return (
            f"Measurement provenance is {assessment.measurement_class}; findings are "
            "not based on kernel-reported measurements."
        )
    return ""


def _performance_limitations(assessment: BatteryPerformanceAssessment) -> list[str]:
    limitations: list[str] = []
    note = _provenance_note(assessment)
    if note:
        limitations.append(note)
    if (
        assessment.average_power_w is not None
        and assessment.power_basis != "observed_samples"
    ):
        limitations.append(
            "Average power is not a directly observed measurement; see power basis."
        )
    return limitations


def _sample_confidence(
    assessment: BatteryPerformanceAssessment, thresholds: IntelligenceThresholds
) -> str:
    kernel = assessment.measurement_class == "kernel_reported"
    sample_count = finite_number(assessment.sample_count)
    samples_ok = (
        sample_count is not None
        and sample_count >= thresholds.minimum_samples_for_assessment
    )
    if kernel and samples_ok and assessment.sampling_sufficient is True:
        return "medium"
    return CONFIDENCE_LOW


def _comparison_confidence(
    comparison: Any, assessment: BatteryPerformanceAssessment, metric_name: str
) -> str:
    metric = comparison.metric_comparisons.get(metric_name, {})
    value_classes = metric.get("value_classes") if isinstance(metric, dict) else {}
    baseline_classes = (
        value_classes.get("baseline") if isinstance(value_classes, dict) else None
    )
    candidate_class = (
        value_classes.get("candidate") if isinstance(value_classes, dict) else None
    )
    baseline_measure = (
        comparison.baseline_measurements.get("measurement_class")
        if isinstance(comparison.baseline_measurements, dict)
        else None
    )
    if (
        baseline_measure == "kernel_reported"
        and assessment.measurement_class == "kernel_reported"
        and isinstance(baseline_classes, list)
        and baseline_classes == ["kernel_reported"]
        and candidate_class == "kernel_reported"
    ):
        return "medium"
    return CONFIDENCE_LOW


def build_insights(
    *,
    assessment: BatteryPerformanceAssessment,
    conditions: tuple[ConditionAssessment, ...],
    primary_condition: ConditionAssessment | None,
    runtime: RuntimeEstimate,
    comparison: Any,
    anomalies: tuple[BatteryAnomaly, ...],
    thresholds: IntelligenceThresholds | None = None,
) -> tuple[BatteryInsight, ...]:
    """Build deterministic advisory insights from analysis inputs."""
    thresholds = thresholds or IntelligenceThresholds()
    insights: list[BatteryInsight] = []
    seen_codes: set[str] = set()

    def _add(insight: BatteryInsight) -> None:
        if insight.code in seen_codes:
            return
        seen_codes.add(insight.code)
        insights.append(insight)

    provenance = (
        assessment.measurement_class
        if isinstance(assessment.measurement_class, str)
        else "unknown"
    )
    quality = classify_evidence_quality(assessment, thresholds)

    if not assessment.valid:
        _add(
            _insight(
                "telemetry.invalid",
                CATEGORY_DATA_QUALITY,
                CRITICAL,
                "Telemetry is invalid and cannot be analyzed",
                "Structural validation reported errors: "
                + (", ".join(assessment.validation_error_codes) or "unknown")
                + ". Invalid telemetry was rejected from condition and runtime calculations.",
                CONFIDENCE_HIGH,
                [
                    _evidence(
                        "benchmark.validate_run.valid",
                        False,
                        provenance,
                        note="structural validation result",
                    ),
                    _evidence(
                        "benchmark.validate_run.summary.error_count",
                        assessment.validation_error_count,
                        provenance,
                        "errors",
                    ),
                ],
                limitations=(
                    "Invalid telemetry was rejected from condition and runtime calculations.",
                ),
                recommendation=_RECOMMENDATIONS["telemetry.invalid"],
            )
        )
        for anomaly in anomalies:
            if anomaly.code in seen_codes:
                continue
            _add(
                _insight(
                    anomaly.code,
                    anomaly.category,
                    anomaly.severity,
                    anomaly.title,
                    anomaly.explanation,
                    anomaly.confidence,
                    anomaly.evidence,
                    anomaly.limitations,
                    _RECOMMENDATIONS.get(anomaly.code),
                    source_anomaly=anomaly.code,
                )
            )
        return tuple(insights)

    if assessment.measurement_class == "synthetic_fixture":
        _add(
            _insight(
                "provenance.synthetic_fixture",
                CATEGORY_PROVENANCE,
                INFO,
                "Telemetry is synthetic fixture data",
                "Measurements are labelled synthetic_fixture; findings describe the "
                "supplied fixture only and are not hardware observations.",
                CONFIDENCE_HIGH,
                [
                    _evidence(
                        "benchmark.samples.battery.measurement_provenance",
                        "synthetic_fixture",
                        provenance,
                        note="Phase 3 provenance classification",
                    )
                ],
                limitations=("Synthetic fixtures do not establish real-device behavior.",),
            )
        )
    elif assessment.measurement_class != "kernel_reported":
        _add(
            _insight(
                "provenance.uncertain",
                CATEGORY_PROVENANCE,
                WARNING,
                "Measurement provenance is not kernel-reported",
                f"Measurement provenance class is {assessment.measurement_class!r}; "
                "confidence is limited and findings are not hardware observations.",
                CONFIDENCE_HIGH,
                [
                    _evidence(
                        "benchmark.samples.battery.measurement_provenance",
                        assessment.measurement_class,
                        provenance,
                    )
                ],
                limitations=(
                    "Explicit provenance metadata is required before relying on results.",
                ),
                recommendation="Record explicit provenance metadata before using this analysis for decisions.",
            )
        )

    performance_segments: list[str] = []
    performance_evidence: list[EvidenceReference] = []
    if assessment.average_power_w is not None:
        method = (
            f", method: {assessment.power_method}" if assessment.power_method else ""
        )
        performance_segments.append(
            f"Average power {assessment.average_power_w} W "
            f"({assessment.power_value_class}; basis {assessment.power_basis}{method})."
        )
        performance_evidence.append(
            _evidence(
                "benchmark.analyze_run.average_power.value_w",
                assessment.average_power_w,
                assessment.power_value_class,
                "W",
            )
        )
    if assessment.energy_change_wh is not None:
        performance_segments.append(
            f"Remaining-energy change {assessment.energy_change_wh} Wh "
            f"({assessment.energy_change_class})."
        )
        performance_evidence.append(
            _evidence(
                "benchmark.analyze_run.energy_remaining_change_wh",
                assessment.energy_change_wh,
                assessment.energy_change_class,
                "Wh",
            )
        )
    if assessment.battery_percentage_point_change is not None:
        performance_segments.append(
            f"Battery level change {assessment.battery_percentage_point_change} "
            "percentage points (calculated from reported percentages)."
        )
        performance_evidence.append(
            _evidence(
                "benchmark.analyze_run.battery_percentage_point_change",
                assessment.battery_percentage_point_change,
                provenance,
                "percentage_points",
            )
        )
    if performance_segments:
        _add(
            _insight(
                "performance.summary",
                CATEGORY_PERFORMANCE,
                INFO,
                "Measured battery performance summary",
                " ".join(performance_segments),
                quality,
                performance_evidence,
                limitations=_performance_limitations(assessment),
            )
        )
    else:
        _add(
            _insight(
                "performance.insufficient_data",
                CATEGORY_PERFORMANCE,
                INFO,
                "Insufficient performance measurements",
                "No usable average power, energy change, or battery-level change was "
                "available from the run.",
                CONFIDENCE_INSUFFICIENT,
                [
                    _evidence(
                        "benchmark.analyze_run.sample_count",
                        assessment.sample_count,
                        "calculated_estimate",
                        "samples",
                    ),
                    _evidence(
                        "benchmark.analyze_run.missing_data_percentage",
                        assessment.missing_data_percentage,
                        "calculated_estimate",
                        "percent",
                    ),
                ],
                limitations=(
                    "Missing performance measurements are unavailable and were not replaced with zero.",
                ),
                recommendation="Collect a valid run with usable telemetry before drawing performance conclusions.",
            )
        )
    if (
        assessment.average_power_w is not None
        and assessment.power_basis != "observed_samples"
    ):
        estimated_confidence = (
            "medium"
            if assessment.measurement_class == "kernel_reported"
            and assessment.sampling_sufficient is True
            else CONFIDENCE_LOW
        )
        _add(
            _insight(
                "performance.estimated_power",
                CATEGORY_PERFORMANCE,
                INFO,
                "Average power is a calculated estimate",
                f"Average power {assessment.average_power_w} W is labelled "
                f"{assessment.power_value_class!r} with basis {assessment.power_basis!r}; "
                "it is not a direct mean of observed power samples.",
                estimated_confidence,
                [
                    _evidence(
                        "benchmark.analyze_run.average_power.value_w",
                        assessment.average_power_w,
                        assessment.power_value_class,
                        "W",
                    ),
                    _evidence(
                        "benchmark.analyze_run.average_power.method",
                        assessment.power_method,
                        PROVENANCE_ESTIMATE,
                    ),
                ],
                limitations=("Estimated power is derived, not directly observed.",),
            )
        )

    if isinstance(primary_condition, ConditionAssessment):
        condition = primary_condition
        condition_provenance = (
            condition.measurement_class
            if isinstance(condition.measurement_class, str)
            else "unknown"
        )
        condition_segments: list[str] = []
        condition_evidence: list[EvidenceReference] = []
        if condition.full_to_design_ratio is not None:
            condition_segments.append(
                f"Full-charge/design energy ratio {condition.full_to_design_ratio} "
                f"(implied health {condition.implied_health_percent}%)."
            )
            condition_evidence.extend(
                [
                    _evidence(
                        f"{condition.source}.energy_full_wh",
                        condition.energy_full_wh,
                        condition_provenance,
                        "Wh",
                    ),
                    _evidence(
                        f"{condition.source}.energy_design_wh",
                        condition.energy_design_wh,
                        condition_provenance,
                        "Wh",
                    ),
                    _evidence(
                        "condition.full_to_design_ratio",
                        condition.full_to_design_ratio,
                        PROVENANCE_ESTIMATE,
                        "ratio",
                    ),
                ]
            )
        if condition.remaining_to_full_ratio is not None:
            condition_segments.append(
                f"Remaining/full energy ratio {condition.remaining_to_full_ratio}."
            )
            condition_evidence.append(
                _evidence(
                    "condition.remaining_to_full_ratio",
                    condition.remaining_to_full_ratio,
                    PROVENANCE_ESTIMATE,
                    "ratio",
                )
            )
        if condition.remaining_to_design_ratio is not None:
            condition_segments.append(
                f"Remaining/design energy ratio {condition.remaining_to_design_ratio}."
            )
        if condition.battery_health is not None:
            condition_segments.append(
                f"Reported battery health {condition.battery_health}%."
            )
            condition_evidence.append(
                _evidence(
                    f"{condition.source}.battery_health",
                    condition.battery_health,
                    condition_provenance,
                    "percent",
                )
            )
        if condition.flags:
            condition_segments.append("Flags: " + ", ".join(condition.flags) + ".")
        if not condition_segments:
            condition_segments.append(
                "Battery state was available but condition ratios could not be "
                "calculated from valid compatible measurements."
            )
        if not condition_evidence:
            condition_evidence.append(
                _evidence(condition.source, condition.source, condition_provenance)
            )
        _add(
            _insight(
                "condition.summary",
                CATEGORY_CONDITION,
                INFO,
                "Battery condition indicators",
                " ".join(condition_segments),
                condition.confidence,
                condition_evidence,
                limitations=condition.limitations,
            )
        )

    if runtime.status == RUNTIME_ESTIMATED:
        _add(
            _insight(
                "runtime.estimate",
                CATEGORY_RUNTIME,
                INFO,
                "Estimated remaining runtime",
                f"Estimated remaining runtime {runtime.runtime_hours} h from "
                f"{runtime.energy_wh} Wh remaining energy and {runtime.power_w} W "
                f"average power (power basis {runtime.power_basis}). Estimate only; "
                "not guaranteed battery life.",
                runtime.confidence,
                [
                    _evidence(runtime.energy_source, runtime.energy_wh, provenance, "Wh"),
                    _evidence(
                        runtime.power_source,
                        runtime.power_w,
                        assessment.power_value_class,
                        "W",
                    ),
                    _evidence(
                        "runtime.runtime_hours",
                        runtime.runtime_hours,
                        PROVENANCE_ESTIMATE,
                        "hours",
                    ),
                ],
                limitations=runtime.limitations,
            )
        )
    elif runtime.status == RUNTIME_NOT_APPLICABLE:
        _add(
            _insight(
                "runtime.not_applicable",
                CATEGORY_RUNTIME,
                INFO,
                "Runtime estimate not applicable",
                "Discharge runtime was not estimated because "
                + "; ".join(runtime.reasons)
                + ".",
                CONFIDENCE_INSUFFICIENT,
                [
                    _evidence(runtime.energy_source, runtime.energy_wh, provenance, "Wh"),
                    _evidence(
                        runtime.power_source,
                        runtime.power_w,
                        assessment.power_value_class,
                        "W",
                    ),
                ],
                limitations=runtime.limitations,
            )
        )
    else:
        explanation = "Runtime estimate unavailable: " + (
            "; ".join(runtime.reasons) if runtime.reasons else "insufficient valid inputs"
        ) + "."
        if runtime.warnings:
            explanation += " Warnings: " + "; ".join(runtime.warnings) + "."
        severity = WARNING if runtime.status == "implausible_input" else INFO
        _add(
            _insight(
                "runtime.insufficient_evidence",
                CATEGORY_RUNTIME,
                severity,
                "Runtime estimate unavailable",
                explanation,
                CONFIDENCE_INSUFFICIENT,
                [
                    _evidence(runtime.energy_source, runtime.energy_wh, provenance, "Wh"),
                    _evidence(
                        runtime.power_source,
                        runtime.power_w,
                        assessment.power_value_class,
                        "W",
                    ),
                ],
                limitations=runtime.limitations,
                recommendation="Collect valid remaining-energy and average-power measurements under battery-powered operation before relying on runtime estimates.",
            )
        )

    if comparison is not None and comparison.compatible:
        metric_comparisons = (
            comparison.metric_comparisons
            if isinstance(comparison.metric_comparisons, dict)
            else {}
        )
        power_metric = metric_comparisons.get("average_power_w", {})
        power_metric = power_metric if isinstance(power_metric, dict) else {}
        power_pct = finite_number(power_metric.get("percentage_difference"))
        baseline_provenance = None
        if isinstance(comparison.baseline_measurements, dict):
            baseline_provenance = comparison.baseline_measurements.get(
                "measurement_class"
            )
        baseline_measure_class = (
            baseline_provenance
            if isinstance(baseline_provenance, str) and baseline_provenance
            else "unknown"
        )
        if power_metric.get("comparable") is True and power_pct is not None:
            if power_pct <= -thresholds.baseline_power_warning_percent:
                _add(
                    _insight(
                        "baseline.power_lower_than_reference",
                        CATEGORY_BASELINE,
                        INFO,
                        "Average power is lower than the eligible baseline",
                        f"Candidate average power is {abs(power_pct)}% lower than the "
                        f"baseline mean ({power_metric.get('absolute_difference')} W "
                        "difference) under matched recorded conditions. Lower power alone "
                        "does not establish better battery performance or battery-life change.",
                        _comparison_confidence(
                            comparison, assessment, "average_power_w"
                        ),
                        [
                            _evidence(
                                "baseline_comparison.metric_comparisons.average_power_w.baseline_value",
                                power_metric.get("baseline_value"),
                                baseline_measure_class,
                                "W",
                            ),
                            _evidence(
                                "baseline_comparison.metric_comparisons.average_power_w.candidate_value",
                                power_metric.get("candidate_value"),
                                provenance,
                                "W",
                            ),
                            _evidence(
                                "baseline_comparison.metric_comparisons.average_power_w.percentage_difference",
                                power_pct,
                                PROVENANCE_ESTIMATE,
                                "percent",
                            ),
                        ],
                        limitations=(
                            "Comparison reports observed differences only; unrecorded factors may differ.",
                        ),
                        recommendation="Repeat the comparison across additional matched runs before treating the difference as meaningful.",
                    )
                )
            elif power_pct < thresholds.baseline_power_warning_percent:
                _add(
                    _insight(
                        "baseline.comparison_summary",
                        CATEGORY_BASELINE,
                        INFO,
                        "Candidate average power is consistent with the baseline",
                        f"Candidate average power differs from the baseline mean by "
                        f"{power_pct}% (absolute "
                        f"{power_metric.get('absolute_difference')} W), within the "
                        f"configured warning threshold "
                        f"{thresholds.baseline_power_warning_percent}%. Comparison "
                        f"status {comparison.status!r}.",
                        quality,
                        [
                            _evidence(
                                "baseline_comparison.metric_comparisons.average_power_w.baseline_value",
                                power_metric.get("baseline_value"),
                                baseline_measure_class,
                                "W",
                            ),
                            _evidence(
                                "baseline_comparison.metric_comparisons.average_power_w.percentage_difference",
                                power_pct,
                                PROVENANCE_ESTIMATE,
                                "percent",
                            ),
                        ],
                        limitations=(
                            "Consistency here means within configured thresholds under recorded conditions, not equivalence.",
                        ),
                    )
                )

    for anomaly in anomalies:
        if anomaly.code in seen_codes:
            continue
        _add(
            _insight(
                anomaly.code,
                anomaly.category,
                anomaly.severity,
                anomaly.title,
                anomaly.explanation,
                anomaly.confidence,
                anomaly.evidence,
                anomaly.limitations,
                _RECOMMENDATIONS.get(anomaly.code),
                source_anomaly=anomaly.code,
            )
        )
    return tuple(insights)
