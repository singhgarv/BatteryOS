"""Explainable anomaly detection for battery telemetry (Phase 5).

Every anomaly is a deterministic, threshold-documented signal with evidence
references. Detection is advisory only and never proves a hardware fault.
"""

from typing import Any, Mapping

from batteryos.baseline import finite_number
from batteryos.intelligence.models import (
    CATEGORY_BASELINE,
    CATEGORY_CONDITION,
    CATEGORY_DATA_QUALITY,
    CATEGORY_PERFORMANCE,
    CONFIDENCE_HIGH,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    CRITICAL,
    WARNING,
    BatteryAnomaly,
    BatteryPerformanceAssessment,
    ConditionAssessment,
    EvidenceReference,
)
from batteryos.intelligence.thresholds import IntelligenceThresholds

_BASE_LIMITATIONS = (
    "Anomaly detection is advisory only and cannot prove a hardware fault.",
)

_VALIDATION_WARNING_FINDINGS = {
    "power_state.inconsistent": (
        "measurement.inconsistent_power_state",
        "Inconsistent charging and AC state reported",
    ),
    "energy.increased_while_discharging": (
        "measurement.energy_increased_while_discharging",
        "Energy increased while discharging",
    ),
    "energy.now_exceeds_full": (
        "measurement.energy_now_exceeds_full",
        "Remaining energy exceeds full-charge energy",
    ),
}

_CONDITION_FLAG_FINDINGS = {
    "energy_full_exceeds_design": (
        "condition.energy_full_exceeds_design",
        WARNING,
        "Full-charge energy exceeds design energy",
    ),
    "energy_now_exceeds_full": (
        "condition.energy_now_exceeds_full",
        WARNING,
        "Remaining energy exceeds full-charge energy",
    ),
    "health_ratio_inconsistent": (
        "condition.health_ratio_inconsistent",
        WARNING,
        "Reported battery health disagrees with energy ratio",
    ),
}


def _evidence(
    source: str, value: Any, provenance: str, unit: Any = None, note: Any = None
) -> EvidenceReference:
    return EvidenceReference(
        source=source, value=value, unit=unit, provenance=provenance, note=note
    )


def _anomaly(
    code: str,
    category: str,
    severity: str,
    title: str,
    explanation: str,
    confidence: str,
    evidence: tuple[EvidenceReference, ...] | list[EvidenceReference],
    details: dict[str, Any] | None = None,
    limitations: tuple[str, ...] | list[str] = (),
) -> BatteryAnomaly:
    return BatteryAnomaly(
        code=code,
        category=category,
        severity=severity,
        title=title,
        explanation=explanation,
        confidence=confidence,
        evidence=tuple(evidence),
        details=dict(details or {}),
        limitations=_BASE_LIMITATIONS + tuple(limitations),
    )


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
        return CONFIDENCE_MEDIUM
    return CONFIDENCE_LOW


def _comparison_confidence(
    comparison: Any, assessment: BatteryPerformanceAssessment, metric_name: str
) -> str:
    metric = comparison.metric_comparisons.get(metric_name, {})
    value_classes = metric.get("value_classes") if isinstance(metric, Mapping) else {}
    baseline_classes = (
        value_classes.get("baseline") if isinstance(value_classes, Mapping) else None
    )
    candidate_class = (
        value_classes.get("candidate") if isinstance(value_classes, Mapping) else None
    )
    baseline_measure = (
        comparison.baseline_measurements.get("measurement_class")
        if isinstance(comparison.baseline_measurements, Mapping)
        else None
    )
    if (
        baseline_measure == "kernel_reported"
        and assessment.measurement_class == "kernel_reported"
        and isinstance(baseline_classes, list)
        and baseline_classes == ["kernel_reported"]
        and candidate_class == "kernel_reported"
    ):
        return CONFIDENCE_MEDIUM
    return CONFIDENCE_LOW


def detect_anomalies(
    *,
    assessment: BatteryPerformanceAssessment,
    primary_condition: ConditionAssessment | None,
    comparison: Any,
    thresholds: IntelligenceThresholds | None = None,
) -> tuple[BatteryAnomaly, ...]:
    """Detect explainable anomalies deterministically from assessment inputs."""
    thresholds = thresholds or IntelligenceThresholds()
    anomalies: list[BatteryAnomaly] = []
    provenance = (
        assessment.measurement_class
        if isinstance(assessment.measurement_class, str)
        else "unknown"
    )
    if not assessment.valid:
        anomalies.append(
            _anomaly(
                "telemetry.invalid",
                CATEGORY_DATA_QUALITY,
                CRITICAL,
                "Telemetry failed structural validation",
                "Validation errors: "
                + (", ".join(assessment.validation_error_codes) or "unknown")
                + ". Invalid telemetry is rejected from condition and runtime calculations.",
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
                        "errors",
                        provenance,
                    ),
                ],
                {"error_codes": list(assessment.validation_error_codes)},
                ("No runtime or condition conclusions are derived from invalid telemetry.",),
            )
        )
        return tuple(anomalies)

    sampling_reasons: list[str] = []
    if assessment.sampling_sufficient is not True:
        sampling_reasons.append("sampling quality is not sufficient for meaningful analysis")
    sample_count = finite_number(assessment.sample_count)
    if sample_count is None or sample_count < thresholds.minimum_samples_for_assessment:
        sampling_reasons.append(
            f"usable sample count {sample_count} is below minimum "
            f"{thresholds.minimum_samples_for_assessment}"
        )
    missing = finite_number(assessment.missing_data_percentage)
    if missing is None:
        sampling_reasons.append("missing-data percentage is unavailable")
    elif missing > thresholds.max_missing_data_percentage:
        sampling_reasons.append(
            f"missing data {missing}% exceeds threshold "
            f"{thresholds.max_missing_data_percentage}%"
        )
    if sampling_reasons:
        anomalies.append(
            _anomaly(
                "sampling.inadequate",
                CATEGORY_DATA_QUALITY,
                WARNING,
                "Sampling or completeness is inadequate for reliable assessment",
                "; ".join(sampling_reasons) + ".",
                CONFIDENCE_HIGH,
                [
                    _evidence(
                        "benchmark.assess_run_quality.sampling.sufficient_for_meaningful_analysis",
                        assessment.sampling_sufficient,
                        "calculated_estimate",
                    ),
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
                {
                    "minimum_samples": thresholds.minimum_samples_for_assessment,
                    "max_missing_data_percentage": thresholds.max_missing_data_percentage,
                    "reasons": list(sampling_reasons),
                },
            )
        )

    for code in assessment.validation_warning_codes:
        finding = _VALIDATION_WARNING_FINDINGS.get(code)
        if finding is None:
            continue
        anomaly_code, title = finding
        anomalies.append(
            _anomaly(
                anomaly_code,
                CATEGORY_DATA_QUALITY,
                WARNING,
                title,
                f"Existing benchmark validation reported warning {code}; the reported "
                "measurements are internally inconsistent.",
                _sample_confidence(assessment, thresholds),
                [
                    _evidence(
                        "benchmark.validate_run.issues",
                        code,
                        provenance,
                        note="validation warning code",
                    )
                ],
                {"validation_warning_code": code},
            )
        )

    if (
        "measurement.inconsistent_power_state"
        not in [anomaly.code for anomaly in anomalies]
        and isinstance(assessment.conditions, Mapping)
        and assessment.conditions.get("charging_at_start") is True
        and assessment.conditions.get("ac_connected_at_start") is False
    ):
        anomalies.append(
            _anomaly(
                "measurement.inconsistent_power_state",
                CATEGORY_DATA_QUALITY,
                WARNING,
                "Inconsistent charging and AC state reported",
                "Recorded conditions report charging true while AC is disconnected; "
                "the reported power state is internally inconsistent.",
                _sample_confidence(assessment, thresholds),
                [
                    _evidence(
                        "benchmark.conditions.charging_at_start", True, provenance
                    ),
                    _evidence(
                        "benchmark.conditions.ac_connected_at_start", False, provenance
                    ),
                ],
                {"charging_at_start": True, "ac_connected_at_start": False},
            )
        )

    diagnostics = (
        assessment.diagnostics if isinstance(assessment.diagnostics, Mapping) else {}
    )
    power_diag = (
        diagnostics.get("power")
        if isinstance(diagnostics.get("power"), Mapping)
        else {}
    )
    cv = finite_number(power_diag.get("cv_percent"))
    if cv is not None and cv > thresholds.power_variability_cv_warning_percent:
        severity = (
            CRITICAL
            if cv > thresholds.power_variability_cv_critical_percent
            else WARNING
        )
        anomalies.append(
            _anomaly(
                "power.variability_high",
                CATEGORY_PERFORMANCE,
                severity,
                "Power draw varied significantly during the run",
                f"Sample power coefficient of variation is {cv}% "
                f"(warning threshold {thresholds.power_variability_cv_warning_percent}%, "
                f"critical threshold {thresholds.power_variability_cv_critical_percent}%).",
                _sample_confidence(assessment, thresholds),
                [
                    _evidence(
                        "benchmark.analysis.power_sample_cv_percent",
                        cv,
                        "calculated_estimate",
                        "percent",
                    ),
                    _evidence(
                        "benchmark.analysis.power_sample_standard_deviation_w",
                        power_diag.get("standard_deviation_w"),
                        "calculated_estimate",
                        "W",
                    ),
                    _evidence(
                        "benchmark.analysis.power_sample_mean_w",
                        power_diag.get("mean_w"),
                        "calculated_estimate",
                        "W",
                    ),
                ],
                {
                    "cv_percent": cv,
                    "warning_threshold": thresholds.power_variability_cv_warning_percent,
                    "critical_threshold": thresholds.power_variability_cv_critical_percent,
                    "sample_count": power_diag.get("count"),
                },
            )
        )

    capacity_step = finite_number(diagnostics.get("battery_percent_max_step_points"))
    if (
        capacity_step is not None
        and capacity_step > thresholds.sudden_capacity_step_points
    ):
        anomalies.append(
            _anomaly(
                "measurement.capacity_step",
                CATEGORY_DATA_QUALITY,
                WARNING,
                "Sudden battery percentage change between adjacent samples",
                f"Largest adjacent-sample battery percentage change is {capacity_step} "
                f"percentage points (threshold {thresholds.sudden_capacity_step_points}).",
                _sample_confidence(assessment, thresholds),
                [
                    _evidence(
                        "benchmark.samples.battery_level_max_step_points",
                        capacity_step,
                        "calculated_estimate",
                        "percentage_points",
                    )
                ],
                {
                    "max_step_points": capacity_step,
                    "threshold": thresholds.sudden_capacity_step_points,
                },
            )
        )

    energy_ratio = finite_number(diagnostics.get("energy_max_relative_step"))
    if energy_ratio is not None and energy_ratio > thresholds.sudden_energy_step_ratio:
        anomalies.append(
            _anomaly(
                "measurement.energy_step",
                CATEGORY_DATA_QUALITY,
                WARNING,
                "Sudden remaining-energy change between adjacent samples",
                f"Largest adjacent-sample relative remaining-energy change is "
                f"{round(energy_ratio * 100, 3)}% "
                f"(threshold {round(thresholds.sudden_energy_step_ratio * 100, 3)}%).",
                _sample_confidence(assessment, thresholds),
                [
                    _evidence(
                        "benchmark.samples.energy_now_max_relative_step",
                        energy_ratio,
                        "calculated_estimate",
                        "ratio",
                    ),
                    _evidence(
                        "benchmark.samples.energy_now_max_step_wh",
                        diagnostics.get("energy_max_step_wh"),
                        "calculated_estimate",
                        "Wh",
                    ),
                ],
                {
                    "max_relative_step": energy_ratio,
                    "threshold": thresholds.sudden_energy_step_ratio,
                },
            )
        )

    if isinstance(primary_condition, ConditionAssessment):
        condition = primary_condition
        condition_provenance = (
            condition.measurement_class
            if isinstance(condition.measurement_class, str)
            else "unknown"
        )
        condition_confidence = (
            condition.confidence
            if condition.confidence != "insufficient"
            else CONFIDENCE_LOW
        )
        flags = list(condition.flags)
        missing_flags = [flag for flag in flags if flag.startswith("missing_")]
        if missing_flags:
            missing_names = ", ".join(flag[len("missing_") :] for flag in missing_flags)
            anomalies.append(
                _anomaly(
                    "condition.measurements_unavailable",
                    CATEGORY_CONDITION,
                    "info",
                    "Battery condition measurements are partially unavailable",
                    f"Missing energy attributes: {missing_names}. Ratios were calculated "
                    "only where valid compatible values existed.",
                    CONFIDENCE_HIGH,
                    [
                        _evidence("battery_state.energy_now_wh", condition.energy_now_wh, condition_provenance, "Wh"),
                        _evidence("battery_state.energy_full_wh", condition.energy_full_wh, condition_provenance, "Wh"),
                        _evidence("battery_state.energy_design_wh", condition.energy_design_wh, condition_provenance, "Wh"),
                    ],
                    {"missing_flags": missing_flags, "source": condition.source},
                )
            )
        invalid_flags = [
            flag
            for flag in flags
            if flag.startswith("invalid_")
            or flag in {"energy_design_nonpositive", "energy_full_nonpositive"}
        ]
        if invalid_flags:
            anomalies.append(
                _anomaly(
                    "condition.invalid_measurement",
                    CATEGORY_CONDITION,
                    WARNING,
                    "Battery condition attributes contain invalid values",
                    "Invalid or non-positive attributes were rejected from ratio calculations: "
                    + ", ".join(invalid_flags)
                    + ".",
                    condition_confidence,
                    [
                        _evidence("battery_state.battery_level", condition.battery_level, condition_provenance, "percent"),
                        _evidence("battery_state.battery_health", condition.battery_health, condition_provenance, "percent"),
                        _evidence("battery_state.energy_now_wh", condition.energy_now_wh, condition_provenance, "Wh"),
                        _evidence("battery_state.energy_full_wh", condition.energy_full_wh, condition_provenance, "Wh"),
                        _evidence("battery_state.energy_design_wh", condition.energy_design_wh, condition_provenance, "Wh"),
                    ],
                    {"invalid_flags": invalid_flags, "source": condition.source},
                )
            )
        flag_explanations = {
            "energy_full_exceeds_design": (
                f"Reported energy_full_wh ({condition.energy_full_wh} Wh) is "
                f"{condition.full_to_design_ratio} times energy_design_wh "
                f"({condition.energy_design_wh} Wh), above the plausible limit "
                f"{thresholds.full_design_max_plausible_ratio}."
            ),
            "energy_now_exceeds_full": (
                f"Reported remaining energy ({condition.energy_now_wh} Wh) exceeds "
                f"full-charge energy ({condition.energy_full_wh} Wh)."
            ),
            "health_ratio_inconsistent": (
                f"Reported battery health ({condition.battery_health}%) differs from "
                f"the implied energy ratio ({condition.implied_health_percent}%) by more "
                f"than {thresholds.health_consistency_tolerance_points} points."
            ),
        }
        for flag in flags:
            finding = _CONDITION_FLAG_FINDINGS.get(flag)
            if finding is None:
                continue
            code, severity, title = finding
            anomalies.append(
                _anomaly(
                    code,
                    CATEGORY_CONDITION,
                    severity,
                    title,
                    flag_explanations[flag],
                    condition_confidence,
                    [
                        _evidence("battery_state.battery_health", condition.battery_health, condition_provenance, "percent"),
                        _evidence("battery_state.energy_now_wh", condition.energy_now_wh, condition_provenance, "Wh"),
                        _evidence("battery_state.energy_full_wh", condition.energy_full_wh, condition_provenance, "Wh"),
                        _evidence("battery_state.energy_design_wh", condition.energy_design_wh, condition_provenance, "Wh"),
                        _evidence("condition.implied_health_percent", condition.implied_health_percent, "calculated_estimate", "percent"),
                    ],
                    {
                        "flag": flag,
                        "full_to_design_ratio": condition.full_to_design_ratio,
                        "implied_health_percent": condition.implied_health_percent,
                        "source": condition.source,
                    },
                    condition.limitations,
                )
            )
        if "capacity_ratio_critical_low" in flags or "capacity_ratio_low" in flags:
            band = "critical_low" if "capacity_ratio_critical_low" in flags else "low"
            severity = CRITICAL if band == "critical_low" else WARNING
            threshold_used = (
                thresholds.full_design_critical_ratio
                if band == "critical_low"
                else thresholds.full_design_warning_ratio
            )
            anomalies.append(
                _anomaly(
                    "condition.low_capacity_ratio",
                    CATEGORY_CONDITION,
                    severity,
                    "Reported full-charge energy is low relative to design energy",
                    f"Reported energy_full_wh / energy_design_wh ratio is "
                    f"{condition.full_to_design_ratio} (band: {band}; threshold "
                    f"{threshold_used}). This is a telemetry-derived capacity indicator "
                    "and not a diagnosis of physical battery degradation.",
                    condition_confidence,
                    [
                        _evidence("battery_state.energy_full_wh", condition.energy_full_wh, condition_provenance, "Wh"),
                        _evidence("battery_state.energy_design_wh", condition.energy_design_wh, condition_provenance, "Wh"),
                        _evidence("condition.full_to_design_ratio", condition.full_to_design_ratio, "calculated_estimate", "ratio"),
                    ],
                    {
                        "band": band,
                        "ratio": condition.full_to_design_ratio,
                        "threshold": threshold_used,
                        "source": condition.source,
                    },
                    condition.limitations,
                )
            )

    if comparison is not None:
        baseline_provenance = None
        if isinstance(comparison.baseline_measurements, Mapping):
            baseline_provenance = comparison.baseline_measurements.get(
                "measurement_class"
            )
        baseline_measure_class = (
            baseline_provenance
            if isinstance(baseline_provenance, str) and baseline_provenance
            else "unknown"
        )
        if comparison.compatible:
            metric_comparisons = (
                comparison.metric_comparisons
                if isinstance(comparison.metric_comparisons, Mapping)
                else {}
            )
            power_metric = metric_comparisons.get("average_power_w", {})
            power_metric = power_metric if isinstance(power_metric, Mapping) else {}
            power_pct = finite_number(power_metric.get("percentage_difference"))
            if (
                power_metric.get("comparable") is True
                and power_pct is not None
                and power_pct >= thresholds.baseline_power_warning_percent
            ):
                severity = (
                    CRITICAL
                    if power_pct >= thresholds.baseline_power_critical_percent
                    else WARNING
                )
                anomalies.append(
                    _anomaly(
                        "baseline.power_regression",
                        CATEGORY_BASELINE,
                        severity,
                        "Average power is higher than the eligible baseline",
                        f"Candidate average power is {power_pct}% higher than the "
                        f"baseline mean ({power_metric.get('absolute_difference')} W "
                        f"difference; warning threshold "
                        f"{thresholds.baseline_power_warning_percent}%, critical "
                        f"threshold {thresholds.baseline_power_critical_percent}%). "
                        "This is an observed difference only and is not evidence of "
                        "battery-life change or a hardware fault.",
                        _comparison_confidence(comparison, assessment, "average_power_w"),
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
                                "calculated_estimate",
                                "percent",
                            ),
                        ],
                        {
                            "baseline_id": comparison.baseline_id,
                            "percentage_difference": power_pct,
                            "absolute_difference": power_metric.get("absolute_difference"),
                            "warning_threshold": thresholds.baseline_power_warning_percent,
                            "critical_threshold": thresholds.baseline_power_critical_percent,
                            "comparison_status": comparison.status,
                        },
                    )
                )
            energy_metric = metric_comparisons.get("energy_remaining_change_wh", {})
            energy_metric = energy_metric if isinstance(energy_metric, Mapping) else {}
            energy_pct = finite_number(energy_metric.get("percentage_difference"))
            if (
                energy_metric.get("comparable") is True
                and energy_pct is not None
                and abs(energy_pct) >= thresholds.baseline_energy_deviation_percent
            ):
                anomalies.append(
                    _anomaly(
                        "baseline.energy_change_deviation",
                        CATEGORY_BASELINE,
                        WARNING,
                        "Energy change differs materially from the eligible baseline",
                        f"Candidate energy change differs from the baseline mean by "
                        f"{energy_pct}% ({energy_metric.get('absolute_difference')} Wh; "
                        f"threshold {thresholds.baseline_energy_deviation_percent}%). "
                        "This is an observed difference only.",
                        _comparison_confidence(
                            comparison, assessment, "energy_remaining_change_wh"
                        ),
                        [
                            _evidence(
                                "baseline_comparison.metric_comparisons.energy_remaining_change_wh.baseline_value",
                                energy_metric.get("baseline_value"),
                                baseline_measure_class,
                                "Wh",
                            ),
                            _evidence(
                                "baseline_comparison.metric_comparisons.energy_remaining_change_wh.candidate_value",
                                energy_metric.get("candidate_value"),
                                provenance,
                                "Wh",
                            ),
                            _evidence(
                                "baseline_comparison.metric_comparisons.energy_remaining_change_wh.percentage_difference",
                                energy_pct,
                                "calculated_estimate",
                                "percent",
                            ),
                        ],
                        {
                            "baseline_id": comparison.baseline_id,
                            "percentage_difference": energy_pct,
                            "absolute_difference": energy_metric.get("absolute_difference"),
                            "threshold": thresholds.baseline_energy_deviation_percent,
                            "comparison_status": comparison.status,
                        },
                    )
                )
        else:
            codes = (
                [str(code) for code in comparison.compatibility_codes]
                if comparison.compatibility_codes
                else []
            )
            anomalies.append(
                _anomaly(
                    "baseline.comparison_unavailable",
                    CATEGORY_BASELINE,
                    "info",
                    "Baseline comparison unavailable",
                    f"Baseline comparison status is {comparison.status!r}; compatibility "
                    f"codes: {', '.join(codes) if codes else 'none'}. No baseline-relative "
                    "conclusions were drawn.",
                    CONFIDENCE_HIGH,
                    [
                        _evidence(
                            "baseline_comparison.status",
                            comparison.status,
                            "calculated_estimate",
                        ),
                        _evidence(
                            "baseline_comparison.compatibility_codes",
                            ", ".join(codes),
                            "calculated_estimate",
                        ),
                    ],
                    {
                        "baseline_id": comparison.baseline_id,
                        "status": comparison.status,
                        "compatibility_codes": codes,
                    },
                    (
                        "Baseline comparisons require an eligible baseline and compatible recorded conditions.",
                    ),
                )
            )
    return tuple(anomalies)
