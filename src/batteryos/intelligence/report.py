"""Deterministic advisory report assembly and run analysis entry point (Phase 5)."""

from typing import Any, Mapping

from batteryos.baseline import (
    BaselineComparison,
    BaselineRequirements,
    compare_run_to_baseline,
)
from batteryos.intelligence.assessment import (
    assess_run,
    classify_evidence_quality,
)
from batteryos.intelligence.anomalies import detect_anomalies
from batteryos.intelligence.condition import assess_condition, extract_battery_states
from batteryos.intelligence.insights import build_insights
from batteryos.intelligence.models import (
    CONFIDENCE_INSUFFICIENT,
    CRITICAL,
    OVERALL_ATTENTION,
    OVERALL_INCONCLUSIVE,
    OVERALL_INVALID,
    OVERALL_NORMAL,
    SCHEMA_VERSION,
    SCOPE,
    WARNING,
    BatteryIntelligenceReport,
    BatteryPerformanceAssessment,
    ConditionAssessment,
)
from batteryos.intelligence.runtime import estimate_runtime
from batteryos.intelligence.thresholds import IntelligenceThresholds

BASE_REPORT_LIMITATIONS: tuple[str, ...] = (
    "Advisory analysis only: no system settings, power controls, device access, or hardware changes were performed.",
    "Findings describe the supplied telemetry only; they are not production-readiness or hardware-validation claims.",
    "Runtime estimates assume constant average power and are not guaranteed battery life.",
    "Capacity ratios are telemetry-derived indicators, not a diagnosis of physical battery health or degradation.",
    "No confidence interval or statistical significance claim is made.",
)


def _coerce_thresholds(thresholds: Any) -> IntelligenceThresholds:
    if thresholds is None:
        return IntelligenceThresholds()
    if not isinstance(thresholds, IntelligenceThresholds):
        raise ValueError("thresholds must be an IntelligenceThresholds instance")
    return thresholds


def build_intelligence_report(
    *,
    assessment: Any,
    conditions: Any,
    runtime: Any,
    comparison: Any,
    anomalies: Any,
    insights: Any,
    thresholds: IntelligenceThresholds | None = None,
) -> BatteryIntelligenceReport:
    """Assemble the deterministic advisory report from analysis components."""
    thresholds = _coerce_thresholds(thresholds)
    if not isinstance(assessment, BatteryPerformanceAssessment):
        raise ValueError("assessment must be a BatteryPerformanceAssessment")
    condition_tuple = tuple(
        item for item in (conditions or ()) if isinstance(item, ConditionAssessment)
    )
    primary_condition = condition_tuple[-1] if condition_tuple else None
    anomaly_tuple = tuple(anomalies or ())
    insight_tuple = tuple(insights or ())
    evidence_quality = classify_evidence_quality(assessment, thresholds)
    if not assessment.valid:
        overall_status = OVERALL_INVALID
    elif evidence_quality == CONFIDENCE_INSUFFICIENT:
        overall_status = OVERALL_INCONCLUSIVE
    elif any(
        insight.severity in (WARNING, CRITICAL)
        and insight.confidence != CONFIDENCE_INSUFFICIENT
        for insight in insight_tuple
    ):
        overall_status = OVERALL_ATTENTION
    else:
        overall_status = OVERALL_NORMAL

    comparison_payload = None
    baseline_class = None
    baseline_hardware = None
    if isinstance(comparison, BaselineComparison):
        comparison_payload = comparison.to_dict()
        if isinstance(comparison.baseline_measurements, Mapping):
            baseline_class = comparison.baseline_measurements.get("measurement_class")
            baseline_hardware = comparison.baseline_measurements.get(
                "hardware_observed"
            )
    elif isinstance(comparison, Mapping):
        comparison_payload = dict(comparison)

    provenance = {
        "measurement_class": assessment.measurement_class,
        "hardware_observed": assessment.measurement_class == "kernel_reported",
        "synthetic_fixture_present": assessment.measurement_class
        == "synthetic_fixture",
        "baseline_measurement_class": baseline_class,
        "baseline_hardware_observed": baseline_hardware,
    }
    limitations = list(BASE_REPORT_LIMITATIONS)
    if assessment.measurement_class == "synthetic_fixture":
        limitations.append(
            "Input telemetry is synthetic_fixture; findings do not establish real-device behavior."
        )
    elif assessment.measurement_class != "kernel_reported":
        limitations.append(
            f"Input telemetry provenance is {assessment.measurement_class}; findings "
            "are not based on kernel-reported measurements."
        )
    if not assessment.valid:
        limitations.append(
            "Invalid telemetry was rejected; condition and runtime conclusions were not computed."
        )
    if (
        assessment.average_power_w is not None
        and assessment.power_basis != "observed_samples"
    ):
        limitations.append(
            "Power used in this report includes a calculated estimate rather than directly observed power samples."
        )
    if isinstance(comparison, BaselineComparison) and not comparison.compatible:
        limitations.append(
            "Baseline comparison was not compatible or comparable; no baseline-relative conclusions were drawn."
        )

    return BatteryIntelligenceReport(
        schema_version=SCHEMA_VERSION,
        scope=SCOPE,
        read_only=True,
        hardware_validated=False,
        hardware_observed=assessment.measurement_class == "kernel_reported",
        measurement_class=assessment.measurement_class,
        run_id=assessment.run_id,
        overall_status=overall_status,
        evidence_quality=evidence_quality,
        assessment=assessment,
        conditions=condition_tuple,
        primary_condition=primary_condition,
        runtime=runtime,
        comparison=comparison_payload,
        anomalies=anomaly_tuple,
        insights=insight_tuple,
        provenance=provenance,
        thresholds=thresholds.to_dict(),
        known_limitations=tuple(limitations),
    )


def analyze_battery_run(
    run: Any,
    *,
    baseline: Any = None,
    comparison: Any = None,
    requirements: BaselineRequirements | None = None,
    thresholds: IntelligenceThresholds | None = None,
) -> BatteryIntelligenceReport:
    """Run the advisory intelligence pipeline for one benchmark run manifest."""
    thresholds = _coerce_thresholds(thresholds)
    if comparison is not None and not isinstance(comparison, BaselineComparison):
        raise ValueError("comparison must be a BaselineComparison instance")
    assessment = assess_run(run)
    comparison_obj = comparison
    if comparison_obj is None and baseline is not None:
        comparison_obj = compare_run_to_baseline(
            run, baseline, requirements=requirements
        )
    conditions: tuple[ConditionAssessment, ...] = ()
    primary_condition = None
    if assessment.valid:
        states = extract_battery_states(run)
        conditions = tuple(
            assess_condition(
                state,
                measurement_class=assessment.measurement_class,
                source=label,
                thresholds=thresholds,
            )
            for label, state in states
        )
        primary_condition = conditions[-1] if conditions else None
        if states:
            runtime = estimate_runtime(
                assessment,
                states[-1][1],
                thresholds=thresholds,
                energy_source=f"{states[-1][0]}.energy_now_wh",
            )
        else:
            runtime = estimate_runtime(assessment, None, thresholds=thresholds)
    else:
        runtime = estimate_runtime(assessment, None, thresholds=thresholds)
    anomalies = detect_anomalies(
        assessment=assessment,
        primary_condition=primary_condition,
        comparison=comparison_obj,
        thresholds=thresholds,
    )
    insights = build_insights(
        assessment=assessment,
        conditions=conditions,
        primary_condition=primary_condition,
        runtime=runtime,
        comparison=comparison_obj,
        anomalies=anomalies,
        thresholds=thresholds,
    )
    return build_intelligence_report(
        assessment=assessment,
        conditions=conditions,
        runtime=runtime,
        comparison=comparison_obj,
        anomalies=anomalies,
        insights=insights,
        thresholds=thresholds,
    )
