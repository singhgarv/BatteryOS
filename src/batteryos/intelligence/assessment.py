"""Battery performance assessment (Phase 5).

Consumes the existing Phase 1 benchmark validation, run-quality, and run
analysis functions, plus Phase 3 provenance classification and sample summaries.
No telemetry parsing or baseline representation is duplicated here.
"""

from typing import Any, Mapping

from batteryos.baseline import (
    extract_conditions,
    finite_number,
    sample_metric_values,
    summarize_values,
)
from batteryos.benchmark.analysis import analyze_run
from batteryos.benchmark.validation import validate_run
from batteryos.intelligence.models import (
    CONFIDENCE_HIGH,
    CONFIDENCE_INSUFFICIENT,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    BatteryPerformanceAssessment,
)
from batteryos.intelligence.thresholds import IntelligenceThresholds


def _round(value: Any, digits: int) -> Any:
    number = finite_number(value)
    if number is None:
        return None
    return round(number, digits)


def _step_diagnostics(values: list[float]) -> tuple[Any, Any]:
    max_abs = None
    max_relative = None
    for previous, current in zip(values, values[1:]):
        step = abs(current - previous)
        max_abs = step if max_abs is None or step > max_abs else max_abs
        if previous > 0:
            relative = step / previous
            max_relative = (
                relative
                if max_relative is None or relative > max_relative
                else max_relative
            )
    return _round(max_abs, 4), _round(max_relative, 6)


def _diagnostics(sample_values: Any) -> dict[str, Any]:
    values = sample_values if isinstance(sample_values, Mapping) else {}
    power_clean = [
        item
        for item in (finite_number(v) for v in values.get("power_w", []))
        if item is not None
    ]
    power_stats = summarize_values(power_clean)
    mean = finite_number(power_stats.get("mean"))
    std = finite_number(power_stats.get("sample_standard_deviation"))
    cv = None
    if std is not None and mean is not None and mean > 0:
        cv = _round(std / mean * 100, 3)
    capacity_values = [
        item
        for item in (finite_number(v) for v in values.get("battery_percent", []))
        if item is not None
    ]
    energy_values = [
        item
        for item in (finite_number(v) for v in values.get("energy_now_wh", []))
        if item is not None
    ]
    capacity_step, _ = _step_diagnostics(capacity_values)
    energy_step, energy_relative_step = _step_diagnostics(energy_values)
    return {
        "power": {
            "count": power_stats.get("count", 0),
            "mean_w": _round(mean, 6),
            "standard_deviation_w": _round(std, 6),
            "cv_percent": cv,
            "minimum_w": _round(power_stats.get("minimum"), 6),
            "maximum_w": _round(power_stats.get("maximum"), 6),
        },
        "battery_percent_max_step_points": capacity_step,
        "energy_max_step_wh": energy_step,
        "energy_max_relative_step": energy_relative_step,
    }


def _power_basis(average_power: Any, value_class: Any, method: Any) -> str:
    if average_power is None:
        return "unavailable"
    if isinstance(method, str) and method.startswith("mean of observed"):
        return "observed_samples"
    if isinstance(method, str):
        return "energy_time_estimate"
    if value_class == "calculated_estimate":
        return "energy_time_estimate"
    return "unknown"


def assess_run(run: Any) -> BatteryPerformanceAssessment:
    """Build a performance assessment from one benchmark run manifest."""
    validation = validate_run(run)
    issues = validation.get("issues", []) if isinstance(validation, dict) else []
    error_codes = tuple(
        sorted(
            {
                issue["code"]
                for issue in issues
                if isinstance(issue, dict)
                and issue.get("severity") == "error"
                and "code" in issue
            }
        )
    )
    warning_codes = tuple(
        sorted(
            {
                issue["code"]
                for issue in issues
                if isinstance(issue, dict)
                and issue.get("severity") == "warning"
                and "code" in issue
            }
        )
    )
    error_count = sum(
        issue.get("severity") == "error"
        for issue in issues
        if isinstance(issue, dict)
    )
    if not isinstance(run, dict):
        return BatteryPerformanceAssessment(
            run_id=None,
            valid=False,
            validation_error_count=error_count,
            validation_error_codes=error_codes,
            validation_warning_codes=warning_codes,
            quality_overall=None,
            suitable_for_comparison=None,
            sampling_sufficient=None,
            sample_count=None,
            invalid_sample_count=None,
            duration_seconds=None,
            missing_data_percentage=None,
            average_power_w=None,
            power_value_class="unavailable",
            power_method=None,
            power_basis="unavailable",
            energy_change_wh=None,
            energy_change_class="unavailable",
            battery_percentage_point_change=None,
            average_cpu_utilization_percent=None,
            average_temperature_c=None,
            measurement_class="unknown",
            conditions={},
            diagnostics=_diagnostics({}),
        )

    analysis = analyze_run(run)
    conditions_obj = extract_conditions(run, analysis)
    measurement_class = (
        conditions_obj.measurement_class
        if isinstance(conditions_obj.measurement_class, str)
        and conditions_obj.measurement_class
        else "unknown"
    )
    quality = analysis.get("quality") if isinstance(analysis, dict) else {}
    quality = quality if isinstance(quality, dict) else {}
    sampling = quality.get("sampling") if isinstance(quality.get("sampling"), dict) else {}
    power = analysis.get("average_power") if isinstance(analysis, dict) else None
    power = power if isinstance(power, dict) else {}
    average_power_w = finite_number(power.get("value_w"))
    raw_power_class = power.get("value_class")
    power_value_class = (
        "unavailable"
        if average_power_w is None
        else (raw_power_class if isinstance(raw_power_class, str) else "unknown")
    )
    energy_change = finite_number(analysis.get("energy_remaining_change_wh"))
    raw_energy_class = analysis.get("energy_change_class")
    energy_change_class = (
        "unavailable"
        if energy_change is None
        else (raw_energy_class if isinstance(raw_energy_class, str) else "unknown")
    )
    run_id = run.get("run_id")
    return BatteryPerformanceAssessment(
        run_id=run_id if isinstance(run_id, str) else None,
        valid=validation.get("valid") is True,
        validation_error_count=error_count,
        validation_error_codes=error_codes,
        validation_warning_codes=warning_codes,
        quality_overall=quality.get("overall"),
        suitable_for_comparison=quality.get("suitable_for_comparison"),
        sampling_sufficient=sampling.get("sufficient_for_meaningful_analysis"),
        sample_count=finite_number(analysis.get("sample_count")),
        invalid_sample_count=finite_number(analysis.get("invalid_sample_count")),
        duration_seconds=finite_number(analysis.get("duration_seconds")),
        missing_data_percentage=finite_number(analysis.get("missing_data_percentage")),
        average_power_w=average_power_w,
        power_value_class=power_value_class,
        power_method=power.get("method") if isinstance(power.get("method"), str) else None,
        power_basis=_power_basis(average_power_w, raw_power_class, power.get("method")),
        energy_change_wh=energy_change,
        energy_change_class=energy_change_class,
        battery_percentage_point_change=finite_number(
            analysis.get("battery_percentage_point_change")
        ),
        average_cpu_utilization_percent=finite_number(
            analysis.get("average_cpu_utilization_percent")
        ),
        average_temperature_c=finite_number(analysis.get("average_temperature_c")),
        measurement_class=measurement_class,
        conditions=conditions_obj.to_dict(),
        diagnostics=_diagnostics(sample_metric_values(run)),
    )


def classify_evidence_quality(
    assessment: BatteryPerformanceAssessment,
    thresholds: IntelligenceThresholds | None = None,
) -> str:
    """Deterministic overall evidence-quality classification for a run assessment."""
    thresholds = thresholds or IntelligenceThresholds()
    if not assessment.valid:
        return CONFIDENCE_INSUFFICIENT
    sampling_ok = assessment.sampling_sufficient is True
    sample_count = finite_number(assessment.sample_count)
    samples_ok = (
        sample_count is not None
        and sample_count >= thresholds.minimum_samples_for_assessment
    )
    missing = finite_number(assessment.missing_data_percentage)
    missing_ok = (
        missing is not None and missing <= thresholds.max_missing_data_percentage
    )
    clean = assessment.quality_overall == "acceptable"
    evidence_ok = sampling_ok and samples_ok and missing_ok
    if assessment.measurement_class == "kernel_reported":
        if evidence_ok and clean:
            return CONFIDENCE_HIGH
        if evidence_ok:
            return CONFIDENCE_MEDIUM
        if sampling_ok:
            return CONFIDENCE_LOW
        return CONFIDENCE_INSUFFICIENT
    if evidence_ok:
        return CONFIDENCE_LOW
    if sampling_ok and samples_ok:
        return CONFIDENCE_LOW
    return CONFIDENCE_INSUFFICIENT
