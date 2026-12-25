"""Remaining-runtime estimation with explicit assumptions (Phase 5).

Runtime is estimated only from finite, positive remaining energy and average
power. Every estimate is classified by status and confidence and is never
presented as guaranteed battery life.
"""

from typing import Any, Mapping

from batteryos.baseline import finite_number
from batteryos.intelligence.models import (
    CONFIDENCE_HIGH,
    CONFIDENCE_INSUFFICIENT,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    RUNTIME_ESTIMATED,
    RUNTIME_IMPLAUSIBLE,
    RUNTIME_INSUFFICIENT,
    RUNTIME_NOT_APPLICABLE,
    BatteryPerformanceAssessment,
    RuntimeEstimate,
)
from batteryos.intelligence.thresholds import IntelligenceThresholds

_RUNTIME_LIMITATIONS = (
    "Estimate does not model load changes, temperature effects, battery aging, or voltage regulation.",
    "No confidence interval is computed; confidence is a deterministic evidence-quality classification.",
    "Runtime is an estimate, never a guaranteed battery life.",
)


def _round(value: Any, digits: int) -> Any:
    number = finite_number(value)
    if number is None:
        return None
    return round(number, digits)


def _result(
    *,
    status: str,
    runtime_hours: Any = None,
    energy_wh: Any = None,
    power_w: Any = None,
    energy_source: str = "battery_state.energy_now_wh",
    power_source: str = "benchmark.analyze_run.average_power.value_w",
    power_basis: str = "unavailable",
    confidence: str = CONFIDENCE_INSUFFICIENT,
    assumptions: Any = (),
    warnings: Any = (),
    reasons: Any = (),
) -> RuntimeEstimate:
    return RuntimeEstimate(
        status=status,
        runtime_hours=runtime_hours,
        energy_wh=energy_wh,
        power_w=power_w,
        energy_source=energy_source,
        power_source=power_source,
        power_basis=power_basis,
        confidence=confidence,
        assumptions=tuple(assumptions),
        limitations=_RUNTIME_LIMITATIONS,
        warnings=tuple(warnings),
        reasons=tuple(reasons),
    )


def estimate_runtime(
    assessment: Any,
    battery_state: Any,
    *,
    thresholds: IntelligenceThresholds | None = None,
    energy_source: str = "battery_state.energy_now_wh",
) -> RuntimeEstimate:
    """Estimate remaining runtime from remaining energy and average run power."""
    thresholds = thresholds or IntelligenceThresholds()
    power_source = "benchmark.analyze_run.average_power.value_w"
    if not isinstance(assessment, BatteryPerformanceAssessment) or not assessment.valid:
        return _result(
            status=RUNTIME_INSUFFICIENT,
            energy_source=energy_source,
            power_source=power_source,
            reasons=(
                "telemetry validation failed; invalid telemetry is rejected from runtime calculation",
            ),
        )
    power = finite_number(assessment.average_power_w)
    basis = assessment.power_basis
    if not isinstance(battery_state, Mapping):
        return _result(
            status=RUNTIME_INSUFFICIENT,
            power_w=power,
            energy_source=energy_source,
            power_source=power_source,
            power_basis=basis,
            reasons=("battery state is unavailable",),
        )
    energy_now = finite_number(battery_state.get("energy_now_wh"))
    energy_full = finite_number(battery_state.get("energy_full_wh"))
    charging = battery_state.get("charging")
    ac_connected = battery_state.get("ac_connected")
    if charging is True or ac_connected is True:
        return _result(
            status=RUNTIME_NOT_APPLICABLE,
            energy_wh=_round(energy_now, 6),
            power_w=power,
            energy_source=energy_source,
            power_source=power_source,
            power_basis=basis,
            reasons=(
                "charging or AC-connected state makes discharge runtime not applicable",
            ),
        )
    if energy_now is None:
        return _result(
            status=RUNTIME_INSUFFICIENT,
            power_w=power,
            energy_source=energy_source,
            power_source=power_source,
            power_basis=basis,
            reasons=("remaining energy is unavailable",),
        )
    if energy_now <= 0:
        return _result(
            status=RUNTIME_INSUFFICIENT,
            energy_wh=_round(energy_now, 6),
            power_w=power,
            energy_source=energy_source,
            power_source=power_source,
            power_basis=basis,
            reasons=("remaining energy is non-positive",),
        )
    if energy_full is not None and energy_full > 0 and energy_now > energy_full:
        return _result(
            status=RUNTIME_IMPLAUSIBLE,
            energy_wh=_round(energy_now, 6),
            power_w=power,
            energy_source=energy_source,
            power_source=power_source,
            power_basis=basis,
            reasons=("remaining energy exceeds full-charge energy",),
        )
    if power is None:
        return _result(
            status=RUNTIME_INSUFFICIENT,
            energy_wh=_round(energy_now, 6),
            energy_source=energy_source,
            power_source=power_source,
            power_basis=basis,
            reasons=("average power is unavailable",),
        )
    if power <= 0:
        return _result(
            status=RUNTIME_INSUFFICIENT,
            energy_wh=_round(energy_now, 6),
            power_w=power,
            energy_source=energy_source,
            power_source=power_source,
            power_basis=basis,
            reasons=("average power is non-positive",),
        )
    if power > thresholds.maximum_plausible_power_w:
        return _result(
            status=RUNTIME_IMPLAUSIBLE,
            energy_wh=_round(energy_now, 6),
            power_w=power,
            energy_source=energy_source,
            power_source=power_source,
            power_basis=basis,
            reasons=(
                f"average power {power} W exceeds plausible limit "
                f"{thresholds.maximum_plausible_power_w} W",
            ),
        )
    runtime = finite_number(energy_now / power)
    if runtime is None:
        return _result(
            status=RUNTIME_IMPLAUSIBLE,
            energy_wh=_round(energy_now, 6),
            power_w=power,
            energy_source=energy_source,
            power_source=power_source,
            power_basis=basis,
            reasons=("estimated runtime could not be represented as a finite number",),
        )
    if runtime > thresholds.maximum_plausible_runtime_hours:
        return _result(
            status=RUNTIME_IMPLAUSIBLE,
            energy_wh=_round(energy_now, 6),
            power_w=power,
            energy_source=energy_source,
            power_source=power_source,
            power_basis=basis,
            reasons=(
                f"estimated runtime {round(runtime, 3)} h exceeds plausible limit "
                f"{thresholds.maximum_plausible_runtime_hours} h",
            ),
        )
    if runtime < thresholds.minimum_plausible_runtime_hours:
        return _result(
            status=RUNTIME_IMPLAUSIBLE,
            energy_wh=_round(energy_now, 6),
            power_w=power,
            energy_source=energy_source,
            power_source=power_source,
            power_basis=basis,
            reasons=(
                f"estimated runtime {round(runtime, 4)} h is below plausible minimum "
                f"{thresholds.minimum_plausible_runtime_hours} h",
            ),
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
    direct = basis == "observed_samples"
    kernel = assessment.measurement_class == "kernel_reported"
    sampling_ok = assessment.sampling_sufficient is True
    sample_count = finite_number(assessment.sample_count)
    samples_ok = (
        sample_count is not None and sample_count >= thresholds.minimum_runtime_samples
    )
    state_known = charging is False and ac_connected is False
    stable = cv is None or cv <= thresholds.power_variability_cv_warning_percent
    missing = finite_number(assessment.missing_data_percentage)
    missing_ok = (
        missing is not None and missing <= thresholds.max_missing_data_percentage
    )
    if kernel:
        score = sum(
            1
            for item in (direct, sampling_ok, samples_ok, state_known, stable, missing_ok)
            if item
        )
        if direct and score == 6:
            confidence = CONFIDENCE_HIGH
        elif score >= 4:
            confidence = CONFIDENCE_MEDIUM
        else:
            confidence = CONFIDENCE_LOW
    else:
        confidence = CONFIDENCE_LOW

    warnings: list[str] = []
    if cv is not None and cv > thresholds.power_variability_cv_warning_percent:
        warnings.append(
            f"observed power varied significantly during the run (CV {cv}%)"
        )
    if not sampling_ok:
        warnings.append("sampling quality is insufficient for a confident runtime estimate")
    if not samples_ok:
        warnings.append(
            f"usable sample count {sample_count} is below the runtime confidence minimum "
            f"{thresholds.minimum_runtime_samples}"
        )
    if not missing_ok:
        warnings.append("missing-data percentage exceeds the configured threshold")
    if not direct:
        warnings.append("average power is not a direct mean of observed power samples")
    if charging is None or ac_connected is None:
        warnings.append(
            "charging/AC state is unavailable and was assumed battery-powered"
        )

    assumptions: list[str] = [
        "Remaining runtime is estimated as remaining energy divided by average power; it is not a guaranteed battery life.",
        "The current reported remaining energy is used as the starting energy without modeling voltage sag or capacity loss.",
        "Assumes constant average power draw under the same workload and conditions.",
    ]
    if direct:
        assumptions.append(
            f"Average power is the mean of observed battery power samples ({assessment.power_value_class})."
        )
    elif basis == "energy_time_estimate":
        assumptions.append(
            "Average power is derived from the run's energy change over elapsed time and "
            "is a calculated estimate, not an independent power measurement."
        )
    else:
        assumptions.append(
            f"Average power source method is {assessment.power_method!r}; treat it as an estimate."
        )
    if state_known:
        assumptions.append(
            "Assumes battery-powered operation (charging false, AC disconnected) continues unchanged."
        )
    elif charging is None or ac_connected is None:
        assumptions.append(
            "Charging/AC state is unknown; estimate assumes battery-powered operation."
        )
    if not kernel:
        assumptions.append(
            f"Inputs are {assessment.measurement_class}, not hardware-observed kernel telemetry."
        )
    if cv is not None and cv > thresholds.power_variability_cv_warning_percent:
        assumptions.append(
            "Average power is used despite observed within-run power variability."
        )
    return _result(
        status=RUNTIME_ESTIMATED,
        runtime_hours=round(runtime, 3),
        energy_wh=_round(energy_now, 6),
        power_w=power,
        energy_source=energy_source,
        power_source=power_source,
        power_basis=basis,
        confidence=confidence,
        assumptions=assumptions,
        warnings=warnings,
    )
