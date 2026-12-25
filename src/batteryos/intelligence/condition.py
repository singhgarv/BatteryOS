"""Battery condition indicators from reported energy/capacity attributes (Phase 5).

Ratios are computed only when the necessary finite values are present, positive,
and compatible. Results are telemetry-derived indicators and never diagnose
physical battery health or degradation.
"""

from typing import Any, Mapping

from batteryos.baseline import finite_number
from batteryos.intelligence.models import (
    CONFIDENCE_HIGH,
    CONFIDENCE_INSUFFICIENT,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    ConditionAssessment,
)
from batteryos.intelligence.thresholds import IntelligenceThresholds

NON_DIAGNOSIS_LIMITATION = (
    "Capacity ratios are telemetry-derived indicators, not a diagnosis of "
    "physical battery health or degradation."
)

_SUSPICIOUS_FLAGS = frozenset(
    {
        "invalid_negative_energy_now",
        "invalid_negative_energy_full",
        "energy_design_nonpositive",
        "energy_full_nonpositive",
        "invalid_battery_level",
        "invalid_health_percent",
        "energy_full_exceeds_design",
        "energy_now_exceeds_full",
        "health_ratio_inconsistent",
    }
)


def _round(value: Any, digits: int) -> Any:
    number = finite_number(value)
    if number is None:
        return None
    return round(number, digits)


def _finite(state: Mapping, key: str) -> Any:
    return finite_number(state.get(key))


def assess_condition(
    battery_state: Any,
    *,
    measurement_class: str = "unknown",
    source: str = "battery_state",
    thresholds: IntelligenceThresholds | None = None,
) -> ConditionAssessment:
    """Derive capacity/energy indicators from one battery state snapshot."""
    thresholds = thresholds or IntelligenceThresholds()
    if not isinstance(battery_state, Mapping):
        return ConditionAssessment(
            source=source,
            measurement_class=measurement_class,
            battery_level=None,
            battery_health=None,
            energy_now_wh=None,
            energy_full_wh=None,
            energy_design_wh=None,
            full_to_design_ratio=None,
            remaining_to_full_ratio=None,
            remaining_to_design_ratio=None,
            implied_health_percent=None,
            flags=("state_unavailable",),
            suspicious=False,
            confidence=CONFIDENCE_INSUFFICIENT,
            limitations=(
                NON_DIAGNOSIS_LIMITATION,
                "Battery state is unavailable; condition ratios were not calculated.",
            ),
        )

    battery_level = _finite(battery_state, "battery_level")
    battery_health = _finite(battery_state, "battery_health")
    energy_now = _finite(battery_state, "energy_now_wh")
    energy_full = _finite(battery_state, "energy_full_wh")
    energy_design = _finite(battery_state, "energy_design_wh")

    flags: list[str] = []
    if battery_level is not None and not 0 <= battery_level <= 100:
        flags.append("invalid_battery_level")
    if battery_health is not None and not 0 <= battery_health <= 100:
        flags.append("invalid_health_percent")
    if energy_now is not None and energy_now < 0:
        flags.append("invalid_negative_energy_now")
    if energy_full is not None and energy_full < 0:
        flags.append("invalid_negative_energy_full")
    if energy_design is not None and energy_design <= 0:
        flags.append("energy_design_nonpositive")
    if energy_full is not None and energy_full <= 0:
        flags.append("energy_full_nonpositive")
    if energy_design is None:
        flags.append("missing_energy_design")
    if energy_full is None:
        flags.append("missing_energy_full")
    if energy_now is None:
        flags.append("missing_energy_now")

    full_to_design = None
    if (
        energy_full is not None
        and energy_design is not None
        and energy_design > 0
        and energy_full >= 0
    ):
        full_to_design = _round(energy_full / energy_design, 6)
    remaining_to_full = None
    if (
        energy_now is not None
        and energy_full is not None
        and energy_full > 0
        and energy_now >= 0
    ):
        remaining_to_full = _round(energy_now / energy_full, 6)
    remaining_to_design = None
    if (
        energy_now is not None
        and energy_design is not None
        and energy_design > 0
        and energy_now >= 0
    ):
        remaining_to_design = _round(energy_now / energy_design, 6)
    implied_health = (
        _round(full_to_design * 100, 3) if full_to_design is not None else None
    )

    if full_to_design is not None:
        if full_to_design > thresholds.full_design_max_plausible_ratio:
            flags.append("energy_full_exceeds_design")
        elif full_to_design < thresholds.full_design_critical_ratio:
            flags.append("capacity_ratio_critical_low")
        elif full_to_design < thresholds.full_design_warning_ratio:
            flags.append("capacity_ratio_low")
    if (
        energy_now is not None
        and energy_full is not None
        and energy_full > 0
        and energy_now > energy_full
    ):
        flags.append("energy_now_exceeds_full")
    if (
        battery_health is not None
        and implied_health is not None
        and 0 <= battery_health <= 100
        and abs(battery_health - implied_health)
        > thresholds.health_consistency_tolerance_points
    ):
        flags.append("health_ratio_inconsistent")

    suspicious = any(flag in _SUSPICIOUS_FLAGS for flag in flags)
    ratio_values = (full_to_design, remaining_to_full, remaining_to_design)
    ratio_count = sum(value is not None for value in ratio_values)
    kernel = measurement_class == "kernel_reported"
    complete = all(
        value is not None
        for value in (energy_now, energy_full, energy_design, battery_health)
    )
    if ratio_count == 0:
        confidence = CONFIDENCE_INSUFFICIENT
    elif kernel and complete and not flags:
        confidence = CONFIDENCE_HIGH
    elif kernel and not suspicious:
        confidence = CONFIDENCE_MEDIUM
    else:
        confidence = CONFIDENCE_LOW

    limitations = [NON_DIAGNOSIS_LIMITATION]
    if any(flag.startswith("missing_") for flag in flags):
        limitations.append(
            "Some energy attributes are unavailable; ratios were calculated only "
            "where valid compatible values existed."
        )
    if any(
        flag
        in {
            "invalid_negative_energy_now",
            "invalid_negative_energy_full",
            "energy_design_nonpositive",
            "energy_full_nonpositive",
        }
        for flag in flags
    ):
        limitations.append(
            "Non-positive or negative energy attributes were rejected from ratio calculations."
        )
    if not kernel:
        limitations.append(
            f"Measurement provenance is {measurement_class}; ratios are not "
            "hardware-observed kernel telemetry."
        )
    return ConditionAssessment(
        source=source,
        measurement_class=measurement_class,
        battery_level=_round(battery_level, 3),
        battery_health=_round(battery_health, 3),
        energy_now_wh=_round(energy_now, 6),
        energy_full_wh=_round(energy_full, 6),
        energy_design_wh=_round(energy_design, 6),
        full_to_design_ratio=full_to_design,
        remaining_to_full_ratio=remaining_to_full,
        remaining_to_design_ratio=remaining_to_design,
        implied_health_percent=implied_health,
        flags=tuple(flags),
        suspicious=suspicious,
        confidence=confidence,
        limitations=tuple(limitations),
    )


def extract_battery_states(run: Any) -> tuple[tuple[str, Mapping], ...]:
    """Return ordered (source_label, battery_state) snapshots from a run manifest."""
    if not isinstance(run, Mapping):
        return ()
    samples = run.get("telemetry_samples")
    samples = samples if isinstance(samples, list) else []

    def _sample_battery(index: int) -> Any:
        if not samples:
            return None
        try:
            sample = samples[index]
        except IndexError:
            return None
        if isinstance(sample, Mapping):
            battery = sample.get("battery")
            if isinstance(battery, Mapping) and battery:
                return battery
        return None

    states: list[tuple[str, Mapping]] = []
    initial = run.get("initial_battery_state")
    final = run.get("final_battery_state")
    if isinstance(initial, Mapping) and initial:
        states.append(("initial_battery_state", initial))
    else:
        fallback = _sample_battery(0)
        if isinstance(fallback, Mapping):
            states.append(("first_telemetry_sample", fallback))
    if isinstance(final, Mapping) and final:
        states.append(("final_battery_state", final))
    else:
        fallback = _sample_battery(-1)
        if isinstance(fallback, Mapping):
            states.append(("last_telemetry_sample", fallback))
    return tuple(states)
