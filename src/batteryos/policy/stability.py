"""Deterministic hysteresis and trigger evaluation for policy stability (Phase 6).

Trigger state is computed only from supplied metrics and the caller's previous
state. No clock, background scheduler, or hidden history is used.
"""

from dataclasses import dataclass
import math
from typing import Any

from batteryos.policy.models import (
    TRIGGER_BASELINE_REGRESSION,
    TRIGGER_HIGH_POWER,
    TRIGGER_HIGH_TEMPERATURE,
    TRIGGER_LOW_BATTERY,
    TRIGGER_LOW_RUNTIME,
    TRIGGERS,
)
from batteryos.policy.thresholds import PolicyThresholds


def _finite(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    return number if math.isfinite(number) else None


@dataclass(frozen=True)
class TriggerMetrics:
    """Relevant measurements extracted from a Phase 5 intelligence report."""

    battery_level: Any = None
    charging: Any = None
    ac_connected: Any = None
    runtime_hours: Any = None
    temperature_c: Any = None
    temperature_reliable: bool = False
    average_power_w: Any = None
    baseline_regression_percent: Any = None


@dataclass(frozen=True)
class TriggerResult:
    """Effective trigger state after applying documented hysteresis."""

    active: tuple[str, ...]
    hysteresis_applied: bool
    notes: tuple[str, ...]


def _hysteresis(
    name: str,
    metric: Any,
    *,
    higher_is_worse: bool,
    activate: float,
    deactivate: float,
    previous_active: bool,
) -> tuple[bool, bool, list[str]]:
    notes: list[str] = []
    value = _finite(metric)
    if value is None:
        if previous_active:
            notes.append(
                f"{name}: previous trigger released because the metric is unavailable"
            )
        return False, False, notes
    if higher_is_worse:
        if value >= activate:
            return True, False, notes
        if previous_active:
            if value < deactivate:
                notes.append(
                    f"{name}: trigger released ({value:g} is below deactivation threshold {deactivate:g})"
                )
                return False, False, notes
            notes.append(
                f"{name}: trigger retained by hysteresis ({value:g} between activation "
                f"{activate:g} and deactivation {deactivate:g})"
            )
            return True, True, notes
        return False, False, notes
    if value <= activate:
        return True, False, notes
    if previous_active:
        if value > deactivate:
            notes.append(
                f"{name}: trigger released ({value:g} is above deactivation threshold {deactivate:g})"
            )
            return False, False, notes
        notes.append(
            f"{name}: trigger retained by hysteresis ({value:g} between activation "
            f"{activate:g} and deactivation {deactivate:g})"
        )
        return True, True, notes
    return False, False, notes


def evaluate_triggers(
    metrics: TriggerMetrics,
    thresholds: PolicyThresholds | None = None,
    *,
    previous_active_triggers: tuple[str, ...] | list[str] = (),
    previous_state_applicable: bool = False,
) -> TriggerResult:
    """Evaluate triggers in deterministic order with activation/deactivation hysteresis."""
    thresholds = thresholds or PolicyThresholds()
    previous = set(previous_active_triggers) if previous_state_applicable else set()
    active: list[str] = []
    hysteresis_applied = False
    notes: list[str] = []

    prev_low_battery = TRIGGER_LOW_BATTERY in previous
    charging_suppressed = metrics.charging is True or metrics.ac_connected is True
    battery_level = _finite(metrics.battery_level)
    if charging_suppressed:
        if prev_low_battery:
            notes.append(
                "low_battery: trigger released because charging or AC-connected state was reported"
            )
    elif battery_level is None:
        if prev_low_battery:
            active.append(TRIGGER_LOW_BATTERY)
            hysteresis_applied = True
            notes.append(
                "low_battery: trigger retained conservatively because the current battery level is unavailable"
            )
    else:
        is_active, held, trigger_notes = _hysteresis(
            TRIGGER_LOW_BATTERY,
            battery_level,
            higher_is_worse=False,
            activate=thresholds.low_battery_activate_percent,
            deactivate=thresholds.low_battery_deactivate_percent,
            previous_active=prev_low_battery,
        )
        if is_active:
            active.append(TRIGGER_LOW_BATTERY)
        hysteresis_applied = hysteresis_applied or held
        notes.extend(trigger_notes)

    for name, metric, higher_is_worse, activate, deactivate in (
        (
            TRIGGER_LOW_RUNTIME,
            metrics.runtime_hours,
            False,
            thresholds.low_runtime_activate_hours,
            thresholds.low_runtime_deactivate_hours,
        ),
        (
            TRIGGER_HIGH_TEMPERATURE,
            metrics.temperature_c if metrics.temperature_reliable else None,
            True,
            thresholds.high_temperature_activate_c,
            thresholds.high_temperature_deactivate_c,
        ),
        (
            TRIGGER_HIGH_POWER,
            metrics.average_power_w,
            True,
            thresholds.high_power_activate_w,
            thresholds.high_power_deactivate_w,
        ),
        (
            TRIGGER_BASELINE_REGRESSION,
            metrics.baseline_regression_percent,
            True,
            thresholds.baseline_power_regression_activate_percent,
            thresholds.baseline_power_regression_deactivate_percent,
        ),
    ):
        prev_flag = name in previous
        if name == TRIGGER_HIGH_TEMPERATURE and not metrics.temperature_reliable:
            if prev_flag:
                notes.append(
                    "high_temperature: trigger released because temperature evidence is not reliable"
                )
            elif _finite(metrics.temperature_c) is not None:
                notes.append(
                    "high_temperature: temperature reading ignored for hard safety because "
                    "provenance/evidence reliability requirements were not met"
                )
            continue
        is_active, held, trigger_notes = _hysteresis(
            name,
            metric,
            higher_is_worse=higher_is_worse,
            activate=activate,
            deactivate=deactivate,
            previous_active=prev_flag,
        )
        if is_active:
            active.append(name)
        hysteresis_applied = hysteresis_applied or held
        notes.extend(trigger_notes)

    active_tuple = tuple(item for item in TRIGGERS if item in active)
    return TriggerResult(
        active=active_tuple,
        hysteresis_applied=hysteresis_applied,
        notes=tuple(notes),
    )
