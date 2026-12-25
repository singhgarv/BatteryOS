"""Configurable policy thresholds and documented rationale (Phase 6).

Every threshold has a paired activation/deactivation value where hysteresis is
needed. Values are advisory triggers only: they never modify system settings.
"""

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class PolicyThresholds:
    """Policy trigger thresholds; all values are configurable and documented."""

    low_battery_activate_percent: float = 20.0
    low_battery_deactivate_percent: float = 25.0
    low_runtime_activate_hours: float = 0.5
    low_runtime_deactivate_hours: float = 0.75
    high_temperature_activate_c: float = 45.0
    high_temperature_deactivate_c: float = 40.0
    high_temperature_critical_c: float = 55.0
    high_power_activate_w: float = 30.0
    high_power_deactivate_w: float = 24.0
    baseline_power_regression_activate_percent: float = 20.0
    baseline_power_regression_deactivate_percent: float = 10.0
    minimum_persistence_evaluations: int = 2

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


POLICY_THRESHOLD_RATIONALE: dict[str, str] = {
    "low_battery_activate_percent": (
        "At or below 20% reported battery on battery power, energy saving becomes "
        "safety-relevant for advisory purposes; 5 points above the activation value "
        "provides hysteresis."
    ),
    "low_battery_deactivate_percent": (
        "The low-battery trigger is released only above 25% so recommendations do not "
        "flicker around 20%."
    ),
    "low_runtime_activate_hours": (
        "An estimated runtime at or below 0.5 hours indicates high near-term energy "
        "consumption and elevates energy-saving priority."
    ),
    "low_runtime_deactivate_hours": (
        "Low-runtime state is released only above 0.75 hours to provide hysteresis "
        "around the 0.5-hour activation threshold."
    ),
    "high_temperature_activate_c": (
        "45 C sustained average temperature is treated as a noticeable thermal "
        "condition for advisory caution; it is not a hardware limit."
    ),
    "high_temperature_deactivate_c": (
        "Thermal caution is released only below 40 C, giving a 5 C hysteresis band "
        "so recommendations do not oscillate near 45 C."
    ),
    "high_temperature_critical_c": (
        "At or above 55 C the advisory is marked critical; this remains an advisory "
        "signal and never triggers hardware action."
    ),
    "high_power_activate_w": (
        "30 W average draw is high relative to typical idle fixture draw (~12 W) and "
        "raises energy-saving awareness; device-specific limits remain configurable."
    ),
    "high_power_deactivate_w": (
        "High-power state is released below 24 W, giving a 6 W hysteresis band."
    ),
    "baseline_power_regression_activate_percent": (
        "A 20% power increase over an eligible baseline matches the Phase 5 warning "
        "band and activates energy-saving consideration."
    ),
    "baseline_power_regression_deactivate_percent": (
        "Baseline power regression is released below 10% deviation to provide "
        "hysteresis around the 20% activation threshold."
    ),
    "minimum_persistence_evaluations": (
        "A newly adopted non-safety recommendation is retained for at least two "
        "consecutive evaluations before a different non-safety advisory may replace "
        "it; hard safety and evidence defers bypass persistence."
    ),
}
