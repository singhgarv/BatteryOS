"""Configurable thresholds and documented rationale for intelligence analysis (Phase 5)."""

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class IntelligenceThresholds:
    """Deterministic advisory thresholds; every value is configurable and documented."""

    baseline_power_warning_percent: float = 20.0
    baseline_power_critical_percent: float = 40.0
    baseline_energy_deviation_percent: float = 25.0
    power_variability_cv_warning_percent: float = 35.0
    power_variability_cv_critical_percent: float = 75.0
    sudden_capacity_step_points: float = 10.0
    sudden_energy_step_ratio: float = 0.25
    max_missing_data_percentage: float = 25.0
    minimum_samples_for_assessment: int = 3
    minimum_runtime_samples: int = 2
    maximum_plausible_power_w: float = 500.0
    maximum_plausible_runtime_hours: float = 72.0
    minimum_plausible_runtime_hours: float = 0.05
    full_design_warning_ratio: float = 0.6
    full_design_critical_ratio: float = 0.4
    full_design_max_plausible_ratio: float = 1.2
    health_consistency_tolerance_points: float = 15.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


THRESHOLD_RATIONALE: dict[str, str] = {
    "baseline_power_warning_percent": (
        "A 20% increase in average power over a matched baseline is treated as a "
        "meaningful warning band: it is large enough to exceed typical run-to-run "
        "spread in repeatable fixtures while remaining advisory."
    ),
    "baseline_power_critical_percent": (
        "A 40% increase is treated as critical because it is roughly twice the "
        "warning band and unlikely to be explained by minor noise under matched "
        "conditions."
    ),
    "baseline_energy_deviation_percent": (
        "A 25% relative deviation in run energy change is flagged because energy "
        "deltas are small and sensitive to boundary effects; larger deviations "
        "warrant a repeat measurement."
    ),
    "power_variability_cv_warning_percent": (
        "Within-run power coefficient of variation above 35% indicates unstable "
        "sampling or workload; runtime estimates assume constant average power."
    ),
    "power_variability_cv_critical_percent": (
        "Above 75% coefficient of variation the power series is dominated by "
        "variation rather than a stable average."
    ),
    "sudden_capacity_step_points": (
        "An adjacent-sample battery percentage jump of 10 points or more is "
        "unusual for regular cadence and suggests reporting discontinuity."
    ),
    "sudden_energy_step_ratio": (
        "A 25% adjacent-sample change in remaining energy is far larger than "
        "regular discharge cadence and suggests discontinuous reporting."
    ),
    "max_missing_data_percentage": (
        "Above 25% missing metric slots, averages represent a minority of the "
        "expected measurements and conclusions become unreliable."
    ),
    "minimum_samples_for_assessment": (
        "Fewer than three usable samples make sampling cadence and variability "
        "assessment unreliable."
    ),
    "minimum_runtime_samples": (
        "Runtime confidence requires at least two usable samples supporting the "
        "average power value."
    ),
    "maximum_plausible_power_w": (
        "500 W exceeds plausible draw for a USB-connected laptop battery "
        "peripheral and indicates a units or parsing error if exceeded."
    ),
    "maximum_plausible_runtime_hours": (
        "Estimates above 72 hours from a single remaining-energy snapshot are "
        "treated as implausible for this device class."
    ),
    "minimum_plausible_runtime_hours": (
        "Estimates below 0.05 hours (3 minutes) are treated as implausible "
        "boundary artifacts rather than useful runtime guidance."
    ),
    "full_design_warning_ratio": (
        "Full-charge energy below 60% of design energy is a notable telemetry "
        "capacity ratio; it is an indicator, not a diagnosis of degradation."
    ),
    "full_design_critical_ratio": (
        "Full-charge energy below 40% of design energy is a severe ratio marker "
        "that warrants verification; it still does not diagnose physical health."
    ),
    "full_design_max_plausible_ratio": (
        "Full-charge energy above 120% of design energy is implausible for "
        "reported capacity and suggests unit or calibration inconsistency."
    ),
    "health_consistency_tolerance_points": (
        "A reported health percentage differing by more than 15 points from the "
        "energy full/design ratio indicates inconsistent metadata."
    ),
}
