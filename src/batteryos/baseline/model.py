"""Structured value models for the controlled battery baseline engine (Phase 3).

Every structure here is a plain value object. Nothing in this package reads
devices, sysfs, /proc, files, or host state, and no real measurement is taken.
"""

from dataclasses import dataclass, field
import math
from typing import Any


def finite_number(value: Any) -> float | None:
    """Return a finite float for numeric input, otherwise ``None``.

    Booleans, strings, non-finite values, and numbers that overflow ``float``
    are treated as unavailable instead of being coerced or zero-filled.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError, TypeError):
        return None
    return number if math.isfinite(number) else None


ELIGIBLE = "eligible"
ELIGIBLE_WITH_WARNINGS = "eligible_with_warnings"
INSUFFICIENT = "insufficient"
INVALID = "invalid"

# Run-level metrics taken from the existing benchmark ``analyze_run`` output.
RUN_METRICS: dict[str, dict[str, str]] = {
    "battery_percentage_point_change": {
        "unit": "percentage_points",
        "description": "change in reported battery level across the run",
    },
    "energy_remaining_change_wh": {
        "unit": "Wh",
        "description": "change in reported remaining energy across the run",
    },
    "average_power_w": {
        "unit": "W",
        "description": "mean observed battery power, or labelled energy/time estimate",
    },
    "average_cpu_utilization_percent": {
        "unit": "percent",
        "description": "mean reported CPU utilization",
    },
    "average_temperature_c": {
        "unit": "C",
        "description": "mean reported thermal-zone temperature",
    },
    "duration_seconds": {"unit": "s", "description": "run duration from manifest boundaries"},
    "missing_data_percentage": {
        "unit": "percent",
        "description": "share of metric slots without an observation",
    },
}

# Sample-level observations used only for within-run dispersion.
SAMPLE_METRICS: dict[str, str] = {
    "battery_percent": "percent",
    "energy_now_wh": "Wh",
    "power_w": "W",
    "temperature_c": "C",
    "cpu_utilization_percent": "percent",
}

CONDITION_FIELDS: tuple[str, ...] = (
    "workload_name",
    "measurement_class",
    "ac_connected_at_start",
    "charging_at_start",
    "sampling_interval_seconds",
    "duration_seconds",
    "screen_brightness_percent_at_start",
    "network_state_at_start",
    "ambient_temperature_c",
    "device_kind",
    "device_id",
    "record_source",
)

DEFAULT_REQUIRED_CONDITION_FIELDS: tuple[str, ...] = (
    "workload_name",
    "measurement_class",
    "ac_connected_at_start",
    "charging_at_start",
    "sampling_interval_seconds",
    "duration_seconds",
)


@dataclass(frozen=True)
class ConditionPolicy:
    """Tolerances used when deciding whether two runs share conditions."""

    duration_relative_tolerance: float = 0.10
    interval_relative_tolerance: float = 0.05
    brightness_absolute_tolerance: float = 5.0
    ambient_temperature_tolerance_c: float = 2.0


@dataclass(frozen=True)
class BaselineRequirements:
    """Configurable minimum requirements for baseline eligibility."""

    minimum_independent_runs: int = 3
    maximum_missing_data_percentage: float = 5.0
    maximum_variability_cv_percent: float = 20.0
    variability_metrics: tuple[str, ...] = ("average_power_w",)
    allowed_run_quality: tuple[str, ...] = ("acceptable",)
    required_condition_fields: tuple[str, ...] = DEFAULT_REQUIRED_CONDITION_FIELDS
    require_sampling_sufficient: bool = True
    require_suitable_for_comparison: bool = True
    require_hardware_observation: bool = False
    minimum_duration_seconds: float | None = None
    condition_policy: ConditionPolicy = field(default_factory=ConditionPolicy)


@dataclass(frozen=True)
class MeasurementConditions:
    """Conditions as reported by metadata; unknown values stay ``None``."""

    workload_name: Any = None
    measurement_class: Any = None
    ac_connected_at_start: Any = None
    charging_at_start: Any = None
    sampling_interval_seconds: Any = None
    duration_seconds: Any = None
    screen_brightness_percent_at_start: Any = None
    network_state_at_start: Any = None
    ambient_temperature_c: Any = None
    device_kind: Any = None
    device_id: Any = None
    record_source: Any = None

    def value(self, name: str) -> Any:
        return getattr(self, name, None)

    def to_dict(self) -> dict[str, Any]:
        return {name: self.value(name) for name in CONDITION_FIELDS}


@dataclass(frozen=True)
class MeasurementRun:
    """One validated, quality-assessed run with its original manifest kept."""

    index: int
    run_id: Any
    test_name: Any
    conditions: MeasurementConditions
    metric_values: dict[str, Any]
    within_run: dict[str, Any]
    quality: dict[str, Any]
    analysis: dict[str, Any]
    manifest: Any


@dataclass(frozen=True)
class ExcludedRun:
    """One run that was not included, with explicit reasons preserved."""

    index: int
    run_id: Any
    test_name: Any
    codes: tuple[str, ...]
    reasons: tuple[str, ...]
    validation_issue_codes: tuple[str, ...] = ()


@dataclass(frozen=True)
class ConditionWaiver:
    """An explicitly justified deviation from the reference conditions."""

    field: str
    reference: Any
    candidate: Any
    justification: str


@dataclass(frozen=True)
class BaselineStatistics:
    """Between-run statistics plus separately labelled within-run dispersion."""

    independent_run_count: int
    total_sample_observations: int
    metrics: dict[str, Any]
    within_run_variability: dict[str, Any]
    assumptions: tuple[str, ...]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "independent_run_count": self.independent_run_count,
            "total_sample_observations": self.total_sample_observations,
            "metrics": self.metrics,
            "within_run_variability": self.within_run_variability,
            "assumptions": list(self.assumptions),
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True)
class BaselineEligibility:
    """Explicit eligibility outcome for a baseline dataset."""

    status: str
    independent_run_count: int
    included_run_count: int
    excluded_run_count: int
    input_run_count: int
    error_codes: tuple[str, ...]
    warning_codes: tuple[str, ...]
    errors: tuple[str, ...]
    warnings: tuple[str, ...]
    reasons: tuple[str, ...]
    rule_results: dict[str, bool]
    requirements: dict[str, Any]
    hardware_observed: bool
    measurement_class: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "independent_run_count": self.independent_run_count,
            "included_run_count": self.included_run_count,
            "excluded_run_count": self.excluded_run_count,
            "input_run_count": self.input_run_count,
            "error_codes": list(self.error_codes),
            "warning_codes": list(self.warning_codes),
            "errors": list(self.errors),
            "warnings": list(self.warnings),
            "reasons": list(self.reasons),
            "rule_results": self.rule_results,
            "requirements": self.requirements,
            "hardware_observed": self.hardware_observed,
            "measurement_class": self.measurement_class,
        }


@dataclass(frozen=True)
class BaselineDataset:
    """A complete baseline dataset with provenance and quality preserved."""

    baseline_id: str
    created_at: Any
    conditions: MeasurementConditions | None
    units: dict[str, str]
    measurement_class: str
    hardware_observed: bool
    included_runs: tuple[MeasurementRun, ...]
    excluded_runs: tuple[ExcludedRun, ...]
    condition_waivers: tuple[ConditionWaiver, ...]
    unknown_condition_fields: tuple[str, ...]
    statistics: BaselineStatistics
    eligibility: BaselineEligibility
    input_run_count: int

    @property
    def run_count(self) -> int:
        return len(self.included_runs)

    @property
    def excluded_count(self) -> int:
        return len(self.excluded_runs)

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_id": self.baseline_id,
            "created_at": self.created_at,
            "conditions": self.conditions.to_dict() if self.conditions else None,
            "units": self.units,
            "measurement_class": self.measurement_class,
            "hardware_observed": self.hardware_observed,
            "input_run_count": self.input_run_count,
            "included_run_count": self.run_count,
            "excluded_run_count": self.excluded_count,
            "included_run_ids": [run.run_id for run in self.included_runs],
            "excluded_runs": [
                {
                    "index": run.index,
                    "run_id": run.run_id,
                    "test_name": run.test_name,
                    "codes": list(run.codes),
                    "reasons": list(run.reasons),
                    "validation_issue_codes": list(run.validation_issue_codes),
                }
                for run in self.excluded_runs
            ],
            "condition_waivers": [
                {
                    "field": waiver.field,
                    "reference": waiver.reference,
                    "candidate": waiver.candidate,
                    "justification": waiver.justification,
                }
                for waiver in self.condition_waivers
            ],
            "unknown_condition_fields": list(self.unknown_condition_fields),
            "statistics": self.statistics.to_dict(),
            "eligibility": self.eligibility.to_dict(),
        }


@dataclass(frozen=True)
class BaselineComparison:
    """Comparison of a candidate run or dataset against a reference baseline."""

    baseline_id: str
    candidate_id: Any
    candidate_kind: str
    status: str
    compatible: bool
    comparison_scope: str
    conditions: dict[str, Any]
    metric_comparisons: dict[str, Any]
    compatibility_codes: tuple[str, ...]
    notes: tuple[str, ...]
    baseline_measurements: dict[str, Any]
    candidate_measurements: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_id": self.baseline_id,
            "candidate_id": self.candidate_id,
            "candidate_kind": self.candidate_kind,
            "status": self.status,
            "compatible": self.compatible,
            "comparison_scope": self.comparison_scope,
            "conditions": self.conditions,
            "metric_comparisons": self.metric_comparisons,
            "compatibility_codes": list(self.compatibility_codes),
            "notes": list(self.notes),
            "baseline_measurements": self.baseline_measurements,
            "candidate_measurements": self.candidate_measurements,
        }
