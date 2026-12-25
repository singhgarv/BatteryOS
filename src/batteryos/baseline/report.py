"""Deterministic baseline reports (Phase 3)."""

import copy
from dataclasses import dataclass
from typing import Any, Sequence

from batteryos.baseline.model import BaselineComparison, BaselineDataset

_ANALYSIS_KEYS = (
    "duration_seconds",
    "sample_count",
    "invalid_sample_count",
    "missing_data_percentage",
    "battery_percentage_point_change",
    "energy_remaining_change_wh",
    "energy_change_class",
    "average_power",
    "average_cpu_utilization_percent",
    "average_temperature_c",
)

BASE_LIMITATIONS: tuple[str, ...] = (
    "Baseline statistics summarize supplied fixture runs only; no real hardware was measured and no Linux/USB acquisition occurred.",
    "A small number of independent runs does not establish a statistically reliable real-world baseline.",
    "Standard deviations and standard errors are descriptive; no confidence interval or statistical significance claim is made.",
    "Comparisons report observed absolute and percentage differences only; they do not establish battery-life improvement.",
    "Telemetry samples inside one run are never counted as independent runs.",
)


@dataclass(frozen=True)
class BaselineReport:
    """Structured baseline report; identical inputs produce identical output."""

    baseline_id: str
    created_at: Any
    eligibility: dict[str, Any]
    conditions: dict[str, Any] | None
    condition_assessment: dict[str, Any]
    units: dict[str, str]
    provenance: dict[str, Any]
    included_runs: tuple[dict[str, Any], ...]
    excluded_runs: tuple[dict[str, Any], ...]
    statistics: dict[str, Any]
    warnings: tuple[str, ...]
    comparisons: tuple[dict[str, Any], ...]
    compatibility_assessment: dict[str, Any]
    known_limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_id": self.baseline_id,
            "created_at": self.created_at,
            "eligibility": self.eligibility,
            "conditions": self.conditions,
            "condition_assessment": self.condition_assessment,
            "units": self.units,
            "provenance": self.provenance,
            "included_runs": list(self.included_runs),
            "excluded_runs": list(self.excluded_runs),
            "statistics": self.statistics,
            "warnings": list(self.warnings),
            "comparisons": list(self.comparisons),
            "compatibility_assessment": self.compatibility_assessment,
            "known_limitations": list(self.known_limitations),
        }


def _included_run_entry(run: Any) -> dict[str, Any]:
    quality = run.quality if isinstance(run.quality, dict) else {}
    analysis = run.analysis if isinstance(run.analysis, dict) else {}
    reasons = quality.get("reasons", [])
    return {
        "index": run.index,
        "run_id": run.run_id,
        "test_name": run.test_name,
        "conditions": run.conditions.to_dict(),
        "metric_values": copy.deepcopy(run.metric_values),
        "within_run": copy.deepcopy(run.within_run),
        "quality": {
            "overall": quality.get("overall"),
            "suitable_for_comparison": quality.get("suitable_for_comparison"),
            "reasons": [str(reason) for reason in reasons] if isinstance(reasons, list) else [],
        },
        "analysis": {key: copy.deepcopy(analysis.get(key)) for key in _ANALYSIS_KEYS},
        "raw_manifest": copy.deepcopy(run.manifest),
    }


def _excluded_run_entry(run: Any) -> dict[str, Any]:
    return {
        "index": run.index,
        "run_id": run.run_id,
        "test_name": run.test_name,
        "codes": list(run.codes),
        "reasons": list(run.reasons),
        "validation_issue_codes": list(run.validation_issue_codes),
    }


def build_baseline_report(
    dataset: Any,
    *,
    comparisons: Sequence[BaselineComparison] | None = None,
) -> BaselineReport:
    """Build a deterministic report for a baseline dataset and optional comparisons."""
    if not isinstance(dataset, BaselineDataset):
        raise ValueError("dataset must be a BaselineDataset")
    comparison_list = [
        item for item in (comparisons or []) if isinstance(item, BaselineComparison)
    ]

    limitations = list(BASE_LIMITATIONS)
    if dataset.measurement_class == "unknown":
        limitations.append(
            "Measurement provenance could not be classified from supplied metadata."
        )
    elif dataset.measurement_class != "kernel_reported":
        limitations.append(
            f"Measurement class is {dataset.measurement_class!r}; "
            "results are not hardware-observed battery measurements."
        )

    if comparison_list:
        compatibility_assessment = {
            "status": "evaluated",
            "comparison_count": len(comparison_list),
            "compatible": all(item.compatible for item in comparison_list),
            "statuses": [item.status for item in comparison_list],
        }
    else:
        compatibility_assessment = {
            "status": "not_evaluated",
            "comparison_count": 0,
            "compatible": False,
            "statuses": [],
        }

    eligibility_payload = dataset.eligibility.to_dict()
    requirements = (
        dataset.eligibility.requirements
        if isinstance(dataset.eligibility.requirements, dict)
        else {}
    )
    conditions_payload = dataset.conditions.to_dict() if dataset.conditions else None
    return BaselineReport(
        baseline_id=dataset.baseline_id,
        created_at=dataset.created_at,
        eligibility=eligibility_payload,
        conditions=conditions_payload,
        condition_assessment={
            "reference": conditions_payload,
            "unknown_condition_fields": list(dataset.unknown_condition_fields),
            "waivers": [
                {
                    "field": waiver.field,
                    "reference": waiver.reference,
                    "candidate": waiver.candidate,
                    "justification": waiver.justification,
                }
                for waiver in dataset.condition_waivers
            ],
            "required_fields": list(requirements.get("required_condition_fields", [])),
            "condition_policy": requirements.get("condition_policy"),
        },
        units=dict(dataset.units),
        provenance={
            "measurement_class": dataset.measurement_class,
            "hardware_observed": dataset.hardware_observed,
            "source_note": (
                "Report describes supplied fixture data; no hardware acquisition was performed."
            ),
        },
        included_runs=tuple(_included_run_entry(run) for run in dataset.included_runs),
        excluded_runs=tuple(_excluded_run_entry(run) for run in dataset.excluded_runs),
        statistics=dataset.statistics.to_dict(),
        warnings=tuple(eligibility_payload["warnings"]),
        comparisons=tuple(item.to_dict() for item in comparison_list),
        compatibility_assessment=compatibility_assessment,
        known_limitations=tuple(limitations),
    )
