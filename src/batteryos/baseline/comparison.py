"""Baseline comparison engine (Phase 3).

Comparisons report observed absolute and percentage differences only. They never
conclude that lower power means better battery performance, because workload and
operating conditions determine what a difference means. A comparison can return
an incompatible, inconclusive, or insufficient-data result.
"""

import copy
import math
from typing import Any, Mapping

from batteryos.baseline.conditions import compare_conditions, extract_conditions
from batteryos.baseline.model import (
    ELIGIBLE,
    ELIGIBLE_WITH_WARNINGS,
    RUN_METRICS,
    BaselineComparison,
    BaselineDataset,
    BaselineRequirements,
    MeasurementConditions,
    finite_number,
)
from batteryos.baseline.statistics import run_metric_values
from batteryos.benchmark.analysis import analyze_run, assess_run_quality
from batteryos.benchmark.validation import validate_run

_COMPARABLE_STATUSES = (ELIGIBLE, ELIGIBLE_WITH_WARNINGS)
_OBSERVATION_NOTE = (
    "Comparison reports observed differences only; it is not evidence of battery-life improvement."
)
_SYNTHETIC_NOTE = (
    "At least one side is synthetic or not hardware-observed; "
    "this is a fixture comparison, not a hardware measurement."
)


def _round(value: float | None, digits: int = 6) -> float | None:
    if value is None or not math.isfinite(value):
        return None
    return round(value, digits)


def _justification(justifications: Mapping, field: str) -> str | None:
    value = justifications.get(field) if isinstance(justifications, Mapping) else None
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _baseline_problem(baseline: Any) -> str | None:
    if not isinstance(baseline, BaselineDataset):
        return "comparison.baseline_invalid_structure"
    if baseline.eligibility.status not in _COMPARABLE_STATUSES:
        return "comparison.baseline_not_eligible"
    if not isinstance(baseline.conditions, MeasurementConditions):
        return "comparison.baseline_missing_conditions"
    return None


def _baseline_snapshot(baseline: Any) -> dict[str, Any]:
    if not isinstance(baseline, BaselineDataset):
        return {}
    metrics = baseline.statistics.metrics if isinstance(baseline.statistics.metrics, dict) else {}
    snapshot: dict[str, Any] = {}
    for name, spec in RUN_METRICS.items():
        entry = metrics.get(name) if isinstance(metrics.get(name), dict) else {}
        snapshot[name] = {
            "unit": entry.get("unit", spec["unit"]),
            "mean": finite_number(entry.get("mean")),
            "run_count": entry.get("run_count"),
            "sample_standard_deviation": finite_number(entry.get("sample_standard_deviation")),
        }
    return {
        "baseline_id": baseline.baseline_id,
        "independent_run_count": baseline.run_count,
        "measurement_class": baseline.measurement_class,
        "hardware_observed": baseline.hardware_observed,
        "metrics": snapshot,
    }


def _simple_comparison(
    baseline: Any,
    *,
    candidate_id: Any,
    candidate_kind: str,
    status: str,
    codes: tuple[str, ...],
    notes: tuple[str, ...],
) -> BaselineComparison:
    return BaselineComparison(
        baseline_id=baseline.baseline_id if isinstance(baseline, BaselineDataset) else "",
        candidate_id=candidate_id,
        candidate_kind=candidate_kind,
        status=status,
        compatible=False,
        comparison_scope="observed_differences_only",
        conditions={},
        metric_comparisons={},
        compatibility_codes=tuple(codes),
        notes=tuple(notes),
        baseline_measurements=_baseline_snapshot(baseline),
        candidate_measurements={},
    )


def compare_run_to_baseline(
    run: Any,
    baseline: Any,
    *,
    requirements: BaselineRequirements | None = None,
    justifications: Mapping | None = None,
) -> BaselineComparison:
    """Compare one benchmark run manifest against an eligible reference baseline."""
    requirements = (
        requirements if isinstance(requirements, BaselineRequirements) else BaselineRequirements()
    )
    justifications = justifications if isinstance(justifications, Mapping) else {}
    problem = _baseline_problem(baseline)
    if problem:
        return _simple_comparison(
            baseline,
            candidate_id=None,
            candidate_kind="run",
            status="insufficient_data",
            codes=(problem,),
            notes=("reference baseline is not eligible for comparison",),
        )
    if not isinstance(run, Mapping):
        return _simple_comparison(
            baseline,
            candidate_id=None,
            candidate_kind="run",
            status="insufficient_data",
            codes=("comparison.candidate_invalid_structure",),
            notes=("candidate run must be a benchmark manifest object",),
        )
    manifest = run if isinstance(run, dict) else dict(run)
    raw_run_id = manifest.get("run_id")
    candidate_id = raw_run_id if isinstance(raw_run_id, str) else None
    validation = validate_run(manifest)
    if not (isinstance(validation, dict) and validation.get("valid") is True):
        issues = validation.get("issues", []) if isinstance(validation, dict) else []
        codes = ("comparison.candidate_invalid",) + tuple(
            sorted(
                {
                    issue["code"]
                    for issue in issues
                    if isinstance(issue, dict) and "code" in issue
                }
            )
        )
        notes = tuple(
            f"{issue.get('severity')}: {issue.get('path')} "
            f"[{issue.get('code')}]: {issue.get('message')}"
            for issue in issues
            if isinstance(issue, dict)
        )
        return _simple_comparison(
            baseline,
            candidate_id=candidate_id,
            candidate_kind="run",
            status="insufficient_data",
            codes=codes,
            notes=notes or ("candidate run failed structural validation",),
        )
    quality = assess_run_quality(manifest)
    analysis = analyze_run(manifest)
    if quality.get("suitable_for_comparison") is not True:
        reasons = quality.get("reasons", []) if isinstance(quality.get("reasons"), list) else []
        return _simple_comparison(
            baseline,
            candidate_id=candidate_id,
            candidate_kind="run",
            status="insufficient_data",
            codes=("comparison.candidate_not_suitable",),
            notes=tuple(str(reason) for reason in reasons)
            or ("candidate run is not suitable for comparison",),
        )
    conditions = extract_conditions(manifest, analysis)
    metric_values = run_metric_values(analysis)
    measurement_class = (
        conditions.measurement_class
        if isinstance(conditions.measurement_class, str)
        else "unknown"
    )
    candidate_measurements = {
        "run_id": candidate_id,
        "quality_overall": quality.get("overall"),
        "metric_values": metric_values,
        "analysis": copy.deepcopy(analysis),
        "manifest": copy.deepcopy(manifest),
    }
    return _compare_core(
        baseline=baseline,
        candidate_id=candidate_id,
        candidate_kind="run",
        candidate_conditions=conditions,
        candidate_metric_values=metric_values,
        candidate_measurement_class=measurement_class,
        candidate_measurements=candidate_measurements,
        requirements=requirements,
        justifications=justifications,
    )


def compare_dataset_to_baseline(
    candidate: Any,
    baseline: Any,
    *,
    requirements: BaselineRequirements | None = None,
    justifications: Mapping | None = None,
) -> BaselineComparison:
    """Compare another baseline dataset against an eligible reference baseline."""
    requirements = (
        requirements if isinstance(requirements, BaselineRequirements) else BaselineRequirements()
    )
    justifications = justifications if isinstance(justifications, Mapping) else {}
    problem = _baseline_problem(baseline)
    if problem:
        return _simple_comparison(
            baseline,
            candidate_id=None,
            candidate_kind="dataset",
            status="insufficient_data",
            codes=(problem,),
            notes=("reference baseline is not eligible for comparison",),
        )
    if not isinstance(candidate, BaselineDataset):
        return _simple_comparison(
            baseline,
            candidate_id=None,
            candidate_kind="dataset",
            status="insufficient_data",
            codes=("comparison.candidate_invalid_structure",),
            notes=("candidate must be a BaselineDataset",),
        )
    if candidate.eligibility.status not in _COMPARABLE_STATUSES:
        return _simple_comparison(
            baseline,
            candidate_id=candidate.baseline_id,
            candidate_kind="dataset",
            status="insufficient_data",
            codes=("comparison.candidate_dataset_not_eligible",),
            notes=tuple(candidate.eligibility.reasons)
            or ("candidate dataset is not eligible for comparison",),
        )
    if not isinstance(candidate.conditions, MeasurementConditions):
        return _simple_comparison(
            baseline,
            candidate_id=candidate.baseline_id,
            candidate_kind="dataset",
            status="insufficient_data",
            codes=("comparison.candidate_missing_conditions",),
            notes=("candidate dataset has no recorded conditions",),
        )
    candidate_metrics = (
        candidate.statistics.metrics if isinstance(candidate.statistics.metrics, dict) else {}
    )
    candidate_units = candidate.units if isinstance(candidate.units, dict) else {}
    candidate_metric_values: dict[str, dict[str, Any]] = {}
    for name in RUN_METRICS:
        entry = candidate_metrics.get(name) if isinstance(candidate_metrics.get(name), dict) else {}
        candidate_metric_values[name] = {
            "value": finite_number(entry.get("mean")),
            "unit": candidate_units.get(name),
            "value_class": candidate.measurement_class,
        }
    candidate_measurements = {
        "baseline_id": candidate.baseline_id,
        "independent_run_count": candidate.run_count,
        "measurement_class": candidate.measurement_class,
        "hardware_observed": candidate.hardware_observed,
        "metric_values": candidate_metric_values,
        "excluded_runs": [
            {
                "run_id": run.run_id,
                "codes": list(run.codes),
                "reasons": list(run.reasons),
            }
            for run in candidate.excluded_runs
        ],
    }
    return _compare_core(
        baseline=baseline,
        candidate_id=candidate.baseline_id,
        candidate_kind="dataset",
        candidate_conditions=candidate.conditions,
        candidate_metric_values=candidate_metric_values,
        candidate_measurement_class=candidate.measurement_class,
        candidate_measurements=candidate_measurements,
        requirements=requirements,
        justifications=justifications,
    )


def _compare_core(
    *,
    baseline: BaselineDataset,
    candidate_id: Any,
    candidate_kind: str,
    candidate_conditions: MeasurementConditions,
    candidate_metric_values: dict[str, dict[str, Any]],
    candidate_measurement_class: str,
    candidate_measurements: dict[str, Any],
    requirements: BaselineRequirements,
    justifications: Mapping,
) -> BaselineComparison:
    incompatible: list[str] = []
    inconclusive: list[str] = []
    notes: list[str] = [_OBSERVATION_NOTE]
    differences: list[dict[str, Any]] = []
    waived = False
    uncertain_conditions = False

    comparison = compare_conditions(
        baseline.conditions,
        candidate_conditions,
        policy=requirements.condition_policy,
        required_fields=requirements.required_condition_fields,
    )
    for difference in comparison["differences"]:
        field = difference["field"]
        kind = difference["kind"]
        entry = dict(difference)
        justification = _justification(justifications, field)
        if kind == "both_unknown":
            uncertain_conditions = True
            notes.append(
                f"condition {field} is unknown on both sides and was not treated as matching"
            )
            differences.append(entry)
            continue
        if justification:
            entry["justification"] = justification
            entry["waived"] = True
            waived = True
            notes.append(
                f"condition deviation for {field} was explicitly justified: {justification}"
            )
            differences.append(entry)
            continue
        code = f"conditions.{kind}"
        if kind == "known_mismatch":
            incompatible.append(code)
            notes.append(
                f"condition {field} is incompatible "
                f"(reference {difference['reference']!r}, "
                f"candidate {difference['candidate']!r}); {kind}"
            )
        else:
            inconclusive.append(code)
            notes.append(
                f"condition {field} cannot be verified as matching "
                f"(reference {difference['reference']!r}, "
                f"candidate {difference['candidate']!r}); {kind}"
            )
        differences.append(entry)

    baseline_units = baseline.units if isinstance(baseline.units, dict) else {}
    unit_codes: set[str] = set()
    for name, spec in RUN_METRICS.items():
        expected_unit = spec["unit"]
        baseline_unit = baseline_units.get(name)
        if baseline_unit != expected_unit:
            unit_codes.add("comparison.baseline_unit_incompatible")
            continue
        entry = (
            candidate_metric_values.get(name)
            if isinstance(candidate_metric_values.get(name), dict)
            else {}
        )
        candidate_unit = entry.get("unit")
        if candidate_unit != baseline_unit:
            unit_codes.add("comparison.unit_mismatch")
    for code in sorted(unit_codes):
        incompatible.append(code)
    if unit_codes:
        notes.append(
            "measurement units differ or are not the schema unit; metric values were not combined"
        )

    baseline_metrics = (
        baseline.statistics.metrics if isinstance(baseline.statistics.metrics, dict) else {}
    )
    metric_comparisons: dict[str, Any] = {}
    comparable_count = 0
    insufficient_metrics: list[str] = []
    for name, spec in RUN_METRICS.items():
        baseline_entry = (
            baseline_metrics.get(name) if isinstance(baseline_metrics.get(name), dict) else {}
        )
        baseline_value = finite_number(baseline_entry.get("mean"))
        candidate_entry = (
            candidate_metric_values.get(name)
            if isinstance(candidate_metric_values.get(name), dict)
            else {}
        )
        candidate_value = finite_number(candidate_entry.get("value"))
        result: dict[str, Any] = {
            "unit": spec["unit"],
            "baseline_value": baseline_value,
            "candidate_value": candidate_value,
            "absolute_difference": None,
            "percentage_difference": None,
            "percentage_note": None,
            "direction": "unavailable",
            "comparable": False,
            "baseline_source": "independent_run_summary_mean",
            "candidate_source": (
                "candidate_run_analysis"
                if candidate_kind == "run"
                else "candidate_dataset_summary_mean"
            ),
            "value_classes": {
                "baseline": baseline_entry.get("value_classes", [baseline.measurement_class]),
                "candidate": candidate_entry.get("value_class"),
            },
        }
        if baseline_value is not None and candidate_value is not None:
            absolute = _round(candidate_value - baseline_value)
            if absolute is None:
                result["percentage_note"] = (
                    "difference could not be represented as a finite number"
                )
                insufficient_metrics.append(name)
            else:
                result["absolute_difference"] = absolute
                result["comparable"] = True
                comparable_count += 1
                result["direction"] = (
                    "higher" if absolute > 0 else "lower" if absolute < 0 else "same"
                )
                if baseline_value == 0:
                    result["percentage_note"] = (
                        "percentage difference is undefined for a zero reference value"
                    )
                else:
                    percentage = (
                        (candidate_value - baseline_value) / abs(baseline_value) * 100
                    )
                    result["percentage_difference"] = _round(percentage, 3)
                    result["percentage_note"] = (
                        "percentage difference relative to the baseline magnitude"
                    )
        else:
            insufficient_metrics.append(name)
        metric_comparisons[name] = result

    if incompatible:
        status = "incompatible"
    elif comparable_count == 0 or insufficient_metrics:
        status = "insufficient_data"
    elif inconclusive:
        status = "inconclusive"
    elif (
        not waived
        and not uncertain_conditions
        and comparable_count == len(RUN_METRICS)
        and all(entry["absolute_difference"] == 0 for entry in metric_comparisons.values())
    ):
        status = "identical"
    else:
        status = "compatible"

    if baseline.hardware_observed is False or candidate_measurement_class != "kernel_reported":
        notes.append(_SYNTHETIC_NOTE)
    notes.append(
        f"candidate provenance is {candidate_measurement_class!r}; "
        f"baseline provenance is {baseline.measurement_class!r}"
    )
    metric_codes = [f"comparison.metric_insufficient:{name}" for name in insufficient_metrics]
    codes = tuple(dict.fromkeys(incompatible + inconclusive + metric_codes))
    return BaselineComparison(
        baseline_id=baseline.baseline_id,
        candidate_id=candidate_id,
        candidate_kind=candidate_kind,
        status=status,
        compatible=status in {"compatible", "identical"},
        comparison_scope="observed_differences_only",
        conditions={
            "baseline": baseline.conditions.to_dict(),
            "candidate": candidate_conditions.to_dict(),
            "differences": differences,
        },
        metric_comparisons=metric_comparisons,
        compatibility_codes=codes,
        notes=tuple(notes),
        baseline_measurements=_baseline_snapshot(baseline),
        candidate_measurements=candidate_measurements,
    )
