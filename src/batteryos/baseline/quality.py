"""Explicit baseline eligibility rules (Phase 3).

A baseline never becomes eligible merely because it contains measurements.
Structural validity, independent-run count, sampling quality, completeness,
condition consistency, variability, and source reliability are evaluated
separately and reported with explicit codes.
"""

from dataclasses import asdict
from typing import Sequence

from batteryos.baseline.conditions import compare_conditions
from batteryos.baseline.model import (
    ELIGIBLE,
    ELIGIBLE_WITH_WARNINGS,
    INSUFFICIENT,
    INVALID,
    BaselineEligibility,
    BaselineRequirements,
    BaselineStatistics,
    ConditionWaiver,
    ExcludedRun,
    MeasurementRun,
    finite_number,
)

_PROVENANCE_WARNINGS = {
    "synthetic_fixture": (
        "provenance.synthetic_fixture",
        "measurements are synthetic fixtures, not hardware observations",
    ),
    "calculated_estimate": (
        "provenance.calculated_estimate",
        "measurements are calculated estimates, not direct observations",
    ),
    "mixed": (
        "provenance.mixed",
        "measurement provenance is mixed across supplied sources",
    ),
}


def _unique(values: Sequence[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(values))


def evaluate_eligibility(
    *,
    requirements: BaselineRequirements,
    input_run_count: int,
    included_runs: Sequence[MeasurementRun],
    excluded_runs: Sequence[ExcludedRun],
    statistics: BaselineStatistics,
    measurement_class: str,
    hardware_observed: bool,
    unknown_condition_fields: Sequence[str],
    condition_waivers: Sequence[ConditionWaiver],
    dataset_errors: Sequence[tuple[str, str]] = (),
    dataset_warnings: Sequence[tuple[str, str]] = (),
) -> BaselineEligibility:
    """Evaluate every baseline rule and return an explicit eligibility result."""
    errors: list[tuple[str, str]] = []
    warnings: list[tuple[str, str]] = []
    rules: dict[str, bool] = {}
    fatal = False

    for code, message in dataset_errors:
        errors.append((code, message))
        if code in {"dataset.invalid_structure", "dataset.empty"}:
            fatal = True

    included_runs = list(included_runs)
    included_count = len(included_runs)
    excluded_count = len(excluded_runs)

    structural_invalid = [
        run.run_id
        for run in included_runs
        if not (
            isinstance(run.quality.get("structural"), dict)
            and run.quality["structural"].get("valid") is True
        )
    ]
    if structural_invalid:
        errors.append(
            (
                "dataset.structural_invalid",
                "included runs failed structural validation: "
                + ", ".join(str(value) for value in structural_invalid),
            )
        )
        fatal = True
    rules["structural_validity"] = not structural_invalid and not any(
        code == "dataset.invalid_structure" for code, _ in errors
    )

    if input_run_count == 0:
        errors.append(("dataset.empty", "no measurement runs were supplied"))
        fatal = True
    elif included_count == 0:
        invalid_runs = sum(
            any(code.startswith("run.invalid") for code in run.codes)
            for run in excluded_runs
        )
        if excluded_count and invalid_runs == excluded_count:
            errors.append(
                (
                    "dataset.no_valid_runs",
                    "all supplied runs were structurally invalid; no valid observation exists",
                )
            )
            fatal = True
        else:
            errors.append(
                ("dataset.no_included_runs", "no runs satisfied the dataset inclusion rules")
            )

    rules["minimum_independent_runs"] = (
        included_count >= requirements.minimum_independent_runs
    )
    if included_count and not rules["minimum_independent_runs"]:
        errors.append(
            (
                "runs.insufficient_count",
                f"independent run count {included_count} is below the required minimum "
                f"{requirements.minimum_independent_runs}",
            )
        )

    sampling_ok = True
    if requirements.require_sampling_sufficient:
        for run in included_runs:
            sampling = (
                run.quality.get("sampling")
                if isinstance(run.quality.get("sampling"), dict)
                else {}
            )
            if sampling.get("sufficient_for_meaningful_analysis") is not True:
                sampling_ok = False
                errors.append(
                    (
                        "sampling.insufficient",
                        f"run {run.run_id!r} sampling is not sufficient for analysis",
                    )
                )
    rules["sampling_quality"] = sampling_ok

    missing_ok = included_count > 0
    for run in included_runs:
        entry = (
            run.metric_values.get("missing_data_percentage")
            if isinstance(run.metric_values, dict)
            else None
        )
        value = finite_number(entry.get("value")) if isinstance(entry, dict) else None
        if value is None or value > requirements.maximum_missing_data_percentage:
            missing_ok = False
            errors.append(
                (
                    "missing_data.exceeds_threshold",
                    f"run {run.run_id!r} missing data {value!r}% exceeds allowed "
                    f"{requirements.maximum_missing_data_percentage}%",
                )
            )
    rules["missing_data_limit"] = missing_ok

    reference = included_runs[0].conditions if included_runs else None
    waived_fields = {waiver.field for waiver in condition_waivers}
    unknown_required: list[str] = []
    if reference is not None:
        for field in requirements.required_condition_fields:
            if reference.value(field) is None and field not in waived_fields:
                unknown_required.append(field)
    if unknown_required:
        errors.append(
            (
                "conditions.unknown_required",
                "required condition fields are unknown: " + ", ".join(unknown_required),
            )
        )
    rules["conditions_known"] = reference is not None and not unknown_required

    consistent = reference is not None
    if reference is not None:
        for run in included_runs[1:]:
            comparison = compare_conditions(
                reference,
                run.conditions,
                policy=requirements.condition_policy,
                required_fields=requirements.required_condition_fields,
            )
            blocking = sorted(
                {
                    entry["field"]
                    for entry in comparison["differences"]
                    if entry["severity"] == "error" and entry["field"] not in waived_fields
                }
            )
            if blocking:
                consistent = False
                errors.append(
                    (
                        "conditions.inconsistent_dataset",
                        f"included run {run.run_id!r} differs from reference conditions: "
                        + ", ".join(blocking),
                    )
                )
                break
    rules["condition_consistency"] = consistent

    provenance_ok = True
    if measurement_class == "unknown":
        provenance_ok = False
        errors.append(
            (
                "provenance.unknown",
                "measurement provenance could not be classified from supplied metadata",
            )
        )
    elif measurement_class in _PROVENANCE_WARNINGS:
        code, message = _PROVENANCE_WARNINGS[measurement_class]
        warnings.append((code, message))
    if requirements.require_hardware_observation and measurement_class != "kernel_reported":
        provenance_ok = False
        errors.append(
            (
                "provenance.hardware_required",
                "baseline requires hardware-observed measurements",
            )
        )
    rules["provenance_known"] = provenance_ok
    rules["hardware_observation_required"] = (
        not requirements.require_hardware_observation
        or measurement_class == "kernel_reported"
    )

    variability_ok = included_count > 0
    metrics = statistics.metrics if isinstance(statistics.metrics, dict) else {}
    for metric in requirements.variability_metrics:
        entry = metrics.get(metric) if isinstance(metrics.get(metric), dict) else {}
        variability = (
            entry.get("between_run_variability")
            if isinstance(entry.get("between_run_variability"), dict)
            else {}
        )
        cv = finite_number(variability.get("coefficient_of_variation_percent"))
        if cv is None:
            variability_ok = False
            warnings.append(
                (
                    f"variability.unavailable:{metric}",
                    f"coefficient of variation for {metric} is unavailable; "
                    "variability was not verified",
                )
            )
        elif cv > requirements.maximum_variability_cv_percent:
            variability_ok = False
            errors.append(
                (
                    f"variability.exceeds_threshold:{metric}",
                    f"{metric} coefficient of variation {cv}% exceeds allowed "
                    f"{requirements.maximum_variability_cv_percent}%",
                )
            )
    rules["variability_within_limit"] = variability_ok

    unknown_fields = sorted(
        {field for field in unknown_condition_fields if field not in waived_fields}
    )
    if unknown_fields:
        warnings.append(
            (
                "conditions.unknown_optional",
                "optional condition metadata is unknown: " + ", ".join(unknown_fields),
            )
        )
    if condition_waivers:
        described = ", ".join(
            f"{waiver.field} ({waiver.justification})" for waiver in condition_waivers
        )
        warnings.append(
            (
                "conditions.justified_deviation",
                f"condition deviations were explicitly justified: {described}",
            )
        )
    for run in included_runs:
        if (
            isinstance(run.quality, dict)
            and run.quality.get("overall") == "acceptable_with_warnings"
        ):
            warnings.append(
                ("run.quality_warnings", f"run {run.run_id!r} was accepted with quality warnings")
            )
    for code, message in dataset_warnings:
        warnings.append((code, message))

    if fatal:
        status = INVALID
    elif errors:
        status = INSUFFICIENT
    elif warnings:
        status = ELIGIBLE_WITH_WARNINGS
    else:
        status = ELIGIBLE

    error_codes = _unique([code for code, _ in errors])
    warning_codes = _unique([code for code, _ in warnings])
    error_messages = tuple(f"{code}: {message}" for code, message in errors)
    warning_messages = tuple(f"{code}: {message}" for code, message in warnings)
    reasons = tuple(f"error: {message}" for message in error_messages) + tuple(
        f"warning: {message}" for message in warning_messages
    )
    return BaselineEligibility(
        status=status,
        independent_run_count=included_count,
        included_run_count=included_count,
        excluded_run_count=excluded_count,
        input_run_count=input_run_count,
        error_codes=error_codes,
        warning_codes=warning_codes,
        errors=error_messages,
        warnings=warning_messages,
        reasons=reasons,
        rule_results=rules,
        requirements=asdict(requirements),
        hardware_observed=hardware_observed,
        measurement_class=measurement_class,
    )
