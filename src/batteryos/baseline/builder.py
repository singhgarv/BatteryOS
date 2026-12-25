"""Deterministic baseline dataset builder (Phase 3).

The builder composes existing benchmark validation, sampling analysis,
run-quality assessment, and run analysis. It never mutates supplied manifests
and never drops a run silently: every rejected run is preserved with codes.
"""

import copy
from datetime import datetime
import hashlib
import re
from typing import Any, Mapping

from batteryos.baseline.conditions import compare_conditions, extract_conditions
from batteryos.baseline.model import (
    CONDITION_FIELDS,
    RUN_METRICS,
    BaselineDataset,
    BaselineRequirements,
    BaselineStatistics,
    ConditionWaiver,
    ExcludedRun,
    MeasurementConditions,
    MeasurementRun,
    finite_number,
)
from batteryos.baseline.quality import evaluate_eligibility
from batteryos.baseline.statistics import (
    build_statistics,
    run_metric_values,
    within_run_summary,
)
from batteryos.benchmark.analysis import analyze_run, assess_run_quality
from batteryos.benchmark.validation import validate_run

_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_CONDITION_ERROR_CODES = {
    "known_mismatch": "conditions.mismatch",
    "unknown_required": "conditions.unknown_required",
    "reference_unknown": "conditions.reference_unknown",
}


def _justification(justifications: Mapping, field: str) -> str | None:
    value = justifications.get(field) if isinstance(justifications, Mapping) else None
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def _generated_identifier(included_runs: list[MeasurementRun]) -> str:
    material = "|".join(
        run.run_id if isinstance(run.run_id, str) else f"index:{run.index}"
        for run in included_runs
    )
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()
    return f"baseline-{digest[:16]}"


def _valid_timestamp_string(value: Any) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if "T" not in value and "t" not in value and " " not in value:
        return False
    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError, TypeError):
        return False
    return True


class BaselineDatasetBuilder:
    """Compile raw benchmark manifests into one deterministic baseline dataset."""

    def __init__(
        self,
        *,
        requirements: BaselineRequirements | None = None,
        baseline_id: Any = None,
        created_at: Any = None,
        justifications: Mapping | None = None,
    ) -> None:
        self.requirements = (
            requirements if isinstance(requirements, BaselineRequirements) else BaselineRequirements()
        )
        self._baseline_id = baseline_id
        self._created_at = created_at
        self._justifications = justifications if isinstance(justifications, Mapping) else {}

    def build(self, runs: Any) -> BaselineDataset:
        requirements = self.requirements
        justifications = self._justifications
        dataset_errors: list[tuple[str, str]] = []
        dataset_warnings: list[tuple[str, str]] = []
        if isinstance(runs, (list, tuple)):
            entries = list(runs)
        else:
            entries = []
            dataset_errors.append(
                (
                    "dataset.invalid_structure",
                    "runs must be supplied as a list of benchmark manifests",
                )
            )

        seen_ids: set[str] = set()
        included: list[MeasurementRun] = []
        excluded: list[ExcludedRun] = []
        waivers: list[ConditionWaiver] = []
        unknown_fields: set[str] = set()
        reference_conditions: MeasurementConditions | None = None

        for index, manifest in enumerate(entries):
            if not isinstance(manifest, Mapping):
                excluded.append(
                    ExcludedRun(
                        index=index,
                        run_id=None,
                        test_name=None,
                        codes=("run.invalid_structure",),
                        reasons=("run manifest must be an object",),
                    )
                )
                continue
            manifest_dict = manifest if isinstance(manifest, dict) else dict(manifest)
            raw_run_id = manifest_dict.get("run_id")
            run_id = raw_run_id if isinstance(raw_run_id, str) else None
            test_name = (
                manifest_dict.get("test_name")
                if isinstance(manifest_dict.get("test_name"), str)
                else None
            )

            if run_id is not None and run_id in seen_ids:
                excluded.append(
                    ExcludedRun(
                        index=index,
                        run_id=run_id,
                        test_name=test_name,
                        codes=("run.duplicate_identifier",),
                        reasons=(
                            f"duplicate run identifier {run_id!r}; the first occurrence is used",
                        ),
                    )
                )
                continue
            if run_id is not None:
                seen_ids.add(run_id)

            validation = validate_run(manifest_dict)
            issues = validation.get("issues", []) if isinstance(validation, dict) else []
            if not (isinstance(validation, dict) and validation.get("valid") is True):
                issue_codes = tuple(
                    sorted(
                        {
                            issue["code"]
                            for issue in issues
                            if isinstance(issue, dict) and "code" in issue
                        }
                    )
                )
                issue_reasons = tuple(
                    f"{issue.get('severity')}: {issue.get('path')} "
                    f"[{issue.get('code')}]: {issue.get('message')}"
                    for issue in issues
                    if isinstance(issue, dict)
                )
                excluded.append(
                    ExcludedRun(
                        index=index,
                        run_id=run_id,
                        test_name=test_name,
                        codes=("run.invalid",) + issue_codes,
                        reasons=("run failed structural validation",) + issue_reasons,
                        validation_issue_codes=issue_codes,
                    )
                )
                continue

            try:
                quality = assess_run_quality(manifest_dict)
                analysis = analyze_run(manifest_dict)
            except Exception as error:  # hostile input never crashes the build
                excluded.append(
                    ExcludedRun(
                        index=index,
                        run_id=run_id,
                        test_name=test_name,
                        codes=("run.processing_error",),
                        reasons=(f"{type(error).__name__}: {error}",),
                    )
                )
                continue

            exclusion_codes: list[str] = []
            exclusion_reasons: list[str] = []

            overall = quality.get("overall") if isinstance(quality, dict) else None
            quality_reasons = (
                quality.get("reasons", [])
                if isinstance(quality, dict) and isinstance(quality.get("reasons"), list)
                else []
            )
            if overall not in requirements.allowed_run_quality:
                exclusion_codes.append("run.quality_not_acceptable")
                exclusion_reasons.append(
                    f"run quality overall is {overall!r}; allowed: "
                    f"{', '.join(requirements.allowed_run_quality)}"
                )
                exclusion_reasons.extend(str(reason) for reason in quality_reasons)
            if (
                requirements.require_suitable_for_comparison
                and quality.get("suitable_for_comparison") is not True
            ):
                if "run.quality_not_acceptable" not in exclusion_codes:
                    exclusion_codes.append("run.not_suitable_for_comparison")
                    exclusion_reasons.append("run is not suitable for formal comparison")
                    exclusion_reasons.extend(str(reason) for reason in quality_reasons)

            missing_data = finite_number(analysis.get("missing_data_percentage"))
            if missing_data is None:
                exclusion_codes.append("run.missing_data_unavailable")
                exclusion_reasons.append(
                    "missing-data percentage is unavailable; completeness cannot be evaluated"
                )
            elif missing_data > requirements.maximum_missing_data_percentage:
                exclusion_codes.append("run.missing_data_exceeded")
                exclusion_reasons.append(
                    f"missing data {missing_data}% exceeds allowed "
                    f"{requirements.maximum_missing_data_percentage}%"
                )

            duration = finite_number(analysis.get("duration_seconds"))
            if requirements.minimum_duration_seconds is not None:
                if duration is None:
                    exclusion_codes.append("run.duration_unknown")
                    exclusion_reasons.append("run duration is unknown")
                elif duration < requirements.minimum_duration_seconds:
                    exclusion_codes.append("run.duration_insufficient")
                    exclusion_reasons.append(
                        f"run duration {duration}s is below required minimum "
                        f"{requirements.minimum_duration_seconds}s"
                    )

            conditions = extract_conditions(manifest_dict, analysis)

            if reference_conditions is None:
                missing_required = [
                    field
                    for field in requirements.required_condition_fields
                    if conditions.value(field) is None
                ]
                for field in missing_required:
                    justification = _justification(justifications, field)
                    if justification:
                        waivers.append(ConditionWaiver(field, None, None, justification))
                    else:
                        exclusion_codes.append("conditions.unknown_required")
                        exclusion_reasons.append(f"required condition {field} is unknown")
                for field in CONDITION_FIELDS:
                    if (
                        field not in requirements.required_condition_fields
                        and conditions.value(field) is None
                    ):
                        unknown_fields.add(field)
            else:
                comparison = compare_conditions(
                    reference_conditions,
                    conditions,
                    policy=requirements.condition_policy,
                    required_fields=requirements.required_condition_fields,
                )
                for difference in comparison["differences"]:
                    field = difference["field"]
                    kind = difference["kind"]
                    justification = _justification(justifications, field)
                    if kind == "both_unknown":
                        unknown_fields.add(field)
                        continue
                    if justification:
                        waivers.append(
                            ConditionWaiver(
                                field=field,
                                reference=difference["reference"],
                                candidate=difference["candidate"],
                                justification=justification,
                            )
                        )
                        continue
                    if difference["severity"] == "error":
                        code = _CONDITION_ERROR_CODES.get(kind, "conditions.mismatch")
                        exclusion_codes.append(code)
                        exclusion_reasons.append(
                            f"condition {field} is incompatible "
                            f"(reference {difference['reference']!r}, "
                            f"candidate {difference['candidate']!r}; {kind})"
                        )
                    else:
                        unknown_fields.add(field)

            if exclusion_codes:
                excluded.append(
                    ExcludedRun(
                        index=index,
                        run_id=run_id,
                        test_name=test_name,
                        codes=tuple(dict.fromkeys(exclusion_codes)),
                        reasons=tuple(exclusion_reasons),
                    )
                )
                continue

            included.append(
                MeasurementRun(
                    index=index,
                    run_id=run_id,
                    test_name=test_name,
                    conditions=conditions,
                    metric_values=run_metric_values(analysis),
                    within_run=within_run_summary(manifest_dict),
                    quality=quality,
                    analysis=analysis,
                    manifest=copy.deepcopy(manifest_dict),
                )
            )
            if reference_conditions is None:
                reference_conditions = conditions

        measurement_class = "unknown"
        hardware_observed = False
        if included:
            classes = {
                run.conditions.measurement_class
                for run in included
                if isinstance(run.conditions.measurement_class, str)
                and run.conditions.measurement_class
            }
            if len(classes) == 1:
                measurement_class = next(iter(classes))
            elif classes:
                measurement_class = "mixed"
            hardware_observed = measurement_class == "kernel_reported"

        statistics_payload = build_statistics(included)
        statistics = BaselineStatistics(
            independent_run_count=statistics_payload["independent_run_count"],
            total_sample_observations=statistics_payload["total_sample_observations"],
            metrics=statistics_payload["metrics"],
            within_run_variability=statistics_payload["within_run_variability"],
            assumptions=tuple(statistics_payload["assumptions"]),
            limitations=tuple(statistics_payload["limitations"]),
        )

        identifier = self._baseline_id
        if identifier is None:
            baseline_id = _generated_identifier(included)
        elif isinstance(identifier, str) and _IDENTIFIER_PATTERN.match(identifier):
            baseline_id = identifier
        else:
            baseline_id = _generated_identifier(included)
            dataset_warnings.append(
                (
                    "dataset.identifier_invalid",
                    "baseline identifier must be a non-empty identifier without whitespace; "
                    "a generated identifier was used",
                )
            )

        created_at = self._created_at
        if created_at is not None and not _valid_timestamp_string(created_at):
            dataset_warnings.append(
                (
                    "dataset.created_at_invalid",
                    "created_at must be an ISO-8601 timestamp string; the supplied value was not used",
                )
            )
            created_at = None

        units = {name: spec["unit"] for name, spec in RUN_METRICS.items()}
        eligibility = evaluate_eligibility(
            requirements=requirements,
            input_run_count=len(entries),
            included_runs=included,
            excluded_runs=excluded,
            statistics=statistics,
            measurement_class=measurement_class,
            hardware_observed=hardware_observed,
            unknown_condition_fields=sorted(unknown_fields),
            condition_waivers=waivers,
            dataset_errors=dataset_errors,
            dataset_warnings=dataset_warnings,
        )
        return BaselineDataset(
            baseline_id=baseline_id,
            created_at=created_at,
            conditions=reference_conditions,
            units=units,
            measurement_class=measurement_class,
            hardware_observed=hardware_observed,
            included_runs=tuple(included),
            excluded_runs=tuple(excluded),
            condition_waivers=tuple(waivers),
            unknown_condition_fields=tuple(sorted(unknown_fields)),
            statistics=statistics,
            eligibility=eligibility,
            input_run_count=len(entries),
        )
