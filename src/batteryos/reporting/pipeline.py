"""Fixture-first composition of Phase 1-6 into one consolidated report."""

from collections.abc import Mapping, Sequence
import copy
from dataclasses import asdict
from typing import Any

from batteryos.baseline import (
    BaselineRequirements,
    build_baseline_report,
    extract_conditions,
)
from batteryos.benchmark.analysis import assess_run_quality
from batteryos.benchmark.validation import validate_run
from batteryos.intelligence import (
    OVERALL_ATTENTION,
    OVERALL_NORMAL,
    RUNTIME_IMPLAUSIBLE,
    RUNTIME_INSUFFICIENT,
    IntelligenceThresholds,
)
from batteryos.policy import (
    OperatingConstraints,
    PolicyState,
    PolicyThresholds,
    UserPreferences,
)
from batteryos.reporting.inputs import (
    PreparedEvidence,
    PreparedReportRequest,
    prepare_evidence,
    prepare_report_request,
    validate_baseline_requirements,
    validate_constraints,
    validate_intelligence_thresholds,
    validate_policy_state,
    validate_policy_thresholds,
    validate_preferences,
)
from batteryos.reporting.models import (
    PIPELINE_DEFERRED,
    PIPELINE_INVALID_INPUT,
    PIPELINE_PARTIAL,
    PIPELINE_SUCCESSFUL,
    PIPELINE_UNAVAILABLE_EVIDENCE,
    REPORT_SCHEMA_VERSION,
    REPORT_SCOPE,
    SECTION_DEFERRED,
    SECTION_EVALUATED,
    SECTION_INVALID,
    SECTION_UNAVAILABLE,
    BatteryOSReport,
)
from batteryos.reporting.provenance_trust import (
    combine_trust_summaries,
    unavailable_trust_summary,
)
from batteryos.reporting.trust_aware_analysis import (
    AnalysisTrustState,
    TrustBoundaryError,
    analyze_trust_aware_battery_run,
    build_trust_aware_baseline_dataset,
    compare_trust_aware_run_to_baseline,
    evaluate_trust_aware_policy,
)

GLOBAL_LIMITATIONS: tuple[str, ...] = (
    "No execution was performed: this report is advisory only; no system setting, "
    "power profile, brightness, sleep, shutdown, or other control was changed.",
    "No hardware, USB device, sysfs, procfs, or live host telemetry was accessed or "
    "validated; all evidence was explicitly supplied.",
    "This report does not diagnose battery health, guarantee runtime, claim hardware "
    "compatibility, or claim battery-life improvement.",
)


def _copy(value: Any) -> Any:
    try:
        return copy.deepcopy(value)
    except Exception:
        return value


def _unique(values: Sequence[str]) -> tuple[str, ...]:
    return tuple(
        dict.fromkeys(value for value in values if isinstance(value, str) and value)
    )


def _json_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    return value


def _invalid_evidence_provenance(reason: str) -> dict[str, Any]:
    trust = unavailable_trust_summary(reason)
    return {
        "status": SECTION_UNAVAILABLE,
        "candidate": None,
        "baseline": None,
        "overall": {
            "measurement_class": "unknown",
            "hardware_observed": False,
            "hardware_validated": False,
            "hardware_access_performed": False,
            "trusted_host_observation": False,
            "source_note": reason,
        },
        "provenance_trust": trust,
    }


def _input_metadata(
    candidate: PreparedEvidence | None,
    baseline_runs: Sequence[PreparedEvidence],
    *,
    request_valid: bool,
    input_errors: Sequence[str],
    preferences: UserPreferences,
    constraints: OperatingConstraints,
    requirements: BaselineRequirements,
    intelligence_thresholds: IntelligenceThresholds,
    policy_thresholds: PolicyThresholds,
    previous_state: PolicyState | None,
) -> dict[str, Any]:
    candidate_metadata = None
    if candidate is not None:
        manifest = candidate.manifest if isinstance(candidate.manifest, Mapping) else None
        candidate_metadata = {
            "input_kind": candidate.input_kind,
            "run_id": manifest.get("run_id") if manifest is not None else None,
            "test_name": manifest.get("test_name") if manifest is not None else None,
            "phase2_fixture_wrapper": candidate.phase2_validation is not None,
            "input_errors": list(candidate.input_errors),
        }
    baseline_metadata = {
        "provided": bool(baseline_runs),
        "run_count": len(baseline_runs),
        "input_kinds": [item.input_kind for item in baseline_runs],
        "run_ids": [
            item.manifest.get("run_id")
            if isinstance(item.manifest, Mapping)
            else None
            for item in baseline_runs
        ],
    }
    return {
        "request_valid": request_valid,
        "input_errors": list(input_errors),
        "candidate": candidate_metadata,
        "baseline": baseline_metadata,
        "configuration": {
            "preferences": preferences.to_dict(),
            "constraints": constraints.to_dict(),
            "baseline_requirements": _json_value(asdict(requirements)),
            "intelligence_thresholds": intelligence_thresholds.to_dict(),
            "policy_thresholds": policy_thresholds.to_dict(),
            "previous_state_supplied": previous_state is not None,
        },
    }


def _invalid_report(
    errors: Sequence[str],
    *,
    candidate: PreparedEvidence | None,
    baseline_runs: Sequence[PreparedEvidence],
    preferences: UserPreferences,
    constraints: OperatingConstraints,
    requirements: BaselineRequirements,
    intelligence_thresholds: IntelligenceThresholds,
    policy_thresholds: PolicyThresholds,
    previous_state: PolicyState | None,
    request_valid: bool = False,
) -> BatteryOSReport:
    messages = tuple(dict.fromkeys(str(error) for error in errors if str(error)))
    if not messages:
        messages = ("request: invalid report input",)
    reason = (
        "No analysis was performed because the input request or evidence structure "
        "was invalid input."
    )
    metadata = _input_metadata(
        candidate,
        baseline_runs,
        request_valid=request_valid,
        input_errors=messages,
        preferences=preferences,
        constraints=constraints,
        requirements=requirements,
        intelligence_thresholds=intelligence_thresholds,
        policy_thresholds=policy_thresholds,
        previous_state=previous_state,
    )
    return BatteryOSReport(
        schema_version=REPORT_SCHEMA_VERSION,
        scope=REPORT_SCOPE,
        input_metadata=metadata,
        validation_results={
            "status": SECTION_INVALID,
            "candidate": None,
            "baseline_runs": [],
        },
        sampling_quality={"status": SECTION_UNAVAILABLE, "candidate": None},
        baseline_analysis={
            "status": SECTION_UNAVAILABLE,
            "reason": reason,
            "complete": False,
            "eligibility_status": None,
            "comparison_status": "not_evaluated",
            "dataset_report": None,
            "comparison": None,
            "skipped_invalid_fixture_count": 0,
            "invalid_benchmark_manifest_count": 0,
        },
        battery_intelligence={
            "status": SECTION_UNAVAILABLE,
            "reason": reason,
            "report": None,
        },
        policy_evaluation={
            "status": SECTION_UNAVAILABLE,
            "reason": reason,
            "execution_performed": False,
            "report": None,
        },
        evidence_provenance=_invalid_evidence_provenance(reason),
        warnings_and_limitations=_unique(
            list(messages) + [reason] + list(GLOBAL_LIMITATIONS)
        ),
        overall_status=PIPELINE_INVALID_INPUT,
    )


def _manifest_provenance_values(
    manifest: Mapping[str, Any] | None,
) -> tuple[list[str], list[str], list[bool], int]:
    record_sources: set[str] = set()
    field_classes: set[str] = set()
    acquisition_flags: set[bool] = set()
    sample_count = 0
    samples = manifest.get("telemetry_samples") if isinstance(manifest, Mapping) else None
    if isinstance(samples, list):
        sample_count = len(samples)
        for sample in samples:
            if not isinstance(sample, Mapping):
                continue
            source = sample.get("source")
            if isinstance(source, Mapping):
                record_source = source.get("record_source")
                if isinstance(record_source, str) and record_source:
                    record_sources.add(record_source)
                acquisition = source.get("acquisition")
                if isinstance(acquisition, Mapping) and isinstance(
                    acquisition.get("hardware_observed"), bool
                ):
                    acquisition_flags.add(acquisition.get("hardware_observed"))
            battery = sample.get("battery")
            if isinstance(battery, Mapping):
                provenance = battery.get("measurement_provenance")
                if isinstance(provenance, Mapping):
                    for value in provenance.values():
                        if isinstance(value, str) and value:
                            field_classes.add(value)
    return (
        sorted(record_sources),
        sorted(field_classes),
        sorted(acquisition_flags),
        sample_count,
    )


def _candidate_provenance(
    candidate: PreparedEvidence,
    manifest: Mapping[str, Any],
    intelligence_report: Any,
    phase2: Mapping[str, Any] | None,
    trust_state: Any = None,
) -> dict[str, Any]:
    record_sources, field_classes, acquisition_flags, sample_count = (
        _manifest_provenance_values(manifest)
    )
    if isinstance(trust_state, AnalysisTrustState):
        trust = trust_state.to_dict()
    elif isinstance(candidate.provenance_trust, Mapping):
        trust = candidate.provenance_trust
    else:
        trust = unavailable_trust_summary("candidate trust metadata was unavailable")
    trusted_host = trust.get("trusted_host_observation") is True
    measurement_class = "unknown"
    hardware_observed = False
    if intelligence_report is not None:
        measurement_class = intelligence_report.measurement_class
        hardware_observed = (
            intelligence_report.hardware_observed is True and trusted_host
        )
    else:
        try:
            conditions = extract_conditions(manifest)
            if isinstance(conditions.measurement_class, str):
                measurement_class = conditions.measurement_class
        except Exception:
            measurement_class = "unknown"
    return {
        "input_kind": candidate.input_kind,
        "run_id": manifest.get("run_id"),
        "telemetry_sample_count": sample_count,
        "record_sources": record_sources,
        "field_provenance_classes": field_classes,
        "acquisition_hardware_observed_flags": acquisition_flags,
        "phase2_fixture_wrapper": phase2 is not None,
        "phase2_hardware_validated": (
            phase2.get("hardware_validated") if isinstance(phase2, Mapping) else None
        ),
        "measurement_class": measurement_class,
        "hardware_observed": hardware_observed,
        "hardware_validated": False,
        "trusted_host_observation": False,
        "provenance_trust": _copy(trust),
        "claimed_kernel_reported": trust.get("claimed_kernel_reported") is True,
        "original_claimed_provenance_classes": list(
            trust.get("original_claimed_provenance_classes") or []
        ),
        "unverified_provenance_claims": _copy(
            trust.get("unverified_claims") or []
        ),
    }


def _baseline_provenance(
    dataset: Any,
    baseline_trust: Mapping[str, Any] | None = None,
) -> dict[str, Any] | None:
    if dataset is None:
        return None
    trust = (
        baseline_trust
        if isinstance(baseline_trust, Mapping)
        else unavailable_trust_summary("baseline trust metadata was unavailable")
    )
    trusted_host = trust.get("trusted_host_observation") is True
    return {
        "baseline_id": dataset.baseline_id,
        "measurement_class": dataset.measurement_class,
        "hardware_observed": (
            dataset.hardware_observed is True and trusted_host
        ),
        "hardware_validated": False,
        "included_run_count": dataset.run_count,
        "excluded_run_count": dataset.excluded_count,
        "trusted_host_observation": False,
        "provenance_trust": _copy(trust),
        "claimed_kernel_reported": trust.get("claimed_kernel_reported") is True,
        "unverified_provenance_claims": _copy(trust.get("unverified_claims") or []),
    }


def _overall_provenance(
    candidate_provenance: Mapping[str, Any],
    baseline_provenance: Mapping[str, Any] | None,
) -> dict[str, Any]:
    classes = {
        value
        for value in (
            candidate_provenance.get("measurement_class"),
            baseline_provenance.get("measurement_class")
            if isinstance(baseline_provenance, Mapping)
            else None,
        )
        if isinstance(value, str) and value
    }
    field_classes = set(candidate_provenance.get("field_provenance_classes") or [])
    all_classes = classes | field_classes
    parts: dict[str, Mapping[str, Any] | None] = {
        "candidate": candidate_provenance.get("provenance_trust")
        if isinstance(candidate_provenance.get("provenance_trust"), Mapping)
        else None,
    }
    if isinstance(baseline_provenance, Mapping):
        parts["baseline"] = (
            baseline_provenance.get("provenance_trust")
            if isinstance(baseline_provenance.get("provenance_trust"), Mapping)
            else None
        )
    trust = combine_trust_summaries(parts)
    trusted_host = trust.get("trusted_host_observation") is True
    candidate_hardware = (
        candidate_provenance.get("hardware_observed") is True and trusted_host
    )
    baseline_hardware = (
        baseline_provenance.get("hardware_observed") is True and trusted_host
        if isinstance(baseline_provenance, Mapping)
        else None
    )
    return {
        "measurement_class": candidate_provenance.get("measurement_class", "unknown"),
        "candidate_hardware_observed": candidate_hardware,
        "baseline_hardware_observed": baseline_hardware,
        "hardware_observed": candidate_hardware,
        "hardware_validated": False,
        "hardware_access_performed": False,
        "trusted_host_observation": False,
        "synthetic_fixture_present": "synthetic_fixture" in all_classes,
        "calculated_estimate_present": "calculated_estimate" in all_classes,
        "mixed_provenance_present": "mixed" in all_classes,
        "claimed_kernel_reported": trust.get("claimed_kernel_reported") is True,
        "unverified_provenance_claims_present": bool(
            trust.get("unverified_claims")
        ),
        "provenance_trust": _copy(trust),
        "source_note": (
            "Provenance reflects externally supplied claims validated only as "
            "classification metadata; no trusted host-observation attestation is "
            "available and hardware_observed does not mean hardware was accessed or validated."
        ),
    }


def _issue_warning_lines(issues: Any, prefix: str) -> list[str]:
    lines: list[str] = []
    if not isinstance(issues, list):
        return lines
    for issue in issues:
        if not isinstance(issue, Mapping):
            continue
        lines.append(
            f"{prefix} {issue.get('severity')}: {issue.get('path')} "
            f"[{issue.get('code')}]: {issue.get('message')}"
        )
    return lines


def _collect_warnings(
    *,
    candidate_validation: Mapping[str, Any],
    phase2: Mapping[str, Any] | None,
    quality: Mapping[str, Any],
    candidate_valid: bool,
    baseline_analysis: Mapping[str, Any],
    intelligence_section: Mapping[str, Any],
    intelligence_report: Any,
    policy_section: Mapping[str, Any],
    policy_report: Any,
) -> tuple[str, ...]:
    warnings: list[str] = list(GLOBAL_LIMITATIONS)
    warnings.extend(
        _issue_warning_lines(candidate_validation.get("issues"), "candidate validation")
    )
    if isinstance(phase2, Mapping):
        warnings.extend(
            _issue_warning_lines(phase2.get("issues"), "candidate phase2 validation")
        )
    if not candidate_valid:
        warnings.append(
            "Candidate evidence failed validation; the report is classified as "
            "invalid input and downstream conclusions are limited."
        )
    sampling = quality.get("sampling")
    sampling = sampling if isinstance(sampling, Mapping) else {}
    if sampling.get("sufficient_for_meaningful_analysis") is not True:
        reason = sampling.get("reason")
        if isinstance(reason, str) and reason:
            warnings.append(f"Sampling quality: {reason}")
    baseline_status = baseline_analysis.get("status")
    if baseline_status == SECTION_UNAVAILABLE:
        reason = baseline_analysis.get("reason")
        if isinstance(reason, str) and reason:
            warnings.append(reason)
    elif baseline_status != SECTION_EVALUATED:
        warnings.append(
            "Baseline eligibility status is "
            f"{baseline_analysis.get('eligibility_status')!r}; comparison status is "
            f"{baseline_analysis.get('comparison_status')!r}."
        )
    elif baseline_analysis.get("complete") is False:
        if baseline_analysis.get("skipped_invalid_fixture_count", 0):
            warnings.append(
                "One or more baseline fixture runs failed Phase 2 validation and were "
                "excluded before baseline compilation."
            )
        if baseline_analysis.get("invalid_benchmark_manifest_count", 0):
            warnings.append(
                "One or more baseline benchmark manifests failed Phase 1 validation; "
                "Phase 3 reported them as excluded runs."
            )
    dataset_report = baseline_analysis.get("dataset_report")
    if isinstance(dataset_report, Mapping):
        for warning in dataset_report.get("warnings", []):
            if isinstance(warning, str):
                warnings.append(f"baseline warning: {warning}")
        for limitation in dataset_report.get("known_limitations", []):
            if isinstance(limitation, str):
                warnings.append(limitation)
    comparison = baseline_analysis.get("comparison")
    if isinstance(comparison, Mapping) and comparison.get("status") not in {
        "compatible",
        "identical",
    }:
        warnings.append(
            f"Baseline comparison status is {comparison.get('status')!r}; "
            "baseline-relative conclusions are limited."
        )
    if intelligence_section.get("status") != SECTION_EVALUATED:
        reason = intelligence_section.get("reason")
        if isinstance(reason, str) and reason:
            warnings.append(reason)
    if intelligence_report is not None:
        for limitation in intelligence_report.known_limitations:
            warnings.append(limitation)
    if policy_section.get("status") != SECTION_EVALUATED:
        reason = policy_section.get("reason")
        if isinstance(reason, str) and reason:
            warnings.append(reason)
    if policy_report is not None:
        for limitation in policy_report.known_limitations:
            warnings.append(limitation)
        decision = policy_report.decision
        if getattr(decision, "decision_status", None) == "deferred":
            warnings.append(
                "Policy evaluation was deferred "
                f"({getattr(decision, 'decision_code', None)}); no execution was performed."
            )
    return _unique(warnings)


def _trust_warning_lines(
    label: str,
    trust: Any,
) -> list[str]:
    if not isinstance(trust, Mapping):
        return []
    if trust.get("claimed_kernel_reported") is not True:
        return []
    return [
        f"{label}: externally supplied kernel_reported provenance claim was quarantined "
        "as unknown because no trusted host-observation attestation is available; it "
        "cannot satisfy kernel-only evidence or policy gates."
    ]


def _classify_overall(
    *,
    candidate_valid: bool,
    phase2_valid: bool | None,
    quality: Mapping[str, Any],
    baseline_analysis: Mapping[str, Any],
    intelligence_report: Any,
    policy_report: Any,
) -> str:
    if phase2_valid is False or not candidate_valid:
        return PIPELINE_INVALID_INPUT
    sampling = quality.get("sampling")
    sampling = sampling if isinstance(sampling, Mapping) else {}
    usable_samples = sampling.get("usable_sample_count")
    if quality.get("overall") == "insufficient" or usable_samples == 0:
        return PIPELINE_UNAVAILABLE_EVIDENCE
    if policy_report is None:
        return PIPELINE_DEFERRED
    decision = policy_report.decision
    if getattr(decision, "decision_status", None) == "deferred":
        return PIPELINE_DEFERRED
    if (
        baseline_analysis.get("status") != SECTION_EVALUATED
        or baseline_analysis.get("complete") is False
    ):
        return PIPELINE_PARTIAL
    comparison = baseline_analysis.get("comparison")
    if isinstance(comparison, Mapping) and comparison.get("status") not in {
        "compatible",
        "identical",
    }:
        return PIPELINE_PARTIAL
    if quality.get("overall") != "acceptable":
        return PIPELINE_PARTIAL
    if intelligence_report is None:
        return PIPELINE_PARTIAL
    if intelligence_report.overall_status not in {OVERALL_NORMAL, OVERALL_ATTENTION}:
        return PIPELINE_PARTIAL
    if intelligence_report.runtime.status in {
        RUNTIME_INSUFFICIENT,
        RUNTIME_IMPLAUSIBLE,
    }:
        return PIPELINE_PARTIAL
    if intelligence_report.primary_condition is None:
        return PIPELINE_PARTIAL
    return PIPELINE_SUCCESSFUL


def _evaluate_baseline(
    candidate_manifest: Mapping[str, Any],
    candidate_phase2_valid: bool | None,
    baseline_runs: Sequence[PreparedEvidence],
    requirements: BaselineRequirements,
    candidate_trust_state: AnalysisTrustState,
) -> tuple[list[dict[str, Any]], Any, Any, dict[str, Any]]:
    baseline_validation_entries: list[dict[str, Any]] = []
    builder_manifests: list[dict[str, Any]] = []
    builder_trust_states: list[AnalysisTrustState] = []
    skipped_invalid_fixture_count = 0
    invalid_benchmark_manifest_count = 0
    for index, prepared in enumerate(baseline_runs):
        entry: dict[str, Any] = {
            "index": index,
            "input_kind": prepared.input_kind,
            "run_id": None,
            "phase2_telemetry": _copy(prepared.phase2_validation),
            "benchmark_manifest": None,
            "valid": False,
            "input_errors": list(prepared.input_errors),
        }
        if prepared.manifest is not None:
            entry["run_id"] = prepared.manifest.get("run_id")
            benchmark_validation = validate_run(prepared.manifest)
            entry["benchmark_manifest"] = benchmark_validation
            if prepared.phase2_valid is False:
                skipped_invalid_fixture_count += 1
            else:
                builder_manifests.append(prepared.manifest)
                builder_trust_states.append(
                    AnalysisTrustState.external_evidence(
                        prepared.provenance_trust
                        if isinstance(prepared.provenance_trust, Mapping)
                        else None,
                        input_kind=prepared.input_kind,
                    )
                )
                entry["valid"] = benchmark_validation.get("valid") is True
                if entry["valid"] is not True:
                    invalid_benchmark_manifest_count += 1
        else:
            invalid_benchmark_manifest_count += 1
        baseline_validation_entries.append(entry)

    dataset = None
    comparison = None
    comparison_result = None
    dataset_result = None
    dataset_report = None
    baseline_status = SECTION_UNAVAILABLE
    baseline_reason: str | None = (
        "No baseline runs were supplied; no baseline was fabricated."
    )
    baseline_complete = True
    if baseline_runs:
        if not builder_manifests:
            baseline_status = SECTION_INVALID
            baseline_reason = (
                "All supplied baseline fixture runs failed Phase 2 validation; "
                "no baseline dataset was compiled."
            )
            baseline_complete = False
        else:
            dataset_result = build_trust_aware_baseline_dataset(
                builder_manifests,
                requirements=requirements,
                trust_states=builder_trust_states,
            )
            dataset = dataset_result.dataset
            if candidate_phase2_valid is not False:
                comparison_result = compare_trust_aware_run_to_baseline(
                    candidate_manifest,
                    dataset_result,
                    requirements=requirements,
                    trust_state=candidate_trust_state,
                )
                comparison = comparison_result.comparison
            report_object = build_baseline_report(
                dataset, comparisons=[comparison] if comparison is not None else None
            )
            dataset_report = report_object.to_dict()
            eligibility_status = dataset.eligibility.status
            if eligibility_status in {"eligible", "eligible_with_warnings"}:
                baseline_status = SECTION_EVALUATED
            elif eligibility_status == "invalid":
                baseline_status = SECTION_INVALID
            elif eligibility_status == "insufficient":
                baseline_status = "insufficient"
            else:
                baseline_status = SECTION_EVALUATED
            baseline_reason = None
            baseline_complete = (
                skipped_invalid_fixture_count == 0
                and invalid_benchmark_manifest_count == 0
            )
    section = {
        "status": baseline_status,
        "reason": baseline_reason,
        "complete": baseline_complete,
        "eligibility_status": (
            dataset.eligibility.status if dataset is not None else None
        ),
        "comparison_status": comparison.status if comparison is not None else "not_evaluated",
        "dataset_report": dataset_report,
        "comparison": (
            comparison_result.to_dict() if comparison_result is not None else None
        ),
        "provenance_trust": (
            dataset_result.trust_state.to_dict()
            if dataset is not None
            else (
                comparison_result.trust_state.to_dict()
                if comparison_result is not None
                else None
            )
        ),
        "trust_limitations": (
            list(dataset_result.trust_limitations) if dataset is not None else []
        ),
        "skipped_invalid_fixture_count": skipped_invalid_fixture_count,
        "invalid_benchmark_manifest_count": invalid_benchmark_manifest_count,
    }
    return baseline_validation_entries, dataset, comparison_result, section


def _evaluate_intelligence(
    manifest: Mapping[str, Any],
    comparison_result: Any,
    phase2_valid: bool | None,
    thresholds: IntelligenceThresholds,
    trust_state: AnalysisTrustState,
) -> tuple[dict[str, Any], Any]:
    if phase2_valid is False:
        reason = (
            "Phase 2 fixture telemetry validation failed; Phase 5 intelligence "
            "evaluation was skipped to avoid analyzing invalid telemetry."
        )
        return {
            "status": SECTION_DEFERRED,
            "reason": reason,
            "report": None,
        }, None
    result = analyze_trust_aware_battery_run(
        manifest,
        comparison=comparison_result,
        thresholds=thresholds,
        trust_state=trust_state,
    )
    report = result.report
    section = {
        "status": SECTION_EVALUATED,
        "overall_status": report.overall_status,
        "evidence_quality": report.evidence_quality,
        "measurement_class": report.measurement_class,
        "hardware_observed": False,
        "report": report.to_dict(),
        "provenance_trust": result.trust_state.to_dict(),
        "trust_limitations": list(result.trust_limitations),
    }
    return section, result


def _evaluate_policy(
    intelligence_result: Any,
    intelligence_section: Mapping[str, Any],
    preferences: UserPreferences,
    constraints: OperatingConstraints,
    thresholds: PolicyThresholds,
    previous_state: PolicyState | None,
) -> tuple[dict[str, Any], Any]:
    if intelligence_result is None:
        reason = intelligence_section.get("reason")
        if not isinstance(reason, str) or not reason:
            reason = (
                "Phase 6 policy evaluation was skipped because intelligence "
                "evaluation was unavailable."
            )
        return {
            "status": SECTION_DEFERRED,
            "reason": reason,
            "execution_performed": False,
            "report": None,
        }, None
    result = evaluate_trust_aware_policy(
        intelligence_result,
        preferences=preferences,
        constraints=constraints,
        thresholds=thresholds,
        previous_state=previous_state,
    )
    report = result.report
    decision = report.decision
    section = {
        "status": SECTION_EVALUATED,
        "decision_status": getattr(decision, "decision_status", None),
        "decision_code": getattr(decision, "decision_code", None),
        "action_category": getattr(decision, "action_category", None),
        "execution_performed": False,
        "trust_gate_enforced": result.trust_gate_enforced,
        "provenance_trust": result.trust_state.to_dict(),
        "trust_limitations": list(result.trust_limitations),
        "report": result.to_dict(),
    }
    return section, result


def _run_pipeline(
    candidate: PreparedEvidence,
    baseline_runs: Sequence[PreparedEvidence],
    *,
    preferences: UserPreferences,
    constraints: OperatingConstraints,
    requirements: BaselineRequirements,
    intelligence_thresholds: IntelligenceThresholds,
    policy_thresholds: PolicyThresholds,
    previous_state: PolicyState | None,
    base_trust_state: AnalysisTrustState | None = None,
) -> BatteryOSReport:
    input_errors = list(candidate.input_errors)
    if not input_errors and candidate.manifest is None:
        input_errors.append("candidate: evidence could not be prepared")
    if input_errors or candidate.manifest is None:
        return _invalid_report(
            input_errors or ("candidate: evidence could not be prepared",),
            candidate=candidate,
            baseline_runs=baseline_runs,
            preferences=preferences,
            constraints=constraints,
            requirements=requirements,
            intelligence_thresholds=intelligence_thresholds,
            policy_thresholds=policy_thresholds,
            previous_state=previous_state,
        )

    manifest = candidate.manifest
    phase2 = candidate.phase2_validation
    phase2_valid = candidate.phase2_valid
    quality = assess_run_quality(manifest)
    candidate_validation = quality.get("structural")
    candidate_validation = (
        candidate_validation if isinstance(candidate_validation, Mapping) else {}
    )
    candidate_valid = (
        candidate_validation.get("valid") is True and phase2_valid is not False
    )

    candidate_trust_state = AnalysisTrustState.external_evidence(
        candidate.provenance_trust
        if isinstance(candidate.provenance_trust, Mapping)
        else None,
        input_kind=candidate.input_kind,
    )
    if base_trust_state is not None:
        if (
            type(base_trust_state) is not AnalysisTrustState
            or base_trust_state.trusted_host_observation
            or base_trust_state.hardware_observed
            or base_trust_state.hardware_validated
            or base_trust_state.attestation_status != "unavailable"
        ):
            raise TrustBoundaryError(
                "base_trust_state is invalid or attempts to assert unavailable trusted host observation",
                code="trust.invalid_state",
                path="trust_state",
            )
        candidate_trust_state = AnalysisTrustState.combine(
            {"reporting": candidate_trust_state, "base": base_trust_state}
        )
    baseline_validation_entries, dataset, comparison_result, baseline_analysis = (
        _evaluate_baseline(
            manifest,
            phase2_valid,
            baseline_runs,
            requirements,
            candidate_trust_state,
        )
    )
    validation_results = {
        "status": SECTION_EVALUATED if candidate_valid else SECTION_INVALID,
        "candidate": {
            "input_kind": candidate.input_kind,
            "valid": candidate_valid,
            "phase2_telemetry": _copy(phase2),
            "benchmark_manifest": _copy(candidate_validation),
        },
        "baseline_runs": baseline_validation_entries,
    }
    sampling = quality.get("sampling")
    sampling_quality = {
        "status": SECTION_EVALUATED,
        "candidate": {
            "scope": quality.get("scope"),
            "overall": quality.get("overall"),
            "suitable_for_comparison": quality.get("suitable_for_comparison"),
            "reasons": _copy(quality.get("reasons", [])),
            "sampling": _copy(sampling if isinstance(sampling, Mapping) else {}),
        },
    }

    intelligence_section, intelligence_result = _evaluate_intelligence(
        manifest,
        comparison_result,
        phase2_valid,
        intelligence_thresholds,
        candidate_trust_state,
    )
    intelligence_report = (
        intelligence_result.report if intelligence_result is not None else None
    )
    policy_section, policy_report = _evaluate_policy(
        intelligence_result,
        intelligence_section,
        preferences,
        constraints,
        policy_thresholds,
        previous_state,
    )
    candidate_provenance = _candidate_provenance(
        candidate,
        manifest,
        intelligence_report,
        phase2,
        trust_state=candidate_trust_state,
    )
    baseline_trust = (
        combine_trust_summaries(
            {
                f"baseline_runs[{index}]": prepared.provenance_trust
                for index, prepared in enumerate(baseline_runs)
            }
        )
        if baseline_runs
        else None
    )
    baseline_provenance = _baseline_provenance(dataset, baseline_trust)
    overall_provenance = _overall_provenance(
        candidate_provenance, baseline_provenance
    )
    evidence_provenance = {
        "status": SECTION_EVALUATED if candidate_valid else SECTION_INVALID,
        "candidate": candidate_provenance,
        "baseline": baseline_provenance,
        "overall": overall_provenance,
        "provenance_trust": _copy(overall_provenance.get("provenance_trust")),
    }
    warnings = _collect_warnings(
        candidate_validation=candidate_validation,
        phase2=phase2,
        quality=quality,
        candidate_valid=candidate_valid,
        baseline_analysis=baseline_analysis,
        intelligence_section=intelligence_section,
        intelligence_report=intelligence_report,
        policy_section=policy_section,
        policy_report=policy_report,
    )
    trust_limitations: list[str] = []
    if intelligence_result is not None:
        trust_limitations.extend(intelligence_result.trust_limitations)
    if policy_report is not None:
        trust_limitations.extend(
            getattr(policy_report, "trust_limitations", ()) or ()
        )
    warnings = _unique(
        list(warnings)
        + _trust_warning_lines("candidate", candidate.provenance_trust)
        + _trust_warning_lines("baseline", baseline_trust)
        + trust_limitations
    )
    overall_status = _classify_overall(
        candidate_valid=candidate_valid,
        phase2_valid=phase2_valid,
        quality=quality,
        baseline_analysis=baseline_analysis,
        intelligence_report=intelligence_report,
        policy_report=policy_report,
    )
    metadata = _input_metadata(
        candidate,
        baseline_runs,
        request_valid=True,
        input_errors=[],
        preferences=preferences,
        constraints=constraints,
        requirements=requirements,
        intelligence_thresholds=intelligence_thresholds,
        policy_thresholds=policy_thresholds,
        previous_state=previous_state,
    )
    return BatteryOSReport(
        schema_version=REPORT_SCHEMA_VERSION,
        scope=REPORT_SCOPE,
        input_metadata=metadata,
        validation_results=validation_results,
        sampling_quality=sampling_quality,
        baseline_analysis=baseline_analysis,
        battery_intelligence=intelligence_section,
        policy_evaluation=policy_section,
        evidence_provenance=evidence_provenance,
        warnings_and_limitations=warnings,
        overall_status=overall_status,
    )


def _require_type(value: Any, expected: type, name: str) -> Any:
    if value is not None and not isinstance(value, expected):
        raise ValueError(f"{name} must be a {expected.__name__} instance")
    return value


def analyze_report(
    candidate: Any,
    *,
    baseline_runs: Sequence[Any] | None = None,
    requirements: BaselineRequirements | None = None,
    preferences: UserPreferences | None = None,
    constraints: OperatingConstraints | None = None,
    intelligence_thresholds: IntelligenceThresholds | None = None,
    policy_thresholds: PolicyThresholds | None = None,
    previous_state: PolicyState | None = None,
    trust_state: AnalysisTrustState | None = None,
) -> BatteryOSReport:
    """Compose an explicit fixture or benchmark evidence item into one report.

    ``candidate`` and every baseline item may be an existing benchmark manifest
    or a ``linux_telemetry_fixture`` wrapper. No hardware or host state is read,
    no baseline is fabricated, and no execution adapters are reachable.
    """
    requirements = _require_type(
        requirements, BaselineRequirements, "requirements"
    ) or BaselineRequirements()
    preferences = _require_type(
        preferences, UserPreferences, "preferences"
    ) or UserPreferences()
    constraints = _require_type(
        constraints, OperatingConstraints, "constraints"
    ) or OperatingConstraints()
    intelligence_thresholds = _require_type(
        intelligence_thresholds, IntelligenceThresholds, "intelligence_thresholds"
    ) or IntelligenceThresholds()
    policy_thresholds = _require_type(
        policy_thresholds, PolicyThresholds, "policy_thresholds"
    ) or PolicyThresholds()
    previous_state = _require_type(
        previous_state, PolicyState, "previous_state"
    )
    validate_baseline_requirements(requirements)
    validate_preferences(preferences)
    validate_constraints(constraints)
    validate_intelligence_thresholds(intelligence_thresholds)
    validate_policy_thresholds(policy_thresholds)
    if previous_state is not None:
        validate_policy_state(previous_state)

    if baseline_runs is None:
        baseline_items: list[Any] = []
    elif isinstance(baseline_runs, (list, tuple)):
        baseline_items = list(baseline_runs)
    else:
        return _invalid_report(
            ("baseline_runs: must be a list or tuple of evidence items",),
            candidate=None,
            baseline_runs=(),
            preferences=preferences,
            constraints=constraints,
            requirements=requirements,
            intelligence_thresholds=intelligence_thresholds,
            policy_thresholds=policy_thresholds,
            previous_state=previous_state,
        )

    prepared_candidate = prepare_evidence(candidate, label="candidate")
    prepared_baselines = tuple(
        prepare_evidence(item, label=f"baseline_runs[{index}]")
        for index, item in enumerate(baseline_items)
    )
    errors: list[str] = list(prepared_candidate.input_errors)
    for prepared in prepared_baselines:
        errors.extend(prepared.input_errors)
    if errors:
        return _invalid_report(
            errors,
            candidate=prepared_candidate,
            baseline_runs=prepared_baselines,
            preferences=preferences,
            constraints=constraints,
            requirements=requirements,
            intelligence_thresholds=intelligence_thresholds,
            policy_thresholds=policy_thresholds,
            previous_state=previous_state,
        )
    return _run_pipeline(
        prepared_candidate,
        prepared_baselines,
        preferences=preferences,
        constraints=constraints,
        requirements=requirements,
        intelligence_thresholds=intelligence_thresholds,
        policy_thresholds=policy_thresholds,
        previous_state=previous_state,
        base_trust_state=trust_state,
    )


def analyze_trust_aware_report(
    candidate: Any,
    *,
    baseline_runs: Sequence[Any] | None = None,
    requirements: BaselineRequirements | None = None,
    preferences: UserPreferences | None = None,
    constraints: OperatingConstraints | None = None,
    intelligence_thresholds: IntelligenceThresholds | None = None,
    policy_thresholds: PolicyThresholds | None = None,
    previous_state: PolicyState | None = None,
    trust_state: AnalysisTrustState | None = None,
) -> BatteryOSReport:
    """Explicit trust-aware reporting entry point (R1 composition boundary)."""
    return analyze_report(
        candidate,
        baseline_runs=baseline_runs,
        requirements=requirements,
        preferences=preferences,
        constraints=constraints,
        intelligence_thresholds=intelligence_thresholds,
        policy_thresholds=policy_thresholds,
        previous_state=previous_state,
        trust_state=trust_state,
    )


def build_report_from_request(payload: Any) -> BatteryOSReport:
    """Parse a documented JSON report request and build the consolidated report."""
    prepared: PreparedReportRequest = prepare_report_request(payload)
    if prepared.request_errors:
        return _invalid_report(
            prepared.request_errors,
            candidate=prepared.candidate,
            baseline_runs=prepared.baseline_runs,
            preferences=prepared.preferences,
            constraints=prepared.constraints,
            requirements=prepared.requirements,
            intelligence_thresholds=prepared.intelligence_thresholds,
            policy_thresholds=prepared.policy_thresholds,
            previous_state=None,
        )
    if prepared.candidate is None:
        return _invalid_report(
            ("candidate: required evidence is missing",),
            candidate=None,
            baseline_runs=prepared.baseline_runs,
            preferences=prepared.preferences,
            constraints=prepared.constraints,
            requirements=prepared.requirements,
            intelligence_thresholds=prepared.intelligence_thresholds,
            policy_thresholds=prepared.policy_thresholds,
            previous_state=None,
        )
    return _run_pipeline(
        prepared.candidate,
        prepared.baseline_runs,
        preferences=prepared.preferences,
        constraints=prepared.constraints,
        requirements=prepared.requirements,
        intelligence_thresholds=prepared.intelligence_thresholds,
        policy_thresholds=prepared.policy_thresholds,
        previous_state=None,
    )
