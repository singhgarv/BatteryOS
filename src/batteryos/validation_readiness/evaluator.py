"""Deterministic offline R3.7 validation-readiness evaluator."""

from collections.abc import Mapping
from typing import Any

from batteryos.acquisition_policy.validation import (
    _parse_metadata,
    _timestamp_moment,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.validation_readiness import adapters
from batteryos.validation_readiness import reasons as r
from batteryos.validation_readiness.canonical import (
    canonical_readiness_text,
    seal_readiness_assessment,
)
from batteryos.validation_readiness.limits import (
    ReadinessLimits,
    validate_readiness_limits,
)
from batteryos.validation_readiness.models import (
    ASSESSMENT_SCHEMA_VERSION,
    DEFAULT_LIMITATIONS,
    ReadinessRequirementResult,
    ReadinessSummary,
    ReadinessTraceability,
    ValidationReadinessAssessment,
    ValidationReadinessInput,
)
from batteryos.validation_readiness.requirements import (
    COMPONENT_ORDER,
    READINESS_REQUIREMENTS,
    REQUIRED_PREREQUISITE_NAMES,
    REQUIREMENT_CONTRACT,
    REQUIREMENT_EVIDENCE,
    REQUIREMENT_POLICY,
    REQUIREMENT_PREREQUISITES,
    REQUIREMENT_READER,
    REQUIREMENT_REPORT,
    REQUIREMENT_RESOURCES,
    REQUIREMENT_SAFETY,
    REQUIREMENT_SESSION,
    REQUIREMENT_TRUST,
)
from batteryos.validation_readiness.traceability import build_traceability

INPUT_KEYS = frozenset(REQUIRED_PREREQUISITE_NAMES) | {"created_at", "metadata"}


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _unique(values: Any) -> tuple[str, ...]:
    return tuple(dict.fromkeys(value for value in values if value))


def _field(value: Any, name: str) -> Any:
    if value is None:
        return None
    if isinstance(value, Mapping):
        return value.get(name)
    return getattr(value, name, None)


def _collection_length(value: Any, name: str) -> int | None:
    collection = _field(value, name)
    if isinstance(collection, (list, tuple, dict)):
        return len(collection)
    return None


def _rough_metadata_size(value: Any, limit: int) -> int:
    stack = [value]
    total = 0
    nodes = 0
    seen: set[int] = set()
    while stack:
        item = stack.pop()
        nodes += 1
        if nodes > 5000:
            return limit + 1
        if item is None or isinstance(item, (bool, int, float)):
            total += 8
        elif isinstance(item, str):
            total += len(item)
        elif isinstance(item, Mapping):
            identity = id(item)
            if identity in seen:
                continue
            seen.add(identity)
            for key, child in item.items():
                total += len(str(key)) + 4
                stack.append(child)
        elif isinstance(item, (list, tuple)):
            identity = id(item)
            if identity in seen:
                continue
            seen.add(identity)
            total += 4
            stack.extend(item)
        else:
            total += 16
        if total > limit:
            return total
    return total


def _validate_common_fields(
    input_value: ValidationReadinessInput,
    limits: ReadinessLimits,
) -> tuple[list[TelemetryIssue], list[str], dict[str, Any]]:
    issues: list[TelemetryIssue] = []
    failures: list[str] = []
    validated_metadata: dict[str, Any] = {}
    for name, expected in adapters.FLAG_EXPECTED.items():
        if hasattr(input_value, name) and getattr(input_value, name) is not expected:
            issues.append(
                _issue(
                    "readiness.safety_flag_invalid",
                    f"input.{name}",
                    f"input flag {name} must be {expected!r}",
                )
            )
            failures.append(r.FAILURE_SAFETY_FLAG_MODIFIED)
    raw_metadata = input_value.metadata
    rough = _rough_metadata_size(raw_metadata, limits.max_metadata_size)
    if rough > limits.max_metadata_size:
        issues.append(
            _issue(
                "readiness.metadata_limit_exceeded",
                "input.metadata",
                "input metadata exceeds configured bound",
            )
        )
        failures.append(r.FAILURE_RESOURCE_LIMIT)
    else:
        metadata_issues: list[TelemetryIssue] = []
        parsed = _parse_metadata(raw_metadata, "input.metadata", metadata_issues)
        issues.extend(metadata_issues)
        if metadata_issues:
            failures.append(r.FAILURE_STRUCTURE_MALFORMED)
        validated_metadata = dict(parsed) if isinstance(parsed, Mapping) else {}
        if len(str(validated_metadata)) > limits.max_metadata_size:
            issues.append(
                _issue(
                    "readiness.metadata_limit_exceeded",
                    "input.metadata",
                    "input metadata exceeds configured bound",
                )
            )
            failures.append(r.FAILURE_RESOURCE_LIMIT)
        flag_issues = adapters._scan_flags(validated_metadata, "input.metadata")
        if flag_issues:
            issues.extend(flag_issues)
            failures.append(r.FAILURE_SAFETY_FLAG_MODIFIED)
        forged = adapters._forged_claim_issues(validated_metadata, "input.metadata")
        truthy = adapters._scan_truthy_claims(validated_metadata, "input.metadata")
        if forged or truthy:
            issues.extend(forged + truthy)
            failures.append(r.FAILURE_TRUST_UNSUPPORTED_CLAIM)
    created_at = input_value.created_at
    if created_at is not None:
        if (
            not isinstance(created_at, str)
            or len(created_at) > 128
            or _timestamp_moment(created_at) is None
        ):
            issues.append(
                _issue(
                    "readiness.created_at_invalid",
                    "input.created_at",
                    "created_at must be a timezone-aware ISO-8601 timestamp or null",
                )
            )
            failures.append(r.FAILURE_TIMESTAMP_CONFLICT)
    return issues, list(_unique(failures)), validated_metadata


def _coerce_input(
    payload: Any,
    limits: ReadinessLimits,
) -> tuple[ValidationReadinessInput | None, list[TelemetryIssue], list[str]]:
    issues: list[TelemetryIssue] = []
    failures: list[str] = []
    if isinstance(payload, ValidationReadinessInput):
        input_value = payload
    elif isinstance(payload, Mapping):
        try:
            keys = list(payload.keys())
        except Exception as error:
            return (
                None,
                [_issue("readiness.input_invalid", "input", f"input mapping could not be read: {type(error).__name__}")],
                [r.FAILURE_STRUCTURE_MALFORMED],
            )
        unknown = [
            key for key in keys if not isinstance(key, str) or key not in INPUT_KEYS
        ]
        if unknown:
            issues.extend(
                _issue(
                    "readiness.unknown_field",
                    f"input.{key!r}",
                    "unknown top-level readiness input field",
                )
                for key in unknown
            )
            return None, issues, [r.FAILURE_UNKNOWN_FIELD]
        try:
            values = {name: payload.get(name) for name in INPUT_KEYS}
        except Exception as error:
            return (
                None,
                [_issue("readiness.input_invalid", "input", f"input mapping could not be read: {type(error).__name__}")],
                [r.FAILURE_STRUCTURE_MALFORMED],
            )
        try:
            input_value = ValidationReadinessInput(**values)
        except Exception as error:
            return (
                None,
                [_issue("readiness.input_invalid", "input", f"input could not be constructed: {type(error).__name__}")],
                [r.FAILURE_STRUCTURE_MALFORMED],
            )
    else:
        return (
            None,
            [
                _issue(
                    "readiness.input_invalid",
                    "input",
                    "readiness input must be ValidationReadinessInput or a mapping",
                )
            ],
            [r.FAILURE_STRUCTURE_MALFORMED],
        )
    common_issues, common_failures, validated_metadata = _validate_common_fields(
        input_value, limits
    )
    issues.extend(common_issues)
    failures.extend(common_failures)
    if validated_metadata != input_value.metadata:
        input_value = ValidationReadinessInput(
            acquisition_session=input_value.acquisition_session,
            policy=input_value.policy,
            allowlist=input_value.allowlist,
            approval=input_value.approval,
            session_result=input_value.session_result,
            evidence_bundle=input_value.evidence_bundle,
            evidence_validation=input_value.evidence_validation,
            report=input_value.report,
            created_at=input_value.created_at,
            metadata=dict(validated_metadata),
        )
    return input_value, issues, list(_unique(failures))



def _preflight_resource_issues(
    input_value: ValidationReadinessInput,
    limits: ReadinessLimits,
) -> tuple[list[TelemetryIssue], list[str]]:
    issues: list[TelemetryIssue] = []
    limit_hit = False
    checks = (
        ("acquisition_session", "devices", limits.max_session_devices),
        ("acquisition_session", "sources", limits.max_session_sources),
        ("acquisition_session", "measurements", limits.max_session_measurements),
        ("session_result", "outcomes", limits.max_session_outcomes),
        ("session_result", "measurements", limits.max_session_measurements),
        ("evidence_bundle", "records", limits.max_evidence_records),
        ("evidence_bundle", "claims", limits.max_evidence_claims),
        ("evidence_validation", "claim_traces", limits.max_evidence_claims),
        ("report", "measurement_summaries", limits.max_report_measurements),
        ("report", "outcome_summaries", limits.max_report_outcomes),
        ("report", "claim_references", limits.max_report_claims),
    )
    for artifact_name, field_name, maximum in checks:
        artifact = input_value.artifact(artifact_name)
        if artifact is None:
            continue
        length = _collection_length(artifact, field_name)
        if length is not None and length > maximum:
            limit_hit = True
            issues.append(
                _issue(
                    "resource.limit_exceeded",
                    f"input.{artifact_name}.{field_name}",
                    f"{field_name} count {length} exceeds configured limit {maximum}",
                )
            )
    for artifact_name in REQUIRED_PREREQUISITE_NAMES:
        artifact = input_value.artifact(artifact_name)
        if artifact is None:
            continue
        metadata = _field(artifact, "metadata")
        if metadata is None:
            continue
        if _rough_metadata_size(metadata, limits.max_metadata_size) > limits.max_metadata_size:
            limit_hit = True
            issues.append(
                _issue(
                    "resource.limit_exceeded",
                    f"input.{artifact_name}.metadata",
                    "artifact metadata exceeds configured bound",
                )
            )
    if limit_hit:
        return issues, [r.FAILURE_RESOURCE_LIMIT]
    return issues, []



def _dedupe_issues(issues: list[TelemetryIssue]) -> tuple[TelemetryIssue, ...]:
    unique: dict[tuple[str, str, str, str], TelemetryIssue] = {}
    for issue in issues:
        unique.setdefault((issue.code, issue.severity, issue.path, issue.message), issue)
    return tuple(unique.values())


def _missing_names(input_value: ValidationReadinessInput | None) -> tuple[str, ...]:
    if input_value is None:
        return ()
    return tuple(
        name
        for name in REQUIRED_PREREQUISITE_NAMES
        if input_value.artifact(name) is None
        and not (
            name == "acquisition_session"
            and adapters.contract_session_not_applicable(input_value)
        )
    )


def _to_requirement_result(
    requirement: Any,
    outcome: adapters.AdapterOutcome,
    input_value: ValidationReadinessInput,
    limits: ReadinessLimits,
) -> ReadinessRequirementResult:
    issue_list = list(outcome.issues)
    truncated = len(issue_list) > limits.max_requirement_issues
    kept_issues = tuple(issue_list[: limits.max_requirement_issues])
    reasons = list(outcome.reason_codes)
    if outcome.status != r.STATUS_SATISFIED:
        reasons.insert(0, f"requirement.{outcome.status}")
    metadata = dict(outcome.metadata)
    metadata["issue_count"] = len(issue_list)
    metadata["issues_truncated"] = truncated
    affected = outcome.affected_inputs
    if not affected:
        affected = tuple(
            name
            for name in requirement.prerequisite_inputs
            if input_value.artifact(name) is not None
        )
    return ReadinessRequirementResult(
        requirement_id=requirement.requirement_id,
        component=requirement.component,
        status=outcome.status,
        failure_classifications=outcome.failure_classifications,
        reason_codes=_unique(reasons),
        issues=kept_issues,
        affected_inputs=affected,
        missing_inputs=outcome.missing_inputs,
        metadata=metadata,
    )


def _summary_text(outcome: str) -> str:
    return {
        r.OUTCOME_READY: "All required offline software readiness checks passed for future separately authorized validation.",
        r.OUTCOME_NOT_READY: "All required prerequisites are present but one or more readiness conditions are failed or incomplete.",
        r.OUTCOME_BLOCKED: "One or more required prerequisites are missing or unavailable; readiness is blocked.",
        r.OUTCOME_INVALID_INPUT: "Input validation failed closed; readiness cannot be established from untrustworthy or malformed artifacts.",
    }.get(outcome, "Readiness outcome is deterministic and fail-closed.")



def _build_summary(
    results: tuple[ReadinessRequirementResult, ...],
    outcome: str,
    missing_prerequisites: tuple[str, ...],
) -> ReadinessSummary:
    counts = {status: 0 for status in r.REQUIREMENT_STATUSES}
    for result in results:
        counts[result.status] = counts.get(result.status, 0) + 1
    component_statuses: dict[str, str] = {}
    for component in COMPONENT_ORDER:
        statuses = [
            result.status for result in results if result.component == component
        ]
        if not statuses:
            continue
        component_statuses[component] = min(
            statuses, key=lambda status: r.STATUS_PRIORITY.get(status, 99)
        )
    affected_components = tuple(
        component
        for component in COMPONENT_ORDER
        if component_statuses.get(component) not in {None, r.STATUS_SATISFIED}
    )
    failures = _unique(
        failure
        for result in results
        for failure in result.failure_classifications
    )
    satisfied = counts.get(r.STATUS_SATISFIED, 0)
    return ReadinessSummary(
        outcome=outcome,
        ready=outcome == r.OUTCOME_READY,
        requirement_count=len(results),
        satisfied_count=satisfied,
        unsatisfied_count=len(results) - satisfied,
        missing_count=counts.get(r.STATUS_MISSING, 0),
        unavailable_count=counts.get(r.STATUS_UNAVAILABLE, 0),
        invalid_count=counts.get(r.STATUS_INVALID, 0),
        failed_count=counts.get(r.STATUS_FAILED, 0),
        incomplete_count=counts.get(r.STATUS_INCOMPLETE, 0),
        not_evaluated_count=counts.get(r.STATUS_NOT_EVALUATED, 0),
        component_statuses=component_statuses,
        failed_components=affected_components,
        affected_components=affected_components,
        missing_prerequisites=missing_prerequisites,
        failure_classifications=failures,
        summary_text=_summary_text(outcome),
        metadata={
            "simulated": True,
            "offline_only": True,
            "scope": r.READINESS_SCOPE_NOTE,
            "separate_validation_authorization_required": True,
        },
    )



def _build_assessment(
    input_value: ValidationReadinessInput | None,
    results: tuple[ReadinessRequirementResult, ...],
    outcome: str,
    limits: ReadinessLimits,
    *,
    missing_prerequisites: tuple[str, ...],
    extra_issues: tuple[TelemetryIssue, ...] = (),
) -> ValidationReadinessAssessment:
    summary = _build_summary(results, outcome, missing_prerequisites)
    failures = _unique(
        failure
        for result in results
        for failure in result.failure_classifications
    )
    reason_codes = _unique(
        (
            f"readiness.{outcome}",
            *failures,
            *(code for result in results for code in result.reason_codes),
            *(issue.code for result in results for issue in result.issues),
            *(issue.code for issue in extra_issues),
        )
    )
    all_issues = _dedupe_issues(
        list(extra_issues) + [issue for result in results for issue in result.issues]
    )
    if input_value is None:
        traceability = ReadinessTraceability(
            requirement_ids=tuple(result.requirement_id for result in results),
            linked_components=tuple(
                dict.fromkeys(result.component for result in results)
            ),
            metadata={
                "simulated": True,
                "offline_only": True,
                "scope": r.READINESS_SCOPE_NOTE,
            },
        )
    else:
        traceability = build_traceability(input_value, results)
    metadata: dict[str, Any] = {
        "simulated": True,
        "offline_only": True,
        "scope": r.READINESS_SCOPE_NOTE,
        "limitation": r.READINESS_LIMITATION_NOTE,
        "separate_validation_authorization_required": True,
        "input_metadata_present": bool(
            input_value is not None and input_value.metadata
        ),
    }
    assessment = ValidationReadinessAssessment(
        assessment_id="",
        assessment_digest="",
        outcome=outcome,
        ready=outcome == r.OUTCOME_READY,
        requirement_results=results,
        summary=summary,
        traceability=traceability,
        failure_classifications=failures,
        reason_codes=reason_codes,
        issues=all_issues,
        affected_components=summary.affected_components,
        missing_prerequisites=missing_prerequisites,
        limitations=DEFAULT_LIMITATIONS,
        created_at=input_value.created_at if input_value is not None else None,
        metadata=metadata,
        schema_version=ASSESSMENT_SCHEMA_VERSION,
    )
    return seal_readiness_assessment(assessment)



def _invalid_preflight_assessment(
    issues: list[TelemetryIssue],
    failures: list[str],
    limits: ReadinessLimits,
    input_value: ValidationReadinessInput | None,
) -> ValidationReadinessAssessment:
    failure_tuple = _unique(failures) or (r.FAILURE_STRUCTURE_MALFORMED,)
    unique_issues = _dedupe_issues(issues)
    results: list[ReadinessRequirementResult] = []
    for requirement in READINESS_REQUIREMENTS:
        if requirement.requirement_id == REQUIREMENT_RESOURCES:
            status = r.STATUS_INVALID
            kept = unique_issues[: limits.max_requirement_issues]
            result_failures = failure_tuple
            result_reasons = _unique(
                (
                    "requirement.invalid",
                    *failure_tuple,
                    *(issue.code for issue in kept),
                )
            )
            metadata = {
                "issue_count": len(unique_issues),
                "issues_truncated": len(unique_issues) > len(kept),
            }
        else:
            status = r.STATUS_NOT_EVALUATED
            kept = ()
            result_failures = ()
            result_reasons = ("requirement.not_evaluated",)
            metadata = {"issue_count": 0, "issues_truncated": False}
        results.append(
            ReadinessRequirementResult(
                requirement_id=requirement.requirement_id,
                component=requirement.component,
                status=status,
                failure_classifications=result_failures,
                reason_codes=result_reasons,
                issues=kept,
                affected_inputs=(
                    tuple(
                        name
                        for name in requirement.prerequisite_inputs
                        if input_value is not None
                        and input_value.artifact(name) is not None
                    )
                ),
                missing_inputs=_missing_names(input_value)
                if requirement.requirement_id == REQUIREMENT_RESOURCES
                else (),
                metadata=metadata,
            )
        )
    result_tuple = tuple(results)
    outcome = r.determine_outcome(
        [result.status for result in result_tuple],
        [failure for result in result_tuple for failure in result.failure_classifications],
    )
    return _build_assessment(
        input_value,
        result_tuple,
        outcome,
        limits,
        missing_prerequisites=_missing_names(input_value),
        extra_issues=unique_issues,
    )



def _assess_validated_input(
    payload: Any,
    limits: ReadinessLimits,
) -> ValidationReadinessAssessment:
    input_value, coercion_issues, coercion_failures = _coerce_input(payload, limits)
    if coercion_issues or coercion_failures or input_value is None:
        return _invalid_preflight_assessment(
            coercion_issues,
            coercion_failures,
            limits,
            input_value,
        )
    preflight_issues, preflight_failures = _preflight_resource_issues(
        input_value, limits
    )
    if preflight_issues:
        return _invalid_preflight_assessment(
            preflight_issues,
            preflight_failures,
            limits,
            input_value,
        )
    calls = {
        REQUIREMENT_PREREQUISITES: lambda: adapters.evaluate_prerequisites(input_value),
        REQUIREMENT_CONTRACT: lambda: adapters.evaluate_contract(input_value),
        REQUIREMENT_POLICY: lambda: adapters.evaluate_policy(input_value),
        REQUIREMENT_READER: lambda: adapters.evaluate_reader(input_value),
        REQUIREMENT_SESSION: lambda: adapters.evaluate_session(input_value),
        REQUIREMENT_EVIDENCE: lambda: adapters.evaluate_evidence(input_value, limits),
        REQUIREMENT_REPORT: lambda: adapters.evaluate_report(input_value, limits),
        REQUIREMENT_SAFETY: lambda: adapters.evaluate_safety(input_value),
        REQUIREMENT_TRUST: lambda: adapters.evaluate_trust(input_value),
        REQUIREMENT_RESOURCES: lambda: adapters._outcome(
            r.STATUS_SATISFIED,
            metadata={"limits": limits.to_dict()},
        ),
    }
    results: list[ReadinessRequirementResult] = []
    for requirement in READINESS_REQUIREMENTS:
        try:
            outcome = calls[requirement.requirement_id]()
        except Exception as error:
            outcome = adapters._outcome(
                r.STATUS_INVALID,
                failures=(r.FAILURE_COMPONENT_ERROR,),
                reasons=("readiness.component_error",),
                issues=(
                    _issue(
                        "readiness.component_error",
                        f"requirement.{requirement.requirement_id}",
                        f"component evaluation failed closed: {type(error).__name__}",
                    ),
                ),
                affected=(requirement.component,),
            )
        results.append(
            _to_requirement_result(requirement, outcome, input_value, limits)
        )
    result_tuple = tuple(results)
    statuses = [result.status for result in result_tuple]
    failures = _unique(
        failure
        for result in result_tuple
        for failure in result.failure_classifications
    )
    outcome = r.determine_outcome(statuses, failures)
    assessment = _build_assessment(
        input_value,
        result_tuple,
        outcome,
        limits,
        missing_prerequisites=_missing_names(input_value),
    )
    try:
        encoded_size = len(canonical_readiness_text(assessment).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        encoded_size = limits.max_assessment_bytes + 1
    if encoded_size > limits.max_assessment_bytes:
        return _invalid_preflight_assessment(
            [
                _issue(
                    "resource.limit_exceeded",
                    "assessment",
                    "sealed readiness assessment exceeds configured canonical byte limit",
                )
            ],
            [r.FAILURE_RESOURCE_LIMIT],
            limits,
            None,
        )
    return assessment


def assess_validation_readiness(
    payload: Any,
    *,
    limits: ReadinessLimits | None = None,
) -> ValidationReadinessAssessment:
    """Deterministically assess offline R3.1--R3.6 readiness, failing closed."""
    effective_limits = limits if limits is not None else ReadinessLimits()
    valid_limits, limit_issues = validate_readiness_limits(effective_limits)
    if not valid_limits:
        return _invalid_preflight_assessment(
            list(limit_issues),
            [r.FAILURE_STRUCTURE_MALFORMED],
            ReadinessLimits(),
            None,
        )
    try:
        return _assess_validated_input(payload, effective_limits)
    except Exception as error:
        return _invalid_preflight_assessment(
            [
                _issue(
                    "readiness.evaluation_error",
                    "assessment",
                    f"readiness evaluation failed closed: {type(error).__name__}",
                )
            ],
            [r.FAILURE_COMPONENT_ERROR],
            ReadinessLimits(),
            None,
        )


evaluate_validation_readiness = assess_validation_readiness
