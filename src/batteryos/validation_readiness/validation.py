"""Strict validation for R3.7 readiness assessment payloads."""

from collections.abc import Mapping
import re
from typing import Any

from batteryos.acquisition_policy.validation import (
    _parse_metadata,
    _timestamp_moment,
)
from batteryos.reporting.provenance_trust import (
    FORBIDDEN_CLAIM_CODES,
    forbidden_claim_findings,
    inspect_external_claims,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.validation_readiness import adapters
from batteryos.validation_readiness import reasons as r
from batteryos.validation_readiness.canonical import (
    canonical_readiness_text,
    compute_readiness_digest,
    readiness_id_for_digest,
)
from batteryos.validation_readiness.limits import (
    ReadinessLimits,
    validate_readiness_limits,
)
from batteryos.validation_readiness.models import (
    ASSESSMENT_KIND,
    ASSESSMENT_SCHEMA_VERSION,
    DEFAULT_LIMITATIONS,
    READINESS_VALIDATION_FORGED_CLAIM,
    READINESS_VALIDATION_INVALID,
    READINESS_VALIDATION_RESOURCE_LIMIT,
    READINESS_VALIDATION_TAMPERED,
    READINESS_VALIDATION_VALID,
    ReadinessRequirementResult,
    ReadinessSummary,
    ReadinessTraceability,
    ValidationReadinessAssessment,
    ValidationReadinessValidationResult,
)
from batteryos.validation_readiness.requirements import (
    COMPONENT_ORDER,
    READINESS_REQUIREMENTS,
    REQUIREMENT_BY_ID,
    REQUIREMENT_IDS,
)
from batteryos.validation_readiness.reasons import VALIDATION_READINESS_SCOPE

_DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_ASSESSMENT_ID_PATTERN = re.compile(r"^r3_readiness_[0-9a-f]{24}$")
_FIXED_FLAGS = {
    "simulated": True,
    "offline_only": True,
    "real_filesystem_access_performed": False,
    "hardware_observed": False,
    "hardware_validated": False,
    "host_access_performed": False,
    "trusted_host_observation": False,
    "read_only": True,
    "advisory_only": True,
    "execution_performed": False,
    "authenticity_verified": False,
    "hardware_attestation_available": False,
    "grants_hardware_access": False,
    "software_readiness_only": True,
    "separate_validation_authorization_required": True,
    "hardware_validation_phase_authorized": False,
}
_FLAG_KEYS = frozenset(_FIXED_FLAGS)
_NESTED_FLAG_EXPECTED = {
    key: value
    for key, value in _FIXED_FLAGS.items()
    if key
    not in {
        "software_readiness_only",
        "separate_validation_authorization_required",
        "hardware_validation_phase_authorized",
    }
}
_NESTED_FLAG_KEYS = frozenset(_NESTED_FLAG_EXPECTED)
_ISSUE_KEYS = frozenset({"code", "severity", "path", "message"})
ASSESSMENT_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "assessment_id",
        "assessment_digest",
        "validation_scope",
        "outcome",
        "ready",
        "requirement_results",
        "summary",
        "traceability",
        "failure_classifications",
        "reason_codes",
        "issues",
        "affected_components",
        "missing_prerequisites",
        "limitations",
        "created_at",
        "metadata",
    }
    | set(_FLAG_KEYS)
)
REQUIREMENT_KEYS = frozenset(
    {
        "requirement_id",
        "component",
        "status",
        "ready",
        "component_ready",
        "failure_classifications",
        "reason_codes",
        "issues",
        "affected_inputs",
        "missing_inputs",
        "metadata",
    }
    | set(_NESTED_FLAG_KEYS)
)
SUMMARY_KEYS = frozenset(
    {
        "outcome",
        "ready",
        "requirement_count",
        "satisfied_count",
        "unsatisfied_count",
        "missing_count",
        "unavailable_count",
        "invalid_count",
        "failed_count",
        "incomplete_count",
        "not_evaluated_count",
        "component_statuses",
        "failed_components",
        "affected_components",
        "missing_prerequisites",
        "failure_classifications",
        "summary_text",
        "metadata",
    }
    | set(_NESTED_FLAG_KEYS)
)
TRACEABILITY_KEYS = frozenset(
    {
        "input_names",
        "requirement_ids",
        "linked_components",
        "artifact_identifiers",
        "metadata",
    }
    | set(_NESTED_FLAG_KEYS)
)
ARTIFACT_IDENTIFIER_KEYS = frozenset(
    {
        "session_id",
        "contract_session_id",
        "contract_session_status",
        "contract_capture_origin",
        "policy_id",
        "policy_version",
        "allowlist_id",
        "approval_id",
        "approval_status",
        "session_status",
        "session_success",
        "bundle_id",
        "evidence_digest",
        "evidence_classification",
        "evidence_validation_bundle_id",
        "report_id",
        "report_digest",
        "report_status",
        "report_outcome_classification",
    }
)
REQUIRED_ASSESSMENT_KEYS = frozenset(
    ASSESSMENT_KEYS - {"created_at"}
)


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _dedupe(issues: list[TelemetryIssue]) -> tuple[TelemetryIssue, ...]:
    unique: dict[tuple[str, str, str, str], TelemetryIssue] = {}
    for issue in issues:
        unique.setdefault((issue.code, issue.severity, issue.path, issue.message), issue)
    return tuple(unique.values())


def _result(
    classification: str,
    issues: list[TelemetryIssue],
    *,
    assessment: ValidationReadinessAssessment | None = None,
    reasons: tuple[str, ...] = (),
    metadata: dict[str, Any] | None = None,
) -> ValidationReadinessValidationResult:
    issue_tuple = _dedupe(issues)
    reason_codes = tuple(
        dict.fromkeys(
            (
                f"assessment.{classification}",
                *reasons,
                *(issue.code for issue in issue_tuple),
            )
        )
    )
    return ValidationReadinessValidationResult(
        valid=classification == READINESS_VALIDATION_VALID,
        assessment=assessment if classification == READINESS_VALIDATION_VALID else None,
        classification=classification,
        issues=issue_tuple,
        reason_codes=reason_codes,
        metadata=metadata or {},
    )


def _strict_keys(
    raw: Mapping[str, Any],
    allowed: frozenset[str],
    required: frozenset[str],
    path: str,
    issues: list[TelemetryIssue],
) -> bool:
    malformed = False
    for key in raw:
        if key not in allowed:
            malformed = True
            issues.append(
                _issue(
                    "assessment.unknown_field",
                    f"{path}.{key}",
                    "unknown readiness assessment field",
                )
            )
    for key in sorted(required):
        if key not in raw:
            malformed = True
            issues.append(
                _issue(
                    "assessment.missing_field",
                    f"{path}.{key}",
                    "required readiness assessment field is missing",
                )
            )
    return not malformed


def _check_fixed_flags(
    raw: Mapping[str, Any],
    path: str,
    issues: list[TelemetryIssue],
    expected: Mapping[str, bool],
) -> bool:
    valid = True
    for name, value in expected.items():
        if name not in raw or raw.get(name) is not value:
            valid = False
            issues.append(
                _issue(
                    "safety.flag_invalid",
                    f"{path}.{name}",
                    f"{name} must be {value!r}",
                )
            )
    return valid


def _check_forged(raw: Mapping[str, Any], path: str, issues: list[TelemetryIssue]) -> bool:
    forged = False
    try:
        findings = inspect_external_claims(raw, path=path)
    except Exception:
        findings = ()
    for finding in forbidden_claim_findings(findings):
        if finding.code in FORBIDDEN_CLAIM_CODES:
            forged = True
            issues.append(
                _issue(
                    finding.code,
                    finding.path,
                    "forged host/attestation/validation claim is forbidden in readiness results",
                )
            )
    try:
        truthy = adapters._scan_truthy_claims(raw, path)
    except Exception:
        truthy = []
    for issue in truthy:
        forged = True
        issues.append(issue)
    return forged


def _string(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    maximum: int = 256,
) -> str | None:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > maximum
        or any(ord(char) < 32 for char in value)
    ):
        issues.append(
            _issue(
                "assessment.field_invalid",
                path,
                "expected a bounded non-empty string without control characters",
            )
        )
        return None
    return value


def _string_list(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    maximum_items: int = 1024,
    maximum_length: int = 256,
) -> list[str]:
    if not isinstance(value, (list, tuple)):
        issues.append(_issue("assessment.field_invalid", path, "expected a list of strings"))
        return []
    if len(value) > maximum_items:
        issues.append(_issue("assessment.field_too_many", path, "string list exceeds bound"))
        value = value[:maximum_items]
    parsed: list[str] = []
    for index, item in enumerate(value):
        text = _string(item, f"{path}[{index}]", issues, maximum=maximum_length)
        if text is not None:
            parsed.append(text)
    return parsed


def _issue_list(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    maximum_items: int,
) -> list[dict[str, Any]]:
    if not isinstance(value, (list, tuple)):
        issues.append(_issue("assessment.field_invalid", path, "expected a list of issues"))
        return []
    if len(value) > maximum_items:
        issues.append(_issue("assessment.issue_limit_exceeded", path, "issue list exceeds configured limit"))
        value = value[:maximum_items]
    parsed: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        item_path = f"{path}[{index}]"
        if not isinstance(item, Mapping):
            issues.append(_issue("assessment.field_invalid", item_path, "issue must be an object"))
            continue
        _strict_keys(item, _ISSUE_KEYS, _ISSUE_KEYS, item_path, issues)
        if not all(isinstance(item.get(key), str) for key in ("code", "severity", "path", "message")):
            issues.append(_issue("assessment.field_invalid", item_path, "issue fields must be strings"))
        parsed.append(dict(item))
    return parsed


def _validate_requirement_entry(
    raw: Any,
    index: int,
    limits: ReadinessLimits,
    issues: list[TelemetryIssue],
) -> dict[str, Any] | None:
    path = f"assessment.requirement_results[{index}]"
    if not isinstance(raw, Mapping):
        issues.append(_issue("assessment.field_invalid", path, "requirement result must be an object"))
        return None
    before = len(issues)
    _strict_keys(raw, REQUIREMENT_KEYS, REQUIREMENT_KEYS, path, issues)
    if not _check_fixed_flags(raw, path, issues, _NESTED_FLAG_EXPECTED):
        pass
    requirement_id = raw.get("requirement_id")
    definition = REQUIREMENT_BY_ID.get(requirement_id) if isinstance(requirement_id, str) else None
    if definition is None:
        issues.append(_issue("assessment.field_invalid", f"{path}.requirement_id", "unknown requirement id"))
    component = raw.get("component")
    if not isinstance(component, str) or (definition is not None and component != definition.component):
        issues.append(_issue("assessment.field_invalid", f"{path}.component", "component does not match requirement definition"))
    status = raw.get("status")
    if status not in r.REQUIREMENT_STATUSES:
        issues.append(_issue("assessment.field_invalid", f"{path}.status", "unsupported requirement status"))
    for name in ("ready", "component_ready"):
        if not isinstance(raw.get(name), bool):
            issues.append(_issue("assessment.field_invalid", f"{path}.{name}", f"{name} must be boolean"))
    if isinstance(raw.get("ready"), bool) and isinstance(status, str):
        if raw["ready"] is not (status == r.STATUS_SATISFIED):
            issues.append(_issue("assessment.semantic_inconsistent", f"{path}.ready", "ready must match status"))
    if raw.get("component_ready") is not raw.get("ready"):
        issues.append(_issue("assessment.semantic_inconsistent", f"{path}.component_ready", "component_ready must match ready"))
    failures = _string_list(raw.get("failure_classifications"), f"{path}.failure_classifications", issues)
    _string_list(raw.get("reason_codes"), f"{path}.reason_codes", issues)
    if status == r.STATUS_SATISFIED and failures:
        issues.append(_issue("assessment.semantic_inconsistent", f"{path}.failure_classifications", "satisfied requirement cannot carry failure classifications"))
    _issue_list(raw.get("issues"), f"{path}.issues", issues, maximum_items=limits.max_requirement_issues)
    _string_list(raw.get("affected_inputs"), f"{path}.affected_inputs", issues, maximum_items=64)
    _string_list(raw.get("missing_inputs"), f"{path}.missing_inputs", issues, maximum_items=64)
    metadata_issues: list[TelemetryIssue] = []
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", metadata_issues)
    issues.extend(metadata_issues)
    if len(str(metadata)) > limits.max_metadata_size:
        issues.append(_issue("assessment.metadata_limit_exceeded", f"{path}.metadata", "requirement metadata exceeds configured bound"))
    structural = any(
        issue.code
        in {
            "assessment.unknown_field",
            "assessment.missing_field",
            "assessment.field_invalid",
        }
        or issue.code.startswith("metadata.")
        for issue in issues[before:]
    )
    if structural:
        return None
    return dict(raw)


def _nonnegative_int(value: Any, path: str, issues: list[TelemetryIssue]) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        issues.append(
            _issue("assessment.field_invalid", path, "expected a non-negative integer")
        )
        return None
    return value


def _computed_components(result_dicts: list[dict[str, Any]]) -> dict[str, str]:
    statuses_by_component: dict[str, list[str]] = {}
    for item in result_dicts:
        statuses_by_component.setdefault(item["component"], []).append(item["status"])
    result: dict[str, str] = {}
    for component in COMPONENT_ORDER:
        statuses = statuses_by_component.get(component, [])
        if statuses:
            result[component] = min(
                statuses, key=lambda status: r.STATUS_PRIORITY.get(status, 99)
            )
    return result


def _validate_summary(
    raw: Any,
    result_dicts: list[dict[str, Any]],
    assessment_outcome: Any,
    assessment_ready: Any,
    assessment_failures: list[str],
    assessment_affected: list[str],
    assessment_missing: list[str],
    limits: ReadinessLimits,
    issues: list[TelemetryIssue],
) -> dict[str, Any] | None:
    path = "assessment.summary"
    if not isinstance(raw, Mapping):
        issues.append(_issue("assessment.field_invalid", path, "summary must be an object"))
        return None
    before = len(issues)
    _strict_keys(raw, SUMMARY_KEYS, SUMMARY_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues, _NESTED_FLAG_EXPECTED)
    if raw.get("outcome") != assessment_outcome:
        issues.append(_issue("assessment.semantic_inconsistent", f"{path}.outcome", "summary outcome must match assessment"))
    if not isinstance(raw.get("ready"), bool) or raw.get("ready") is not assessment_ready:
        issues.append(_issue("assessment.semantic_inconsistent", f"{path}.ready", "summary ready must match assessment"))
    status_counts = {status: 0 for status in r.REQUIREMENT_STATUSES}
    for item in result_dicts:
        if item.get("status") in status_counts:
            status_counts[item["status"]] += 1
    expected_counts = {
        "requirement_count": len(result_dicts),
        "satisfied_count": status_counts[r.STATUS_SATISFIED],
        "unsatisfied_count": len(result_dicts) - status_counts[r.STATUS_SATISFIED],
        "missing_count": status_counts[r.STATUS_MISSING],
        "unavailable_count": status_counts[r.STATUS_UNAVAILABLE],
        "invalid_count": status_counts[r.STATUS_INVALID],
        "failed_count": status_counts[r.STATUS_FAILED],
        "incomplete_count": status_counts[r.STATUS_INCOMPLETE],
        "not_evaluated_count": status_counts[r.STATUS_NOT_EVALUATED],
    }
    for name, expected in expected_counts.items():
        value = _nonnegative_int(raw.get(name), f"{path}.{name}", issues)
        if value is not None and value != expected:
            issues.append(_issue("assessment.semantic_inconsistent", f"{path}.{name}", "summary count does not match requirement results"))
    component_statuses = raw.get("component_statuses")
    expected_components = _computed_components(result_dicts)
    if not isinstance(component_statuses, Mapping):
        issues.append(_issue("assessment.field_invalid", f"{path}.component_statuses", "component_statuses must be an object"))
    else:
        if set(component_statuses) != set(expected_components):
            issues.append(_issue("assessment.semantic_inconsistent", f"{path}.component_statuses", "component_statuses keys do not match results"))
        for component, status in component_statuses.items():
            if component not in COMPONENT_ORDER:
                issues.append(_issue("assessment.field_invalid", f"{path}.component_statuses.{component}", "unknown component"))
            elif status not in r.REQUIREMENT_STATUSES:
                issues.append(_issue("assessment.field_invalid", f"{path}.component_statuses.{component}", "invalid component status"))
            elif expected_components.get(component) != status:
                issues.append(_issue("assessment.semantic_inconsistent", f"{path}.component_statuses.{component}", "component status does not match requirement results"))
    expected_affected = [
        component for component in COMPONENT_ORDER
        if expected_components.get(component) not in {None, r.STATUS_SATISFIED}
    ]
    failed_components = _string_list(raw.get("failed_components"), f"{path}.failed_components", issues, maximum_items=64)
    affected_components = _string_list(raw.get("affected_components"), f"{path}.affected_components", issues, maximum_items=64)
    if failed_components != expected_affected or affected_components != expected_affected:
        issues.append(_issue("assessment.semantic_inconsistent", f"{path}.affected_components", "component lists do not match requirement results"))
    if affected_components != assessment_affected:
        issues.append(_issue("assessment.semantic_inconsistent", f"{path}.affected_components", "summary affected components must match assessment"))
    missing = _string_list(raw.get("missing_prerequisites"), f"{path}.missing_prerequisites", issues, maximum_items=64)
    if missing != assessment_missing:
        issues.append(_issue("assessment.semantic_inconsistent", f"{path}.missing_prerequisites", "summary missing prerequisites must match assessment"))
    failures = _string_list(raw.get("failure_classifications"), f"{path}.failure_classifications", issues)
    if failures != assessment_failures:
        issues.append(_issue("assessment.semantic_inconsistent", f"{path}.failure_classifications", "summary failures must match assessment"))
    _string(raw.get("summary_text"), f"{path}.summary_text", issues, maximum=512)
    metadata_issues: list[TelemetryIssue] = []
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", metadata_issues)
    issues.extend(metadata_issues)
    if len(str(metadata)) > limits.max_metadata_size:
        issues.append(_issue("assessment.metadata_limit_exceeded", f"{path}.metadata", "summary metadata exceeds configured bound"))
    if any(issue.severity == "error" for issue in issues[before:]):
        return None
    return dict(raw)



def _validate_traceability(
    raw: Any,
    result_dicts: list[dict[str, Any]],
    limits: ReadinessLimits,
    issues: list[TelemetryIssue],
) -> dict[str, Any] | None:
    path = "assessment.traceability"
    if not isinstance(raw, Mapping):
        issues.append(_issue("assessment.field_invalid", path, "traceability must be an object"))
        return None
    before = len(issues)
    _strict_keys(raw, TRACEABILITY_KEYS, TRACEABILITY_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues, _NESTED_FLAG_EXPECTED)
    input_names = _string_list(raw.get("input_names"), f"{path}.input_names", issues, maximum_items=64)
    if len(set(input_names)) != len(input_names):
        issues.append(_issue("assessment.field_invalid", f"{path}.input_names", "input names must be unique"))
    if any(name not in r_required_inputs() for name in input_names):
        issues.append(_issue("assessment.field_invalid", f"{path}.input_names", "unknown input name"))
    expected_ids = [item.get("requirement_id") for item in result_dicts]
    requirement_ids = _string_list(raw.get("requirement_ids"), f"{path}.requirement_ids", issues, maximum_items=64)
    if requirement_ids != expected_ids:
        issues.append(_issue("assessment.semantic_inconsistent", f"{path}.requirement_ids", "traceability requirement_ids must match results"))
    expected_components = list(dict.fromkeys(item.get("component") for item in result_dicts))
    linked_components = _string_list(raw.get("linked_components"), f"{path}.linked_components", issues, maximum_items=64)
    if linked_components != expected_components:
        issues.append(_issue("assessment.semantic_inconsistent", f"{path}.linked_components", "traceability linked_components must match results"))
    identifiers = raw.get("artifact_identifiers")
    if not isinstance(identifiers, Mapping):
        issues.append(_issue("assessment.field_invalid", f"{path}.artifact_identifiers", "artifact_identifiers must be an object"))
    else:
        _strict_keys(
            identifiers,
            ARTIFACT_IDENTIFIER_KEYS,
            ARTIFACT_IDENTIFIER_KEYS,
            f"{path}.artifact_identifiers",
            issues,
        )
        for name, value in identifiers.items():
            value_path = f"{path}.artifact_identifiers.{name}"
            if value is None or isinstance(value, bool):
                continue
            if name == "policy_version":
                if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                    issues.append(_issue("assessment.field_invalid", value_path, "policy_version must be a positive integer or null"))
                continue
            _string(value, value_path, issues, maximum=256)
        if len(str(identifiers)) > limits.max_metadata_size:
            issues.append(_issue("assessment.metadata_limit_exceeded", f"{path}.artifact_identifiers", "artifact identifiers exceed configured bound"))
    metadata_issues: list[TelemetryIssue] = []
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", metadata_issues)
    issues.extend(metadata_issues)
    if len(str(metadata)) > limits.max_metadata_size:
        issues.append(_issue("assessment.metadata_limit_exceeded", f"{path}.metadata", "traceability metadata exceeds configured bound"))
    if any(issue.severity == "error" for issue in issues[before:]):
        return None
    return dict(raw)


def r_required_inputs() -> frozenset[str]:
    from batteryos.validation_readiness.requirements import REQUIRED_PREREQUISITE_NAMES

    return frozenset(REQUIRED_PREREQUISITE_NAMES)



def _issue_from_mapping(raw: Mapping[str, Any]) -> TelemetryIssue:
    return TelemetryIssue(
        raw["code"], raw["severity"], raw["path"], raw["message"]
    )


def _requirement_from_mapping(raw: Mapping[str, Any]) -> ReadinessRequirementResult:
    return ReadinessRequirementResult(
        requirement_id=raw["requirement_id"],
        component=raw["component"],
        status=raw["status"],
        failure_classifications=tuple(raw["failure_classifications"]),
        reason_codes=tuple(raw["reason_codes"]),
        issues=tuple(_issue_from_mapping(item) for item in raw["issues"]),
        affected_inputs=tuple(raw["affected_inputs"]),
        missing_inputs=tuple(raw["missing_inputs"]),
        metadata=raw.get("metadata", {}),
    )


def _summary_from_mapping(raw: Mapping[str, Any]) -> ReadinessSummary:
    return ReadinessSummary(
        outcome=raw["outcome"],
        ready=raw["ready"],
        requirement_count=raw["requirement_count"],
        satisfied_count=raw["satisfied_count"],
        unsatisfied_count=raw["unsatisfied_count"],
        missing_count=raw["missing_count"],
        unavailable_count=raw["unavailable_count"],
        invalid_count=raw["invalid_count"],
        failed_count=raw["failed_count"],
        incomplete_count=raw["incomplete_count"],
        not_evaluated_count=raw["not_evaluated_count"],
        component_statuses=dict(raw["component_statuses"]),
        failed_components=tuple(raw["failed_components"]),
        affected_components=tuple(raw["affected_components"]),
        missing_prerequisites=tuple(raw["missing_prerequisites"]),
        failure_classifications=tuple(raw["failure_classifications"]),
        summary_text=raw["summary_text"],
        metadata=raw.get("metadata", {}),
    )


def _traceability_from_mapping(raw: Mapping[str, Any]) -> ReadinessTraceability:
    return ReadinessTraceability(
        input_names=tuple(raw["input_names"]),
        requirement_ids=tuple(raw["requirement_ids"]),
        linked_components=tuple(raw["linked_components"]),
        artifact_identifiers=dict(raw["artifact_identifiers"]),
        metadata=raw.get("metadata", {}),
    )


def _assessment_from_mapping(raw: Mapping[str, Any]) -> ValidationReadinessAssessment:
    return ValidationReadinessAssessment(
        assessment_id=raw["assessment_id"],
        assessment_digest=raw["assessment_digest"],
        outcome=raw["outcome"],
        ready=raw["ready"],
        requirement_results=tuple(
            _requirement_from_mapping(item) for item in raw["requirement_results"]
        ),
        summary=_summary_from_mapping(raw["summary"]),
        traceability=_traceability_from_mapping(raw["traceability"]),
        failure_classifications=tuple(raw["failure_classifications"]),
        reason_codes=tuple(raw["reason_codes"]),
        issues=tuple(_issue_from_mapping(item) for item in raw["issues"]),
        affected_components=tuple(raw["affected_components"]),
        missing_prerequisites=tuple(raw["missing_prerequisites"]),
        limitations=tuple(raw["limitations"]),
        created_at=raw.get("created_at"),
        metadata=raw.get("metadata", {}),
        schema_version=raw["schema_version"],
        kind=raw["kind"],
        validation_scope=raw["validation_scope"],
    )



def validate_validation_readiness_assessment(
    payload: Any,
    *,
    limits: ReadinessLimits | None = None,
) -> ValidationReadinessValidationResult:
    """Strictly validate an R3.7 assessment, nested consistency, digest and ID."""
    limits = limits if limits is not None else ReadinessLimits()
    valid_limits, limit_issues = validate_readiness_limits(limits)
    if not valid_limits:
        return _result(READINESS_VALIDATION_INVALID, list(limit_issues))
    if isinstance(payload, ValidationReadinessAssessment):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return _result(
            READINESS_VALIDATION_INVALID,
            [_issue("assessment.invalid_structure", "assessment", "assessment must be an object")],
        )
    issues: list[TelemetryIssue] = []
    malformed = False
    forged = False
    tampered = False
    resource = False
    if not _strict_keys(raw, ASSESSMENT_KEYS, REQUIRED_ASSESSMENT_KEYS, "assessment", issues):
        malformed = True
    if raw.get("kind") != ASSESSMENT_KIND:
        malformed = True
        issues.append(_issue("assessment.kind_invalid", "assessment.kind", "invalid assessment kind"))
    version = raw.get("schema_version")
    if isinstance(version, bool) or version != ASSESSMENT_SCHEMA_VERSION:
        malformed = True
        issues.append(_issue("schema.unsupported_version", "assessment.schema_version", "schema_version must be the exact integer 1"))
    if raw.get("validation_scope") != VALIDATION_READINESS_SCOPE:
        malformed = True
        issues.append(_issue("assessment.scope_invalid", "assessment.validation_scope", "invalid validation scope"))
    outcome = raw.get("outcome")
    if outcome not in r.READINESS_OUTCOMES:
        malformed = True
        issues.append(_issue("assessment.outcome_invalid", "assessment.outcome", "unsupported readiness outcome"))
    ready = raw.get("ready")
    if not isinstance(ready, bool):
        malformed = True
        issues.append(_issue("assessment.field_invalid", "assessment.ready", "ready must be boolean"))
    elif outcome in r.READINESS_OUTCOMES and ready is not (outcome == r.OUTCOME_READY):
        issues.append(_issue("assessment.semantic_inconsistent", "assessment.ready", "ready must match outcome"))
    _check_fixed_flags(raw, "assessment", issues, _FIXED_FLAGS)
    if _check_forged(raw, "assessment", issues):
        forged = True
    metadata_issues: list[TelemetryIssue] = []
    metadata = _parse_metadata(raw.get("metadata"), "assessment.metadata", metadata_issues)
    issues.extend(metadata_issues)
    if metadata_issues:
        malformed = True
    if len(str(metadata)) > limits.max_metadata_size:
        resource = True
        issues.append(_issue("assessment.metadata_limit_exceeded", "assessment.metadata", "assessment metadata exceeds configured bound"))
    created_at = raw.get("created_at")
    if created_at is not None:
        if (
            not isinstance(created_at, str)
            or len(created_at) > 128
            or _timestamp_moment(created_at) is None
        ):
            malformed = True
            issues.append(_issue("assessment.created_at_invalid", "assessment.created_at", "created_at must be timezone-aware ISO-8601 or null"))

    raw_requirements = raw.get("requirement_results")
    result_dicts: list[dict[str, Any]] = []
    if not isinstance(raw_requirements, (list, tuple)):
        malformed = True
        issues.append(_issue("assessment.field_invalid", "assessment.requirement_results", "requirement_results must be a list"))
    else:
        if len(raw_requirements) > len(READINESS_REQUIREMENTS):
            resource = True
            issues.append(_issue("assessment.requirement_limit_exceeded", "assessment.requirement_results", "requirement_results exceeds defined requirement count"))
            raw_requirements = raw_requirements[: len(READINESS_REQUIREMENTS)]
        if len(raw_requirements) != len(READINESS_REQUIREMENTS):
            malformed = True
            issues.append(_issue("assessment.field_invalid", "assessment.requirement_results", "requirement_results must contain all defined requirements"))
        for index, item in enumerate(raw_requirements):
            parsed = _validate_requirement_entry(item, index, limits, issues)
            if parsed is not None:
                result_dicts.append(parsed)
    observed_ids = [item.get("requirement_id") for item in result_dicts]
    if len(result_dicts) == len(READINESS_REQUIREMENTS) and tuple(observed_ids) != REQUIREMENT_IDS:
        issues.append(_issue("assessment.semantic_inconsistent", "assessment.requirement_results", "requirement results must follow deterministic order and IDs"))
    max_reason_items = max(
        1024, limits.max_requirement_issues * len(READINESS_REQUIREMENTS) + 64
    )
    max_global_issues = max(
        256, limits.max_requirement_issues * len(READINESS_REQUIREMENTS)
    )
    assessment_failures = _string_list(
        raw.get("failure_classifications"),
        "assessment.failure_classifications",
        issues,
    )
    _string_list(
        raw.get("reason_codes"),
        "assessment.reason_codes",
        issues,
        maximum_items=max_reason_items,
    )
    _issue_list(
        raw.get("issues"),
        "assessment.issues",
        issues,
        maximum_items=max_global_issues,
    )
    assessment_affected = _string_list(
        raw.get("affected_components"),
        "assessment.affected_components",
        issues,
        maximum_items=64,
    )
    assessment_missing = _string_list(
        raw.get("missing_prerequisites"),
        "assessment.missing_prerequisites",
        issues,
        maximum_items=64,
    )
    limitations = _string_list(
        raw.get("limitations"),
        "assessment.limitations",
        issues,
        maximum_items=16,
        maximum_length=512,
    )
    if not set(DEFAULT_LIMITATIONS).issubset(set(limitations)):
        issues.append(_issue("assessment.semantic_inconsistent", "assessment.limitations", "required readiness limitations must be preserved"))
    summary_dict = _validate_summary(
        raw.get("summary"),
        result_dicts,
        outcome,
        ready,
        assessment_failures,
        assessment_affected,
        assessment_missing,
        limits,
        issues,
    )
    traceability_dict = _validate_traceability(
        raw.get("traceability"),
        result_dicts,
        limits,
        issues,
    )
    if len(result_dicts) == len(READINESS_REQUIREMENTS):
        statuses = [item.get("status") for item in result_dicts]
        failures = [
            failure
            for item in result_dicts
            for failure in item.get("failure_classifications", [])
        ]
        computed_outcome = r.determine_outcome(statuses, failures)
        if outcome in r.READINESS_OUTCOMES and computed_outcome != outcome:
            issues.append(_issue("assessment.semantic_inconsistent", "assessment.outcome", "outcome does not match requirement results"))
        if outcome == r.OUTCOME_READY and assessment_failures:
            issues.append(_issue("assessment.semantic_inconsistent", "assessment.failure_classifications", "ready assessment cannot carry failure classifications"))

    assessment_digest = raw.get("assessment_digest")
    assessment_id = raw.get("assessment_id")
    digest_valid = isinstance(assessment_digest, str) and _DIGEST_PATTERN.match(
        assessment_digest
    ) is not None
    if not digest_valid:
        tampered = True
        issues.append(_issue("assessment.digest_invalid", "assessment.assessment_digest", "assessment_digest must be a lowercase 64-character SHA-256 hex string"))
    if not isinstance(assessment_id, str) or _ASSESSMENT_ID_PATTERN.match(assessment_id) is None:
        malformed = True
        issues.append(_issue("assessment.id_invalid", "assessment.assessment_id", "assessment_id must be a deterministic r3_readiness_<hex> identifier"))
    actual_digest: str | None = None
    try:
        actual_digest = compute_readiness_digest(raw)
        encoded_size = len(canonical_readiness_text(raw).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        actual_digest = None
        encoded_size = limits.max_assessment_bytes + 1
        malformed = True
        issues.append(_issue("assessment.canonicalization_failed", "assessment", "assessment cannot be canonically serialized"))
    if encoded_size > limits.max_assessment_bytes:
        resource = True
        issues.append(_issue("assessment.size_limit_exceeded", "assessment", "assessment exceeds configured canonical byte limit"))
    if actual_digest is not None and digest_valid and assessment_digest != actual_digest:
        tampered = True
        issues.append(_issue("assessment.digest_mismatch", "assessment.assessment_digest", "assessment digest does not match canonical content"))
    if actual_digest is not None:
        expected_id = readiness_id_for_digest(actual_digest)
        if isinstance(assessment_id, str) and _ASSESSMENT_ID_PATTERN.match(assessment_id) is not None and assessment_id != expected_id:
            tampered = True
            issues.append(_issue("assessment.id_mismatch", "assessment.assessment_id", "assessment_id does not match canonical digest"))
    if any(issue.code == "safety.flag_invalid" for issue in issues):
        forged = True
    structural_codes = {
        "assessment.unknown_field",
        "assessment.missing_field",
        "assessment.field_invalid",
        "assessment.kind_invalid",
        "assessment.scope_invalid",
        "assessment.outcome_invalid",
        "assessment.created_at_invalid",
        "schema.unsupported_version",
    }
    if any(
        issue.code in structural_codes or issue.code.startswith("metadata.")
        for issue in issues
    ):
        malformed = True
    resource_codes = {
        "assessment.metadata_limit_exceeded",
        "assessment.issue_limit_exceeded",
        "assessment.field_too_many",
        "assessment.requirement_limit_exceeded",
        "assessment.size_limit_exceeded",
    }
    if any(issue.code in resource_codes for issue in issues):
        resource = True
    if any(
        issue.code in FORBIDDEN_CLAIM_CODES
        or issue.code == "trust.unsupported_claim"
        for issue in issues
    ):
        forged = True
    if forged:
        classification = READINESS_VALIDATION_FORGED_CLAIM
    elif malformed:
        classification = READINESS_VALIDATION_INVALID
    elif tampered:
        classification = READINESS_VALIDATION_TAMPERED
    elif resource:
        classification = READINESS_VALIDATION_RESOURCE_LIMIT
    elif issues:
        classification = READINESS_VALIDATION_INVALID
    else:
        classification = READINESS_VALIDATION_VALID
    assessment_model: ValidationReadinessAssessment | None = None
    if classification == READINESS_VALIDATION_VALID:
        try:
            assessment_model = _assessment_from_mapping(raw)
        except Exception as error:
            return _result(
                READINESS_VALIDATION_INVALID,
                [
                    _issue(
                        "assessment.deserialization_error",
                        "assessment",
                        f"validated assessment could not be reconstructed: {type(error).__name__}",
                    )
                ],
            )
    return _result(
        classification,
        issues,
        assessment=assessment_model,
        metadata={
            "assessment_id": assessment_id if isinstance(assessment_id, str) else None,
            "outcome": outcome if isinstance(outcome, str) else None,
            "actual_digest": actual_digest,
            "requirement_count": len(result_dicts),
        },
    )
