"""Strict validation, identity consistency and integrity checks for R3.6 reports."""

from collections.abc import Mapping
import math
import re
from typing import Any

from batteryos.acquisition_policy.validation import (
    _bounded_text,
    _parse_metadata,
    _timestamp_moment,
)
from batteryos.integration.mappings import KNOWN_UNIT_NAMES
from batteryos.integration.validation import (
    _bounded_identifier,
    _strict_keys,
    _validate_timestamp,
)
from batteryos.reporting.provenance_trust import (
    FORBIDDEN_CLAIM_CODES,
    forbidden_claim_findings,
    inspect_external_claims,
)
from batteryos.reporting.r3_canonical import (
    canonical_r3_report_text,
    compute_r3_report_digest,
    r3_report_id_for_digest,
)
from batteryos.reporting.r3_models import (
    R3_DATA_STATES,
    R3_FAILURE_REPORT_LIMIT,
    R3_FAILURE_REPORT_TAMPERED,
    R3_OUTCOME_CLASSIFICATIONS,
    R3_OUTCOME_COMPLETE_VALID,
    R3_REPORT_KIND,
    R3_REPORT_SCHEMA_VERSION,
    R3_REPORT_STATUS_INVALID,
    R3_REPORT_STATUSES,
    R3_VALIDATION_CLASSIFICATIONS,
    R3_VALIDATION_FORGED_TRUST_CLAIM,
    R3_VALIDATION_INVALID,
    R3_VALIDATION_RESOURCE_LIMIT,
    R3_VALIDATION_TAMPERED,
    R3_VALIDATION_VALID,
    R3AcquisitionReport,
    R3ClaimReference,
    R3EvidenceSummary,
    R3MeasurementSummary,
    R3PolicyDecisionSummary,
    R3PolicySummary,
    R3ReportLimits,
    R3ReportValidationResult,
    R3SessionOutcomeSummary,
    R3SessionSummary,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue

_DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_REPORT_ID_PATTERN = re.compile(r"^r3_report_[0-9a-f]{24}$")
_FIXED_FLAGS = {
    "simulated": True,
    "offline_only": True,
    "real_filesystem_access_performed": False,
    "authenticity_verified": False,
    "hardware_attestation_available": False,
    "read_only": True,
    "advisory_only": True,
    "execution_performed": False,
    "hardware_validated": False,
    "host_access_performed": False,
    "hardware_observed": False,
    "trusted_host_observation": False,
    "grants_hardware_access": False,
}
_FLAG_KEYS = frozenset(_FIXED_FLAGS)
_NESTED_FLAG_KEYS = _FLAG_KEYS - {"real_filesystem_access_performed"}
_ISSUE_KEYS = frozenset({"code", "severity", "path", "message"})

REPORT_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "report_id",
        "report_digest",
        "report_status",
        "outcome_classification",
        "session_summary",
        "policy_summary",
        "evidence_summary",
        "measurement_summaries",
        "outcome_summaries",
        "claim_references",
        "data_state_counts",
        "failure_classifications",
        "issues",
        "reason_codes",
        "created_at",
        "metadata",
    }
    | set(_FLAG_KEYS)
)
SESSION_SUMMARY_KEYS = frozenset(
    {
        "session_id",
        "status",
        "success",
        "request_count",
        "processed_count",
        "success_count",
        "failure_count",
        "cancelled_count",
        "deadline_expired_count",
        "resource_limited_count",
        "not_executed_count",
        "reason_codes",
        "issues",
        "contract_session_id",
        "contract_session_status",
        "contract_session_capture_origin",
        "metadata",
    }
    | set(_NESTED_FLAG_KEYS)
)
POLICY_SUMMARY_KEYS = frozenset(
    {
        "policy_id",
        "policy_version",
        "approval_id",
        "decisions",
        "denial_count",
        "approval_failure_count",
        "allowed_count",
        "reason_codes",
        "metadata",
    }
    | set(_NESTED_FLAG_KEYS)
)
POLICY_DECISION_KEYS = frozenset(
    {
        "request_id",
        "decision",
        "allowed",
        "policy_id",
        "policy_version",
        "approval_id",
        "approval_status",
        "reason_codes",
        "issues",
        "metadata",
    }
    | set(_NESTED_FLAG_KEYS)
)
OUTCOME_SUMMARY_KEYS = frozenset(
    {
        "request_id",
        "index",
        "status",
        "success",
        "data_state",
        "reason_codes",
        "issues",
        "device_id",
        "source_id",
        "metric",
        "interface_id",
        "evidence_ids",
        "policy_decision",
        "policy_allowed",
        "measurement_present",
        "failed_read_measurement_present",
        "metadata",
    }
    | set(_NESTED_FLAG_KEYS)
)
MEASUREMENT_SUMMARY_KEYS = frozenset(
    {
        "evidence_id",
        "claim_ids",
        "session_id",
        "request_id",
        "device_id",
        "source_id",
        "interface_id",
        "metric",
        "timestamp",
        "value",
        "unit",
        "measurement_status",
        "provenance",
        "data_state",
        "evidence_integrity_verified",
        "traceability_status",
        "metadata",
    }
    | set(_NESTED_FLAG_KEYS)
)
EVIDENCE_SUMMARY_KEYS = frozenset(
    {
        "bundle_id",
        "session_id",
        "classification",
        "validation_valid",
        "integrity_verified",
        "digest_algorithm",
        "expected_digest",
        "actual_digest",
        "record_count",
        "claim_count",
        "reason_codes",
        "issues",
        "claim_references",
        "metadata",
    }
    | set(_NESTED_FLAG_KEYS)
)
CLAIM_REFERENCE_KEYS = frozenset(
    {
        "claim_id",
        "claim_type",
        "subject_id",
        "evidence_ids",
        "complete",
        "metadata",
    }
    | set(_NESTED_FLAG_KEYS)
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
    report: R3AcquisitionReport | None = None,
    reasons: tuple[str, ...] = (),
    metadata: dict[str, Any] | None = None,
) -> R3ReportValidationResult:
    issue_tuple = _dedupe(issues)
    reason_codes = tuple(
        dict.fromkeys(
            (
                "report." + classification,
                *reasons,
                *(issue.code for issue in issue_tuple),
            )
        )
    )
    return R3ReportValidationResult(
        valid=classification == R3_VALIDATION_VALID,
        report=report if classification == R3_VALIDATION_VALID else None,
        classification=classification,
        issues=issue_tuple,
        reason_codes=reason_codes,
        metadata=metadata or {},
    )


def _check_fixed_flags(
    raw: Mapping[str, Any], path: str, issues: list[TelemetryIssue]
) -> None:
    for name, expected in _FIXED_FLAGS.items():
        if name in raw and raw.get(name) is not expected:
            issues.append(
                _issue(
                    "safety.flag_invalid",
                    f"{path}.{name}",
                    f"{name} must be {expected!r}",
                )
            )


def _check_forged(
    raw: Mapping[str, Any], path: str, issues: list[TelemetryIssue]
) -> bool:
    try:
        findings = inspect_external_claims(raw, path=path)
    except Exception:
        findings = ()
    forged = False
    for finding in forbidden_claim_findings(findings):
        if finding.code in FORBIDDEN_CLAIM_CODES:
            forged = True
            issues.append(
                _issue(
                    finding.code,
                    finding.path,
                    "forged host/attestation/validation claim is forbidden in reporting",
                )
            )
    return forged


def _string_list(
    value: Any, path: str, issues: list[TelemetryIssue], *, maximum: int = 256
) -> list[str]:
    if not isinstance(value, (list, tuple)):
        issues.append(_issue("report.field_invalid", path, "expected a list of strings"))
        return []
    if len(value) > maximum:
        issues.append(_issue("report.field_too_many", path, "list exceeds bound"))
        value = value[:maximum]
    parsed: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item.strip() or len(item) > 128:
            issues.append(
                _issue(
                    "report.field_invalid",
                    f"{path}[{index}]",
                    "expected a bounded non-empty string",
                )
            )
            continue
        parsed.append(item)
    return parsed


def _issue_list(
    value: Any, path: str, issues: list[TelemetryIssue], *, maximum: int = 256
) -> list[dict[str, Any]]:
    if not isinstance(value, (list, tuple)):
        issues.append(_issue("report.field_invalid", path, "expected a list of issues"))
        return []
    if len(value) > maximum:
        issues.append(_issue("report.field_too_many", path, "issue list exceeds bound"))
        value = value[:maximum]
    parsed: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        item_path = f"{path}[{index}]"
        if not isinstance(item, Mapping):
            issues.append(_issue("report.field_invalid", item_path, "issue must be an object"))
            continue
        _strict_keys(item, _ISSUE_KEYS, _ISSUE_KEYS, item_path, issues)
        if not all(
            isinstance(item.get(key), str) for key in ("code", "severity", "path", "message")
        ):
            issues.append(
                _issue("report.field_invalid", item_path, "issue fields must be strings")
            )
        parsed.append(dict(item))
    return parsed


def _nonnegative_int(value: Any, path: str, issues: list[TelemetryIssue]) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        issues.append(
            _issue("report.field_invalid", path, "expected a non-negative integer")
        )
        return None
    return value


def _valid_timestamp(value: Any) -> bool:
    return value is None or (
        isinstance(value, str)
        and len(value) <= 128
        and _timestamp_moment(value) is not None
    )


def validate_r3_acquisition_report(
    payload: Any,
    *,
    limits: R3ReportLimits | None = None,
) -> R3ReportValidationResult:
    """Strictly validate an R3.6 report, its digest, ID and nested consistency."""
    if isinstance(payload, R3AcquisitionReport):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return _result(
            R3_VALIDATION_INVALID,
            [_issue("report.invalid_structure", "report", "report must be an object")],
        )
    limits = limits or R3ReportLimits()
    issues: list[TelemetryIssue] = []
    malformed = False
    forged = False
    tampered = False
    resource_limit = False
    identity_error = False
    semantic_error = False

    before = len(issues)
    _strict_keys(
        raw,
        REPORT_KEYS,
        (
            "schema_version",
            "report_id",
            "report_digest",
            "report_status",
            "outcome_classification",
            "session_summary",
            "policy_summary",
            "evidence_summary",
            "measurement_summaries",
            "outcome_summaries",
            "claim_references",
            "data_state_counts",
            "failure_classifications",
            "issues",
            "reason_codes",
            "metadata",
        ),
        "report",
        issues,
    )
    if any(issue.severity == "error" for issue in issues[before:]):
        malformed = True
    if raw.get("kind", R3_REPORT_KIND) != R3_REPORT_KIND:
        malformed = True
        issues.append(
            _issue("report.kind_invalid", "report.kind", "invalid R3 report kind")
        )
    version = raw.get("schema_version")
    if isinstance(version, bool) or version != R3_REPORT_SCHEMA_VERSION:
        malformed = True
        issues.append(
            _issue(
                "schema.unsupported_version",
                "report.schema_version",
                "schema_version must be the exact integer 1",
            )
        )
    report_id = raw.get("report_id")
    if not isinstance(report_id, str) or _REPORT_ID_PATTERN.match(report_id) is None:
        malformed = True
        issues.append(
            _issue(
                "report.id_invalid",
                "report.report_id",
                "report_id must be a deterministic r3_report_<hex> identifier",
            )
        )
    recorded_digest = raw.get("report_digest")
    digest_valid = isinstance(recorded_digest, str) and _DIGEST_PATTERN.match(
        recorded_digest
    ) is not None
    if not digest_valid:
        tampered = True
        issues.append(
            _issue(
                "report.digest_invalid",
                "report.report_digest",
                "report_digest must be a lowercase 64-character SHA-256 hex string",
            )
        )
    if raw.get("report_status") not in R3_REPORT_STATUSES:
        malformed = True
        issues.append(
            _issue(
                "report.status_invalid",
                "report.report_status",
                "unsupported report_status",
            )
        )
    if raw.get("outcome_classification") not in R3_OUTCOME_CLASSIFICATIONS:
        malformed = True
        issues.append(
            _issue(
                "report.outcome_classification_invalid",
                "report.outcome_classification",
                "unsupported outcome_classification",
            )
        )
    created_at = raw.get("created_at")
    if not _valid_timestamp(created_at):
        malformed = True
        issues.append(
            _issue(
                "report.created_at_invalid",
                "report.created_at",
                "created_at must be a timezone-aware ISO-8601 timestamp or null",
            )
        )
    metadata = _parse_metadata(raw.get("metadata"), "report.metadata", issues)
    if len(str(metadata)) > limits.max_metadata_size:
        resource_limit = True
        issues.append(
            _issue(
                "report.metadata_limit_exceeded",
                "report.metadata",
                "report metadata exceeds configured limit",
            )
        )
    _check_fixed_flags(raw, "report", issues)
    if any(issue.code == "safety.flag_invalid" for issue in issues):
        malformed = True
    if _check_forged(raw, "report", issues):
        forged = True
    raw_measurements = raw.get("measurement_summaries")
    raw_outcomes = raw.get("outcome_summaries")
    raw_claims = raw.get("claim_references")
    if not isinstance(raw_measurements, (list, tuple)):
        malformed = True
        issues.append(
            _issue(
                "report.measurements_invalid",
                "report.measurement_summaries",
                "measurement_summaries must be a list",
            )
        )
        raw_measurements = []
    if len(raw_measurements) > limits.max_measurements:
        resource_limit = True
        issues.append(
            _issue(
                "report.measurement_limit_exceeded",
                "report.measurement_summaries",
                "measurement summary count exceeds configured limit",
            )
        )
    if not isinstance(raw_outcomes, (list, tuple)):
        malformed = True
        issues.append(
            _issue(
                "report.outcomes_invalid",
                "report.outcome_summaries",
                "outcome_summaries must be a list",
            )
        )
        raw_outcomes = []
    if len(raw_outcomes) > limits.max_outcomes:
        resource_limit = True
        issues.append(
            _issue(
                "report.outcome_limit_exceeded",
                "report.outcome_summaries",
                "outcome summary count exceeds configured limit",
            )
        )
    if not isinstance(raw_claims, (list, tuple)):
        malformed = True
        issues.append(
            _issue(
                "report.claims_invalid",
                "report.claim_references",
                "claim_references must be a list",
            )
        )
        raw_claims = []
    if len(raw_claims) > limits.max_claims:
        resource_limit = True
        issues.append(
            _issue(
                "report.claim_limit_exceeded",
                "report.claim_references",
                "claim reference count exceeds configured limit",
            )
        )
    nested_issue_start = len(issues)
    session_summary = _validate_session_summary(
        raw.get("session_summary"), issues
    )
    policy_summary = _validate_policy_summary(raw.get("policy_summary"), issues)
    evidence_summary = _validate_evidence_summary(
        raw.get("evidence_summary"), limits, issues
    )
    measurement_items = [
        _validate_measurement_summary(item, index, issues)
        for index, item in enumerate(raw_measurements[: limits.max_measurements])
    ]
    outcome_items = [
        _validate_outcome_summary(item, index, issues)
        for index, item in enumerate(raw_outcomes[: limits.max_outcomes])
    ]
    claim_items = [
        _validate_claim_reference(item, index, issues)
        for index, item in enumerate(raw_claims[: limits.max_claims])
    ]
    for issue in issues[nested_issue_start:]:
        if issue.code in {
            "report.metadata_limit_exceeded",
            "report.claim_limit_exceeded",
        }:
            resource_limit = True
        else:
            malformed = True
    data_state_counts = raw.get("data_state_counts")
    actual_data_states: dict[str, int] = {state: 0 for state in R3_DATA_STATES}
    if not isinstance(data_state_counts, Mapping):
        malformed = True
        issues.append(
            _issue(
                "report.data_state_counts_invalid",
                "report.data_state_counts",
                "data_state_counts must be an object",
            )
        )
    else:
        if set(data_state_counts) - set(R3_DATA_STATES):
            malformed = True
            issues.append(
                _issue(
                    "report.data_state_counts_invalid",
                    "report.data_state_counts",
                    "data_state_counts contains unknown states",
                )
            )
        for state in R3_DATA_STATES:
            value = data_state_counts.get(state, 0)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                malformed = True
                issues.append(
                    _issue(
                        "report.data_state_counts_invalid",
                        f"report.data_state_counts.{state}",
                        "data state count must be a non-negative integer",
                    )
                )
                actual_data_states[state] = 0
            else:
                actual_data_states[state] = value
    computed_state_counts = {state: 0 for state in R3_DATA_STATES}
    for item in outcome_items:
        if isinstance(item, Mapping):
            state = item.get("data_state")
            if state in computed_state_counts:
                computed_state_counts[state] += 1
    if actual_data_states != computed_state_counts:
        semantic_error = True
        issues.append(
            _issue(
                "report.data_state_counts_inconsistent",
                "report.data_state_counts",
                "data_state_counts do not match outcome summaries",
            )
        )
    _string_list(
        raw.get("failure_classifications"),
        "report.failure_classifications",
        issues,
    )
    report_issues = _issue_list(raw.get("issues"), "report.issues", issues)
    _string_list(raw.get("reason_codes"), "report.reason_codes", issues)
    actual_digest: str | None = None
    try:
        actual_digest = compute_r3_report_digest(raw)
        encoded_size = len(canonical_r3_report_text(raw).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        actual_digest = None
        encoded_size = limits.max_report_bytes + 1
        malformed = True
        issues.append(
            _issue(
                "report.canonicalization_failed",
                "report",
                "report cannot be canonically serialized",
            )
        )
    if encoded_size > limits.max_report_bytes:
        resource_limit = True
        issues.append(
            _issue(
                "report.size_limit_exceeded",
                "report",
                "report exceeds configured canonical byte limit",
            )
        )
    if (
        actual_digest is not None
        and digest_valid
        and recorded_digest != actual_digest
    ):
        tampered = True
        issues.append(
            _issue(
                "report.digest_mismatch",
                "report.report_digest",
                "report digest does not match canonical report content",
            )
        )
    if actual_digest is not None:
        expected_id = r3_report_id_for_digest(actual_digest)
        if report_id != expected_id:
            tampered = True
            issues.append(
                _issue(
                    "report.id_mismatch",
                    "report.report_id",
                    "report_id does not match canonical report digest",
                )
            )
    session_id = (
        session_summary.get("session_id") if isinstance(session_summary, Mapping) else None
    )
    if isinstance(evidence_summary, Mapping):
        evidence_session_id = evidence_summary.get("session_id")
        if evidence_session_id is not None and evidence_session_id != session_id:
            identity_error = True
            issues.append(
                _issue(
                    "report.session_evidence_identity_mismatch",
                    "report.evidence_summary.session_id",
                    "evidence session_id does not match report session_id",
                )
            )
        evidence_valid = evidence_summary.get("validation_valid")
        evidence_classification = evidence_summary.get("classification")
        evidence_integrity = evidence_summary.get("integrity_verified")
        if (
            isinstance(evidence_valid, bool)
            and isinstance(evidence_classification, str)
            and evidence_valid != (evidence_classification == "valid_synthetic")
        ):
            semantic_error = True
            issues.append(
                _issue(
                    "report.evidence_validation_inconsistent",
                    "report.evidence_summary",
                    "validation_valid conflicts with evidence classification",
                )
            )
        if evidence_valid is True and evidence_integrity is not True:
            semantic_error = True
            issues.append(
                _issue(
                    "report.evidence_integrity_inconsistent",
                    "report.evidence_summary",
                    "valid evidence must verify integrity; authenticity remains unavailable",
                )
            )
        if evidence_summary.get("authenticity_verified") is not False:
            semantic_error = True
            issues.append(
                _issue(
                    "report.authenticity_claim_forbidden",
                    "report.evidence_summary.authenticity_verified",
                    "report cannot claim authenticity verification",
                )
            )
    claim_evidence_ids: set[str] = set()
    seen_claim_ids: set[str] = set()
    for index, item in enumerate(claim_items):
        if not isinstance(item, Mapping):
            continue
        claim_id = item.get("claim_id")
        if isinstance(claim_id, str):
            if claim_id in seen_claim_ids:
                semantic_error = True
                issues.append(
                    _issue(
                        "report.duplicate_claim_reference",
                        f"report.claim_references[{index}]",
                        "duplicate claim reference id",
                    )
                )
            seen_claim_ids.add(claim_id)
        if item.get("complete") is not True:
            semantic_error = True
            issues.append(
                _issue(
                    "report.claim_reference_incomplete",
                    f"report.claim_references[{index}]",
                    "claim-to-evidence reference must be complete in valid report content",
                )
            )
        evidence_ids = item.get("evidence_ids")
        if isinstance(evidence_ids, (list, tuple)):
            for evidence_id in evidence_ids:
                if isinstance(evidence_id, str):
                    claim_evidence_ids.add(evidence_id)
    if isinstance(evidence_summary, Mapping):
        evidence_claim_refs = evidence_summary.get("claim_references")
        if isinstance(evidence_claim_refs, (list, tuple)):
            if len(evidence_claim_refs) != len(claim_items):
                semantic_error = True
                issues.append(
                    _issue(
                        "report.claim_references_inconsistent",
                        "report.evidence_summary.claim_references",
                        "evidence summary claim references differ from report claim references",
                    )
                )
    seen_measurement_evidence: set[str] = set()
    for index, item in enumerate(measurement_items):
        if not isinstance(item, Mapping):
            continue
        evidence_id = item.get("evidence_id")
        if isinstance(evidence_id, str):
            if evidence_id in seen_measurement_evidence:
                semantic_error = True
                issues.append(
                    _issue(
                        "report.duplicate_measurement_evidence",
                        f"report.measurement_summaries[{index}]",
                        "duplicate measurement evidence_id",
                    )
                )
            seen_measurement_evidence.add(evidence_id)
            if evidence_id not in claim_evidence_ids:
                semantic_error = True
                issues.append(
                    _issue(
                        "report.measurement_untraced",
                        f"report.measurement_summaries[{index}]",
                        "reported measurement has no claim-to-evidence reference",
                    )
                )
        if item.get("session_id") != session_id:
            identity_error = True
            issues.append(
                _issue(
                    "report.measurement_session_mismatch",
                    f"report.measurement_summaries[{index}].session_id",
                    "measurement session_id does not match report session_id",
                )
            )
        if item.get("provenance") != "synthetic":
            semantic_error = True
            issues.append(
                _issue(
                    "report.measurement_provenance_invalid",
                    f"report.measurement_summaries[{index}].provenance",
                    "reported measurement provenance must remain synthetic",
                )
            )
        if item.get("data_state") != "reported":
            semantic_error = True
            issues.append(
                _issue(
                    "report.measurement_state_invalid",
                    f"report.measurement_summaries[{index}].data_state",
                    "measurement summaries must represent reported data",
                )
            )
        if item.get("measurement_status") != "valid":
            semantic_error = True
            issues.append(
                _issue(
                    "report.measurement_status_invalid",
                    f"report.measurement_summaries[{index}].measurement_status",
                    "reported measurement must have valid status",
                )
            )
        if item.get("value") is None:
            semantic_error = True
            issues.append(
                _issue(
                    "report.measurement_value_missing",
                    f"report.measurement_summaries[{index}].value",
                    "reported measurement cannot have a missing value",
                )
            )
        unit = item.get("unit")
        if not isinstance(unit, str) or unit not in KNOWN_UNIT_NAMES:
            semantic_error = True
            issues.append(
                _issue(
                    "report.measurement_unit_invalid",
                    f"report.measurement_summaries[{index}].unit",
                    "reported measurement requires a known explicit unit",
                )
            )
        if item.get("evidence_integrity_verified") is True and (
            not isinstance(evidence_summary, Mapping)
            or evidence_summary.get("integrity_verified") is not True
        ):
            semantic_error = True
            issues.append(
                _issue(
                    "report.measurement_integrity_inconsistent",
                    f"report.measurement_summaries[{index}].evidence_integrity_verified",
                    "measurement integrity flag exceeds evidence integrity verification",
                )
            )
    reported_outcomes = sum(
        1
        for item in outcome_items
        if isinstance(item, Mapping) and item.get("data_state") == "reported"
    )
    if reported_outcomes != len(measurement_items):
        semantic_error = True
        issues.append(
            _issue(
                "report.measurement_outcome_inconsistent",
                "report.measurement_summaries",
                "reported outcome count does not match measurement summary count",
            )
        )
    for index, item in enumerate(outcome_items):
        if isinstance(item, Mapping):
            if item.get("failed_read_measurement_present") is True and item.get("success") is True:
                semantic_error = True
                issues.append(
                    _issue(
                        "report.failed_read_measurement_inconsistent",
                        f"report.outcome_summaries[{index}]",
                        "successful outcome cannot mark failed-read measurement promotion",
                    )
                )
    if raw.get("report_status") == R3_REPORT_STATUS_INVALID and raw.get(
        "outcome_classification"
    ) != "invalid_report":
        semantic_error = True
        issues.append(
            _issue(
                "report.outcome_classification_inconsistent",
                "report.outcome_classification",
                "invalid report must use invalid_report outcome classification",
            )
        )
    elif raw.get("report_status") == "valid" and raw.get(
        "outcome_classification"
    ) == "invalid_report":
        semantic_error = True
        issues.append(
            _issue(
                "report.outcome_classification_inconsistent",
                "report.outcome_classification",
                "valid report cannot use invalid_report outcome classification",
            )
        )
    if forged:
        classification = R3_VALIDATION_FORGED_TRUST_CLAIM
    elif malformed:
        classification = R3_VALIDATION_INVALID
    elif tampered:
        classification = R3_VALIDATION_TAMPERED
    elif resource_limit:
        classification = R3_VALIDATION_RESOURCE_LIMIT
    elif identity_error or semantic_error:
        classification = R3_VALIDATION_INVALID
    elif any(issue.severity == "error" for issue in issues):
        classification = R3_VALIDATION_INVALID
    else:
        classification = R3_VALIDATION_VALID
    report_model: R3AcquisitionReport | None = None
    if classification == R3_VALIDATION_VALID:
        try:
            report_model = _report_from_mapping(raw)
        except Exception as error:
            return _result(
                R3_VALIDATION_INVALID,
                [
                    _issue(
                        "report.deserialization_error",
                        "report",
                        f"validated report could not be reconstructed: {type(error).__name__}",
                    )
                ],
            )
    return _result(
        classification,
        issues,
        report=report_model,
        reasons=(R3_FAILURE_REPORT_TAMPERED,) if tampered else (),
        metadata={
            "report_id": report_id if isinstance(report_id, str) else None,
            "actual_digest": actual_digest,
            "issue_count": len(report_issues),
        },
    )


def _validate_session_summary(raw: Any, issues: list[TelemetryIssue]) -> dict[str, Any] | None:
    path = "report.session_summary"
    if not isinstance(raw, Mapping):
        issues.append(_issue("report.field_invalid", path, "session summary must be an object"))
        return None
    _strict_keys(raw, SESSION_SUMMARY_KEYS, SESSION_SUMMARY_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    if not _bounded_identifier(raw.get("session_id")):
        issues.append(_issue("report.field_invalid", f"{path}.session_id", "invalid session_id"))
    if not isinstance(raw.get("status"), str) or not raw.get("status").strip():
        issues.append(_issue("report.field_invalid", f"{path}.status", "invalid session status"))
    if not isinstance(raw.get("success"), bool):
        issues.append(_issue("report.field_invalid", f"{path}.success", "success must be bool"))
    for key in (
        "request_count",
        "processed_count",
        "success_count",
        "failure_count",
        "cancelled_count",
        "deadline_expired_count",
        "resource_limited_count",
        "not_executed_count",
    ):
        _nonnegative_int(raw.get(key), f"{path}.{key}", issues)
    _string_list(raw.get("reason_codes"), f"{path}.reason_codes", issues)
    _issue_list(raw.get("issues"), f"{path}.issues", issues)
    for key in (
        "contract_session_id",
        "contract_session_status",
        "contract_session_capture_origin",
    ):
        value = raw.get(key)
        if value is not None and not _bounded_identifier(value):
            issues.append(_issue("report.field_invalid", f"{path}.{key}", "invalid optional identifier"))
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    if len(str(metadata)) > R3ReportLimits().max_metadata_size:
        issues.append(_issue("report.metadata_limit_exceeded", f"{path}.metadata", "session summary metadata exceeds bound"))
    return dict(raw)


def _validate_policy_decision_summary(
    raw: Any, index: int, issues: list[TelemetryIssue]
) -> dict[str, Any] | None:
    path = f"report.policy_summary.decisions[{index}]"
    if not isinstance(raw, Mapping):
        issues.append(_issue("report.field_invalid", path, "policy decision must be an object"))
        return None
    _strict_keys(raw, POLICY_DECISION_KEYS, POLICY_DECISION_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    if raw.get("request_id") is not None and not _bounded_identifier(raw.get("request_id")):
        issues.append(_issue("report.field_invalid", f"{path}.request_id", "invalid request_id"))
    if not isinstance(raw.get("decision"), str) or not raw.get("decision").strip():
        issues.append(_issue("report.field_invalid", f"{path}.decision", "invalid decision"))
    if not isinstance(raw.get("allowed"), bool):
        issues.append(_issue("report.field_invalid", f"{path}.allowed", "allowed must be bool"))
    for key in ("policy_id", "approval_id", "approval_status"):
        value = raw.get(key)
        if value is not None and (
            not isinstance(value, str) or len(value) > 128 or not value.strip()
        ):
            issues.append(_issue("report.field_invalid", f"{path}.{key}", "invalid optional string"))
    version = raw.get("policy_version")
    if version is not None and (
        isinstance(version, bool) or not isinstance(version, int) or version <= 0
    ):
        issues.append(_issue("report.field_invalid", f"{path}.policy_version", "invalid policy_version"))
    _string_list(raw.get("reason_codes"), f"{path}.reason_codes", issues)
    _issue_list(raw.get("issues"), f"{path}.issues", issues)
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    if len(str(metadata)) > R3ReportLimits().max_metadata_size:
        issues.append(_issue("report.metadata_limit_exceeded", f"{path}.metadata", "decision metadata exceeds bound"))
    return dict(raw)


def _validate_policy_summary(raw: Any, issues: list[TelemetryIssue]) -> dict[str, Any] | None:
    path = "report.policy_summary"
    if not isinstance(raw, Mapping):
        issues.append(_issue("report.field_invalid", path, "policy summary must be an object"))
        return None
    _strict_keys(raw, POLICY_SUMMARY_KEYS, POLICY_SUMMARY_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    for key in ("policy_id", "approval_id"):
        value = raw.get(key)
        if value is not None and not _bounded_identifier(value):
            issues.append(_issue("report.field_invalid", f"{path}.{key}", "invalid identifier"))
    version = raw.get("policy_version")
    if version is not None and (
        isinstance(version, bool) or not isinstance(version, int) or version <= 0
    ):
        issues.append(_issue("report.field_invalid", f"{path}.policy_version", "invalid policy_version"))
    decisions = raw.get("decisions")
    if not isinstance(decisions, (list, tuple)):
        issues.append(_issue("report.field_invalid", f"{path}.decisions", "decisions must be a list"))
    else:
        for index, decision in enumerate(decisions[:256]):
            _validate_policy_decision_summary(decision, index, issues)
        if len(decisions) > 256:
            issues.append(_issue("report.field_too_many", f"{path}.decisions", "too many policy decisions"))
    for key in ("denial_count", "approval_failure_count", "allowed_count"):
        _nonnegative_int(raw.get(key), f"{path}.{key}", issues)
    _string_list(raw.get("reason_codes"), f"{path}.reason_codes", issues)
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    if len(str(metadata)) > R3ReportLimits().max_metadata_size:
        issues.append(_issue("report.metadata_limit_exceeded", f"{path}.metadata", "policy metadata exceeds bound"))
    return dict(raw)


def _validate_claim_reference(
    raw: Any, index: int, issues: list[TelemetryIssue]
) -> dict[str, Any] | None:
    path = f"report.claim_references[{index}]"
    if not isinstance(raw, Mapping):
        issues.append(_issue("report.field_invalid", path, "claim reference must be an object"))
        return None
    _strict_keys(raw, CLAIM_REFERENCE_KEYS, CLAIM_REFERENCE_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    for key in ("claim_id", "claim_type", "subject_id"):
        if not _bounded_identifier(raw.get(key)):
            issues.append(_issue("report.field_invalid", f"{path}.{key}", "invalid identifier"))
    evidence_ids = raw.get("evidence_ids")
    if not isinstance(evidence_ids, (list, tuple)):
        issues.append(_issue("report.field_invalid", f"{path}.evidence_ids", "evidence_ids must be a list"))
    else:
        seen: set[str] = set()
        for item_index, item in enumerate(evidence_ids[:256]):
            if not _bounded_identifier(item):
                issues.append(
                    _issue(
                        "report.field_invalid",
                        f"{path}.evidence_ids[{item_index}]",
                        "invalid evidence identifier",
                    )
                )
            elif item in seen:
                issues.append(
                    _issue(
                        "report.field_invalid",
                        f"{path}.evidence_ids[{item_index}]",
                        "duplicate evidence identifier",
                    )
                )
            else:
                seen.add(item)
    if not isinstance(raw.get("complete"), bool):
        issues.append(_issue("report.field_invalid", f"{path}.complete", "complete must be bool"))
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    if len(str(metadata)) > R3ReportLimits().max_metadata_size:
        issues.append(
            _issue("report.metadata_limit_exceeded", f"{path}.metadata", "claim metadata exceeds bound")
        )
    return dict(raw)


def _validate_evidence_summary(
    raw: Any, limits: R3ReportLimits, issues: list[TelemetryIssue]
) -> dict[str, Any] | None:
    path = "report.evidence_summary"
    if not isinstance(raw, Mapping):
        issues.append(_issue("report.field_invalid", path, "evidence summary must be an object"))
        return None
    _strict_keys(raw, EVIDENCE_SUMMARY_KEYS, EVIDENCE_SUMMARY_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    for key in ("bundle_id", "session_id"):
        value = raw.get(key)
        if value is not None and not _bounded_identifier(value):
            issues.append(_issue("report.field_invalid", f"{path}.{key}", "invalid optional identifier"))
    if not isinstance(raw.get("classification"), str) or not raw.get("classification").strip():
        issues.append(_issue("report.field_invalid", f"{path}.classification", "invalid classification"))
    for key in ("validation_valid", "integrity_verified"):
        if not isinstance(raw.get(key), bool):
            issues.append(_issue("report.field_invalid", f"{path}.{key}", f"{key} must be bool"))
    if raw.get("authenticity_verified") is not False:
        issues.append(
            _issue("report.authenticity_claim_forbidden", f"{path}.authenticity_verified", "authenticity must remain false")
        )
    if raw.get("hardware_attestation_available") is not False:
        issues.append(
            _issue(
                "report.hardware_attestation_claim_forbidden",
                f"{path}.hardware_attestation_available",
                "hardware attestation availability must remain false",
            )
        )
    digest_algorithm = raw.get("digest_algorithm")
    if digest_algorithm is not None and digest_algorithm != "sha256":
        issues.append(
            _issue("report.field_invalid", f"{path}.digest_algorithm", "unsupported digest algorithm")
        )
    for key in ("expected_digest", "actual_digest"):
        value = raw.get(key)
        if value is not None and (
            not isinstance(value, str) or _DIGEST_PATTERN.match(value) is None
        ):
            issues.append(
                _issue("report.field_invalid", f"{path}.{key}", "invalid SHA-256 digest")
            )
    for key in ("record_count", "claim_count"):
        _nonnegative_int(raw.get(key), f"{path}.{key}", issues)
    _string_list(raw.get("reason_codes"), f"{path}.reason_codes", issues)
    _issue_list(raw.get("issues"), f"{path}.issues", issues)
    claim_refs = raw.get("claim_references")
    if not isinstance(claim_refs, (list, tuple)):
        issues.append(
            _issue("report.field_invalid", f"{path}.claim_references", "claim_references must be a list")
        )
    else:
        for index, item in enumerate(claim_refs[: limits.max_claims]):
            _validate_claim_reference(item, index, issues)
        if len(claim_refs) > limits.max_claims:
            issues.append(
                _issue(
                    "report.claim_limit_exceeded",
                    f"{path}.claim_references",
                    "evidence claim reference count exceeds configured limit",
                )
            )
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    if len(str(metadata)) > limits.max_metadata_size:
        issues.append(
            _issue("report.metadata_limit_exceeded", f"{path}.metadata", "evidence metadata exceeds bound")
        )
    return dict(raw)


def _valid_measurement_value(value: Any) -> bool:
    if value is None or isinstance(value, bool):
        return True
    if isinstance(value, int):
        return value.bit_length() <= 256
    if isinstance(value, float):
        return math.isfinite(value)
    if isinstance(value, str):
        return len(value) <= 512 and not any(
            ord(char) < 32 and char not in "\t\n\r" for char in value
        )
    return False


def _validate_measurement_summary(
    raw: Any, index: int, issues: list[TelemetryIssue]
) -> dict[str, Any] | None:
    path = f"report.measurement_summaries[{index}]"
    if not isinstance(raw, Mapping):
        issues.append(_issue("report.field_invalid", path, "measurement summary must be an object"))
        return None
    _strict_keys(raw, MEASUREMENT_SUMMARY_KEYS, MEASUREMENT_SUMMARY_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    if not _bounded_identifier(raw.get("evidence_id")):
        issues.append(_issue("report.field_invalid", f"{path}.evidence_id", "invalid evidence_id"))
    claim_ids = raw.get("claim_ids")
    if not isinstance(claim_ids, (list, tuple)):
        issues.append(_issue("report.field_invalid", f"{path}.claim_ids", "claim_ids must be a list"))
    else:
        for item_index, item in enumerate(claim_ids[:256]):
            if not _bounded_identifier(item):
                issues.append(
                    _issue(
                        "report.field_invalid",
                        f"{path}.claim_ids[{item_index}]",
                        "invalid claim identifier",
                    )
                )
    for key in ("session_id", "device_id", "source_id"):
        if not _bounded_identifier(raw.get(key)):
            issues.append(_issue("report.field_invalid", f"{path}.{key}", "invalid identifier"))
    for key in ("request_id", "interface_id"):
        value = raw.get(key)
        if value is not None and not _bounded_identifier(value):
            issues.append(_issue("report.field_invalid", f"{path}.{key}", "invalid optional identifier"))
    metric = raw.get("metric")
    if not isinstance(metric, str) or not metric or len(metric) > 128:
        issues.append(_issue("report.field_invalid", f"{path}.metric", "invalid metric"))
    timestamp = raw.get("timestamp")
    if timestamp is None or not _valid_timestamp(timestamp):
        issues.append(_issue("report.field_invalid", f"{path}.timestamp", "valid timestamp required"))
    if not _valid_measurement_value(raw.get("value")):
        issues.append(_issue("report.field_invalid", f"{path}.value", "invalid measurement value"))
    unit = raw.get("unit")
    if unit is not None and (not isinstance(unit, str) or unit not in KNOWN_UNIT_NAMES):
        issues.append(_issue("report.field_invalid", f"{path}.unit", "invalid unit"))
    for key in ("measurement_status", "provenance", "data_state", "traceability_status"):
        value = raw.get(key)
        if not isinstance(value, str) or not value.strip() or len(value) > 128:
            issues.append(_issue("report.field_invalid", f"{path}.{key}", "invalid string field"))
    data_state = raw.get("data_state")
    if data_state not in R3_DATA_STATES:
        issues.append(_issue("report.field_invalid", f"{path}.data_state", "invalid data state"))
    if not isinstance(raw.get("evidence_integrity_verified"), bool):
        issues.append(
            _issue("report.field_invalid", f"{path}.evidence_integrity_verified", "must be bool")
        )
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    if len(str(metadata)) > R3ReportLimits().max_metadata_size:
        issues.append(
            _issue("report.metadata_limit_exceeded", f"{path}.metadata", "measurement metadata exceeds bound")
        )
    return dict(raw)


def _validate_outcome_summary(
    raw: Any, index: int, issues: list[TelemetryIssue]
) -> dict[str, Any] | None:
    path = f"report.outcome_summaries[{index}]"
    if not isinstance(raw, Mapping):
        issues.append(_issue("report.field_invalid", path, "outcome summary must be an object"))
        return None
    _strict_keys(raw, OUTCOME_SUMMARY_KEYS, OUTCOME_SUMMARY_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    if raw.get("request_id") is not None and not _bounded_identifier(raw.get("request_id")):
        issues.append(_issue("report.field_invalid", f"{path}.request_id", "invalid request_id"))
    _nonnegative_int(raw.get("index"), f"{path}.index", issues)
    if not isinstance(raw.get("status"), str) or not raw.get("status").strip():
        issues.append(_issue("report.field_invalid", f"{path}.status", "invalid status"))
    if not isinstance(raw.get("success"), bool):
        issues.append(_issue("report.field_invalid", f"{path}.success", "success must be bool"))
    if raw.get("data_state") not in R3_DATA_STATES:
        issues.append(_issue("report.field_invalid", f"{path}.data_state", "invalid data state"))
    _string_list(raw.get("reason_codes"), f"{path}.reason_codes", issues)
    _issue_list(raw.get("issues"), f"{path}.issues", issues)
    for key in ("device_id", "source_id", "metric", "interface_id"):
        value = raw.get(key)
        if value is not None and (
            not isinstance(value, str) or not value.strip() or len(value) > 128
        ):
            issues.append(_issue("report.field_invalid", f"{path}.{key}", "invalid optional string"))
    evidence_ids = raw.get("evidence_ids")
    if not isinstance(evidence_ids, (list, tuple)):
        issues.append(_issue("report.field_invalid", f"{path}.evidence_ids", "must be a list"))
    else:
        for item_index, item in enumerate(evidence_ids[:256]):
            if not _bounded_identifier(item):
                issues.append(
                    _issue(
                        "report.field_invalid",
                        f"{path}.evidence_ids[{item_index}]",
                        "invalid evidence identifier",
                    )
                )
    if raw.get("policy_decision") is not None and (
        not isinstance(raw.get("policy_decision"), str) or len(raw.get("policy_decision")) > 128
    ):
        issues.append(_issue("report.field_invalid", f"{path}.policy_decision", "invalid policy decision"))
    if raw.get("policy_allowed") is not None and not isinstance(raw.get("policy_allowed"), bool):
        issues.append(_issue("report.field_invalid", f"{path}.policy_allowed", "must be bool"))
    for key in ("measurement_present", "failed_read_measurement_present"):
        if not isinstance(raw.get(key), bool):
            issues.append(_issue("report.field_invalid", f"{path}.{key}", "must be bool"))
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    if len(str(metadata)) > R3ReportLimits().max_metadata_size:
        issues.append(
            _issue("report.metadata_limit_exceeded", f"{path}.metadata", "outcome metadata exceeds bound")
        )
    return dict(raw)


def _issue_from_mapping(item: Mapping[str, Any]) -> TelemetryIssue:
    return TelemetryIssue(
        item["code"], item["severity"], item["path"], item["message"]
    )


def _claim_ref_from_mapping(raw: Mapping[str, Any]) -> R3ClaimReference:
    return R3ClaimReference(
        claim_id=raw["claim_id"],
        claim_type=raw["claim_type"],
        subject_id=raw["subject_id"],
        evidence_ids=tuple(raw["evidence_ids"]),
        complete=raw["complete"],
        metadata=raw.get("metadata", {}),
    )


def _session_from_mapping(raw: Mapping[str, Any]) -> R3SessionSummary:
    return R3SessionSummary(
        session_id=raw["session_id"],
        status=raw["status"],
        success=raw["success"],
        request_count=raw["request_count"],
        processed_count=raw["processed_count"],
        success_count=raw["success_count"],
        failure_count=raw["failure_count"],
        cancelled_count=raw["cancelled_count"],
        deadline_expired_count=raw["deadline_expired_count"],
        resource_limited_count=raw["resource_limited_count"],
        not_executed_count=raw["not_executed_count"],
        reason_codes=tuple(raw["reason_codes"]),
        issues=tuple(_issue_from_mapping(item) for item in raw["issues"]),
        contract_session_id=raw.get("contract_session_id"),
        contract_session_status=raw.get("contract_session_status"),
        contract_session_capture_origin=raw.get("contract_session_capture_origin"),
        metadata=raw.get("metadata", {}),
    )


def _policy_from_mapping(raw: Mapping[str, Any]) -> R3PolicySummary:
    decisions = tuple(
        R3PolicyDecisionSummary(
            request_id=item.get("request_id"),
            decision=item["decision"],
            allowed=item["allowed"],
            policy_id=item.get("policy_id"),
            policy_version=item.get("policy_version"),
            approval_id=item.get("approval_id"),
            approval_status=item.get("approval_status"),
            reason_codes=tuple(item["reason_codes"]),
            issues=tuple(_issue_from_mapping(issue) for issue in item["issues"]),
            metadata=item.get("metadata", {}),
        )
        for item in raw["decisions"]
    )
    return R3PolicySummary(
        policy_id=raw.get("policy_id"),
        policy_version=raw.get("policy_version"),
        approval_id=raw.get("approval_id"),
        decisions=decisions,
        denial_count=raw["denial_count"],
        approval_failure_count=raw["approval_failure_count"],
        allowed_count=raw["allowed_count"],
        reason_codes=tuple(raw["reason_codes"]),
        metadata=raw.get("metadata", {}),
    )


def _evidence_from_mapping(raw: Mapping[str, Any]) -> R3EvidenceSummary:
    references = tuple(
        _claim_ref_from_mapping(item) for item in raw["claim_references"]
    )
    return R3EvidenceSummary(
        bundle_id=raw.get("bundle_id"),
        session_id=raw.get("session_id"),
        classification=raw["classification"],
        validation_valid=raw["validation_valid"],
        integrity_verified=raw["integrity_verified"],
        digest_algorithm=raw.get("digest_algorithm"),
        expected_digest=raw.get("expected_digest"),
        actual_digest=raw.get("actual_digest"),
        record_count=raw["record_count"],
        claim_count=raw["claim_count"],
        reason_codes=tuple(raw["reason_codes"]),
        issues=tuple(_issue_from_mapping(item) for item in raw["issues"]),
        claim_references=references,
        metadata=raw.get("metadata", {}),
    )


def _measurement_from_mapping(raw: Mapping[str, Any]) -> R3MeasurementSummary:
    return R3MeasurementSummary(
        evidence_id=raw["evidence_id"],
        claim_ids=tuple(raw["claim_ids"]),
        session_id=raw["session_id"],
        request_id=raw.get("request_id"),
        device_id=raw["device_id"],
        source_id=raw["source_id"],
        interface_id=raw.get("interface_id"),
        metric=raw["metric"],
        timestamp=raw["timestamp"],
        value=raw.get("value"),
        unit=raw.get("unit"),
        measurement_status=raw["measurement_status"],
        provenance=raw["provenance"],
        data_state=raw["data_state"],
        evidence_integrity_verified=raw["evidence_integrity_verified"],
        traceability_status=raw["traceability_status"],
        metadata=raw.get("metadata", {}),
    )


def _outcome_from_mapping(raw: Mapping[str, Any]) -> R3SessionOutcomeSummary:
    return R3SessionOutcomeSummary(
        request_id=raw.get("request_id"),
        index=raw["index"],
        status=raw["status"],
        success=raw["success"],
        data_state=raw["data_state"],
        reason_codes=tuple(raw["reason_codes"]),
        issues=tuple(_issue_from_mapping(item) for item in raw["issues"]),
        device_id=raw.get("device_id"),
        source_id=raw.get("source_id"),
        metric=raw.get("metric"),
        interface_id=raw.get("interface_id"),
        evidence_ids=tuple(raw["evidence_ids"]),
        policy_decision=raw.get("policy_decision"),
        policy_allowed=raw.get("policy_allowed"),
        measurement_present=raw["measurement_present"],
        failed_read_measurement_present=raw["failed_read_measurement_present"],
        metadata=raw.get("metadata", {}),
    )


def _report_from_mapping(raw: Mapping[str, Any]) -> R3AcquisitionReport:
    return R3AcquisitionReport(
        report_id=raw["report_id"],
        report_digest=raw["report_digest"],
        session_summary=_session_from_mapping(raw["session_summary"]),
        policy_summary=_policy_from_mapping(raw["policy_summary"]),
        evidence_summary=_evidence_from_mapping(raw["evidence_summary"]),
        measurement_summaries=tuple(
            _measurement_from_mapping(item)
            for item in raw["measurement_summaries"]
        ),
        outcome_summaries=tuple(
            _outcome_from_mapping(item) for item in raw["outcome_summaries"]
        ),
        claim_references=tuple(
            _claim_ref_from_mapping(item) for item in raw["claim_references"]
        ),
        report_status=raw["report_status"],
        outcome_classification=raw["outcome_classification"],
        data_state_counts=raw["data_state_counts"],
        failure_classifications=tuple(raw["failure_classifications"]),
        issues=tuple(_issue_from_mapping(item) for item in raw["issues"]),
        reason_codes=tuple(raw["reason_codes"]),
        created_at=raw.get("created_at"),
        metadata=raw.get("metadata", {}),
    )
