"""Strict R3.5 synthetic evidence and integrity-attestation validation."""

from collections.abc import Mapping
import json
import math
import re
from typing import Any

from batteryos.acquisition_policy.validation import (
    _bounded_text,
    _parse_metadata,
    _timestamp_moment,
)
from batteryos.attestation.canonicalization import (
    compute_evidence_digest,
    canonical_json_text,
)
from batteryos.attestation.models import (
    EVIDENCE_ATTESTATION_KIND,
    EVIDENCE_ATTESTATION_SCOPE,
    EVIDENCE_BUNDLE_KIND,
    EVIDENCE_CANONICALIZATION,
    EVIDENCE_CLAIM_KIND,
    EVIDENCE_CLAIM_TYPES,
    EVIDENCE_CONFLICTING_IDENTITY,
    EVIDENCE_DIGEST_ALGORITHM,
    EVIDENCE_DIGEST_MISMATCH,
    EVIDENCE_DUPLICATE_RECORD,
    EVIDENCE_FORGED_TRUST_CLAIM,
    EVIDENCE_FUTURE_HARDWARE_ATTESTATION_REQUIRED,
    EVIDENCE_INCOMPLETE,
    EVIDENCE_INVALID_MALFORMED,
    EVIDENCE_INVALID_PROVENANCE,
    EVIDENCE_LIMITATION_NOTE,
    EVIDENCE_MISSING_RECORD,
    EVIDENCE_RECORD_KIND,
    EVIDENCE_RESOURCE_LIMIT_EXCEEDED,
    EVIDENCE_SCHEMA_VERSION,
    EVIDENCE_STALE_OR_INCONSISTENT,
    EVIDENCE_UNVERIFIABLE,
    EVIDENCE_VALID_SYNTHETIC,
    EvidenceAttestation,
    EvidenceBundle,
    EvidenceClaimTrace,
    EvidenceLimits,
    EvidenceValidationResult,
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
from batteryos.telemetry.linux_validation.model import TelemetryIssue

MAX_EVIDENCE_TEXT = 512
MAX_EVIDENCE_STATEMENT = 512
_DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_SOURCE_STATUSES = (
    "complete",
    "partial",
    "failed",
    "cancelled",
    "deadline_expired",
    "empty",
    "invalid",
)
_INCOMPLETE_SOURCE_STATUSES = frozenset(
    {"partial", "cancelled", "deadline_expired", "empty"}
)
_INVALID_SOURCE_STATUSES = frozenset({"failed", "invalid"})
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

RECORD_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "evidence_id",
        "session_id",
        "request_id",
        "device_id",
        "source_id",
        "interface_id",
        "metric",
        "timestamp",
        "value",
        "unit",
        "status",
        "provenance",
        "metadata",
    }
    | set(_FLAG_KEYS)
)
CLAIM_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "claim_id",
        "claim_type",
        "subject_id",
        "evidence_ids",
        "statement",
        "metadata",
    }
    | set(_FLAG_KEYS)
)
BUNDLE_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "bundle_id",
        "session_id",
        "records",
        "claims",
        "digest_algorithm",
        "canonicalization",
        "digest",
        "source_kind",
        "source_session_status",
        "source_session_success",
        "source_simulated",
        "source_collection_valid",
        "collection_issue_codes",
        "expected_record_count",
        "expected_record_ids",
        "session_start_timestamp",
        "session_end_timestamp",
        "created_at",
        "metadata",
    }
    | set(_FLAG_KEYS)
)
ATTESTATION_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "attestation_id",
        "bundle_id",
        "evidence_digest",
        "digest_algorithm",
        "scope",
        "issuer_label",
        "created_at",
        "metadata",
        "synthetic",
        "integrity_only",
    }
    | set(_FLAG_KEYS)
)


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _dedupe(issues: list[TelemetryIssue]) -> tuple[TelemetryIssue, ...]:
    unique: dict[tuple[str, str, str, str], TelemetryIssue] = {}
    for issue in issues:
        unique.setdefault((issue.code, issue.severity, issue.path, issue.message), issue)
    return tuple(unique.values())


def _unique(values: Any) -> tuple[str, ...]:
    return tuple(dict.fromkeys(value for value in values if value))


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


def _check_forged_claims(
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
                    "forged host/attestation/validation claim is forbidden in synthetic evidence",
                )
            )
    return forged


def _valid_evidence_value(
    value: Any, path: str, issues: list[TelemetryIssue], max_string: int
) -> bool:
    if value is None:
        return True
    if isinstance(value, bool):
        return True
    if isinstance(value, int):
        if value.bit_length() > 256:
            issues.append(
                _issue("evidence.value_overflow", path, "evidence integer is too large")
            )
            return False
        return True
    if isinstance(value, float):
        if not math.isfinite(value):
            issues.append(
                _issue("evidence.value_non_finite", path, "evidence float must be finite")
            )
            return False
        return True
    if isinstance(value, str):
        if len(value) > max_string or any(
            ord(char) < 32 and char not in "\t\n\r" for char in value
        ):
            issues.append(
                _issue(
                    "evidence.value_invalid",
                    path,
                    "evidence text is oversized or contains control characters",
                )
            )
            return False
        return True
    issues.append(
        _issue(
            "evidence.value_invalid",
            path,
            f"evidence value type {type(value).__name__} is not a JSON scalar",
        )
    )
    return False


def _validation_result(
    classification: str,
    issues: list[TelemetryIssue],
    *,
    reasons: tuple[str, ...] = (),
    integrity_verified: bool = False,
    bundle_id: str | None = None,
    attestation_id: str | None = None,
    digest_algorithm: str | None = None,
    expected_digest: str | None = None,
    actual_digest: str | None = None,
    claim_traces: tuple[EvidenceClaimTrace, ...] = (),
    metadata: dict[str, Any] | None = None,
) -> EvidenceValidationResult:
    issue_tuple = _dedupe(issues)
    reason_codes = _unique(
        (
            "evidence." + classification,
            *reasons,
            *(issue.code for issue in issue_tuple),
        )
    )
    result_metadata = {
        "limitation": EVIDENCE_LIMITATION_NOTE,
        "integrity_scope": "sha256_canonical_synthetic_only",
        "authenticity": "unavailable",
        "hardware_attestation": "future_required",
    }
    if metadata:
        result_metadata.update(metadata)
    return EvidenceValidationResult(
        valid=classification == EVIDENCE_VALID_SYNTHETIC,
        classification=classification,
        integrity_verified=integrity_verified,
        reason_codes=reason_codes,
        issues=issue_tuple,
        bundle_id=bundle_id,
        attestation_id=attestation_id,
        digest_algorithm=digest_algorithm,
        expected_digest=expected_digest,
        actual_digest=actual_digest,
        claim_traces=claim_traces,
        metadata=result_metadata,
    )


def _invalid_structure_result(
    message: str, *, path: str = "evidence_bundle"
) -> EvidenceValidationResult:
    return _validation_result(
        EVIDENCE_INVALID_MALFORMED,
        [_issue("evidence.invalid_structure", path, message)],
        bundle_id=None,
    )


def validate_evidence_bundle(
    payload: Any,
    *,
    expected_digest: str | None = None,
    limits: EvidenceLimits | None = None,
    require_authenticity: bool = False,
) -> EvidenceValidationResult:
    """Validate synthetic evidence integrity/consistency; never authenticity."""
    if isinstance(payload, EvidenceBundle):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return _invalid_structure_result("evidence bundle must be an object")
    limits = limits or EvidenceLimits()
    issues: list[TelemetryIssue] = []
    reasons: list[str] = []
    malformed = False
    forged = False
    resource_limit = False
    invalid_provenance = False
    conflicting = False
    duplicate = False
    missing = False
    stale = False
    incomplete = False
    unverifiable = False
    digest_mismatch = False

    before = len(issues)
    _strict_keys(
        raw,
        BUNDLE_KEYS,
        ("schema_version", "bundle_id", "records", "claims"),
        "bundle",
        issues,
    )
    if any(issue.severity == "error" for issue in issues[before:]):
        malformed = True
    if raw.get("kind", EVIDENCE_BUNDLE_KIND) != EVIDENCE_BUNDLE_KIND:
        malformed = True
        issues.append(
            _issue("evidence.kind_invalid", "bundle.kind", "invalid evidence bundle kind")
        )
    version = raw.get("schema_version")
    if isinstance(version, bool) or version != EVIDENCE_SCHEMA_VERSION:
        malformed = True
        issues.append(
            _issue(
                "schema.unsupported_version",
                "bundle.schema_version",
                "schema_version must be the exact integer 1",
            )
        )
    bundle_id = raw.get("bundle_id")
    if not _bounded_identifier(bundle_id):
        malformed = True
        issues.append(
            _issue(
                "evidence.bundle_id_invalid",
                "bundle.bundle_id",
                "bundle_id must be an opaque bounded identifier",
            )
        )
        bundle_id = None
    session_id = raw.get("session_id")
    if not _bounded_identifier(session_id):
        malformed = True
        issues.append(
            _issue(
                "evidence.session_id_invalid",
                "bundle.session_id",
                "session_id must be an opaque bounded identifier",
            )
        )
        session_id = None
    digest_algorithm = raw.get("digest_algorithm")
    if digest_algorithm != EVIDENCE_DIGEST_ALGORITHM:
        malformed = True
        issues.append(
            _issue(
                "evidence.digest_algorithm_invalid",
                "bundle.digest_algorithm",
                "digest_algorithm must be sha256",
            )
        )
    canonicalization = raw.get("canonicalization")
    if canonicalization != EVIDENCE_CANONICALIZATION:
        malformed = True
        issues.append(
            _issue(
                "evidence.canonicalization_invalid",
                "bundle.canonicalization",
                "unsupported evidence canonicalization",
            )
        )
    for name in (
        "source_session_success",
        "source_simulated",
        "source_collection_valid",
    ):
        if not isinstance(raw.get(name, True), bool):
            malformed = True
            issues.append(
                _issue(
                    "evidence.source_flag_invalid",
                    f"bundle.{name}",
                    f"{name} must be a boolean",
                )
            )
    source_status = raw.get("source_session_status")
    if source_status not in _SOURCE_STATUSES:
        malformed = True
        issues.append(
            _issue(
                "evidence.source_status_invalid",
                "bundle.source_session_status",
                f"unsupported source session status {source_status!r}",
            )
        )
    source_kind = raw.get("source_kind")
    if not isinstance(source_kind, str) or not source_kind.strip() or len(source_kind) > 128:
        malformed = True
        issues.append(
            _issue(
                "evidence.source_kind_invalid",
                "bundle.source_kind",
                "source_kind must be a bounded non-empty string",
            )
        )
    created_at = _validate_timestamp(
        raw.get("created_at"), "bundle.created_at", issues, required=False
    )
    start_timestamp = _validate_timestamp(
        raw.get("session_start_timestamp"),
        "bundle.session_start_timestamp",
        issues,
        required=False,
    )
    end_timestamp = _validate_timestamp(
        raw.get("session_end_timestamp"),
        "bundle.session_end_timestamp",
        issues,
        required=False,
    )
    if start_timestamp is not None and end_timestamp is not None:
        start_moment = _timestamp_moment(start_timestamp)
        end_moment = _timestamp_moment(end_timestamp)
        if start_moment is not None and end_moment is not None and end_moment < start_moment:
            stale = True
            issues.append(
                _issue(
                    "evidence.session_bounds_invalid",
                    "bundle.session_end_timestamp",
                    "session_end_timestamp must not precede session_start_timestamp",
                )
            )
    metadata = _parse_metadata(raw.get("metadata"), "bundle.metadata", issues)
    if len(str(metadata)) > limits.max_metadata_size:
        resource_limit = True
        issues.append(
            _issue(
                "evidence.metadata_limit_exceeded",
                "bundle.metadata",
                "bundle metadata exceeds configured size limit",
            )
        )
    _check_fixed_flags(raw, "bundle", issues)
    if any(issue.code == "safety.flag_invalid" for issue in issues):
        malformed = True
    if _check_forged_claims(raw, "bundle", issues):
        forged = True
    raw_records = raw.get("records")
    raw_claims = raw.get("claims")
    if not isinstance(raw_records, (list, tuple)):
        malformed = True
        issues.append(
            _issue(
                "evidence.records_invalid",
                "bundle.records",
                "records must be a list",
            )
        )
        raw_records = []
    if len(raw_records) > limits.max_records:
        resource_limit = True
        issues.append(
            _issue(
                "evidence.record_limit_exceeded",
                "bundle.records",
                f"bundle exceeds {limits.max_records} records",
            )
        )
    if not isinstance(raw_claims, (list, tuple)):
        malformed = True
        issues.append(
            _issue(
                "evidence.claims_invalid",
                "bundle.claims",
                "claims must be a list",
            )
        )
        raw_claims = []
    if len(raw_claims) > limits.max_claims:
        resource_limit = True
        issues.append(
            _issue(
                "evidence.claim_limit_exceeded",
                "bundle.claims",
                f"bundle exceeds {limits.max_claims} claims",
            )
        )
    try:
        encoded_size = len(canonical_json_text(raw).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        encoded_size = limits.max_bundle_bytes + 1
        malformed = True
        issues.append(
            _issue(
                "evidence.canonicalization_failed",
                "bundle",
                "bundle cannot be canonically serialized",
            )
        )
    if encoded_size > limits.max_bundle_bytes:
        resource_limit = True
        issues.append(
            _issue(
                "evidence.bundle_limit_exceeded",
                "bundle",
                f"bundle exceeds {limits.max_bundle_bytes} canonical bytes",
            )
        )
    record_infos: list[dict[str, Any]] = []
    record_ids: list[str] = []
    for index, raw_record in enumerate(raw_records):
        info, errors = _validate_record_entry(
            raw_record, index, limits, issues
        )
        if "malformed" in errors:
            malformed = True
        if "forged" in errors:
            forged = True
        if "resource" in errors:
            resource_limit = True
        if "invalid_provenance" in errors:
            invalid_provenance = True
        if "incomplete" in errors:
            incomplete = True
        if info is not None:
            record_ids.append(info["evidence_id"])
            record_infos.append(info)
    seen_record_ids: set[str] = set()
    for evidence_id in record_ids:
        if evidence_id in seen_record_ids:
            duplicate = True
            issues.append(
                _issue(
                    "evidence.duplicate_record",
                    "bundle.records",
                    f"duplicate evidence_id {evidence_id!r}",
                )
            )
        seen_record_ids.add(evidence_id)
    expected_ids_raw = raw.get("expected_record_ids", [])
    expected_record_ids: list[str] = []
    if not isinstance(expected_ids_raw, (list, tuple)):
        malformed = True
        issues.append(
            _issue(
                "evidence.expected_ids_invalid",
                "bundle.expected_record_ids",
                "expected_record_ids must be a list",
            )
        )
    else:
        if len(expected_ids_raw) > limits.max_records:
            resource_limit = True
            issues.append(
                _issue(
                    "evidence.record_limit_exceeded",
                    "bundle.expected_record_ids",
                    "expected_record_ids exceeds record limit",
                )
            )
        for index, expected_id in enumerate(expected_ids_raw):
            if not _bounded_identifier(expected_id):
                malformed = True
                issues.append(
                    _issue(
                        "evidence.expected_id_invalid",
                        f"bundle.expected_record_ids[{index}]",
                        "expected record id must be a bounded identifier",
                    )
                )
            else:
                expected_record_ids.append(expected_id)
    expected_record_count = raw.get("expected_record_count")
    if expected_record_count is not None:
        if (
            isinstance(expected_record_count, bool)
            or not isinstance(expected_record_count, int)
            or expected_record_count < 0
        ):
            malformed = True
            issues.append(
                _issue(
                    "evidence.expected_count_invalid",
                    "bundle.expected_record_count",
                    "expected_record_count must be a non-negative integer or null",
                )
            )
            expected_record_count = None
        elif expected_record_count > limits.max_records:
            resource_limit = True
            issues.append(
                _issue(
                    "evidence.record_limit_exceeded",
                    "bundle.expected_record_count",
                    "expected_record_count exceeds record limit",
                )
            )
    expected_id_set = set(expected_record_ids)
    record_id_set = set(record_ids)
    missing_expected_ids = expected_id_set - record_id_set
    if missing_expected_ids:
        missing = True
        issues.append(
            _issue(
                "evidence.missing_record",
                "bundle.records",
                f"missing expected evidence records: {sorted(missing_expected_ids)}",
            )
        )
    extra_ids = record_id_set - expected_id_set if expected_id_set else set()
    if extra_ids:
        stale = True
        issues.append(
            _issue(
                "evidence.unexpected_record",
                "bundle.records",
                f"unexpected evidence record ids: {sorted(extra_ids)}",
            )
        )
    if expected_record_count is not None:
        if len(record_ids) < expected_record_count:
            missing = True
            issues.append(
                _issue(
                    "evidence.missing_record",
                    "bundle.records",
                    "record count is below expected_record_count",
                )
            )
        elif len(record_ids) > expected_record_count:
            stale = True
            issues.append(
                _issue(
                    "evidence.unexpected_record",
                    "bundle.records",
                    "record count is above expected_record_count",
                )
            )
    normalized_expected_ids = tuple(dict.fromkeys(expected_record_ids))
    source_to_device: dict[str, str] = {}
    device_to_source: dict[str, str] = {}
    measurement_identities: dict[tuple[str, str, str, str], tuple[Any, Any]] = {}
    start_moment = _timestamp_moment(start_timestamp) if start_timestamp else None
    end_moment = _timestamp_moment(end_timestamp) if end_timestamp else None
    for info in record_infos:
        if info["session_id"] != session_id:
            conflicting = True
            issues.append(
                _issue(
                    "evidence.session_identity_conflict",
                    "bundle.records",
                    "record session_id conflicts with bundle session_id",
                )
            )
        previous_device = source_to_device.get(info["source_id"])
        if previous_device is not None and previous_device != info["device_id"]:
            conflicting = True
            issues.append(
                _issue(
                    "evidence.conflicting_source_identity",
                    "bundle.records",
                    "source_id is mapped to more than one device",
                )
            )
        source_to_device[info["source_id"]] = info["device_id"]
        previous_source = device_to_source.get(info["device_id"])
        if previous_source is not None and previous_source != info["source_id"]:
            conflicting = True
            issues.append(
                _issue(
                    "evidence.conflicting_device_identity",
                    "bundle.records",
                    "device_id is mapped to more than one source",
                )
            )
        device_to_source[info["device_id"]] = info["source_id"]
        identity = (
            info["source_id"],
            info["device_id"],
            info["metric"],
            info["timestamp"],
        )
        value_key = (info["value"], info["unit"])
        previous_value = measurement_identities.get(identity)
        if previous_value is not None:
            if previous_value != value_key:
                conflicting = True
                issues.append(
                    _issue(
                        "evidence.conflicting_measurement_identity",
                        "bundle.records",
                        "conflicting records share source/device/metric/timestamp",
                    )
                )
            else:
                duplicate = True
                issues.append(
                    _issue(
                        "evidence.duplicate_measurement",
                        "bundle.records",
                        "duplicate measurement record exists",
                    )
                )
        measurement_identities[identity] = value_key
        if info["status"] != "valid":
            incomplete = True
            issues.append(
                _issue(
                    "evidence.record_status_not_valid",
                    "bundle.records",
                    "evidence record measurement status is not valid",
                )
            )
        record_moment = _timestamp_moment(info["timestamp"])
        if record_moment is None:
            malformed = True
            issues.append(
                _issue(
                    "evidence.timestamp_invalid",
                    "bundle.records",
                    "evidence record timestamp is invalid",
                )
            )
        elif (
            start_moment is not None
            and record_moment < start_moment
            or end_moment is not None
            and record_moment > end_moment
        ):
            stale = True
            issues.append(
                _issue(
                    "evidence.timestamp_out_of_session_bounds",
                    "bundle.records",
                    "evidence record timestamp is outside source session bounds",
                )
            )
    claim_ids: set[str] = set()
    claim_traces: list[EvidenceClaimTrace] = []
    for index, raw_claim in enumerate(raw_claims):
        info, errors = _validate_claim_entry(raw_claim, index, issues)
        if "malformed" in errors:
            malformed = True
        if "forged" in errors:
            forged = True
        if "resource" in errors:
            resource_limit = True
        if info is None:
            continue
        claim_id = info["claim_id"]
        if claim_id in claim_ids:
            duplicate = True
            issues.append(
                _issue(
                    "evidence.duplicate_claim",
                    "bundle.claims",
                    f"duplicate claim_id {claim_id!r}",
                )
            )
        claim_ids.add(claim_id)
        referenced = tuple(
            evidence_id
            for evidence_id in info["evidence_ids"]
            if evidence_id in seen_record_ids
        )
        complete = len(referenced) == len(info["evidence_ids"])
        if not complete:
            missing = True
            issues.append(
                _issue(
                    "evidence.missing_claim_evidence",
                    "bundle.claims",
                    f"claim {claim_id!r} references missing evidence records",
                )
            )
        claim_traces.append(
            EvidenceClaimTrace(
                claim_id=claim_id,
                claim_type=info["claim_type"],
                subject_id=info["subject_id"],
                evidence_ids=tuple(info["evidence_ids"]),
                complete=complete,
            )
        )
    collection_issue_codes = raw.get("collection_issue_codes", [])
    if not isinstance(collection_issue_codes, (list, tuple)):
        malformed = True
        issues.append(
            _issue(
                "evidence.collection_issues_invalid",
                "bundle.collection_issue_codes",
                "collection_issue_codes must be a list",
            )
        )
        collection_issue_codes = []
    if len(collection_issue_codes) > 64:
        resource_limit = True
        issues.append(
            _issue(
                "evidence.collection_issues_too_many",
                "bundle.collection_issue_codes",
                "collection_issue_codes exceeds bound",
            )
        )
    for index, code in enumerate(collection_issue_codes[:64]):
        if not isinstance(code, str) or not code.strip() or len(code) > 128:
            malformed = True
            issues.append(
                _issue(
                    "evidence.collection_issue_invalid",
                    f"bundle.collection_issue_codes[{index}]",
                    "collection issue code must be a bounded string",
                )
            )
        else:
            reasons.append(code)
    if raw.get("source_simulated", True) is not True:
        invalid_provenance = True
        reasons.append("evidence.source_not_simulated")
        issues.append(
            _issue(
                "evidence.source_not_simulated",
                "bundle.source_simulated",
                "evidence source is not marked synthetic/simulated",
            )
        )
    if source_status in _INVALID_SOURCE_STATUSES:
        malformed = True
        reasons.append("evidence.failed_session_outcome")
        issues.append(
            _issue(
                "evidence.failed_session_outcome",
                "bundle.source_session_status",
                "evidence source session is failed or invalid",
            )
        )
    elif source_status in _INCOMPLETE_SOURCE_STATUSES:
        incomplete = True
        reasons.append("evidence.incomplete_session")
        issues.append(
            _issue(
                "evidence.incomplete_session",
                "bundle.source_session_status",
                "evidence source session is not complete",
            )
        )
    if raw.get("source_collection_valid", True) is not True:
        if raw.get("source_simulated", True) is not True:
            invalid_provenance = True
        elif source_status in _INVALID_SOURCE_STATUSES:
            malformed = True
        elif source_status in _INCOMPLETE_SOURCE_STATUSES:
            incomplete = True
        else:
            malformed = True
        issues.append(
            _issue(
                "evidence.source_collection_invalid",
                "bundle.source_collection_valid",
                "source collection reported invalid evidence collection",
            )
        )
    if (
        source_status == "complete"
        and raw.get("source_session_success", True) is not True
    ):
        stale = True
        issues.append(
            _issue(
                "evidence.source_success_inconsistent",
                "bundle.source_session_success",
                "complete source session cannot have success=False",
            )
        )
    if not record_ids:
        incomplete = True
        issues.append(
            _issue(
                "evidence.no_records",
                "bundle.records",
                "evidence bundle contains no records",
            )
        )
    actual_digest: str | None = None
    try:
        actual_digest = compute_evidence_digest(raw)
    except (TypeError, ValueError, RecursionError):
        actual_digest = None
    recorded_digest = raw.get("digest")
    recorded_valid = isinstance(recorded_digest, str) and _DIGEST_PATTERN.match(
        recorded_digest
    ) is not None
    if recorded_digest is None:
        unverifiable = True
        issues.append(
            _issue(
                "evidence.digest_missing",
                "bundle.digest",
                "bundle has no SHA-256 integrity digest",
            )
        )
    elif not recorded_valid:
        malformed = True
        issues.append(
            _issue(
                "evidence.digest_invalid",
                "bundle.digest",
                "bundle digest must be a lowercase 64-character SHA-256 hex string",
            )
        )
    expected_digest_valid = True
    if expected_digest is not None:
        expected_digest_valid = (
            isinstance(expected_digest, str)
            and _DIGEST_PATTERN.match(expected_digest) is not None
        )
        if not expected_digest_valid:
            malformed = True
            issues.append(
                _issue(
                    "evidence.expected_digest_invalid",
                    "expected_digest",
                    "expected_digest must be a valid SHA-256 hex digest",
                )
            )
    if actual_digest is not None and recorded_valid and recorded_digest != actual_digest:
        digest_mismatch = True
        issues.append(
            _issue(
                "evidence.digest_mismatch",
                "bundle.digest",
                "recorded digest does not match canonical evidence data",
            )
        )
    if (
        actual_digest is not None
        and expected_digest is not None
        and expected_digest_valid
        and expected_digest != actual_digest
    ):
        digest_mismatch = True
        reasons.append("evidence.expected_digest_mismatch")
        issues.append(
            _issue(
                "evidence.expected_digest_mismatch",
                "bundle.digest",
                "evidence digest does not match expected digest",
            )
        )
    integrity_verified = bool(
        actual_digest is not None
        and recorded_valid
        and recorded_digest == actual_digest
        and (expected_digest is None or expected_digest == actual_digest)
    )
    if require_authenticity:
        reasons.append("evidence.future_hardware_attestation_required")
        issues.append(
            _issue(
                "evidence.future_hardware_attestation_required",
                "evidence.authenticity",
                "hardware authenticity attestation is unavailable and future-gated",
            )
        )
    if forged:
        classification = EVIDENCE_FORGED_TRUST_CLAIM
    elif malformed:
        classification = EVIDENCE_INVALID_MALFORMED
    elif resource_limit:
        classification = EVIDENCE_RESOURCE_LIMIT_EXCEEDED
    elif digest_mismatch:
        classification = EVIDENCE_DIGEST_MISMATCH
    elif invalid_provenance:
        classification = EVIDENCE_INVALID_PROVENANCE
    elif conflicting:
        classification = EVIDENCE_CONFLICTING_IDENTITY
    elif duplicate:
        classification = EVIDENCE_DUPLICATE_RECORD
    elif missing:
        classification = EVIDENCE_MISSING_RECORD
    elif stale:
        classification = EVIDENCE_STALE_OR_INCONSISTENT
    elif incomplete:
        classification = EVIDENCE_INCOMPLETE
    elif unverifiable:
        classification = EVIDENCE_UNVERIFIABLE
    elif require_authenticity:
        classification = EVIDENCE_FUTURE_HARDWARE_ATTESTATION_REQUIRED
    elif not integrity_verified:
        classification = EVIDENCE_UNVERIFIABLE
    else:
        classification = EVIDENCE_VALID_SYNTHETIC
    return _validation_result(
        classification,
        issues,
        reasons=tuple(reasons),
        integrity_verified=integrity_verified,
        bundle_id=bundle_id,
        digest_algorithm=digest_algorithm if isinstance(digest_algorithm, str) else None,
        expected_digest=expected_digest,
        actual_digest=actual_digest,
        claim_traces=tuple(claim_traces),
        metadata={
            "source_kind": source_kind if isinstance(source_kind, str) else None,
            "source_session_status": source_status,
            "record_count": len(record_ids),
            "claim_count": len(claim_traces),
        },
    )


def _validate_record_entry(
    raw: Any,
    index: int,
    limits: EvidenceLimits,
    issues: list[TelemetryIssue],
) -> tuple[dict[str, Any] | None, set[str]]:
    path = f"bundle.records[{index}]"
    errors: set[str] = set()
    if not isinstance(raw, Mapping):
        errors.add("malformed")
        issues.append(
            _issue("evidence.record_invalid_structure", path, "record must be an object")
        )
        return None, errors
    before = len(issues)
    _strict_keys(
        raw,
        RECORD_KEYS,
        (
            "schema_version",
            "evidence_id",
            "session_id",
            "device_id",
            "source_id",
            "metric",
            "timestamp",
        ),
        path,
        issues,
    )
    if any(issue.severity == "error" for issue in issues[before:]):
        errors.add("malformed")
    if raw.get("kind", EVIDENCE_RECORD_KIND) != EVIDENCE_RECORD_KIND:
        errors.add("malformed")
        issues.append(
            _issue("evidence.record_kind_invalid", f"{path}.kind", "invalid record kind")
        )
    version = raw.get("schema_version")
    if isinstance(version, bool) or version != EVIDENCE_SCHEMA_VERSION:
        errors.add("malformed")
        issues.append(
            _issue(
                "schema.unsupported_version",
                f"{path}.schema_version",
                "schema_version must be the exact integer 1",
            )
        )
    ids: dict[str, str | None] = {}
    for key, required in (
        ("evidence_id", True),
        ("session_id", True),
        ("device_id", True),
        ("source_id", True),
        ("request_id", False),
        ("interface_id", False),
    ):
        value = raw.get(key)
        if value is None and not required:
            ids[key] = None
            continue
        if not _bounded_identifier(value):
            errors.add("malformed")
            issues.append(
                _issue(
                    "evidence.identifier_invalid",
                    f"{path}.{key}",
                    f"{key} must be a bounded identifier",
                )
            )
            ids[key] = None
        else:
            ids[key] = value
    metric = raw.get("metric")
    if not isinstance(metric, str) or not metric or len(metric) > 128:
        errors.add("malformed")
        issues.append(
            _issue(
                "evidence.metric_invalid",
                f"{path}.metric",
                "metric must be a bounded non-empty string",
            )
        )
    timestamp = _validate_timestamp(
        raw.get("timestamp"), f"{path}.timestamp", issues, required=True
    )
    if timestamp is None:
        errors.add("malformed")
    value = raw.get("value")
    if not _valid_evidence_value(
        value, f"{path}.value", issues, limits.max_value_string
    ):
        errors.add("malformed")
    unit = raw.get("unit")
    if unit is not None and (
        not isinstance(unit, str) or unit not in KNOWN_UNIT_NAMES
    ):
        errors.add("malformed")
        issues.append(
            _issue(
                "evidence.unit_invalid",
                f"{path}.unit",
                f"unsupported evidence unit {unit!r}",
            )
        )
        unit = None
    status = raw.get("status", "valid")
    if not isinstance(status, str) or not status.strip() or len(status) > 64:
        errors.add("malformed")
        issues.append(
            _issue(
                "evidence.status_invalid",
                f"{path}.status",
                "record status must be a bounded string",
            )
        )
        status = "invalid"
    provenance = raw.get("provenance", "synthetic")
    if provenance != "synthetic":
        errors.add("invalid_provenance")
        issues.append(
            _issue(
                "evidence.invalid_provenance",
                f"{path}.provenance",
                "evidence provenance must be synthetic; trusted/host provenance is forbidden",
            )
        )
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    if len(str(metadata)) > limits.max_metadata_size:
        errors.add("resource")
        issues.append(
            _issue(
                "evidence.metadata_limit_exceeded",
                f"{path}.metadata",
                "record metadata exceeds configured size limit",
            )
        )
    _check_fixed_flags(raw, path, issues)
    if any(issue.code == "safety.flag_invalid" for issue in issues):
        errors.add("malformed")
    if _check_forged_claims(raw, path, issues):
        errors.add("forged")
    if any(issue.code.startswith("metadata.") for issue in issues[before:]):
        errors.add("malformed")
    core_valid = (
        isinstance(ids["evidence_id"], str)
        and isinstance(ids["session_id"], str)
        and isinstance(ids["device_id"], str)
        and isinstance(ids["source_id"], str)
        and isinstance(metric, str)
        and metric
        and timestamp is not None
    )
    if not core_valid:
        return None, errors
    return {
        "evidence_id": ids["evidence_id"],
        "session_id": ids["session_id"],
        "device_id": ids["device_id"],
        "source_id": ids["source_id"],
        "request_id": ids["request_id"],
        "interface_id": ids["interface_id"],
        "metric": metric,
        "timestamp": timestamp,
        "value": value,
        "unit": unit,
        "status": status,
        "provenance": provenance,
    }, errors


def _validate_claim_entry(
    raw: Any,
    index: int,
    issues: list[TelemetryIssue],
) -> tuple[dict[str, Any] | None, set[str]]:
    path = f"bundle.claims[{index}]"
    errors: set[str] = set()
    if not isinstance(raw, Mapping):
        errors.add("malformed")
        issues.append(
            _issue("evidence.claim_invalid_structure", path, "claim must be an object")
        )
        return None, errors
    before = len(issues)
    _strict_keys(
        raw,
        CLAIM_KEYS,
        ("schema_version", "claim_id", "claim_type", "subject_id", "evidence_ids"),
        path,
        issues,
    )
    if any(issue.severity == "error" for issue in issues[before:]):
        errors.add("malformed")
    if raw.get("kind", EVIDENCE_CLAIM_KIND) != EVIDENCE_CLAIM_KIND:
        errors.add("malformed")
        issues.append(
            _issue("evidence.claim_kind_invalid", f"{path}.kind", "invalid claim kind")
        )
    version = raw.get("schema_version")
    if isinstance(version, bool) or version != EVIDENCE_SCHEMA_VERSION:
        errors.add("malformed")
        issues.append(
            _issue(
                "schema.unsupported_version",
                f"{path}.schema_version",
                "schema_version must be the exact integer 1",
            )
        )
    claim_id = raw.get("claim_id")
    if not _bounded_identifier(claim_id):
        errors.add("malformed")
        issues.append(
            _issue(
                "evidence.claim_id_invalid",
                f"{path}.claim_id",
                "claim_id must be a bounded identifier",
            )
        )
        claim_id = None
    claim_type = raw.get("claim_type")
    if claim_type not in EVIDENCE_CLAIM_TYPES:
        errors.add("malformed")
        issues.append(
            _issue(
                "evidence.claim_type_invalid",
                f"{path}.claim_type",
                f"unsupported claim_type {claim_type!r}",
            )
        )
        claim_type = None
    subject_id = raw.get("subject_id")
    if not _bounded_identifier(subject_id):
        errors.add("malformed")
        issues.append(
            _issue(
                "evidence.subject_id_invalid",
                f"{path}.subject_id",
                "subject_id must be a bounded identifier",
            )
        )
        subject_id = None
    raw_ids = raw.get("evidence_ids")
    evidence_ids: list[str] = []
    if not isinstance(raw_ids, (list, tuple)):
        errors.add("malformed")
        issues.append(
            _issue(
                "evidence.claim_evidence_ids_invalid",
                f"{path}.evidence_ids",
                "evidence_ids must be a list",
            )
        )
    else:
        if len(raw_ids) > 256:
            errors.add("resource")
            issues.append(
                _issue(
                    "evidence.claim_evidence_ids_too_many",
                    f"{path}.evidence_ids",
                    "claim references too many records",
                )
            )
        seen: set[str] = set()
        for item_index, item in enumerate(raw_ids[:256]):
            if not _bounded_identifier(item):
                errors.add("malformed")
                issues.append(
                    _issue(
                        "evidence.claim_evidence_id_invalid",
                        f"{path}.evidence_ids[{item_index}]",
                        "claim evidence id must be a bounded identifier",
                    )
                )
                continue
            if item in seen:
                errors.add("malformed")
                issues.append(
                    _issue(
                        "evidence.claim_evidence_id_duplicate",
                        f"{path}.evidence_ids[{item_index}]",
                        "claim evidence_ids must be unique",
                    )
                )
                continue
            seen.add(item)
            evidence_ids.append(item)
    statement = raw.get("statement", "")
    if (
        not isinstance(statement, str)
        or len(statement) > MAX_EVIDENCE_STATEMENT
        or any(ord(char) < 32 for char in statement)
    ):
        errors.add("malformed")
        issues.append(
            _issue(
                "evidence.claim_statement_invalid",
                f"{path}.statement",
                "claim statement must be bounded text without control characters",
            )
        )
        statement = ""
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    _check_fixed_flags(raw, path, issues)
    if any(issue.code == "safety.flag_invalid" for issue in issues):
        errors.add("malformed")
    if _check_forged_claims(raw, path, issues):
        errors.add("forged")
    if any(issue.code.startswith("metadata.") for issue in issues[before:]):
        errors.add("malformed")
    if not all((claim_id, claim_type, subject_id)):
        return None, errors
    return {
        "claim_id": claim_id,
        "claim_type": claim_type,
        "subject_id": subject_id,
        "evidence_ids": evidence_ids,
        "statement": statement,
    }, errors


def validate_evidence_attestation(
    attestation: Any,
    bundle: Any,
    *,
    limits: EvidenceLimits | None = None,
    require_authenticity: bool = False,
) -> EvidenceValidationResult:
    """Validate a synthetic integrity-only attestation against a bundle."""
    if isinstance(attestation, EvidenceAttestation):
        raw: Mapping[str, Any] = attestation.to_dict()
    elif isinstance(attestation, Mapping):
        raw = attestation
    else:
        return _invalid_structure_result(
            "evidence attestation must be an object", path="evidence_attestation"
        )
    limits = limits or EvidenceLimits()
    issues: list[TelemetryIssue] = []
    att_malformed = False
    att_forged = False
    att_resource = False
    before = len(issues)
    _strict_keys(
        raw,
        ATTESTATION_KEYS,
        (
            "schema_version",
            "attestation_id",
            "bundle_id",
            "evidence_digest",
            "digest_algorithm",
            "scope",
        ),
        "attestation",
        issues,
    )
    if any(issue.severity == "error" for issue in issues[before:]):
        att_malformed = True
    if raw.get("kind", EVIDENCE_ATTESTATION_KIND) != EVIDENCE_ATTESTATION_KIND:
        att_malformed = True
        issues.append(
            _issue(
                "evidence.attestation_kind_invalid",
                "attestation.kind",
                "invalid evidence attestation kind",
            )
        )
    version = raw.get("schema_version")
    if isinstance(version, bool) or version != EVIDENCE_SCHEMA_VERSION:
        att_malformed = True
        issues.append(
            _issue(
                "schema.unsupported_version",
                "attestation.schema_version",
                "schema_version must be the exact integer 1",
            )
        )
    attestation_id = raw.get("attestation_id")
    if not _bounded_identifier(attestation_id):
        att_malformed = True
        issues.append(
            _issue(
                "evidence.attestation_id_invalid",
                "attestation.attestation_id",
                "attestation_id must be a bounded identifier",
            )
        )
        attestation_id = None
    attestation_bundle_id = raw.get("bundle_id")
    if not _bounded_identifier(attestation_bundle_id):
        att_malformed = True
        issues.append(
            _issue(
                "evidence.attestation_bundle_id_invalid",
                "attestation.bundle_id",
                "bundle_id must be a bounded identifier",
            )
        )
        attestation_bundle_id = None
    evidence_digest = raw.get("evidence_digest")
    digest_valid = isinstance(evidence_digest, str) and _DIGEST_PATTERN.match(
        evidence_digest
    ) is not None
    if not digest_valid:
        att_malformed = True
        issues.append(
            _issue(
                "evidence.attestation_digest_invalid",
                "attestation.evidence_digest",
                "evidence_digest must be a lowercase SHA-256 hex digest",
            )
        )
    if raw.get("digest_algorithm") != EVIDENCE_DIGEST_ALGORITHM:
        att_malformed = True
        issues.append(
            _issue(
                "evidence.attestation_digest_algorithm_invalid",
                "attestation.digest_algorithm",
                "digest_algorithm must be sha256",
            )
        )
    if raw.get("scope") != EVIDENCE_ATTESTATION_SCOPE:
        att_malformed = True
        issues.append(
            _issue(
                "evidence.attestation_scope_invalid",
                "attestation.scope",
                "attestation scope must be synthetic_integrity_only",
            )
        )
    issuer_label = _bounded_text(
        raw.get("issuer_label", "synthetic-fixture"),
        "attestation.issuer_label",
        issues,
        code="evidence.issuer_label_invalid",
        label="issuer_label",
        max_length=128,
    )
    if issuer_label is None:
        att_malformed = True
    _validate_timestamp(
        raw.get("created_at"), "attestation.created_at", issues, required=False
    )
    metadata = _parse_metadata(raw.get("metadata"), "attestation.metadata", issues)
    if len(str(metadata)) > limits.max_metadata_size:
        att_resource = True
        issues.append(
            _issue(
                "evidence.metadata_limit_exceeded",
                "attestation.metadata",
                "attestation metadata exceeds configured size limit",
            )
        )
    _check_fixed_flags(raw, "attestation", issues)
    if any(issue.code == "safety.flag_invalid" for issue in issues):
        att_malformed = True
    if raw.get("synthetic", True) is not True or raw.get("integrity_only", True) is not True:
        att_malformed = True
        issues.append(
            _issue(
                "evidence.attestation_flags_invalid",
                "attestation",
                "attestation must remain synthetic and integrity_only",
            )
        )
    if _check_forged_claims(raw, "attestation", issues):
        att_forged = True
    bundle_result = validate_evidence_bundle(
        bundle,
        expected_digest=evidence_digest if digest_valid else None,
        limits=limits,
        require_authenticity=require_authenticity,
    )
    issues.extend(bundle_result.issues)
    bundle_identity = None
    if isinstance(bundle, EvidenceBundle):
        bundle_identity = bundle.bundle_id
    elif isinstance(bundle, Mapping):
        bundle_identity = bundle.get("bundle_id")
    bundle_identity_valid = _bounded_identifier(bundle_identity)
    bundle_mismatch = bool(
        attestation_bundle_id is not None
        and bundle_identity_valid
        and attestation_bundle_id != bundle_identity
    )
    if bundle_mismatch:
        issues.append(
            _issue(
                "evidence.attestation_bundle_mismatch",
                "attestation.bundle_id",
                "attestation bundle_id does not match supplied bundle",
            )
        )
    if att_forged:
        classification = EVIDENCE_FORGED_TRUST_CLAIM
    elif att_malformed:
        classification = EVIDENCE_INVALID_MALFORMED
    elif att_resource:
        classification = EVIDENCE_RESOURCE_LIMIT_EXCEEDED
    elif bundle_mismatch:
        classification = EVIDENCE_CONFLICTING_IDENTITY
    else:
        classification = bundle_result.classification
    integrity_verified = bool(
        bundle_result.integrity_verified
        and digest_valid
        and evidence_digest == bundle_result.actual_digest
    )
    return _validation_result(
        classification,
        issues,
        reasons=bundle_result.reason_codes,
        integrity_verified=integrity_verified,
        bundle_id=bundle_identity if bundle_identity_valid else None,
        attestation_id=attestation_id,
        digest_algorithm=raw.get("digest_algorithm"),
        expected_digest=evidence_digest if isinstance(evidence_digest, str) else None,
        actual_digest=bundle_result.actual_digest,
        claim_traces=bundle_result.claim_traces,
        metadata={
            "source_kind": bundle_result.metadata.get("source_kind"),
            "source_session_status": bundle_result.metadata.get(
                "source_session_status"
            ),
            "record_count": bundle_result.metadata.get("record_count"),
            "claim_count": bundle_result.metadata.get("claim_count"),
        },
    )
