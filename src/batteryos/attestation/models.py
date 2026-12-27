"""Immutable R3.5 synthetic evidence and integrity-attestation models."""

from collections.abc import Mapping
from dataclasses import dataclass, field
import copy
from typing import Any

from batteryos.immutability import freeze_value
from batteryos.telemetry.linux_validation.model import TelemetryIssue

EVIDENCE_RECORD_KIND = "batteryos_synthetic_evidence_record"
EVIDENCE_CLAIM_KIND = "batteryos_synthetic_evidence_claim"
EVIDENCE_BUNDLE_KIND = "batteryos_synthetic_evidence_bundle"
EVIDENCE_ATTESTATION_KIND = "batteryos_synthetic_integrity_attestation"
EVIDENCE_VALIDATION_RESULT_KIND = "batteryos_evidence_validation_result"
EVIDENCE_CLAIM_TRACE_KIND = "batteryos_evidence_claim_trace"
EVIDENCE_SCHEMA_VERSION = 1
EVIDENCE_DIGEST_ALGORITHM = "sha256"
EVIDENCE_CANONICALIZATION = "batteryos_canonical_json_v1"
EVIDENCE_ATTESTATION_SCOPE = "synthetic_integrity_only"

EVIDENCE_VALID_SYNTHETIC = "valid_synthetic"
EVIDENCE_INVALID_MALFORMED = "invalid_malformed"
EVIDENCE_INCOMPLETE = "incomplete"
EVIDENCE_CONFLICTING_IDENTITY = "conflicting_identity"
EVIDENCE_STALE_OR_INCONSISTENT = "stale_or_inconsistent"
EVIDENCE_UNVERIFIABLE = "unverifiable"
EVIDENCE_DIGEST_MISMATCH = "digest_mismatch"
EVIDENCE_MISSING_RECORD = "missing_record"
EVIDENCE_DUPLICATE_RECORD = "duplicate_record"
EVIDENCE_FORGED_TRUST_CLAIM = "forged_trust_claim"
EVIDENCE_INVALID_PROVENANCE = "invalid_provenance"
EVIDENCE_RESOURCE_LIMIT_EXCEEDED = "resource_limit_exceeded"
EVIDENCE_FUTURE_HARDWARE_ATTESTATION_REQUIRED = (
    "future_hardware_attestation_required"
)
EVIDENCE_CLASSIFICATIONS = (
    EVIDENCE_VALID_SYNTHETIC,
    EVIDENCE_INVALID_MALFORMED,
    EVIDENCE_INCOMPLETE,
    EVIDENCE_CONFLICTING_IDENTITY,
    EVIDENCE_STALE_OR_INCONSISTENT,
    EVIDENCE_UNVERIFIABLE,
    EVIDENCE_DIGEST_MISMATCH,
    EVIDENCE_MISSING_RECORD,
    EVIDENCE_DUPLICATE_RECORD,
    EVIDENCE_FORGED_TRUST_CLAIM,
    EVIDENCE_INVALID_PROVENANCE,
    EVIDENCE_RESOURCE_LIMIT_EXCEEDED,
    EVIDENCE_FUTURE_HARDWARE_ATTESTATION_REQUIRED,
)

EVIDENCE_CLAIM_TYPES = (
    "synthetic_measurement",
    "synthetic_session_outcome",
    "synthetic_completeness",
)
EVIDENCE_LIMITATION_NOTE = (
    "SHA-256 integrity verification proves only that supplied canonical synthetic "
    "evidence matches the digest. It does not prove hardware authenticity, trusted "
    "origin, hardware observation, hardware validation or execution permission."
)


def _copy(value: Any) -> Any:
    try:
        return copy.deepcopy(value)
    except Exception:
        return value


def _freeze_metadata(value: Any) -> Any:
    try:
        if isinstance(value, Mapping):
            return freeze_value(value)
        return freeze_value(value) if isinstance(value, list) else value
    except RecursionError:
        return value


def _tuple(value: Any) -> tuple[Any, ...]:
    return tuple(value) if isinstance(value, (list, tuple)) else ()


class EvidenceLimitError(ValueError):
    """Raised when an evidence bundle exceeds configured bounds."""


@dataclass(frozen=True)
class EvidenceLimits:
    max_records: int = 256
    max_claims: int = 256
    max_bundle_bytes: int = 65536
    max_metadata_size: int = 4096
    max_value_string: int = 512

    def to_dict(self) -> dict[str, int]:
        return {
            "max_records": self.max_records,
            "max_claims": self.max_claims,
            "max_bundle_bytes": self.max_bundle_bytes,
            "max_metadata_size": self.max_metadata_size,
            "max_value_string": self.max_value_string,
        }


@dataclass(frozen=True)
class SyntheticEvidenceRecord:
    """One immutable synthetic measurement evidence record."""

    evidence_id: str
    session_id: str
    device_id: str
    source_id: str
    metric: str
    timestamp: str
    value: Any = None
    unit: str | None = None
    request_id: str | None = None
    interface_id: str | None = None
    status: str = "valid"
    provenance: str = "synthetic"
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = EVIDENCE_RECORD_KIND
    schema_version: int = EVIDENCE_SCHEMA_VERSION
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    real_filesystem_access_performed: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    authenticity_verified: bool = field(default=False, init=False)
    hardware_attestation_available: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "evidence_id": self.evidence_id,
            "session_id": self.session_id,
            "request_id": self.request_id,
            "device_id": self.device_id,
            "source_id": self.source_id,
            "interface_id": self.interface_id,
            "metric": self.metric,
            "timestamp": self.timestamp,
            "value": _copy(self.value),
            "unit": self.unit,
            "status": self.status,
            "provenance": self.provenance,
            "metadata": _copy(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
            "real_filesystem_access_performed": self.real_filesystem_access_performed,
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
            "authenticity_verified": self.authenticity_verified,
            "hardware_attestation_available": self.hardware_attestation_available,
            "grants_hardware_access": self.grants_hardware_access,
        }


@dataclass(frozen=True)
class EvidenceClaim:
    """Claim-to-evidence traceability record (synthetic assertions only)."""

    claim_id: str
    claim_type: str
    subject_id: str
    evidence_ids: tuple[str, ...] = ()
    statement: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = EVIDENCE_CLAIM_KIND
    schema_version: int = EVIDENCE_SCHEMA_VERSION
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    real_filesystem_access_performed: bool = field(default=False, init=False)
    authenticity_verified: bool = field(default=False, init=False)
    hardware_attestation_available: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "evidence_ids", _tuple(self.evidence_ids))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "claim_id": self.claim_id,
            "claim_type": self.claim_type,
            "subject_id": self.subject_id,
            "evidence_ids": list(self.evidence_ids),
            "statement": self.statement,
            "metadata": _copy(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
            "real_filesystem_access_performed": self.real_filesystem_access_performed,
            "authenticity_verified": self.authenticity_verified,
            "hardware_attestation_available": self.hardware_attestation_available,
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
            "grants_hardware_access": self.grants_hardware_access,
        }


@dataclass(frozen=True)
class EvidenceBundle:
    """Immutable synthetic evidence bundle with optional integrity digest."""

    bundle_id: str
    session_id: str = "unknown-session"
    records: tuple[SyntheticEvidenceRecord, ...] = ()
    claims: tuple[EvidenceClaim, ...] = ()
    digest_algorithm: str = EVIDENCE_DIGEST_ALGORITHM
    canonicalization: str = EVIDENCE_CANONICALIZATION
    digest: str | None = None
    source_kind: str = "simulated_session_result"
    source_session_status: str = "complete"
    source_session_success: bool = True
    source_simulated: bool = True
    source_collection_valid: bool = True
    collection_issue_codes: tuple[str, ...] = ()
    expected_record_count: int | None = None
    expected_record_ids: tuple[str, ...] = ()
    session_start_timestamp: str | None = None
    session_end_timestamp: str | None = None
    created_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = EVIDENCE_BUNDLE_KIND
    schema_version: int = EVIDENCE_SCHEMA_VERSION
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    real_filesystem_access_performed: bool = field(default=False, init=False)
    authenticity_verified: bool = field(default=False, init=False)
    hardware_attestation_available: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "records", _tuple(self.records))
        object.__setattr__(self, "claims", _tuple(self.claims))
        object.__setattr__(
            self, "collection_issue_codes", _tuple(self.collection_issue_codes)
        )
        object.__setattr__(self, "expected_record_ids", _tuple(self.expected_record_ids))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def without_digest_dict(self) -> dict[str, Any]:
        payload = self.to_dict()
        payload.pop("digest", None)
        return payload

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "bundle_id": self.bundle_id,
            "session_id": self.session_id,
            "records": [record.to_dict() for record in self.records],
            "claims": [claim.to_dict() for claim in self.claims],
            "digest_algorithm": self.digest_algorithm,
            "canonicalization": self.canonicalization,
            "digest": self.digest,
            "source_kind": self.source_kind,
            "source_session_status": self.source_session_status,
            "source_session_success": self.source_session_success,
            "source_simulated": self.source_simulated,
            "source_collection_valid": self.source_collection_valid,
            "collection_issue_codes": list(self.collection_issue_codes),
            "expected_record_count": self.expected_record_count,
            "expected_record_ids": list(self.expected_record_ids),
            "session_start_timestamp": self.session_start_timestamp,
            "session_end_timestamp": self.session_end_timestamp,
            "created_at": self.created_at,
            "metadata": _copy(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
            "real_filesystem_access_performed": self.real_filesystem_access_performed,
            "authenticity_verified": self.authenticity_verified,
            "hardware_attestation_available": self.hardware_attestation_available,
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
            "grants_hardware_access": self.grants_hardware_access,
        }


@dataclass(frozen=True)
class EvidenceAttestation:
    """Synthetic integrity-only attestation envelope; no keys or authenticity."""

    attestation_id: str
    bundle_id: str
    evidence_digest: str
    digest_algorithm: str = EVIDENCE_DIGEST_ALGORITHM
    scope: str = EVIDENCE_ATTESTATION_SCOPE
    issuer_label: str = "synthetic-fixture"
    created_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = EVIDENCE_ATTESTATION_KIND
    schema_version: int = EVIDENCE_SCHEMA_VERSION
    synthetic: bool = field(default=True, init=False)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    integrity_only: bool = field(default=True, init=False)
    authenticity_verified: bool = field(default=False, init=False)
    hardware_attestation_available: bool = field(default=False, init=False)
    real_filesystem_access_performed: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "attestation_id": self.attestation_id,
            "bundle_id": self.bundle_id,
            "evidence_digest": self.evidence_digest,
            "digest_algorithm": self.digest_algorithm,
            "scope": self.scope,
            "issuer_label": self.issuer_label,
            "created_at": self.created_at,
            "metadata": _copy(self.metadata),
            "synthetic": self.synthetic,
            "simulated": self.simulated,
            "offline_only": self.offline_only,
            "integrity_only": self.integrity_only,
            "authenticity_verified": self.authenticity_verified,
            "hardware_attestation_available": self.hardware_attestation_available,
            "real_filesystem_access_performed": self.real_filesystem_access_performed,
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
            "grants_hardware_access": self.grants_hardware_access,
        }


@dataclass(frozen=True)
class EvidenceClaimTrace:
    claim_id: str
    claim_type: str
    subject_id: str
    evidence_ids: tuple[str, ...] = ()
    complete: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = EVIDENCE_CLAIM_TRACE_KIND
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    authenticity_verified: bool = field(default=False, init=False)
    hardware_attestation_available: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "evidence_ids", _tuple(self.evidence_ids))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "claim_id": self.claim_id,
            "claim_type": self.claim_type,
            "subject_id": self.subject_id,
            "evidence_ids": list(self.evidence_ids),
            "complete": self.complete,
            "metadata": _copy(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
            "authenticity_verified": self.authenticity_verified,
            "hardware_attestation_available": self.hardware_attestation_available,
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
        }


@dataclass(frozen=True)
class EvidenceValidationResult:
    valid: bool
    classification: str
    integrity_verified: bool = False
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    bundle_id: str | None = None
    attestation_id: str | None = None
    digest_algorithm: str | None = None
    expected_digest: str | None = None
    actual_digest: str | None = None
    claim_traces: tuple[EvidenceClaimTrace, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = EVIDENCE_VALIDATION_RESULT_KIND
    schema_version: int = EVIDENCE_SCHEMA_VERSION
    synthetic: bool = field(default=True, init=False)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    authenticity_verified: bool = field(default=False, init=False)
    hardware_attestation_available: bool = field(default=False, init=False)
    real_filesystem_access_performed: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "issues", _tuple(self.issues))
        object.__setattr__(self, "claim_traces", _tuple(self.claim_traces))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "valid": self.valid,
            "classification": self.classification,
            "integrity_verified": self.integrity_verified,
            "authenticity_verified": self.authenticity_verified,
            "hardware_attestation_available": self.hardware_attestation_available,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "bundle_id": self.bundle_id,
            "attestation_id": self.attestation_id,
            "digest_algorithm": self.digest_algorithm,
            "expected_digest": self.expected_digest,
            "actual_digest": self.actual_digest,
            "claim_traces": [trace.to_dict() for trace in self.claim_traces],
            "metadata": _copy(self.metadata),
            "synthetic": self.synthetic,
            "simulated": self.simulated,
            "offline_only": self.offline_only,
            "real_filesystem_access_performed": self.real_filesystem_access_performed,
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
            "grants_hardware_access": self.grants_hardware_access,
        }
