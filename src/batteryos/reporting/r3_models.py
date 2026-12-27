"""Immutable R3.6 acquisition reporting and integration models."""

from collections.abc import Mapping
from dataclasses import dataclass, field
import copy
from typing import Any

from batteryos.immutability import freeze_value
from batteryos.telemetry.linux_validation.model import TelemetryIssue

R3_REPORT_KIND = "batteryos_r3_acquisition_report"
R3_REPORT_SCHEMA_VERSION = 1
R3_REPORT_STATUS_VALID = "valid"
R3_REPORT_STATUS_INVALID = "invalid"
R3_REPORT_STATUSES = (R3_REPORT_STATUS_VALID, R3_REPORT_STATUS_INVALID)

R3_OUTCOME_COMPLETE_VALID = "complete_valid_evidence"
R3_OUTCOME_COMPLETE_EVIDENCE_ISSUE = "complete_evidence_issue"
R3_OUTCOME_PARTIAL = "partial"
R3_OUTCOME_FAILED = "failed"
R3_OUTCOME_CANCELLED = "cancelled"
R3_OUTCOME_DEADLINE_EXPIRED = "deadline_expired"
R3_OUTCOME_EMPTY = "empty"
R3_OUTCOME_INVALID_SESSION = "invalid_session"
R3_OUTCOME_INVALID_REPORT = "invalid_report"
R3_OUTCOME_CLASSIFICATIONS = (
    R3_OUTCOME_COMPLETE_VALID,
    R3_OUTCOME_COMPLETE_EVIDENCE_ISSUE,
    R3_OUTCOME_PARTIAL,
    R3_OUTCOME_FAILED,
    R3_OUTCOME_CANCELLED,
    R3_OUTCOME_DEADLINE_EXPIRED,
    R3_OUTCOME_EMPTY,
    R3_OUTCOME_INVALID_SESSION,
    R3_OUTCOME_INVALID_REPORT,
)

R3_DATA_STATE_REPORTED = "reported"
R3_DATA_STATE_ABSENT = "absent"
R3_DATA_STATE_UNAVAILABLE = "unavailable"
R3_DATA_STATE_INVALID = "invalid"
R3_DATA_STATE_FAILED = "failed"
R3_DATA_STATE_NOT_EXECUTED = "not_executed"
R3_DATA_STATES = (
    R3_DATA_STATE_REPORTED,
    R3_DATA_STATE_ABSENT,
    R3_DATA_STATE_UNAVAILABLE,
    R3_DATA_STATE_INVALID,
    R3_DATA_STATE_FAILED,
    R3_DATA_STATE_NOT_EXECUTED,
)

R3_FAILURE_SESSION_PARTIAL = "session.partial"
R3_FAILURE_SESSION_FAILED = "session.failed"
R3_FAILURE_SESSION_CANCELLED = "session.cancelled"
R3_FAILURE_SESSION_DEADLINE_EXPIRED = "session.deadline_expired"
R3_FAILURE_SESSION_EMPTY = "session.empty"
R3_FAILURE_SESSION_INVALID = "session.invalid"
R3_FAILURE_POLICY_DENIED = "policy.denied"
R3_FAILURE_APPROVAL_FAILURE = "approval.failure"
R3_FAILURE_EVIDENCE_INCOMPLETE = "evidence.incomplete"
R3_FAILURE_EVIDENCE_INVALID = "evidence.invalid"
R3_FAILURE_EVIDENCE_ABSENT = "evidence.absent"
R3_FAILURE_EVIDENCE_DIGEST_MISMATCH = "evidence.digest_mismatch"
R3_FAILURE_EVIDENCE_FORGED_CLAIM = "evidence.forged_trust_claim"
R3_FAILURE_EVIDENCE_MISSING = "evidence.missing"
R3_FAILURE_EVIDENCE_CONFLICT = "evidence.conflicting_identity"
R3_FAILURE_EVIDENCE_PROVENANCE = "evidence.invalid_provenance"
R3_FAILURE_EVIDENCE_STALE = "evidence.stale_or_inconsistent"
R3_FAILURE_EVIDENCE_UNVERIFIABLE = "evidence.unverifiable"
R3_FAILURE_MEASUREMENT_MISSING = "measurement.missing"
R3_FAILURE_MEASUREMENT_INVALID = "measurement.invalid"
R3_FAILURE_MEASUREMENT_UNIT_INVALID = "measurement.unit_invalid"
R3_FAILURE_FAILED_READ_PROMOTED = "measurement.failed_read_promoted"
R3_FAILURE_REPORT_INVALID = "report.invalid"
R3_FAILURE_REPORT_TAMPERED = "report.tampered"
R3_FAILURE_REPORT_FORGED_CLAIM = "report.forged_trust_claim"
R3_FAILURE_REPORT_IDENTITY_MISMATCH = "report.identity_mismatch"
R3_FAILURE_REPORT_LIMIT = "report.resource_limit_exceeded"
R3_FAILURE_REPORT_SESSION_INCONSISTENT = "report.session_inconsistent"
R3_FAILURE_REPORT_EVIDENCE_INCONSISTENT = "report.evidence_inconsistent"

R3_VALIDATION_VALID = "valid"
R3_VALIDATION_INVALID = "invalid"
R3_VALIDATION_TAMPERED = "tampered"
R3_VALIDATION_FORGED_TRUST_CLAIM = "forged_trust_claim"
R3_VALIDATION_RESOURCE_LIMIT = "resource_limit_exceeded"
R3_VALIDATION_CLASSIFICATIONS = (
    R3_VALIDATION_VALID,
    R3_VALIDATION_INVALID,
    R3_VALIDATION_TAMPERED,
    R3_VALIDATION_FORGED_TRUST_CLAIM,
    R3_VALIDATION_RESOURCE_LIMIT,
)
R3_REPORT_LIMITATION_NOTE = (
    "R3.6 offline synthetic reporting bridge only; integrity digests and deterministic "
    "report identifiers do not prove hardware authenticity, trusted host origin, "
    "hardware observation, hardware validation or execution permission."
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


class R3ReportLimitError(ValueError):
    """Raised when a report exceeds configured resource bounds."""


@dataclass(frozen=True)
class R3ReportLimits:
    max_outcomes: int = 256
    max_measurements: int = 256
    max_evidence_records: int = 256
    max_claims: int = 256
    max_metadata_size: int = 4096
    max_report_bytes: int = 65536

    def to_dict(self) -> dict[str, int]:
        return {
            "max_outcomes": self.max_outcomes,
            "max_measurements": self.max_measurements,
            "max_evidence_records": self.max_evidence_records,
            "max_claims": self.max_claims,
            "max_metadata_size": self.max_metadata_size,
            "max_report_bytes": self.max_report_bytes,
        }


@dataclass(frozen=True)
class R3PolicyDecisionSummary:
    request_id: str | None
    decision: str
    allowed: bool
    policy_id: str | None = None
    policy_version: int | None = None
    approval_id: str | None = None
    approval_status: str | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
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
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "issues", _tuple(self.issues))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "decision": self.decision,
            "allowed": self.allowed,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "approval_id": self.approval_id,
            "approval_status": self.approval_status,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "metadata": _copy(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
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
class R3PolicySummary:
    policy_id: str | None = None
    policy_version: int | None = None
    approval_id: str | None = None
    decisions: tuple[R3PolicyDecisionSummary, ...] = ()
    denial_count: int = 0
    approval_failure_count: int = 0
    allowed_count: int = 0
    reason_codes: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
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
        object.__setattr__(self, "decisions", _tuple(self.decisions))
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "approval_id": self.approval_id,
            "decisions": [decision.to_dict() for decision in self.decisions],
            "denial_count": self.denial_count,
            "approval_failure_count": self.approval_failure_count,
            "allowed_count": self.allowed_count,
            "reason_codes": list(self.reason_codes),
            "metadata": _copy(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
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
class R3SessionOutcomeSummary:
    request_id: str | None
    index: int
    status: str
    success: bool
    data_state: str
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    device_id: str | None = None
    source_id: str | None = None
    metric: str | None = None
    interface_id: str | None = None
    evidence_ids: tuple[str, ...] = ()
    policy_decision: str | None = None
    policy_allowed: bool | None = None
    measurement_present: bool = False
    failed_read_measurement_present: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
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
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "issues", _tuple(self.issues))
        object.__setattr__(self, "evidence_ids", _tuple(self.evidence_ids))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "request_id": self.request_id,
            "index": self.index,
            "status": self.status,
            "success": self.success,
            "data_state": self.data_state,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "device_id": self.device_id,
            "source_id": self.source_id,
            "metric": self.metric,
            "interface_id": self.interface_id,
            "evidence_ids": list(self.evidence_ids),
            "policy_decision": self.policy_decision,
            "policy_allowed": self.policy_allowed,
            "measurement_present": self.measurement_present,
            "failed_read_measurement_present": self.failed_read_measurement_present,
            "metadata": _copy(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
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
class R3SessionSummary:
    session_id: str
    status: str
    success: bool
    request_count: int = 0
    processed_count: int = 0
    success_count: int = 0
    failure_count: int = 0
    cancelled_count: int = 0
    deadline_expired_count: int = 0
    resource_limited_count: int = 0
    not_executed_count: int = 0
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    contract_session_id: str | None = None
    contract_session_status: str | None = None
    contract_session_capture_origin: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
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
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "issues", _tuple(self.issues))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "status": self.status,
            "success": self.success,
            "request_count": self.request_count,
            "processed_count": self.processed_count,
            "success_count": self.success_count,
            "failure_count": self.failure_count,
            "cancelled_count": self.cancelled_count,
            "deadline_expired_count": self.deadline_expired_count,
            "resource_limited_count": self.resource_limited_count,
            "not_executed_count": self.not_executed_count,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "contract_session_id": self.contract_session_id,
            "contract_session_status": self.contract_session_status,
            "contract_session_capture_origin": self.contract_session_capture_origin,
            "metadata": _copy(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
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
class R3ClaimReference:
    claim_id: str
    claim_type: str
    subject_id: str
    evidence_ids: tuple[str, ...] = ()
    complete: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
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
        object.__setattr__(self, "evidence_ids", _tuple(self.evidence_ids))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "claim_id": self.claim_id,
            "claim_type": self.claim_type,
            "subject_id": self.subject_id,
            "evidence_ids": list(self.evidence_ids),
            "complete": self.complete,
            "metadata": _copy(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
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
class R3MeasurementSummary:
    evidence_id: str
    claim_ids: tuple[str, ...] = ()
    session_id: str = ""
    request_id: str | None = None
    device_id: str = ""
    source_id: str = ""
    interface_id: str | None = None
    metric: str = ""
    timestamp: str | None = None
    value: Any = None
    unit: str | None = None
    measurement_status: str = "valid"
    provenance: str = "synthetic"
    data_state: str = R3_DATA_STATE_REPORTED
    evidence_integrity_verified: bool = False
    traceability_status: str = "traced"
    metadata: dict[str, Any] = field(default_factory=dict)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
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
        object.__setattr__(self, "claim_ids", _tuple(self.claim_ids))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "claim_ids": list(self.claim_ids),
            "session_id": self.session_id,
            "request_id": self.request_id,
            "device_id": self.device_id,
            "source_id": self.source_id,
            "interface_id": self.interface_id,
            "metric": self.metric,
            "timestamp": self.timestamp,
            "value": _copy(self.value),
            "unit": self.unit,
            "measurement_status": self.measurement_status,
            "provenance": self.provenance,
            "data_state": self.data_state,
            "evidence_integrity_verified": self.evidence_integrity_verified,
            "traceability_status": self.traceability_status,
            "metadata": _copy(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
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
class R3EvidenceSummary:
    bundle_id: str | None = None
    session_id: str | None = None
    classification: str = "unavailable"
    validation_valid: bool = False
    integrity_verified: bool = False
    digest_algorithm: str | None = None
    expected_digest: str | None = None
    actual_digest: str | None = None
    record_count: int = 0
    claim_count: int = 0
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    claim_references: tuple[R3ClaimReference, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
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
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "issues", _tuple(self.issues))
        object.__setattr__(self, "claim_references", _tuple(self.claim_references))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "bundle_id": self.bundle_id,
            "session_id": self.session_id,
            "classification": self.classification,
            "validation_valid": self.validation_valid,
            "integrity_verified": self.integrity_verified,
            "authenticity_verified": self.authenticity_verified,
            "hardware_attestation_available": self.hardware_attestation_available,
            "digest_algorithm": self.digest_algorithm,
            "expected_digest": self.expected_digest,
            "actual_digest": self.actual_digest,
            "record_count": self.record_count,
            "claim_count": self.claim_count,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "claim_references": [
                reference.to_dict() for reference in self.claim_references
            ],
            "metadata": _copy(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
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
class R3AcquisitionReport:
    """Immutable deterministic R3.1--R3.5 reporting integration artifact."""

    report_id: str
    session_summary: R3SessionSummary
    policy_summary: R3PolicySummary
    evidence_summary: R3EvidenceSummary
    measurement_summaries: tuple[R3MeasurementSummary, ...] = ()
    outcome_summaries: tuple[R3SessionOutcomeSummary, ...] = ()
    claim_references: tuple[R3ClaimReference, ...] = ()
    schema_version: int = R3_REPORT_SCHEMA_VERSION
    kind: str = R3_REPORT_KIND
    report_status: str = R3_REPORT_STATUS_VALID
    outcome_classification: str = R3_OUTCOME_COMPLETE_VALID
    data_state_counts: dict[str, int] = field(default_factory=dict)
    failure_classifications: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    reason_codes: tuple[str, ...] = ()
    created_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    report_digest: str = ""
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
        object.__setattr__(self, "measurement_summaries", _tuple(self.measurement_summaries))
        object.__setattr__(self, "outcome_summaries", _tuple(self.outcome_summaries))
        object.__setattr__(self, "claim_references", _tuple(self.claim_references))
        object.__setattr__(self, "failure_classifications", _tuple(self.failure_classifications))
        object.__setattr__(self, "issues", _tuple(self.issues))
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "data_state_counts", _freeze_metadata(self.data_state_counts))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "report_id": self.report_id,
            "report_digest": self.report_digest,
            "report_status": self.report_status,
            "outcome_classification": self.outcome_classification,
            "session_summary": self.session_summary.to_dict(),
            "policy_summary": self.policy_summary.to_dict(),
            "evidence_summary": self.evidence_summary.to_dict(),
            "measurement_summaries": [
                summary.to_dict() for summary in self.measurement_summaries
            ],
            "outcome_summaries": [
                summary.to_dict() for summary in self.outcome_summaries
            ],
            "claim_references": [
                reference.to_dict() for reference in self.claim_references
            ],
            "data_state_counts": _copy(self.data_state_counts),
            "failure_classifications": list(self.failure_classifications),
            "issues": [issue.to_dict() for issue in self.issues],
            "reason_codes": list(self.reason_codes),
            "created_at": self.created_at,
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
class R3ReportValidationResult:
    valid: bool
    report: R3AcquisitionReport | None
    classification: str
    issues: tuple[TelemetryIssue, ...] = ()
    reason_codes: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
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
        object.__setattr__(self, "issues", _tuple(self.issues))
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "report": self.report.to_dict() if self.report is not None else None,
            "classification": self.classification,
            "issues": [issue.to_dict() for issue in self.issues],
            "reason_codes": list(self.reason_codes),
            "metadata": _copy(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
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
