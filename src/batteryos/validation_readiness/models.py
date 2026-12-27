"""Immutable R3.7 readiness assessment, summary and traceability models."""

from collections.abc import Mapping
import copy
from dataclasses import dataclass, field
from typing import Any

from batteryos.immutability import freeze_value
from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.validation_readiness.reasons import (
    READINESS_LIMITATION_NOTE,
    READINESS_SCOPE_NOTE,
    STATUS_SATISFIED,
    VALIDATION_READINESS_SCOPE,
)

ASSESSMENT_KIND = "batteryos_validation_readiness_assessment"
ASSESSMENT_SCHEMA_VERSION = 1
READINESS_VALIDATION_KIND = "batteryos_validation_readiness_validation_result"
READINESS_VALIDATION_SCHEMA_VERSION = 1
READINESS_VALIDATION_VALID = "valid"
READINESS_VALIDATION_INVALID = "invalid"
READINESS_VALIDATION_TAMPERED = "tampered"
READINESS_VALIDATION_FORGED_CLAIM = "forged_trust_claim"
READINESS_VALIDATION_RESOURCE_LIMIT = "resource_limit_exceeded"
READINESS_VALIDATION_CLASSIFICATIONS = (
    READINESS_VALIDATION_VALID,
    READINESS_VALIDATION_INVALID,
    READINESS_VALIDATION_TAMPERED,
    READINESS_VALIDATION_FORGED_CLAIM,
    READINESS_VALIDATION_RESOURCE_LIMIT,
)
DEFAULT_LIMITATIONS = (READINESS_LIMITATION_NOTE, READINESS_SCOPE_NOTE)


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


def _artifact_payload(value: Any) -> Any:
    if value is None:
        return None
    if hasattr(value, "to_dict"):
        try:
            return value.to_dict()
        except Exception:
            return None
    if isinstance(value, Mapping):
        return _copy(value)
    return None


def _fixed_flags_json(value: Any) -> dict[str, bool]:
    return {
        "simulated": value.simulated,
        "offline_only": value.offline_only,
        "real_filesystem_access_performed": value.real_filesystem_access_performed,
        "hardware_observed": value.hardware_observed,
        "hardware_validated": value.hardware_validated,
        "host_access_performed": value.host_access_performed,
        "trusted_host_observation": value.trusted_host_observation,
        "read_only": value.read_only,
        "advisory_only": value.advisory_only,
        "execution_performed": value.execution_performed,
        "authenticity_verified": value.authenticity_verified,
        "hardware_attestation_available": value.hardware_attestation_available,
        "grants_hardware_access": value.grants_hardware_access,
    }


@dataclass(frozen=True)
class ValidationReadinessInput:
    """Offline collection of supplied R3.1--R3.6 synthetic artifacts."""

    acquisition_session: Any = None
    policy: Any = None
    allowlist: Any = None
    approval: Any = None
    session_result: Any = None
    evidence_bundle: Any = None
    evidence_validation: Any = None
    report: Any = None
    created_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    real_filesystem_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    authenticity_verified: bool = field(default=False, init=False)
    hardware_attestation_available: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def artifact(self, name: str) -> Any:
        return getattr(self, name, None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "acquisition_session": _artifact_payload(self.acquisition_session),
            "policy": _artifact_payload(self.policy),
            "allowlist": _artifact_payload(self.allowlist),
            "approval": _artifact_payload(self.approval),
            "session_result": _artifact_payload(self.session_result),
            "evidence_bundle": _artifact_payload(self.evidence_bundle),
            "evidence_validation": _artifact_payload(self.evidence_validation),
            "report": _artifact_payload(self.report),
            "created_at": self.created_at,
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class ReadinessRequirementResult:
    """Deterministic outcome of one required readiness assessment area."""

    requirement_id: str
    component: str
    status: str
    failure_classifications: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    affected_inputs: tuple[str, ...] = ()
    missing_inputs: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    real_filesystem_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    authenticity_verified: bool = field(default=False, init=False)
    hardware_attestation_available: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in (
            "failure_classifications",
            "reason_codes",
            "issues",
            "affected_inputs",
            "missing_inputs",
        ):
            object.__setattr__(self, name, _tuple(getattr(self, name)))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    @property
    def ready(self) -> bool:
        return self.status == STATUS_SATISFIED

    @property
    def component_ready(self) -> bool:
        return self.ready

    def to_dict(self) -> dict[str, Any]:
        return {
            "requirement_id": self.requirement_id,
            "component": self.component,
            "status": self.status,
            "ready": self.ready,
            "component_ready": self.component_ready,
            "failure_classifications": list(self.failure_classifications),
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "affected_inputs": list(self.affected_inputs),
            "missing_inputs": list(self.missing_inputs),
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class ReadinessSummary:
    """Aggregate deterministic summary of a readiness assessment."""

    outcome: str
    ready: bool
    requirement_count: int = 0
    satisfied_count: int = 0
    unsatisfied_count: int = 0
    missing_count: int = 0
    unavailable_count: int = 0
    invalid_count: int = 0
    failed_count: int = 0
    incomplete_count: int = 0
    not_evaluated_count: int = 0
    component_statuses: dict[str, str] = field(default_factory=dict)
    failed_components: tuple[str, ...] = ()
    affected_components: tuple[str, ...] = ()
    missing_prerequisites: tuple[str, ...] = ()
    failure_classifications: tuple[str, ...] = ()
    summary_text: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    real_filesystem_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    authenticity_verified: bool = field(default=False, init=False)
    hardware_attestation_available: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in (
            "failed_components",
            "affected_components",
            "missing_prerequisites",
            "failure_classifications",
        ):
            object.__setattr__(self, name, _tuple(getattr(self, name)))
        object.__setattr__(self, "component_statuses", _freeze_metadata(self.component_statuses))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "ready": self.ready,
            "requirement_count": self.requirement_count,
            "satisfied_count": self.satisfied_count,
            "unsatisfied_count": self.unsatisfied_count,
            "missing_count": self.missing_count,
            "unavailable_count": self.unavailable_count,
            "invalid_count": self.invalid_count,
            "failed_count": self.failed_count,
            "incomplete_count": self.incomplete_count,
            "not_evaluated_count": self.not_evaluated_count,
            "component_statuses": _copy(self.component_statuses),
            "failed_components": list(self.failed_components),
            "affected_components": list(self.affected_components),
            "missing_prerequisites": list(self.missing_prerequisites),
            "failure_classifications": list(self.failure_classifications),
            "summary_text": self.summary_text,
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class ReadinessTraceability:
    """Artifact, requirement and component links for one readiness result."""

    input_names: tuple[str, ...] = ()
    requirement_ids: tuple[str, ...] = ()
    linked_components: tuple[str, ...] = ()
    artifact_identifiers: dict[str, Any] = field(default_factory=dict)
    metadata: dict[str, Any] = field(default_factory=dict)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    real_filesystem_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    authenticity_verified: bool = field(default=False, init=False)
    hardware_attestation_available: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in ("input_names", "requirement_ids", "linked_components"):
            object.__setattr__(self, name, _tuple(getattr(self, name)))
        object.__setattr__(
            self, "artifact_identifiers", _freeze_metadata(self.artifact_identifiers)
        )
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "input_names": list(self.input_names),
            "requirement_ids": list(self.requirement_ids),
            "linked_components": list(self.linked_components),
            "artifact_identifiers": _copy(self.artifact_identifiers),
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class ValidationReadinessAssessment:
    """Sealed deterministic R3.7 software-level readiness assessment."""

    assessment_id: str
    assessment_digest: str
    outcome: str
    ready: bool
    requirement_results: tuple[ReadinessRequirementResult, ...]
    summary: ReadinessSummary
    traceability: ReadinessTraceability
    failure_classifications: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    affected_components: tuple[str, ...] = ()
    missing_prerequisites: tuple[str, ...] = ()
    limitations: tuple[str, ...] = DEFAULT_LIMITATIONS
    created_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    schema_version: int = ASSESSMENT_SCHEMA_VERSION
    kind: str = ASSESSMENT_KIND
    validation_scope: str = VALIDATION_READINESS_SCOPE
    software_readiness_only: bool = field(default=True, init=False)
    separate_validation_authorization_required: bool = field(default=True, init=False)
    hardware_validation_phase_authorized: bool = field(default=False, init=False)
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    real_filesystem_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    authenticity_verified: bool = field(default=False, init=False)
    hardware_attestation_available: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in (
            "requirement_results",
            "failure_classifications",
            "reason_codes",
            "issues",
            "affected_components",
            "missing_prerequisites",
            "limitations",
        ):
            object.__setattr__(self, name, _tuple(getattr(self, name)))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def requirement(self, requirement_id: str) -> ReadinessRequirementResult | None:
        for result in self.requirement_results:
            if result.requirement_id == requirement_id:
                return result
        return None

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "assessment_id": self.assessment_id,
            "assessment_digest": self.assessment_digest,
            "validation_scope": self.validation_scope,
            "outcome": self.outcome,
            "ready": self.ready,
            "software_readiness_only": self.software_readiness_only,
            "separate_validation_authorization_required": self.separate_validation_authorization_required,
            "hardware_validation_phase_authorized": self.hardware_validation_phase_authorized,
            "requirement_results": [result.to_dict() for result in self.requirement_results],
            "summary": self.summary.to_dict(),
            "traceability": self.traceability.to_dict(),
            "failure_classifications": list(self.failure_classifications),
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "affected_components": list(self.affected_components),
            "missing_prerequisites": list(self.missing_prerequisites),
            "limitations": list(self.limitations),
            "created_at": self.created_at,
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class ValidationReadinessValidationResult:
    """Strict validation outcome for a serialized or constructed R3.7 result."""

    valid: bool
    assessment: ValidationReadinessAssessment | None
    classification: str
    issues: tuple[TelemetryIssue, ...] = ()
    reason_codes: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = READINESS_VALIDATION_KIND
    schema_version: int = READINESS_VALIDATION_SCHEMA_VERSION
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    real_filesystem_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    authenticity_verified: bool = field(default=False, init=False)
    hardware_attestation_available: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "issues", _tuple(self.issues))
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "valid": self.valid,
            "assessment": (
                self.assessment.to_dict() if self.assessment is not None else None
            ),
            "classification": self.classification,
            "issues": [issue.to_dict() for issue in self.issues],
            "reason_codes": list(self.reason_codes),
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }
