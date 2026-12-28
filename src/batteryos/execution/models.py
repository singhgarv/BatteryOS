"""Immutable R4.0 execution architecture models (offline simulation-only)."""

from collections.abc import Mapping
import copy
from dataclasses import dataclass, field
from typing import Any

from batteryos.execution import reasons as r
from batteryos.immutability import freeze_value
from batteryos.telemetry.linux_validation.model import TelemetryIssue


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
        "real_execution_available": value.real_execution_available,
    }


@dataclass(frozen=True)
class RollbackStep:
    """Conceptual recovery step; never an implemented rollback operation."""

    step_id: str
    description: str
    target_kind: str
    verification_required: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.ROLLBACK_STEP_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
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
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "verification_required", _tuple(self.verification_required))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "step_id": self.step_id,
            "description": self.description,
            "target_kind": self.target_kind,
            "verification_required": list(self.verification_required),
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class RollbackPlan:
    """Descriptive rollback/recovery contract; no system changes are performed."""

    rollback_plan_id: str
    rollback_plan_digest: str
    action_id: str
    reversibility: str
    preconditions: tuple[str, ...] = ()
    steps: tuple[RollbackStep, ...] = ()
    verification_requirements: tuple[str, ...] = ()
    timeout_seconds: float = 30.0
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.ROLLBACK_PLAN_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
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
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in ("preconditions", "steps", "verification_requirements"):
            object.__setattr__(self, name, _tuple(getattr(self, name)))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "rollback_plan_id": self.rollback_plan_id,
            "rollback_plan_digest": self.rollback_plan_digest,
            "action_id": self.action_id,
            "reversibility": self.reversibility,
            "preconditions": list(self.preconditions),
            "steps": [
                step.to_dict() if hasattr(step, "to_dict") else _copy(step)
                for step in self.steps
            ],
            "verification_requirements": list(self.verification_requirements),
            "timeout_seconds": self.timeout_seconds,
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class ExecutionRequest:
    """Immutable proposal request tied to exact R3.7 upstream artifacts."""

    request_id: str
    request_digest: str
    action_id: str
    target_kind: str
    target_id: str
    scope: str
    readiness_assessment_id: str
    readiness_assessment_digest: str
    report_id: str
    report_digest: str
    evidence_bundle_id: str
    evidence_digest: str
    policy_request_id: str
    policy_id: str
    policy_version: int
    parameters: dict[str, Any] = field(default_factory=dict)
    requested_timeout_seconds: float = 30.0
    max_actions: int = 1
    requested_mode: str = r.EXECUTION_MODE_SIMULATED
    requester_label: str = "synthetic-fixture"
    created_at: str | None = None
    expires_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.EXECUTION_REQUEST_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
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
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "parameters", _freeze_metadata(self.parameters))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "request_id": self.request_id,
            "request_digest": self.request_digest,
            "action_id": self.action_id,
            "target_kind": self.target_kind,
            "target_id": self.target_id,
            "scope": self.scope,
            "parameters": _copy(self.parameters),
            "requested_timeout_seconds": self.requested_timeout_seconds,
            "max_actions": self.max_actions,
            "requested_mode": self.requested_mode,
            "requester_label": self.requester_label,
            "readiness_assessment_id": self.readiness_assessment_id,
            "readiness_assessment_digest": self.readiness_assessment_digest,
            "report_id": self.report_id,
            "report_digest": self.report_digest,
            "evidence_bundle_id": self.evidence_bundle_id,
            "evidence_digest": self.evidence_digest,
            "policy_request_id": self.policy_request_id,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class ExecutionPlan:
    """Immutable constrained plan derived from an execution request."""

    plan_id: str
    plan_digest: str
    request_id: str
    request_digest: str
    action_id: str
    target_kind: str
    target_id: str
    scope: str
    parameters: dict[str, Any] = field(default_factory=dict)
    timeout_seconds: float = 30.0
    max_actions: int = 1
    rollback_plan: RollbackPlan | None = None
    prerequisite_checks: tuple[str, ...] = r.PRECONDITION_IDS
    created_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.EXECUTION_PLAN_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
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
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "parameters", _freeze_metadata(self.parameters))
        object.__setattr__(self, "prerequisite_checks", _tuple(self.prerequisite_checks))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "plan_id": self.plan_id,
            "plan_digest": self.plan_digest,
            "request_id": self.request_id,
            "request_digest": self.request_digest,
            "action_id": self.action_id,
            "target_kind": self.target_kind,
            "target_id": self.target_id,
            "scope": self.scope,
            "parameters": _copy(self.parameters),
            "timeout_seconds": self.timeout_seconds,
            "max_actions": self.max_actions,
            "rollback_plan": (
                self.rollback_plan.to_dict()
                if self.rollback_plan is not None and hasattr(self.rollback_plan, "to_dict")
                else _copy(self.rollback_plan)
            ),
            "prerequisite_checks": list(self.prerequisite_checks),
            "created_at": self.created_at,
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class ExecutionAuthorization:
    """Offline exact-binding approval metadata; never OS privilege or execution."""

    authorization_id: str
    request_id: str
    request_digest: str
    plan_id: str
    plan_digest: str
    report_id: str | None = None
    report_digest: str | None = None
    evidence_bundle_id: str | None = None
    evidence_digest: str | None = None
    readiness_assessment_id: str | None = None
    readiness_assessment_digest: str | None = None
    policy_request_id: str | None = None
    policy_id: str | None = None
    policy_version: int | None = None
    issued_at: str | None = None
    clock_assumption: str = r.AUTHORIZATION_CLOCK_ASSUMPTION_SIGNED_TRUSTED_TIME
    authorization_digest: str = ""
    approved_action_ids: tuple[str, ...] = ()
    approved_target_ids: tuple[str, ...] = ()
    approved_scopes: tuple[str, ...] = ()
    max_actions: int = 1
    status: str = r.APPROVAL_NOT_REQUESTED
    issued_by: str = "synthetic-authority"
    created_at: str | None = None
    valid_from: str | None = None
    expires_at: str | None = None
    revoked: bool = False
    revoked_at: str | None = None
    revocation_reason: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.EXECUTION_AUTHORIZATION_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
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
    real_execution_available: bool = field(default=False, init=False)
    grants_os_privileges: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in (
            "approved_action_ids",
            "approved_target_ids",
            "approved_scopes",
        ):
            object.__setattr__(self, name, _tuple(getattr(self, name)))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "authorization_id": self.authorization_id,
            "request_id": self.request_id,
            "request_digest": self.request_digest,
            "plan_id": self.plan_id,
            "plan_digest": self.plan_digest,
            "report_id": self.report_id,
            "report_digest": self.report_digest,
            "evidence_bundle_id": self.evidence_bundle_id,
            "evidence_digest": self.evidence_digest,
            "readiness_assessment_id": self.readiness_assessment_id,
            "readiness_assessment_digest": self.readiness_assessment_digest,
            "policy_request_id": self.policy_request_id,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "issued_at": self.issued_at,
            "clock_assumption": self.clock_assumption,
            "authorization_digest": self.authorization_digest,
            "approved_action_ids": list(self.approved_action_ids),
            "approved_target_ids": list(self.approved_target_ids),
            "approved_scopes": list(self.approved_scopes),
            "max_actions": self.max_actions,
            "status": self.status,
            "issued_by": self.issued_by,
            "created_at": self.created_at,
            "valid_from": self.valid_from,
            "expires_at": self.expires_at,
            "revoked": self.revoked,
            "revoked_at": self.revoked_at,
            "revocation_reason": self.revocation_reason,
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
            "grants_os_privileges": self.grants_os_privileges,
        }


@dataclass(frozen=True)
class ExecutionPreconditionResult:
    passed: bool
    input_valid: bool = True
    failure_classifications: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    checked_conditions: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.EXECUTION_PRECONDITION_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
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
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in (
            "failure_classifications",
            "reason_codes",
            "issues",
            "checked_conditions",
        ):
            object.__setattr__(self, name, _tuple(getattr(self, name)))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "passed": self.passed,
            "input_valid": self.input_valid,
            "failure_classifications": list(self.failure_classifications),
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "checked_conditions": list(self.checked_conditions),
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class ExecutionStateTransition:
    sequence: int
    from_state: str | None
    to_state: str
    reason_code: str = ""
    timestamp: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.EXECUTION_TRANSITION_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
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
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "sequence": self.sequence,
            "from_state": self.from_state,
            "to_state": self.to_state,
            "reason_code": self.reason_code,
            "timestamp": self.timestamp,
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class ExecutionAuditEvent:
    event_id: str
    event_digest: str
    sequence: int
    event_type: str
    state: str | None
    message: str
    request_id: str | None = None
    plan_id: str | None = None
    reason_codes: tuple[str, ...] = ()
    timestamp: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.EXECUTION_AUDIT_EVENT_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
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
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "event_digest": self.event_digest,
            "sequence": self.sequence,
            "event_type": self.event_type,
            "state": self.state,
            "message": self.message,
            "request_id": self.request_id,
            "plan_id": self.plan_id,
            "reason_codes": list(self.reason_codes),
            "timestamp": self.timestamp,
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class SimulatedActionOutcome:
    outcome_id: str
    outcome_status: str
    success: bool
    action_id: str
    request_id: str
    plan_id: str
    target_kind: str
    target_id: str
    reason_codes: tuple[str, ...] = ()
    details: dict[str, Any] = field(default_factory=dict)
    timestamp: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.SIMULATED_OUTCOME_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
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
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "details", _freeze_metadata(self.details))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "outcome_id": self.outcome_id,
            "outcome_status": self.outcome_status,
            "success": self.success,
            "action_id": self.action_id,
            "request_id": self.request_id,
            "plan_id": self.plan_id,
            "target_kind": self.target_kind,
            "target_id": self.target_id,
            "reason_codes": list(self.reason_codes),
            "details": _copy(self.details),
            "timestamp": self.timestamp,
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class ExecutionResult:
    """Result of a simulation-only execution attempt; never real execution."""

    result_id: str
    result_digest: str
    request_id: str
    plan_id: str
    final_state: str
    simulated_outcome: SimulatedActionOutcome | None = None
    state_history: tuple[ExecutionStateTransition, ...] = ()
    authorization_id: str | None = None
    failure_classifications: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.EXECUTION_RESULT_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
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
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in (
            "state_history",
            "failure_classifications",
            "reason_codes",
            "issues",
        ):
            object.__setattr__(self, name, _tuple(getattr(self, name)))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "result_id": self.result_id,
            "result_digest": self.result_digest,
            "request_id": self.request_id,
            "plan_id": self.plan_id,
            "authorization_id": self.authorization_id,
            "final_state": self.final_state,
            "simulated_outcome": (
                self.simulated_outcome.to_dict()
                if self.simulated_outcome is not None
                else None
            ),
            "state_history": [
                transition.to_dict() if hasattr(transition, "to_dict") else _copy(transition)
                for transition in self.state_history
            ],
            "failure_classifications": list(self.failure_classifications),
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }



@dataclass(frozen=True)
class RecoveryProposal:
    """Recovery/rollback proposal model; no real recovery operation exists."""

    recovery_id: str
    plan_id: str
    action_id: str
    status: str
    reversibility: str
    steps: tuple[RollbackStep, ...] = ()
    verification_required: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.RECOVERY_PROPOSAL_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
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
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in ("steps", "verification_required", "reason_codes", "issues"):
            object.__setattr__(self, name, _tuple(getattr(self, name)))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "recovery_id": self.recovery_id,
            "plan_id": self.plan_id,
            "action_id": self.action_id,
            "status": self.status,
            "reversibility": self.reversibility,
            "steps": [
                step.to_dict() if hasattr(step, "to_dict") else _copy(step)
                for step in self.steps
            ],
            "verification_required": list(self.verification_required),
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }



@dataclass(frozen=True)
class ExecutionReport:
    """Deterministic simulation-only execution report with explicit boundary."""

    report_id: str
    report_digest: str
    report_status: str
    outcome_classification: str
    request_id: str | None
    request_digest: str | None
    plan_id: str | None
    plan_digest: str | None
    authorization_id: str | None
    readiness_assessment_id: str | None
    readiness_assessment_digest: str | None
    upstream_report_id: str | None
    upstream_report_digest: str | None
    evidence_bundle_id: str | None
    evidence_digest: str | None
    policy_request_id: str | None
    policy_id: str | None
    policy_version: int | None
    authorization_status: str | None
    precondition_result: ExecutionPreconditionResult
    state_history: tuple[ExecutionStateTransition, ...] = ()
    execution_result: ExecutionResult | None = None
    simulated_outcome: SimulatedActionOutcome | None = None
    rollback_plan: RollbackPlan | None = None
    recovery_proposal: RecoveryProposal | None = None
    audit_events: tuple[ExecutionAuditEvent, ...] = ()
    failure_classifications: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    limitations: tuple[str, ...] = (
        r.EXECUTION_LIMITATION_NOTE,
        r.EXECUTION_BOUNDARY_NOTE,
    )
    created_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.EXECUTION_REPORT_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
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
    real_execution_available: bool = field(default=False, init=False)
    grants_os_privileges: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in (
            "state_history",
            "audit_events",
            "failure_classifications",
            "reason_codes",
            "issues",
            "limitations",
        ):
            object.__setattr__(self, name, _tuple(getattr(self, name)))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "report_id": self.report_id,
            "report_digest": self.report_digest,
            "report_status": self.report_status,
            "outcome_classification": self.outcome_classification,
            "request_id": self.request_id,
            "request_digest": self.request_digest,
            "plan_id": self.plan_id,
            "plan_digest": self.plan_digest,
            "authorization_id": self.authorization_id,
            "readiness_assessment_id": self.readiness_assessment_id,
            "readiness_assessment_digest": self.readiness_assessment_digest,
            "upstream_report_id": self.upstream_report_id,
            "upstream_report_digest": self.upstream_report_digest,
            "evidence_bundle_id": self.evidence_bundle_id,
            "evidence_digest": self.evidence_digest,
            "policy_request_id": self.policy_request_id,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "authorization_status": self.authorization_status,
            "precondition_result": self.precondition_result.to_dict(),
            "state_history": [
                transition.to_dict() if hasattr(transition, "to_dict") else _copy(transition)
                for transition in self.state_history
            ],
            "execution_result": (
                self.execution_result.to_dict()
                if self.execution_result is not None
                else None
            ),
            "simulated_outcome": (
                self.simulated_outcome.to_dict()
                if self.simulated_outcome is not None
                else None
            ),
            "rollback_plan": (
                self.rollback_plan.to_dict()
                if self.rollback_plan is not None
                else None
            ),
            "recovery_proposal": (
                self.recovery_proposal.to_dict()
                if self.recovery_proposal is not None
                else None
            ),
            "audit_events": [
                event.to_dict() if hasattr(event, "to_dict") else _copy(event)
                for event in self.audit_events
            ],
            "failure_classifications": list(self.failure_classifications),
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "limitations": list(self.limitations),
            "created_at": self.created_at,
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
            "grants_os_privileges": self.grants_os_privileges,
        }



EXECUTION_VALIDATION_VALID = "valid"
EXECUTION_VALIDATION_INVALID = "invalid"
EXECUTION_VALIDATION_TAMPERED = "tampered"
EXECUTION_VALIDATION_FORGED_CLAIM = "forged_trust_claim"
EXECUTION_VALIDATION_RESOURCE_LIMIT = "resource_limit_exceeded"
EXECUTION_VALIDATION_CLASSIFICATIONS = (
    EXECUTION_VALIDATION_VALID,
    EXECUTION_VALIDATION_INVALID,
    EXECUTION_VALIDATION_TAMPERED,
    EXECUTION_VALIDATION_FORGED_CLAIM,
    EXECUTION_VALIDATION_RESOURCE_LIMIT,
)


@dataclass(frozen=True)
class ExecutionArchitectureInput:
    """Offline upstream and execution artifacts supplied for R4.0 evaluation."""

    readiness_assessment: Any = None
    report: Any = None
    evidence_validation: Any = None
    evidence_bundle: Any = None
    policy_decision: Any = None
    execution_request: Any = None
    execution_plan: Any = None
    execution_authorization: Any = None
    evaluation_time: str | None = None
    acquisition_session: Any = None
    session_result: Any = None
    policy: Any = None
    allowlist: Any = None
    approval: Any = None
    trust_store: Any = None
    provenance_envelopes: tuple[Any, ...] = ()
    trusted_time: Any = None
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
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        envelopes = self.provenance_envelopes
        object.__setattr__(
            self,
            "provenance_envelopes",
            tuple(envelopes) if isinstance(envelopes, (list, tuple)) else (),
        )
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        def payload(value: Any) -> Any:
            if value is None:
                return None
            if hasattr(value, "to_dict"):
                try:
                    return value.to_dict()
                except Exception:
                    return None
            return _copy(value) if isinstance(value, Mapping) else None

        return {
            "readiness_assessment": payload(self.readiness_assessment),
            "report": payload(self.report),
            "evidence_validation": payload(self.evidence_validation),
            "evidence_bundle": payload(self.evidence_bundle),
            "policy_decision": payload(self.policy_decision),
            "execution_request": payload(self.execution_request),
            "execution_plan": payload(self.execution_plan),
            "execution_authorization": payload(self.execution_authorization),
            "evaluation_time": self.evaluation_time,
            "acquisition_session": payload(self.acquisition_session),
            "session_result": payload(self.session_result),
            "policy": payload(self.policy),
            "allowlist": payload(self.allowlist),
            "approval": payload(self.approval),
            "trust_store_configured": self.trust_store is not None,
            "provenance_envelopes": [
                payload(envelope) for envelope in self.provenance_envelopes
            ],
            "trusted_time": payload(self.trusted_time),
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }


@dataclass(frozen=True)
class DisabledExecutionResult:
    """Explicit rejection result from the non-operational real executor."""

    reason_codes: tuple[str, ...] = (r.REASON_REAL_EXECUTION_DISABLED,)
    issues: tuple[TelemetryIssue, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.DISABLED_EXECUTION_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
    rejected: bool = field(default=True, init=False)
    # Compatibility field: a constant static rejection marker for every
    # DisabledRealExecutionBackend.execute() call, not a claim that a real
    # operation was attempted. New code should use real_execution_rejection_marker.
    attempted_real_execution: bool = field(default=True, init=False)
    accepted: bool = field(default=False, init=False)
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
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "issues", _tuple(self.issues))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    @property
    def real_execution_rejection_marker(self) -> bool:
        """Explicit alias for the compatibility rejection-marker field."""
        return self.attempted_real_execution

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "rejected": self.rejected,
            "accepted": self.accepted,
            "attempted_real_execution": self.attempted_real_execution,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }



@dataclass(frozen=True)
class ExecutionValidationResult:
    """Strict validation outcome for execution reports and artifacts."""

    valid: bool
    report: ExecutionReport | None
    classification: str
    issues: tuple[TelemetryIssue, ...] = ()
    reason_codes: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = r.EXECUTION_VALIDATION_KIND
    schema_version: int = r.EXECUTION_SCHEMA_VERSION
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
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "issues", _tuple(self.issues))
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "valid": self.valid,
            "report": self.report.to_dict() if self.report is not None else None,
            "classification": self.classification,
            "issues": [issue.to_dict() for issue in self.issues],
            "reason_codes": list(self.reason_codes),
            "metadata": _copy(self.metadata),
            **_fixed_flags_json(self),
        }
