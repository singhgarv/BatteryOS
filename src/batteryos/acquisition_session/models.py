"""Immutable R3.4 simulated acquisition-session orchestration models."""

from collections.abc import Mapping
from dataclasses import dataclass, field
import copy
from typing import Any

from batteryos.acquisition_contract.models import (
    AcquisitionMeasurement,
    AcquisitionSession,
)
from batteryos.acquisition_simulator.sim_models import SimulatedReadResult
from batteryos.immutability import freeze_value
from batteryos.telemetry.linux_validation.model import TelemetryIssue

SIMULATED_SESSION_REQUEST_KIND = "batteryos_simulated_session_request"
SIMULATED_SESSION_CONFIG_KIND = "batteryos_simulated_session_config"
SIMULATED_SESSION_RESULT_KIND = "batteryos_simulated_session_result"
SIMULATED_SESSION_OUTCOME_KIND = "batteryos_simulated_session_outcome"
SIMULATED_SESSION_SCHEMA_VERSION = 1

SESSION_STATUS_PENDING = "pending"
SESSION_STATUS_RUNNING = "running"
SESSION_STATUS_EMPTY = "empty"
SESSION_STATUS_COMPLETE = "complete"
SESSION_STATUS_PARTIAL = "partial"
SESSION_STATUS_FAILED = "failed"
SESSION_STATUS_CANCELLED = "cancelled"
SESSION_STATUS_DEADLINE_EXPIRED = "deadline_expired"
SESSION_STATUS_INVALID = "invalid"
SESSION_FINAL_STATUSES = (
    SESSION_STATUS_EMPTY,
    SESSION_STATUS_COMPLETE,
    SESSION_STATUS_PARTIAL,
    SESSION_STATUS_FAILED,
    SESSION_STATUS_CANCELLED,
    SESSION_STATUS_DEADLINE_EXPIRED,
    SESSION_STATUS_INVALID,
)
SESSION_LIFECYCLE_STATUSES = (
    SESSION_STATUS_PENDING,
    SESSION_STATUS_RUNNING,
) + SESSION_FINAL_STATUSES

OUTCOME_STATUS_SUCCESS = "ok"
OUTCOME_STATUS_CANCELLED = "cancelled"
OUTCOME_STATUS_DEADLINE_EXPIRED = "deadline_expired"
OUTCOME_STATUS_RESOURCE_LIMIT = "resource_limit_exceeded"
OUTCOME_STATUS_SAFETY_VIOLATION = "safety_violation"
OUTCOME_STATUS_NOT_EXECUTED = "not_executed"
SESSION_ORDER_INPUT = "input_order"
SESSION_ORDER_REQUEST_ID = "request_id"
SESSION_ORDERINGS = (SESSION_ORDER_INPUT, SESSION_ORDER_REQUEST_ID)
SESSION_LIMITATION_NOTE = (
    "R3.4 deterministic simulated session orchestration only; no real acquisition, "
    "filesystem, host, hardware, execution or trusted host observation is performed."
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


def _policy_payload(value: Any) -> Any:
    return value.to_dict() if hasattr(value, "to_dict") else _copy(value)


@dataclass(frozen=True)
class SimulatedSessionRequest:
    """Immutable session request containing R3.2 acquisition requests."""

    session_id: str
    requests: tuple[Any, ...] = ()
    schema_version: int = SIMULATED_SESSION_SCHEMA_VERSION
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = SIMULATED_SESSION_REQUEST_KIND
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "requests", _tuple(self.requests))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    @property
    def acquisition_requests(self) -> tuple[Any, ...]:
        return self.requests

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "session_id": self.session_id,
            "requests": [
                request.to_dict() if hasattr(request, "to_dict") else _copy(request)
                for request in self.requests
            ],
            "metadata": _copy(self.metadata),
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
        }


@dataclass(frozen=True)
class SimulatedSessionConfig:
    """Immutable policy, approval, ordering and resource configuration."""

    policy: Any = None
    allowlist: Any = None
    approval: Any = None
    max_requests: int = 64
    max_measurements: int = 64
    max_total_bytes: int = 16384
    max_metadata_size: int = 4096
    order_by: str = SESSION_ORDER_REQUEST_ID
    evaluated_at: str | None = None
    cancel_after_requests: int | None = None
    deadline_after_requests: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = SIMULATED_SESSION_CONFIG_KIND
    schema_version: int = SIMULATED_SESSION_SCHEMA_VERSION
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in ("policy", "allowlist", "approval"):
            value = getattr(self, name)
            if isinstance(value, Mapping):
                object.__setattr__(self, name, freeze_value(value))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "policy": _policy_payload(self.policy),
            "allowlist": _policy_payload(self.allowlist),
            "approval": _policy_payload(self.approval),
            "max_requests": self.max_requests,
            "max_measurements": self.max_measurements,
            "max_total_bytes": self.max_total_bytes,
            "max_metadata_size": self.max_metadata_size,
            "order_by": self.order_by,
            "evaluated_at": self.evaluated_at,
            "cancel_after_requests": self.cancel_after_requests,
            "deadline_after_requests": self.deadline_after_requests,
            "metadata": _copy(self.metadata),
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
        }


@dataclass(frozen=True)
class SimulatedSessionRequestOutcome:
    """Structured per-request outcome within one simulated session."""

    request_id: str | None
    index: int
    status: str
    success: bool
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    read_result: SimulatedReadResult | None = None
    measurement: AcquisitionMeasurement | None = None
    device_id: str | None = None
    source_id: str | None = None
    metric: str | None = None
    interface_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = SIMULATED_SESSION_OUTCOME_KIND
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
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "issues", _tuple(self.issues))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "request_id": self.request_id,
            "index": self.index,
            "status": self.status,
            "success": self.success,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "read_result": (
                self.read_result.to_dict() if self.read_result is not None else None
            ),
            "measurement": (
                self.measurement.to_dict() if self.measurement is not None else None
            ),
            "device_id": self.device_id,
            "source_id": self.source_id,
            "metric": self.metric,
            "interface_id": self.interface_id,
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
            "grants_hardware_access": self.grants_hardware_access,
        }


@dataclass(frozen=True)
class SimulatedSessionResult:
    """Immutable session-level result; never represents real acquisition."""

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
    outcomes: tuple[SimulatedSessionRequestOutcome, ...] = ()
    measurements: tuple[AcquisitionMeasurement, ...] = ()
    acquisition_session: AcquisitionSession | None = None
    issues: tuple[TelemetryIssue, ...] = ()
    reason_codes: tuple[str, ...] = ()
    policy_id: str | None = None
    policy_version: int | None = None
    approval_id: str | None = None
    evaluated_at: str | None = None
    cancelled: bool = False
    deadline_expired: bool = False
    resource_limit_exceeded: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = SIMULATED_SESSION_RESULT_KIND
    schema_version: int = SIMULATED_SESSION_SCHEMA_VERSION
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
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "outcomes", _tuple(self.outcomes))
        object.__setattr__(self, "measurements", _tuple(self.measurements))
        object.__setattr__(self, "issues", _tuple(self.issues))
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    @property
    def outcome(self) -> str:
        return self.status

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "session_id": self.session_id,
            "status": self.status,
            "outcome": self.outcome,
            "success": self.success,
            "request_count": self.request_count,
            "processed_count": self.processed_count,
            "success_count": self.success_count,
            "failure_count": self.failure_count,
            "cancelled_count": self.cancelled_count,
            "deadline_expired_count": self.deadline_expired_count,
            "resource_limited_count": self.resource_limited_count,
            "not_executed_count": self.not_executed_count,
            "outcomes": [outcome.to_dict() for outcome in self.outcomes],
            "measurements": [
                measurement.to_dict() for measurement in self.measurements
            ],
            "acquisition_session": (
                self.acquisition_session.to_dict()
                if self.acquisition_session is not None
                else None
            ),
            "issues": [issue.to_dict() for issue in self.issues],
            "reason_codes": list(self.reason_codes),
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "approval_id": self.approval_id,
            "evaluated_at": self.evaluated_at,
            "cancelled": self.cancelled,
            "deadline_expired": self.deadline_expired,
            "resource_limit_exceeded": self.resource_limit_exceeded,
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
            "grants_hardware_access": self.grants_hardware_access,
        }


@dataclass(frozen=True)
class SimulatedSessionRequestValidationResult:
    valid: bool
    request: SimulatedSessionRequest | None
    issues: tuple[TelemetryIssue, ...]
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "request": self.request.to_dict() if self.request is not None else None,
            "issues": [issue.to_dict() for issue in self.issues],
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
        }


@dataclass(frozen=True)
class SimulatedSessionConfigValidationResult:
    valid: bool
    config: SimulatedSessionConfig | None
    issues: tuple[TelemetryIssue, ...]
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "config": self.config.to_dict() if self.config is not None else None,
            "issues": [issue.to_dict() for issue in self.issues],
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
        }
