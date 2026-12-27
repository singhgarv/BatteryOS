"""Immutable R3.2 acquisition policy, allowlist and approval models (offline).

These models represent policy/allowlist/approval contracts only. They never
inspect paths, access devices/hardware, authorize OS permissions, perform
acquisition, or mint trusted host observation.
"""

from collections.abc import Mapping
import copy
from dataclasses import dataclass, field
from typing import Any

from batteryos.immutability import freeze_value
from batteryos.telemetry.linux_validation.model import TelemetryIssue

ACQUISITION_POLICY_KIND = "batteryos_acquisition_policy"
ACQUISITION_ALLOWLIST_KIND = "batteryos_acquisition_allowlist"
ACQUISITION_APPROVAL_KIND = "batteryos_acquisition_approval"
ACQUISITION_REQUEST_KIND = "batteryos_acquisition_request"
ACQUISITION_DECISION_KIND = "batteryos_acquisition_policy_decision"
ACQUISITION_POLICY_SCHEMA_VERSION = 1
SUPPORTED_POLICY_VERSIONS = (1,)

ACQUISITION_MODES = (
    "simulated",
    "fixture",
    "read_only",
    "simulated_read_only",
    "fixture_read_only",
    "live_read_only",
    "live",
)
LIVE_MODES = frozenset({"live_read_only", "live"})
ACQUISITION_OPERATIONS = (
    "read_snapshot",
    "read_telemetry",
    "snapshot",
    "simulate_snapshot",
)
ALLOWLIST_FORMATS = ("decimal", "integer", "status", "flag", "text", "enum")
APPROVAL_STATUSES = (
    "not_requested",
    "pending",
    "approved",
    "denied",
    "expired",
    "revoked",
)
DECISION_ALLOWED = "allowed"
DECISION_DENIED = "denied"
DECISION_APPROVAL_REQUIRED = "approval_required"
DECISION_INVALID_REQUEST = "invalid_request"
DECISION_APPROVAL_EXPIRED = "approval_expired"
DECISION_APPROVAL_REVOKED = "approval_revoked"
DECISION_STATUSES = (
    DECISION_ALLOWED,
    DECISION_DENIED,
    DECISION_APPROVAL_REQUIRED,
    DECISION_INVALID_REQUEST,
    DECISION_APPROVAL_EXPIRED,
    DECISION_APPROVAL_REVOKED,
)
OFFLINE_POLICY_NOTE = (
    "R3.2 policy/approval decisions are offline contract evaluation only; "
    "they do not authorize OS permissions, physical device access, hardware "
    "validation, trusted host observation, or execution."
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


@dataclass(frozen=True)
class AcquisitionPolicy:
    """Immutable, versioned policy contract for future offline evaluation."""

    policy_id: str
    policy_version: int = 1
    schema_version: int = ACQUISITION_POLICY_SCHEMA_VERSION
    allowed_modes: tuple[str, ...] = ()
    allowed_device_kinds: tuple[str, ...] = ()
    allowed_source_kinds: tuple[str, ...] = ()
    allowed_metrics: tuple[str, ...] = ()
    allowed_interfaces: tuple[str, ...] = ()
    allowlist_ids: tuple[str, ...] = ()
    allowed_source_roots: tuple[str, ...] = ()
    min_sampling_interval_seconds: float | None = None
    max_sampling_interval_seconds: float | None = None
    max_session_duration_seconds: float | None = None
    max_measurements: int | None = None
    max_payload_bytes: int | None = None
    require_approval: bool = True
    valid_from: str | None = None
    expires_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = ACQUISITION_POLICY_KIND
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in (
            "allowed_modes",
            "allowed_device_kinds",
            "allowed_source_kinds",
            "allowed_metrics",
            "allowed_interfaces",
            "allowlist_ids",
            "allowed_source_roots",
        ):
            object.__setattr__(self, name, _tuple(getattr(self, name)))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    @property
    def approval_required(self) -> bool:
        return self.require_approval

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "allowed_modes": list(self.allowed_modes),
            "allowed_device_kinds": list(self.allowed_device_kinds),
            "allowed_source_kinds": list(self.allowed_source_kinds),
            "allowed_metrics": list(self.allowed_metrics),
            "allowed_interfaces": list(self.allowed_interfaces),
            "allowlist_ids": list(self.allowlist_ids),
            "allowed_source_roots": list(self.allowed_source_roots),
            "min_sampling_interval_seconds": self.min_sampling_interval_seconds,
            "max_sampling_interval_seconds": self.max_sampling_interval_seconds,
            "max_session_duration_seconds": self.max_session_duration_seconds,
            "max_measurements": self.max_measurements,
            "max_payload_bytes": self.max_payload_bytes,
            "require_approval": self.require_approval,
            "valid_from": self.valid_from,
            "expires_at": self.expires_at,
            "metadata": _copy(self.metadata),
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
class AcquisitionAllowlistEntry:
    """One named interface/metric allowlist scope (descriptive policy data)."""

    interface_id: str
    metric: str = ""
    device_scope: tuple[str, ...] = ()
    source_scope: tuple[str, ...] = ()
    expected_format: str = "decimal"
    expected_unit: str | None = None
    source_root: str | None = None
    source_paths: tuple[str, ...] = ()
    denied: bool = False
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "device_scope", _tuple(self.device_scope))
        object.__setattr__(self, "source_scope", _tuple(self.source_scope))
        object.__setattr__(self, "source_paths", _tuple(self.source_paths))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    @property
    def telemetry_fields(self) -> tuple[str, ...]:
        return (self.metric,) if self.metric else ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "interface_id": self.interface_id,
            "metric": self.metric,
            "device_scope": list(self.device_scope),
            "source_scope": list(self.source_scope),
            "expected_format": self.expected_format,
            "expected_unit": self.expected_unit,
            "source_root": self.source_root,
            "source_paths": list(self.source_paths),
            "denied": self.denied,
            "metadata": _copy(self.metadata),
        }


@dataclass(frozen=True)
class AcquisitionAllowlist:
    """Versioned named-interface allowlist; no paths are inspected."""

    allowlist_id: str
    allowlist_version: int = 1
    schema_version: int = ACQUISITION_POLICY_SCHEMA_VERSION
    entries: tuple[AcquisitionAllowlistEntry, ...] = ()
    denied_interfaces: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = ACQUISITION_ALLOWLIST_KIND
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "entries", _tuple(self.entries))
        object.__setattr__(self, "denied_interfaces", _tuple(self.denied_interfaces))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    @property
    def allowed_interfaces(self) -> tuple[str, ...]:
        return tuple(
            dict.fromkeys(
                entry.interface_id
                for entry in self.entries
                if isinstance(entry, AcquisitionAllowlistEntry) and not entry.denied
            )
        )

    @property
    def allowed_metrics(self) -> tuple[str, ...]:
        return tuple(
            dict.fromkeys(
                entry.metric
                for entry in self.entries
                if isinstance(entry, AcquisitionAllowlistEntry)
                and not entry.denied
                and entry.metric
            )
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "allowlist_id": self.allowlist_id,
            "allowlist_version": self.allowlist_version,
            "entries": [
                entry.to_dict() if hasattr(entry, "to_dict") else _copy(entry)
                for entry in self.entries
            ],
            "denied_interfaces": list(self.denied_interfaces),
            "metadata": _copy(self.metadata),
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
class AcquisitionApproval:
    """Explicit scoped approval representation; offline metadata only."""

    approval_id: str
    requested_operation: str = ""
    policy_id: str = ""
    policy_version: int = 1
    issuing_authority: str = ""
    created_at: str | None = None
    expires_at: str | None = None
    target_device_ids: tuple[str, ...] = ()
    target_source_ids: tuple[str, ...] = ()
    target_metrics: tuple[str, ...] = ()
    target_interfaces: tuple[str, ...] = ()
    status: str = "not_requested"
    revoked: bool = False
    revoked_at: str | None = None
    revocation_reason: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = ACQUISITION_APPROVAL_KIND
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in (
            "target_device_ids",
            "target_source_ids",
            "target_metrics",
            "target_interfaces",
        ):
            object.__setattr__(self, name, _tuple(getattr(self, name)))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    @property
    def revocation_state(self) -> str:
        return "revoked" if self.status == "revoked" or self.revoked else "not_revoked"

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "approval_id": self.approval_id,
            "requested_operation": self.requested_operation,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "issuing_authority": self.issuing_authority,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "target_device_ids": list(self.target_device_ids),
            "target_source_ids": list(self.target_source_ids),
            "target_metrics": list(self.target_metrics),
            "target_interfaces": list(self.target_interfaces),
            "status": self.status,
            "revoked": self.revoked,
            "revocation_state": self.revocation_state,
            "revoked_at": self.revoked_at,
            "revocation_reason": self.revocation_reason,
            "metadata": _copy(self.metadata),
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
class AcquisitionRequest:
    """Synthetic offline acquisition request for policy evaluation."""

    request_id: str
    operation: str = "read_snapshot"
    mode: str = "simulated"
    device_id: str = ""
    source_id: str = ""
    device_kind: str = ""
    source_kind: str = ""
    metric: str = ""
    interface_id: str = ""
    requested_sampling_interval_seconds: float | None = None
    requested_session_duration_seconds: float | None = None
    requested_measurement_count: int | None = None
    requested_payload_bytes: int | None = None
    expected_format: str | None = None
    expected_unit: str | None = None
    policy_id: str | None = None
    policy_version: int | None = None
    request_timestamp: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = ACQUISITION_REQUEST_KIND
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
            "request_id": self.request_id,
            "operation": self.operation,
            "mode": self.mode,
            "device_id": self.device_id,
            "source_id": self.source_id,
            "device_kind": self.device_kind,
            "source_kind": self.source_kind,
            "metric": self.metric,
            "interface_id": self.interface_id,
            "requested_sampling_interval_seconds": self.requested_sampling_interval_seconds,
            "requested_session_duration_seconds": self.requested_session_duration_seconds,
            "requested_measurement_count": self.requested_measurement_count,
            "requested_payload_bytes": self.requested_payload_bytes,
            "expected_format": self.expected_format,
            "expected_unit": self.expected_unit,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "request_timestamp": self.request_timestamp,
            "metadata": _copy(self.metadata),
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
class AcquisitionPolicyDecision:
    """Structured offline policy decision; never hardware authorization."""

    decision: str
    allowed: bool
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    policy_id: str | None = None
    policy_version: int | None = None
    request_id: str | None = None
    approval_id: str | None = None
    approval_status: str | None = None
    evaluation_time: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = ACQUISITION_DECISION_KIND
    offline_only: bool = field(default=True, init=False)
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
            "decision": self.decision,
            "allowed": self.allowed,
            "reason_codes": list(self.reason_codes),
            "issues": [
                issue.to_dict() if hasattr(issue, "to_dict") else _copy(issue)
                for issue in self.issues
            ],
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "request_id": self.request_id,
            "approval_id": self.approval_id,
            "approval_status": self.approval_status,
            "evaluation_time": self.evaluation_time,
            "metadata": _copy(self.metadata),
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
class AcquisitionPolicyValidationResult:
    valid: bool
    policy: AcquisitionPolicy | None
    issues: tuple[TelemetryIssue, ...]
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "issues", _tuple(self.issues))

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "policy": self.policy.to_dict() if self.policy is not None else None,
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
class AcquisitionAllowlistValidationResult:
    valid: bool
    allowlist: AcquisitionAllowlist | None
    issues: tuple[TelemetryIssue, ...]
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "issues", _tuple(self.issues))

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "allowlist": self.allowlist.to_dict() if self.allowlist is not None else None,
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
class AcquisitionApprovalValidationResult:
    valid: bool
    approval: AcquisitionApproval | None
    issues: tuple[TelemetryIssue, ...]
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "issues", _tuple(self.issues))

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "approval": self.approval.to_dict() if self.approval is not None else None,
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
class AcquisitionRequestValidationResult:
    valid: bool
    request: AcquisitionRequest | None
    issues: tuple[TelemetryIssue, ...]
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "issues", _tuple(self.issues))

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
class AcquisitionPolicySetValidationResult:
    valid: bool
    policy: AcquisitionPolicy | None
    allowlist: AcquisitionAllowlist | None
    issues: tuple[TelemetryIssue, ...]
    reason_codes: tuple[str, ...] = ()
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "issues", _tuple(self.issues))
        object.__setattr__(self, "reason_codes", _tuple(self.reason_codes))

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "policy": self.policy.to_dict() if self.policy is not None else None,
            "allowlist": self.allowlist.to_dict() if self.allowlist is not None else None,
            "issues": [issue.to_dict() for issue in self.issues],
            "reason_codes": list(self.reason_codes),
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
        }
