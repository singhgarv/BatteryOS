"""Immutable result and configuration models for the R3.3 simulator."""

from collections.abc import Mapping
from dataclasses import dataclass, field
import copy
from typing import Any

from batteryos.acquisition_contract.models import (
    AcquisitionMeasurement,
    AcquisitionSession,
)
from batteryos.acquisition_policy.models import AcquisitionPolicyDecision
from batteryos.immutability import freeze_value
from batteryos.telemetry.linux_validation.model import TelemetryIssue

SIMULATED_READER_KIND = "batteryos_simulated_reader"
SIMULATED_READ_RESULT_KIND = "batteryos_simulated_read_result"

SIMULATED_READ_OK = "ok"
SIMULATED_READ_DENIED = "denied"
SIMULATED_READ_INVALID_PATH = "invalid_virtual_path"
SIMULATED_READ_CONTAINMENT_FAILURE = "containment_failure"
SIMULATED_READ_SYMLINK_REJECTED = "symlink_rejected"
SIMULATED_READ_STALE_NODE = "stale_node"
SIMULATED_READ_RACE_DETECTED = "race_detected"
SIMULATED_READ_PERMISSION_DENIED = "permission_denied"
SIMULATED_READ_MALFORMED = "malformed_content"
SIMULATED_READ_RESOURCE_LIMIT = "resource_limit_exceeded"
SIMULATED_READ_UNKNOWN_INTERFACE = "unknown_interface"
SIMULATED_READ_UNEXPECTED_NODE = "unexpected_node_type"
SIMULATED_READ_STATUSES = (
    SIMULATED_READ_OK,
    SIMULATED_READ_DENIED,
    SIMULATED_READ_INVALID_PATH,
    SIMULATED_READ_CONTAINMENT_FAILURE,
    SIMULATED_READ_SYMLINK_REJECTED,
    SIMULATED_READ_STALE_NODE,
    SIMULATED_READ_RACE_DETECTED,
    SIMULATED_READ_PERMISSION_DENIED,
    SIMULATED_READ_MALFORMED,
    SIMULATED_READ_RESOURCE_LIMIT,
    SIMULATED_READ_UNKNOWN_INTERFACE,
    SIMULATED_READ_UNEXPECTED_NODE,
)
SIMULATED_LIMITATION_NOTE = (
    "Simulated in-memory read result only. It is not real filesystem access, "
    "hardware observation, trusted host observation, or production filesystem security."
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
class SimulatedSourceBinding:
    """Explicit simulated source identity binding to one virtual source root."""

    binding_id: str
    source_id: str
    device_id: str
    interface_id: str
    metric: str
    virtual_path: str
    source_root: str = "/virtual"
    device_kind: str = "battery"
    source_kind: str = "battery"
    expected_format: str = "decimal"
    expected_unit: str | None = None
    provenance: str = "synthetic"
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "binding_id": self.binding_id,
            "source_id": self.source_id,
            "device_id": self.device_id,
            "interface_id": self.interface_id,
            "metric": self.metric,
            "virtual_path": self.virtual_path,
            "source_root": self.source_root,
            "device_kind": self.device_kind,
            "source_kind": self.source_kind,
            "expected_format": self.expected_format,
            "expected_unit": self.expected_unit,
            "provenance": self.provenance,
            "metadata": _copy(self.metadata),
        }


@dataclass(frozen=True)
class SimulatedReadLimits:
    """Explicit resource bounds for one in-memory simulator reader."""

    max_nodes: int = 1024
    max_directory_depth: int = 64
    max_symlink_traversal: int = 16
    max_file_size: int = 4096
    max_reads_per_session: int = 64
    max_total_bytes: int = 16384
    max_metadata_size: int = 4096
    max_parse_depth: int = 16

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_nodes": self.max_nodes,
            "max_directory_depth": self.max_directory_depth,
            "max_symlink_traversal": self.max_symlink_traversal,
            "max_file_size": self.max_file_size,
            "max_reads_per_session": self.max_reads_per_session,
            "max_total_bytes": self.max_total_bytes,
            "max_metadata_size": self.max_metadata_size,
            "max_parse_depth": self.max_parse_depth,
        }


@dataclass(frozen=True)
class SimulatedReadResult:
    """Structured simulator outcome; never represents real host observation."""

    status: str
    success: bool
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    session_id: str | None = None
    request_id: str | None = None
    policy_id: str | None = None
    policy_version: int | None = None
    policy_decision: AcquisitionPolicyDecision | None = None
    approval_id: str | None = None
    device_id: str | None = None
    source_id: str | None = None
    metric: str | None = None
    interface_id: str | None = None
    virtual_path: str | None = None
    node_id: str | None = None
    node_generation: int | None = None
    filesystem_generation: int | None = None
    content: bytes = b""
    content_bytes: int = 0
    measurement: AcquisitionMeasurement | None = None
    session: AcquisitionSession | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = SIMULATED_READ_RESULT_KIND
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

    @property
    def classification(self) -> str:
        return self.status

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "status": self.status,
            "classification": self.classification,
            "success": self.success,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "session_id": self.session_id,
            "request_id": self.request_id,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "policy_decision": (
                self.policy_decision.to_dict()
                if self.policy_decision is not None
                else None
            ),
            "approval_id": self.approval_id,
            "device_id": self.device_id,
            "source_id": self.source_id,
            "metric": self.metric,
            "interface_id": self.interface_id,
            "virtual_path": self.virtual_path,
            "node_id": self.node_id,
            "node_generation": self.node_generation,
            "filesystem_generation": self.filesystem_generation,
            "content": self.content.decode("utf-8", "replace") if self.content else "",
            "content_bytes": self.content_bytes,
            "measurement": (
                self.measurement.to_dict() if self.measurement is not None else None
            ),
            "session": self.session.to_dict() if self.session is not None else None,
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
