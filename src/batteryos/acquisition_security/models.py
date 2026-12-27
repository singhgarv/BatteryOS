"""Offline V0.4 secure-acquisition contract models (no real filesystem I/O)."""

from collections.abc import Mapping
from dataclasses import dataclass, field
import copy
from typing import Any

from batteryos.immutability import freeze_value
from batteryos.telemetry.linux_validation.model import TelemetryIssue

SECURE_ACQUISITION_SCHEMA_VERSION = 1
SECURE_ACQUISITION_SCOPE = "v0_4_descriptor_relative_contract_simulation"
SECURE_DESCRIPTOR_KIND = "batteryos_secure_descriptor"
SECURE_RESULT_KIND = "batteryos_secure_operation_result"
SECURE_STATUS_OK = "ok"
SECURE_STATUS_INVALID_ARGUMENT = "invalid_argument"
SECURE_STATUS_PATH_TRAVERSAL_REJECTED = "path_traversal_rejected"
SECURE_STATUS_SYMLINK_REJECTED = "symlink_rejected"
SECURE_STATUS_CONTAINMENT_FAILURE = "containment_failure"
SECURE_STATUS_PERMISSION_DENIED = "permission_denied"
SECURE_STATUS_DESCRIPTOR_IDENTITY_MISMATCH = "descriptor_identity_mismatch"
SECURE_STATUS_DESCRIPTOR_CLOSED = "descriptor_closed"
SECURE_STATUS_STALE_DESCRIPTOR = "stale_descriptor"
SECURE_STATUS_RACE_DETECTED = "race_detected"
SECURE_STATUS_RESOURCE_LIMIT = "resource_limit_exceeded"
SECURE_STATUS_CANCELLED = "cancelled"
SECURE_STATUS_UNEXPECTED_NODE = "unexpected_node_type"
SECURE_STATUSES = (
    SECURE_STATUS_OK,
    SECURE_STATUS_INVALID_ARGUMENT,
    SECURE_STATUS_PATH_TRAVERSAL_REJECTED,
    SECURE_STATUS_SYMLINK_REJECTED,
    SECURE_STATUS_CONTAINMENT_FAILURE,
    SECURE_STATUS_PERMISSION_DENIED,
    SECURE_STATUS_DESCRIPTOR_IDENTITY_MISMATCH,
    SECURE_STATUS_DESCRIPTOR_CLOSED,
    SECURE_STATUS_STALE_DESCRIPTOR,
    SECURE_STATUS_RACE_DETECTED,
    SECURE_STATUS_RESOURCE_LIMIT,
    SECURE_STATUS_CANCELLED,
    SECURE_STATUS_UNEXPECTED_NODE,
)

SECURE_REASON_NO_FOLLOW_REQUIRED = "secure.no_follow.required"
SECURE_REASON_INVALID_PATH = "secure.path.invalid"
SECURE_REASON_PATH_TRAVERSAL = "secure.path.traversal"
SECURE_REASON_SYMLINK = "secure.symlink.rejected"
SECURE_REASON_CONTAINMENT = "secure.containment.failure"
SECURE_REASON_PERMISSION = "secure.permission.denied"
SECURE_REASON_MODE_DENIED = "secure.mode.denied"
SECURE_REASON_OWNER_MISMATCH = "secure.owner.mismatch"
SECURE_REASON_NODE_MISSING = "secure.node.missing"
SECURE_REASON_UNEXPECTED_NODE = "secure.node.unexpected_type"
SECURE_REASON_DESCRIPTOR_MISMATCH = "secure.descriptor.mismatch"
SECURE_REASON_DESCRIPTOR_CLOSED = "secure.descriptor.closed"
SECURE_REASON_IDENTITY_CHANGED = "secure.identity.changed"
SECURE_REASON_CONTENT_CHANGED = "secure.content.changed"
SECURE_REASON_RACE = "secure.race.detected"
SECURE_REASON_RESOURCE_LIMIT = "secure.resource.limit"
SECURE_REASON_CANCELLED = "secure.cancelled"
SECURE_REASON_INVALID_FLAGS = "secure.flags.invalid"
SECURE_REASON_INVALID_ARGUMENT = "secure.argument.invalid"

SECURE_LIMITATION_NOTE = (
    "Offline in-memory descriptor and identity contract simulation only. "
    "No real open/openat/stat/fstat/readlink/descriptor/device/filesystem "
    "access is performed or proven secure by this package."
)
SUPPORTED_OPEN_FLAGS = frozenset({"no_follow", "cloexec"})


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


@dataclass(frozen=True)
class FileIdentity:
    """Simulated filesystem object identity used for TOCTOU/identity checks."""

    device_id: str
    inode: int
    generation: int
    kind: str
    owner_uid: int = 0
    owner_gid: int = 0
    mode: int = 0o444
    size: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "inode": self.inode,
            "generation": self.generation,
            "kind": self.kind,
            "owner_uid": self.owner_uid,
            "owner_gid": self.owner_gid,
            "mode": self.mode,
            "size": self.size,
        }


@dataclass(frozen=True)
class SecureAcquisitionLimits:
    max_components: int = 16
    max_component_length: int = 128
    max_file_bytes: int = 4096
    max_total_bytes: int = 16384
    max_descriptor_opens: int = 64
    max_metadata_bytes: int = 4096

    def to_dict(self) -> dict[str, int]:
        return {
            "max_components": self.max_components,
            "max_component_length": self.max_component_length,
            "max_file_bytes": self.max_file_bytes,
            "max_total_bytes": self.max_total_bytes,
            "max_descriptor_opens": self.max_descriptor_opens,
            "max_metadata_bytes": self.max_metadata_bytes,
        }


@dataclass(frozen=True)
class SecureAcquisitionPolicy:
    require_owner: bool = False
    expected_uid: int | None = None
    expected_gid: int | None = None
    no_follow_required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "require_owner": self.require_owner,
            "expected_uid": self.expected_uid,
            "expected_gid": self.expected_gid,
            "no_follow_required": self.no_follow_required,
        }


@dataclass(frozen=True)
class SecureDescriptor:
    """Opaque simulated descriptor snapshot bound to identities and path nodes."""

    descriptor_id: str
    root_node_id: str
    root_identity: FileIdentity
    target_node_id: str
    target_identity: FileIdentity
    path_node_ids: tuple[str, ...]
    path_identities: tuple[FileIdentity, ...]
    relative_components: tuple[str, ...] = ()
    flags: tuple[str, ...] = ("no_follow", "cloexec")
    content_digest: str | None = None
    content_bytes: int = 0
    open_generation: int = 0
    kind: str = SECURE_DESCRIPTOR_KIND
    schema_version: int = SECURE_ACQUISITION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "path_node_ids", tuple(self.path_node_ids))
        object.__setattr__(self, "path_identities", tuple(self.path_identities))
        object.__setattr__(self, "relative_components", tuple(self.relative_components))
        object.__setattr__(self, "flags", tuple(self.flags))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "descriptor_id": self.descriptor_id,
            "root_node_id": self.root_node_id,
            "root_identity": self.root_identity.to_dict(),
            "target_node_id": self.target_node_id,
            "target_identity": self.target_identity.to_dict(),
            "path_node_ids": list(self.path_node_ids),
            "path_identities": [item.to_dict() for item in self.path_identities],
            "relative_components": list(self.relative_components),
            "flags": list(self.flags),
            "content_digest": self.content_digest,
            "content_bytes": self.content_bytes,
            "open_generation": self.open_generation,
        }


@dataclass(frozen=True)
class SecureOperationResult:
    """Deterministic offline result; never represents or grants real host access."""

    status: str
    success: bool
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    descriptor: SecureDescriptor | None = None
    content: bytes = b""
    content_bytes: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = SECURE_RESULT_KIND
    schema_version: int = SECURE_ACQUISITION_SCHEMA_VERSION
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
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "status": self.status,
            "success": self.success,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "descriptor": self.descriptor.to_dict() if self.descriptor else None,
            "content": self.content.decode("utf-8", errors="replace"),
            "content_bytes": self.content_bytes,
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
