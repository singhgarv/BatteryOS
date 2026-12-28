"""Explicit source configuration and live-acquisition gate (Phase 4).

The backend never discovers, enumerates, or auto-selects devices. Every source
path must be supplied explicitly by the caller. Host system trees remain
blocked by the fail-closed legacy policy view (``AcquisitionPolicy`` remains a
compatibility alias for ``Phase4HostAccessPolicy``).
"""

from collections.abc import Mapping
from dataclasses import dataclass
import posixpath
from typing import Any

ALLOWED_SOURCE_PROVENANCE = ("synthetic_fixture", "kernel_reported")
HOST_SYSTEM_PATH_PREFIXES = ("/sys", "/proc", "/dev", "/run", "/var/run")


def normalized_host_path(value: Any) -> str | None:
    """Return a POSIX-style normalized representation for path gating only."""
    if not isinstance(value, str) or not value.strip():
        return None
    return posixpath.normpath(value.strip().replace("\\", "/"))


def is_host_system_path(value: Any) -> bool:
    """Return True when a path points at protected host trees (sysfs/procfs/dev/run)."""
    normalized = normalized_host_path(value)
    if normalized is None:
        return False
    for prefix in HOST_SYSTEM_PATH_PREFIXES:
        if normalized == prefix or normalized.startswith(prefix + "/"):
            return True
    return False


@dataclass(frozen=True)
class Phase4HostAccessPolicy:
    """Legacy Phase 4 policy view; booleans never authorize host access.

    ``allow_host_device_access`` and ``approval_reference`` remain only for
    source compatibility. They are never sufficient to authorize host access.
    A future host pathway must independently verify a V0.3
    ``HostAccessAuthorization`` contract against a trust store, signed trusted
    time and a verified approval object. No live host path is enabled.
    """

    allow_host_device_access: bool = False
    approval_reference: str | None = None
    authorization: Any = None

    def host_access_approved(self) -> bool:
        # Fail closed: caller-supplied booleans cannot independently grant access.
        return False


AcquisitionPolicy = Phase4HostAccessPolicy


@dataclass(frozen=True)
class LinuxSourceConfig:
    """Explicitly configured read-only source for one approved USB battery device."""

    device_id: str
    transport: str
    device_kind: str
    source_root: str
    attributes: Mapping[str, str]
    vendor_id: str | None = None
    product_id: str | None = None
    model: str | None = None
    source_provenance: str = "synthetic_fixture"
    derive_missing_power: bool = False
    field_mapping: Mapping[str, Any] | None = None
    supplementary_mapping: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        # Defensive copies so later external mutation cannot change the source.
        if isinstance(self.attributes, Mapping):
            object.__setattr__(self, "attributes", dict(self.attributes))
        if isinstance(self.field_mapping, Mapping):
            object.__setattr__(self, "field_mapping", dict(self.field_mapping))
        if isinstance(self.supplementary_mapping, Mapping):
            object.__setattr__(
                self, "supplementary_mapping", dict(self.supplementary_mapping)
            )
