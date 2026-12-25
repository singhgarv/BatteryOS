"""Explicit source configuration and live-acquisition gate (Phase 4).

The backend never discovers, enumerates, or auto-selects devices. Every source
path must be supplied explicitly by the caller. Host system trees are blocked
unless a future approved session enables them through ``AcquisitionPolicy``.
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
class AcquisitionPolicy:
    """Live-acquisition gate; disabled unless explicitly approved.

    ``allow_host_device_access`` plus a non-empty ``approval_reference`` are both
    required before any protected host path (sysfs/procfs/dev/run) is considered.
    This milestone never supplies such an approval.
    """

    allow_host_device_access: bool = False
    approval_reference: str | None = None

    def host_access_approved(self) -> bool:
        return (
            self.allow_host_device_access is True
            and isinstance(self.approval_reference, str)
            and bool(self.approval_reference.strip())
        )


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
