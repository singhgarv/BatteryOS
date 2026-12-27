"""Immutable R3.1 acquisition-contract models (fixture-only, no host access).

These value objects define transport-neutral source/device/session/measurement
contracts. They perform no filesystem, device, hardware, network, subprocess,
or legacy-acquisition work and never mint trusted host observation.
"""

from collections.abc import Mapping
import copy
from dataclasses import dataclass, field
from typing import Any

from batteryos.immutability import freeze_value
from batteryos.telemetry.linux_validation.model import TelemetryIssue

ACQUISITION_CONTRACT_KIND = "batteryos_acquisition_contract"
ACQUISITION_SESSION_KIND = "batteryos_acquisition_session"
ACQUISITION_SCHEMA_VERSION = 1

SOURCE_ROLES = ("battery", "ac", "thermal", "thermal_primary", "environment", "other")
SOURCE_STATUSES = ("supplied", "unsupported", "unavailable", "invalid")
MEASUREMENT_STATUSES = ("valid", "missing", "unavailable", "invalid", "malformed", "partial")
SESSION_STATUSES = ("complete", "partial", "interrupted", "invalid")
FRESHNESS_STATUSES = ("fresh", "stale", "unknown", "unavailable", "unverified")
ORIGINS = ("synthetic", "fixture", "replay", "unknown")
PROVENANCE_VALUES = (
    "synthetic",
    "fixture",
    "replay",
    "estimated",
    "derived",
    "unknown",
    "unavailable",
    "mixed",
    "kernel_reported",
)
UNVERIFIED_PROVENANCE_NOTE = (
    "Provenance strings are external classification labels only; no R3.1 model "
    "assigns trusted host observation, hardware observation, or hardware validation."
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


@dataclass(frozen=True)
class AcquisitionSessionIdentity:
    """Opaque capture-session identity; an identifier is not proof of host origin."""

    session_id: str
    capture_origin: str = "fixture"
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "capture_origin": self.capture_origin,
            "metadata": _copy(self.metadata),
        }


@dataclass(frozen=True)
class AcquisitionDeviceIdentity:
    """Descriptive device identity metadata; never proof of compatibility/trust."""

    device_id: str
    device_kind: str = "battery"
    transport: str = "fixture"
    vendor_id: str | None = None
    product_id: str | None = None
    model: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "device_kind": self.device_kind,
            "transport": self.transport,
            "vendor_id": self.vendor_id,
            "product_id": self.product_id,
            "model": self.model,
            "metadata": _copy(self.metadata),
        }


@dataclass(frozen=True)
class AcquisitionSourceIdentity:
    """Explicit source binding to one declared device; no filesystem access."""

    source_id: str
    device_id: str
    role: str = "battery"
    status: str = "supplied"
    provenance: str = "fixture"
    source_root: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "device_id": self.device_id,
            "role": self.role,
            "status": self.status,
            "provenance": self.provenance,
            "source_root": self.source_root,
            "metadata": _copy(self.metadata),
        }


@dataclass(frozen=True)
class AcquisitionFreshness:
    """Freshness metadata supplied by a future session; no live clock is read."""

    status: str = "unverified"
    max_age_seconds: float | None = None
    age_seconds: float | None = None
    assessed_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "max_age_seconds": self.max_age_seconds,
            "age_seconds": self.age_seconds,
            "assessed_at": self.assessed_at,
            "metadata": _copy(self.metadata),
        }


@dataclass(frozen=True)
class AcquisitionMeasurement:
    """One versioned measurement observation with explicit state/provenance."""

    metric: str
    source_id: str
    device_id: str
    value: Any = None
    unit: str | None = None
    timestamp: str | None = None
    status: str = "valid"
    provenance: str = "fixture"
    metadata: dict[str, Any] = field(default_factory=dict)
    issues: tuple[TelemetryIssue, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))
        object.__setattr__(self, "issues", tuple(self.issues))

    def to_dict(self) -> dict[str, Any]:
        return {
            "metric": self.metric,
            "value": _copy(self.value),
            "unit": self.unit,
            "timestamp": self.timestamp,
            "source_id": self.source_id,
            "device_id": self.device_id,
            "status": self.status,
            "provenance": self.provenance,
            "metadata": _copy(self.metadata),
            "issues": [issue.to_dict() for issue in self.issues],
        }


@dataclass(frozen=True)
class AcquisitionSession:
    """Immutable versioned acquisition session contract (no live collection)."""

    session_id: str
    schema_version: int = ACQUISITION_SCHEMA_VERSION
    capture_origin: str = "fixture"
    start_timestamp: str | None = None
    end_timestamp: str | None = None
    sampling_interval_seconds: float | None = None
    status: str = "complete"
    devices: tuple[AcquisitionDeviceIdentity, ...] = ()
    sources: tuple[AcquisitionSourceIdentity, ...] = ()
    measurements: tuple[AcquisitionMeasurement, ...] = ()
    freshness: AcquisitionFreshness | Mapping[str, Any] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    issues: tuple[TelemetryIssue, ...] = ()
    kind: str = ACQUISITION_SESSION_KIND
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "devices", tuple(self.devices))
        object.__setattr__(self, "sources", tuple(self.sources))
        object.__setattr__(self, "measurements", tuple(self.measurements))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))
        if isinstance(self.freshness, Mapping):
            object.__setattr__(self, "freshness", _freeze_metadata(self.freshness))
        object.__setattr__(self, "issues", tuple(self.issues))

    @property
    def identity(self) -> AcquisitionSessionIdentity:
        metadata = (
            dict(self.metadata) if isinstance(self.metadata, Mapping) else self.metadata
        )
        return AcquisitionSessionIdentity(
            session_id=self.session_id,
            capture_origin=self.capture_origin,
            metadata=metadata,
        )

    def to_dict(self) -> dict[str, Any]:
        freshness = (
            self.freshness.to_dict()
            if hasattr(self.freshness, "to_dict")
            else _copy(self.freshness)
        )
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "session_id": self.session_id,
            "capture_origin": self.capture_origin,
            "start_timestamp": self.start_timestamp,
            "end_timestamp": self.end_timestamp,
            "sampling_interval_seconds": self.sampling_interval_seconds,
            "status": self.status,
            "devices": [
                device.to_dict() if hasattr(device, "to_dict") else _copy(device)
                for device in self.devices
            ],
            "sources": [
                source.to_dict() if hasattr(source, "to_dict") else _copy(source)
                for source in self.sources
            ],
            "measurements": [
                measurement.to_dict()
                if hasattr(measurement, "to_dict")
                else _copy(measurement)
                for measurement in self.measurements
            ],
            "freshness": freshness,
            "metadata": _copy(self.metadata),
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
class AcquisitionContractValidationResult:
    """Structured validation/deserialization outcome; never raises for bad input."""

    valid: bool
    session: AcquisitionSession | None
    issues: tuple[TelemetryIssue, ...]
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "issues", tuple(self.issues))

    @property
    def validated_session(self) -> AcquisitionSession | None:
        return self.session

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "session": self.session.to_dict() if self.session is not None else None,
            "issues": [issue.to_dict() for issue in self.issues],
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
        }


AcquisitionValidationResult = AcquisitionContractValidationResult
AcquisitionSessionValidationResult = AcquisitionContractValidationResult
