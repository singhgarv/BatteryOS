"""Versioned fixture-only Linux capture bundle models (R2.1).

These models are pure value objects. They never read files, touch host
interfaces, enumerate devices, execute commands, or represent execution.
Capture issues reuse the existing Phase 2 ``TelemetryIssue`` representation.
"""

from dataclasses import asdict, dataclass, field, is_dataclass
import copy
from collections.abc import Mapping
from typing import Any

from batteryos.immutability import freeze_value
from batteryos.telemetry.linux_validation.model import TelemetryIssue

CAPTURE_KIND = "batteryos_linux_capture"
SCHEMA_VERSION = 1

ORIGINS = ("synthetic", "fixture", "replay", "unknown")
FIXTURE_ORIGINS = ORIGINS
PROVENANCE_VALUES = (
    "synthetic",
    "fixture",
    "replay",
    "host_observed",
    "estimated",
    "derived",
    "unknown",
    "unavailable",
    "mixed",
)
FIXTURE_PROVENANCE = tuple(
    value for value in PROVENANCE_VALUES if value != "host_observed"
)
SOURCE_ROLES = ("battery", "ac", "thermal", "thermal_primary", "environment", "other")
SOURCE_STATUSES = ("supplied", "unsupported", "unavailable", "invalid")
RECORD_STATUSES = ("valid", "unavailable", "invalid", "partial")
CAPTURE_STATUSES = ("complete", "partial", "interrupted", "invalid")
ISSUE_SEVERITIES = ("info", "warning", "error")


def _copy(value: Any) -> Any:
    try:
        return copy.deepcopy(value)
    except Exception:
        return value


def json_native(value: Any) -> Any:
    """Recursively convert dataclasses/containers to JSON-native values."""
    if isinstance(value, Mapping):
        return {str(key): json_native(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_native(item) for item in value]
    if is_dataclass(value) and not isinstance(value, type):
        return json_native(asdict(value))
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return json_native(value.to_dict())
    return value


@dataclass(frozen=True)
class CaptureSource:
    """Explicit source binding metadata; never implies a shared filesystem root."""

    source_id: str
    role: str
    status: str
    provenance: str
    transport: str = "fixture"
    device_kind: str = "battery"
    source_root: str | None = None
    units: dict[str, str] = field(default_factory=dict)
    attributes: dict[str, str] = field(default_factory=dict)
    issues: tuple[TelemetryIssue, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "units", freeze_value(dict(self.units)))
        object.__setattr__(self, "attributes", freeze_value(dict(self.attributes)))
        object.__setattr__(self, "issues", tuple(self.issues))

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "role": self.role,
            "status": self.status,
            "provenance": self.provenance,
            "transport": self.transport,
            "device_kind": self.device_kind,
            "source_root": self.source_root,
            "units": _copy(dict(self.units)),
            "attributes": _copy(dict(self.attributes)),
            "issues": [issue.to_dict() for issue in self.issues],
        }


@dataclass(frozen=True)
class CaptureRecord:
    """One source record with raw measurements, units, and explicit provenance."""

    source_id: str
    status: str
    provenance: str
    timestamp: str | None = None
    measurements: dict[str, Any] = field(default_factory=dict)
    units: dict[str, str] = field(default_factory=dict)
    field_provenance: dict[str, str] = field(default_factory=dict)
    issues: tuple[TelemetryIssue, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "measurements", freeze_value(dict(self.measurements)))
        object.__setattr__(self, "units", freeze_value(dict(self.units)))
        object.__setattr__(
            self, "field_provenance", freeze_value(dict(self.field_provenance))
        )
        object.__setattr__(self, "issues", tuple(self.issues))

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "status": self.status,
            "provenance": self.provenance,
            "timestamp": self.timestamp,
            "measurements": _copy(dict(self.measurements)),
            "units": _copy(dict(self.units)),
            "field_provenance": _copy(dict(self.field_provenance)),
            "issues": [issue.to_dict() for issue in self.issues],
        }


@dataclass(frozen=True)
class CaptureBundle:
    """Validated fixture-only capture bundle; invariant safety flags are fixed."""

    capture_id: str
    capture_origin: str
    provenance: str
    status: str
    sources: tuple[CaptureSource, ...]
    records: tuple[CaptureRecord, ...]
    capture_metadata: dict[str, Any] = field(default_factory=dict)
    sampling_interval_seconds: float | None = None
    capture_issues: tuple[TelemetryIssue, ...] = ()
    kind: str = CAPTURE_KIND
    schema_version: int = SCHEMA_VERSION
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "sources", tuple(self.sources))
        object.__setattr__(self, "records", tuple(self.records))
        object.__setattr__(
            self, "capture_metadata", freeze_value(dict(self.capture_metadata))
        )
        object.__setattr__(self, "capture_issues", tuple(self.capture_issues))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "capture_id": self.capture_id,
            "capture_origin": self.capture_origin,
            "provenance": self.provenance,
            "status": self.status,
            "capture_metadata": _copy(dict(self.capture_metadata)),
            "sampling_interval_seconds": self.sampling_interval_seconds,
            "sources": [source.to_dict() for source in self.sources],
            "records": [record.to_dict() for record in self.records],
            "capture_issues": [issue.to_dict() for issue in self.capture_issues],
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
        }


@dataclass(frozen=True)
class CaptureValidationResult:
    """Structured validation outcome; invalid inputs never raise for ordinary errors."""

    valid: bool
    bundle: CaptureBundle | None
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
            "bundle": self.bundle.to_dict() if self.bundle is not None else None,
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
class CapturePhase2Result:
    """Result of adapting a validated battery source to Phase 2 fixture models."""

    capture_id: str
    source_id: str | None
    phase2_valid: bool
    raw_records: tuple[Any, ...] = ()
    expected_interval_seconds: float | None = None
    evaluation: dict[str, Any] | None = None
    included_record_count: int = 0
    excluded_record_count: int = 0
    auxiliary_source_ids: tuple[str, ...] = ()
    mapping_notes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "raw_records", tuple(self.raw_records))
        object.__setattr__(self, "evaluation", freeze_value(self.evaluation))
        object.__setattr__(
            self, "auxiliary_source_ids", tuple(self.auxiliary_source_ids)
        )
        object.__setattr__(self, "mapping_notes", tuple(self.mapping_notes))
        object.__setattr__(self, "issues", tuple(self.issues))

    def to_dict(self) -> dict[str, Any]:
        return {
            "capture_id": self.capture_id,
            "source_id": self.source_id,
            "phase2_valid": self.phase2_valid,
            "raw_records": [
                json_native(record.to_dict() if hasattr(record, "to_dict") else record)
                for record in self.raw_records
            ],
            "expected_interval_seconds": self.expected_interval_seconds,
            "evaluation": json_native(self.evaluation),
            "included_record_count": self.included_record_count,
            "excluded_record_count": self.excluded_record_count,
            "auxiliary_source_ids": list(self.auxiliary_source_ids),
            "mapping_notes": list(self.mapping_notes),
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
class CaptureBridgeResult:
    """Result of bridging a capture bundle to R1 reporting, with traceability."""

    status: str
    validated_capture: CaptureBundle | None
    phase2_evaluation: dict[str, Any] | None = None
    report: Any = None
    integration_metadata: dict[str, Any] = field(default_factory=dict)
    issues: tuple[TelemetryIssue, ...] = ()
    canonical_evaluation: Any = None
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "integration_metadata",
            freeze_value(dict(self.integration_metadata)),
        )
        object.__setattr__(self, "issues", tuple(self.issues))

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "validated_capture": (
                self.validated_capture.to_dict()
                if self.validated_capture is not None
                else None
            ),
            "phase2_evaluation": json_native(self.phase2_evaluation),
            "report": json_native(
                self.report.to_dict() if hasattr(self.report, "to_dict") else self.report
            ),
            "integration_metadata": json_native(dict(self.integration_metadata)),
            "issues": [issue.to_dict() for issue in self.issues],
            "canonical_evaluation": json_native(
                self.canonical_evaluation.to_dict()
                if hasattr(self.canonical_evaluation, "to_dict")
                else self.canonical_evaluation
            ),
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
        }
