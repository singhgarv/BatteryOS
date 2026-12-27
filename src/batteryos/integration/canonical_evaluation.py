"""R2.5 transport-neutral canonical telemetry evaluation (fixture-only).

Evaluates validated R2.1 fixture capture bundles using canonical field mappings,
units, range validation, timestamp parsing, and sampling analysis without calling
Phase 2's USB-specific eligibility gate. Transport labels are preserved as
diagnostics, not used as telemetry semantics. No live acquisition, host access,
device access, execution, or hardware validation is performed.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import copy
from datetime import datetime, timezone
from typing import Any

from batteryos.benchmark.analysis import analyze_sampling
from batteryos.immutability import freeze_value
from batteryos.integration.mappings import (
    CANONICAL_MEASUREMENT_FIELDS,
    PHASE2_FIELD_UNITS,
    convert_record_measurements,
    is_known_measurement_key,
)
from batteryos.integration.models import (
    CaptureBundle,
    CaptureRecord,
    CaptureSource,
    json_native,
)
from batteryos.integration.validation import (
    _validate_metadata_value,
    validate_capture_bundle,
)
from batteryos.reporting.provenance_trust import (
    build_external_trust_summary,
    forbidden_claim_findings,
    inspect_external_claims,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue

CANONICAL_EVALUATION_KIND = "batteryos_canonical_telemetry_evaluation"
CANONICAL_SCHEMA_VERSION = 1
CANONICAL_BOUNDARY = "transport_neutral_canonical_evaluation"
CANONICAL_EVALUATION_STATUSES = (
    "evaluated",
    "partial",
    "invalid",
    "unsupported",
    "unavailable",
)
CANONICAL_RECORD_STATUSES = (
    "evaluated",
    "partial",
    "invalid",
    "unsupported",
    "unavailable",
)
KNOWN_TRANSPORT_LABELS = frozenset(
    {
        "usb", "platform", "acpi", "internal", "pci", "i2c", "bluetooth",
        "fixture", "synthetic", "replay", "unknown",
    }
)
CANONICAL_SUPPORT_NOTE = (
    "Transport labels are preserved diagnostics; R2.5 does not claim that every "
    "transport is supported for acquisition or hardware validation."
)


def _issue(code: str, path: str, message: str, severity: str = "error") -> TelemetryIssue:
    return TelemetryIssue(code, severity, path, message)


def _utc_timestamp(value: Any) -> tuple[str | None, str | None]:
    if not isinstance(value, str) or not value.strip():
        return None, "record timestamp is missing"
    text = value.strip()
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (ValueError, OverflowError, TypeError):
        return None, "record timestamp is not valid ISO-8601"
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        normalized = parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None, "record timestamp could not be normalized"
    return normalized.isoformat().replace("+00:00", "Z"), None


def _initial_field_state() -> dict[str, dict[str, Any]]:
    return {
        name: {
            "value": None,
            "state": "unavailable",
            "unit": PHASE2_FIELD_UNITS[name],
            "provenance": None,
        }
        for name in CANONICAL_MEASUREMENT_FIELDS
    }


@dataclass(frozen=True, slots=True)
class CanonicalRecordEvaluation:
    """One canonical telemetry record with explicit state and diagnostics."""

    source_id: str
    record_index: int
    status: str
    original_status: str
    provenance: str
    transport: str
    role: str
    timestamp: str | None
    raw_timestamp: Any
    measurements: dict[str, Any]
    measurement_states: dict[str, str]
    field_provenance: dict[str, str]
    conversions: dict[str, Any]
    source_keys: dict[str, str]
    unsupported_fields: tuple[str, ...]
    issues: tuple[TelemetryIssue, ...]
    read_only: bool = field(default=True, init=False)
    hardware_validated: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in (
            "measurements",
            "measurement_states",
            "field_provenance",
            "conversions",
            "source_keys",
        ):
            object.__setattr__(self, name, freeze_value(getattr(self, name)))
        object.__setattr__(self, "unsupported_fields", tuple(self.unsupported_fields))
        object.__setattr__(self, "issues", tuple(self.issues))

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "record_index": self.record_index,
            "status": self.status,
            "original_status": self.original_status,
            "provenance": self.provenance,
            "transport": self.transport,
            "role": self.role,
            "timestamp": self.timestamp,
            "raw_timestamp": self.raw_timestamp,
            "measurements": copy.deepcopy(self.measurements),
            "measurement_states": copy.deepcopy(self.measurement_states),
            "field_provenance": copy.deepcopy(self.field_provenance),
            "conversions": copy.deepcopy(self.conversions),
            "source_keys": copy.deepcopy(self.source_keys),
            "unsupported_fields": list(self.unsupported_fields),
            "issues": [issue.to_dict() for issue in self.issues],
            "read_only": self.read_only,
            "hardware_validated": self.hardware_validated,
            "hardware_observed": self.hardware_observed,
            "host_access_performed": self.host_access_performed,
        }


@dataclass(frozen=True, slots=True)
class CanonicalSourceEvaluation:
    """One transport-labelled source evaluation result."""

    source_id: str
    role: str
    source_status: str
    status: str
    provenance: str
    transport: str
    device_kind: str
    source_root: str | None
    transport_support: str
    transport_recognized: bool
    records: tuple[CanonicalRecordEvaluation, ...]
    sampling: dict[str, Any] | None
    issues: tuple[TelemetryIssue, ...]
    read_only: bool = field(default=True, init=False)
    hardware_validated: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "records", tuple(self.records))
        object.__setattr__(self, "sampling", freeze_value(self.sampling))
        object.__setattr__(self, "issues", tuple(self.issues))

    def to_dict(self) -> dict[str, Any]:
        return {
            "source_id": self.source_id,
            "role": self.role,
            "source_status": self.source_status,
            "status": self.status,
            "provenance": self.provenance,
            "transport": self.transport,
            "device_kind": self.device_kind,
            "source_root": self.source_root,
            "transport_support": self.transport_support,
            "transport_recognized": self.transport_recognized,
            "transport_support_note": CANONICAL_SUPPORT_NOTE,
            "records": [record.to_dict() for record in self.records],
            "sampling": copy.deepcopy(self.sampling),
            "issues": [issue.to_dict() for issue in self.issues],
            "read_only": self.read_only,
            "hardware_validated": self.hardware_validated,
            "hardware_observed": self.hardware_observed,
            "host_access_performed": self.host_access_performed,
        }


@dataclass(frozen=True, slots=True)
class CanonicalEvaluationResult:
    """Result of fixture-only transport-neutral canonical evaluation."""

    valid: bool
    status: str
    capture_id: str | None
    capture_origin: str | None
    capture_provenance: str | None
    capture_status: str | None
    schema_version: int
    sampling_interval_seconds: float | None
    source_id: str | None
    sources: tuple[CanonicalSourceEvaluation, ...]
    sampling: dict[str, Any] | None
    sampling_by_source: dict[str, Any]
    issues: tuple[TelemetryIssue, ...]
    provenance_trust: dict[str, Any]
    evaluation_boundary: str = CANONICAL_BOUNDARY
    kind: str = CANONICAL_EVALUATION_KIND
    schema_version_field: int = field(default=CANONICAL_SCHEMA_VERSION, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "sources", tuple(self.sources))
        object.__setattr__(self, "sampling", freeze_value(self.sampling))
        object.__setattr__(
            self, "sampling_by_source", freeze_value(self.sampling_by_source)
        )
        object.__setattr__(self, "issues", tuple(self.issues))
        object.__setattr__(
            self, "provenance_trust", freeze_value(self.provenance_trust)
        )

    @property
    def records(self) -> tuple[CanonicalRecordEvaluation, ...]:
        return tuple(record for source in self.sources for record in source.records)

    @property
    def source_count(self) -> int:
        return len(self.sources)

    @property
    def record_count(self) -> int:
        return len(self.records)

    def to_benchmark_manifest(
        self,
        *,
        run_id: str,
        test_name: str,
        workload: Any,
        environment: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Convert one canonical battery source into a trust-aware manifest input."""
        if self.status not in {"evaluated", "partial"}:
            raise ValueError(
                "canonical evaluation must be evaluated or partial to build a manifest"
            )
        if not isinstance(run_id, str) or not run_id.strip():
            raise ValueError("run_id must be a non-empty string")
        if not isinstance(test_name, str) or not test_name.strip():
            raise ValueError("test_name must be a non-empty string")
        workload_findings = inspect_external_claims(workload, path="workload")
        if forbidden_claim_findings(workload_findings):
            raise ValueError(
                "workload metadata must not contain host-observation, attestation, or hardware-validation claims"
            )
        if isinstance(workload, str):
            from batteryos.benchmark.workloads import describe_workload

            try:
                workload_value = describe_workload(workload)
            except ValueError as error:
                raise ValueError(str(error)) from error
        elif isinstance(workload, Mapping):
            from batteryos.benchmark.workloads import describe_workload

            name = workload.get("name")
            if not isinstance(name, str) or not name.strip():
                raise ValueError("workload must include a non-empty name")
            description = workload.get("description")
            if description is not None:
                if not isinstance(description, str):
                    raise ValueError(
                        "workload.description must be a string when supplied"
                    )
                description_issues: list[TelemetryIssue] = []
                _validate_metadata_value(
                    description,
                    path="workload.description",
                    issues=description_issues,
                    depth=0,
                    state={"nodes": 0},
                )
                if description_issues:
                    raise ValueError(
                        "workload.description must be bounded JSON-native metadata"
                    )
            try:
                workload_value = describe_workload(name, description)
            except ValueError as error:
                raise ValueError(str(error)) from error
            for timestamp_key in ("start_timestamp", "end_timestamp"):
                if timestamp_key in workload:
                    raw_timestamp = workload.get(timestamp_key)
                    if raw_timestamp is not None and not isinstance(
                        raw_timestamp, str
                    ):
                        raise ValueError(
                            f"workload.{timestamp_key} must be an ISO-8601 string or null"
                        )
                    timestamp_issues: list[TelemetryIssue] = []
                    validated_timestamp = _validate_metadata_value(
                        raw_timestamp,
                        path=f"workload.{timestamp_key}",
                        issues=timestamp_issues,
                        depth=0,
                        state={"nodes": 0},
                    )
                    if timestamp_issues:
                        raise ValueError(
                            f"workload.{timestamp_key} must be bounded JSON-native metadata"
                        )
                    workload_value[timestamp_key] = validated_timestamp
        else:
            raise ValueError("workload must be a workload name string or object")
        validated_environment: dict[str, Any] | None = None
        if environment is not None:
            if not isinstance(environment, Mapping):
                raise ValueError("environment must be a mapping when supplied")
            environment_findings = inspect_external_claims(
                environment, path="environment"
            )
            if forbidden_claim_findings(environment_findings):
                raise ValueError(
                    "environment metadata must not contain host-observation, attestation, or hardware-validation claims"
                )
            environment_issues: list[TelemetryIssue] = []
            validated_environment = _validate_metadata_value(
                environment,
                path="environment",
                issues=environment_issues,
                depth=0,
                state={"nodes": 0},
            )
            if environment_issues:
                details = "; ".join(
                    f"{issue.path}: {issue.message}"
                    for issue in environment_issues[:5]
                )
                raise ValueError(
                    f"environment metadata must be JSON-native and bounded: {details}"
                )
        candidates = [
            source
            for source in self.sources
            if source.role == "battery" and source.status in {"evaluated", "partial"}
        ]
        if self.source_id is not None:
            candidates = [source for source in candidates if source.source_id == self.source_id]
        if len(candidates) != 1:
            raise ValueError(
                "canonical manifest conversion requires exactly one evaluated battery "
                "source; supply source_id or evaluate one battery source"
            )
        source = candidates[0]
        samples: list[dict[str, Any]] = []
        data_errors: list[dict[str, Any]] = []
        for record in source.records:
            for issue in record.issues:
                data_errors.append(
                    {
                        **issue.to_dict(),
                        "scope": f"record[{record.record_index}]:{record.source_id}",
                    }
                )
            if record.status not in {"evaluated", "partial"} or record.timestamp is None:
                continue
            battery_values = {
                "battery_level": record.measurements.get("battery_percent"),
                "battery_health": record.measurements.get("battery_health_percent"),
                "charging": record.measurements.get("charging"),
                "ac_connected": record.measurements.get("ac_connected"),
                "energy_now_wh": record.measurements.get("energy_now_wh"),
                "energy_full_wh": record.measurements.get("energy_full_wh"),
                "energy_design_wh": record.measurements.get("energy_design_wh"),
                "voltage_v": record.measurements.get("voltage_v"),
                "current_a": record.measurements.get("current_a"),
                "power_w": record.measurements.get("power_w"),
                "external_power_supplies": [],
                "measurement_provenance": {
                    output_key: (
                        record.field_provenance.get(source_key) or record.provenance
                        if record.measurements.get(source_key) is not None
                        else None
                    )
                    for output_key, source_key in (
                        ("battery_level", "battery_percent"),
                        ("battery_health", "battery_health_percent"),
                        ("energy_now_wh", "energy_now_wh"),
                        ("energy_full_wh", "energy_full_wh"),
                        ("energy_design_wh", "energy_design_wh"),
                        ("power_w", "power_w"),
                    )
                },
            }
            temperature = record.measurements.get("temperature_c")
            samples.append(
                {
                    "schema_version": 1,
                    "timestamp": record.timestamp,
                    "battery": battery_values,
                    "cpu": {
                        "utilization_percent": record.measurements.get(
                            "cpu_utilization_percent"
                        )
                    },
                    "thermal": {
                        "hottest_temperature_c": temperature,
                        "zones": [
                            {"name": "canonical", "temperature_c": temperature}
                        ],
                    },
                    "devices": {
                        "wifi_connected": record.measurements.get("wifi_connected"),
                        "backlight_percent": record.measurements.get(
                            "backlight_percent"
                        ),
                    },
                    "errors": [],
                    "source": {
                        "device_id": source.source_id,
                        "transport": source.transport,
                        "device_kind": source.device_kind,
                        "record_source": record.provenance,
                        "acquisition": {
                            "canonical_evaluation": self.evaluation_boundary,
                            "transport_support": source.transport_support,
                            "provenance_trust": copy.deepcopy(self.provenance_trust),
                        },
                    },
                }
            )
        if not samples:
            raise ValueError(
                "canonical evaluation has no evaluable records for manifest conversion"
            )
        configuration: dict[str, Any] = {"telemetry_schema_version": 1}
        if self.sampling_interval_seconds is not None:
            configuration["telemetry_interval_seconds"] = self.sampling_interval_seconds
        manifest: dict[str, Any] = {
            "schema_version": 1,
            "run_id": run_id,
            "state": "completed",
            "start_timestamp": samples[0]["timestamp"],
            "end_timestamp": samples[-1]["timestamp"],
            "test_name": test_name,
            "workload": workload_value,
            "initial_battery_state": copy.deepcopy(samples[0]["battery"]),
            "final_battery_state": copy.deepcopy(samples[-1]["battery"]),
            "telemetry_samples": samples,
            "configuration": configuration,
            "data_errors": data_errors,
        }
        if validated_environment is not None:
            manifest["environment"] = copy.deepcopy(validated_environment)
        return manifest

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version_field,
            "evaluation_schema_version": self.schema_version,
            "evaluation_boundary": self.evaluation_boundary,
            "valid": self.valid,
            "status": self.status,
            "capture_id": self.capture_id,
            "capture_origin": self.capture_origin,
            "capture_provenance": self.capture_provenance,
            "capture_status": self.capture_status,
            "sampling_interval_seconds": self.sampling_interval_seconds,
            "source_id": self.source_id,
            "source_count": self.source_count,
            "record_count": self.record_count,
            "sources": [source.to_dict() for source in self.sources],
            "records": [record.to_dict() for record in self.records],
            "sampling": copy.deepcopy(self.sampling),
            "sampling_by_source": copy.deepcopy(self.sampling_by_source),
            "issues": [issue.to_dict() for issue in self.issues],
            "provenance_trust": copy.deepcopy(self.provenance_trust),
            "transport_support_note": CANONICAL_SUPPORT_NOTE,
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "trusted_host_observation": self.trusted_host_observation,
        }


def _record_provenance(
    record: CaptureRecord,
    target: str,
    source_key: str | None,
) -> str | None:
    for key in (source_key, target):
        if isinstance(key, str) and key in record.field_provenance:
            value = record.field_provenance.get(key)
            if isinstance(value, str) and value:
                return value
    return record.provenance if isinstance(record.provenance, str) and record.provenance else None


def _evaluate_record(
    record: CaptureRecord,
    source: CaptureSource,
    index: int,
) -> CanonicalRecordEvaluation:
    timestamp, timestamp_error = _utc_timestamp(record.timestamp)
    issues: list[TelemetryIssue] = list(record.issues)
    unsupported_fields = tuple(
        sorted(
            str(key)
            for key in record.measurements
            if not isinstance(key, str) or not is_known_measurement_key(key)
        )
    )
    measurements = {name: None for name in CANONICAL_MEASUREMENT_FIELDS}
    states = {name: "unavailable" for name in CANONICAL_MEASUREMENT_FIELDS}
    field_provenance: dict[str, str] = {}
    conversions: dict[str, Any] = {}
    source_keys: dict[str, str] = {}

    if record.status in {"unavailable", "invalid"}:
        return CanonicalRecordEvaluation(
            source_id=source.source_id,
            record_index=index,
            status=record.status,
            original_status=record.status,
            provenance=record.provenance,
            transport=source.transport,
            role=source.role,
            timestamp=timestamp,
            raw_timestamp=record.timestamp,
            measurements=measurements,
            measurement_states=states,
            field_provenance=field_provenance,
            conversions=conversions,
            source_keys=source_keys,
            unsupported_fields=unsupported_fields,
            issues=tuple(issues),
        )

    converted, conversion_metadata, target_sources, conversion_issues = (
        convert_record_measurements(record, source)
    )
    issues.extend(conversion_issues)
    if timestamp is None and record.status in {"valid", "partial"}:
        issues.append(
            _issue(
                "canonical.timestamp_unavailable",
                f"records[{index}].timestamp",
                timestamp_error or "record timestamp is unavailable",
                "warning",
            )
        )
    for target in sorted(converted):
        value = converted[target]
        source_keys[target] = target_sources.get(target, target)
        conversions[target] = copy.deepcopy(conversion_metadata.get(target))
        if value is None:
            measurements[target] = None
            states[target] = "unavailable"
            continue
        measurements[target] = copy.deepcopy(value)
        states[target] = "valid"
        provenance = _record_provenance(record, target, target_sources.get(target))
        if provenance is not None:
            field_provenance[target] = provenance
    error_issues = [issue for issue in conversion_issues if issue.severity == "error"]
    valid_value_count = sum(1 for state in states.values() if state == "valid")
    if error_issues and valid_value_count == 0:
        status = "invalid"
    elif error_issues:
        status = "partial"
    elif record.status == "partial":
        status = "partial"
    elif valid_value_count == 0:
        status = "unavailable"
    else:
        status = "evaluated"
    return CanonicalRecordEvaluation(
        source_id=source.source_id,
        record_index=index,
        status=status,
        original_status=record.status,
        provenance=record.provenance,
        transport=source.transport,
        role=source.role,
        timestamp=timestamp,
        raw_timestamp=record.timestamp,
        measurements=measurements,
        measurement_states=states,
        field_provenance=field_provenance,
        conversions=conversions,
        source_keys=source_keys,
        unsupported_fields=unsupported_fields,
        issues=tuple(issues),
    )

def _source_evaluation_status(
    source: CaptureSource,
    records: tuple[CanonicalRecordEvaluation, ...],
) -> str:
    if source.status != "supplied":
        return source.status if source.status in CANONICAL_EVALUATION_STATUSES else "invalid"
    if not records:
        return "unavailable"
    statuses = {record.status for record in records}
    if statuses == {"evaluated"}:
        return "evaluated"
    if statuses == {"invalid"}:
        return "invalid"
    if statuses == {"unavailable"}:
        return "unavailable"
    if statuses == {"unsupported"}:
        return "unsupported"
    return "partial"


def _sampling_for_records(
    records: tuple[CanonicalRecordEvaluation, ...],
    interval: float | None,
) -> dict[str, Any] | None:
    if not records:
        return None
    samples = [
        {"timestamp": record.timestamp}
        for record in records
        if record.timestamp is not None
        and record.status in {"evaluated", "partial"}
    ]
    configuration: dict[str, Any] = {"telemetry_schema_version": 1}
    if interval is not None:
        configuration["telemetry_interval_seconds"] = interval
    return analyze_sampling(
        {"telemetry_samples": samples, "configuration": configuration}
    )


def _evaluate_source(
    source: CaptureSource,
    records: Sequence[tuple[int, CaptureRecord]],
    interval: float | None,
) -> CanonicalSourceEvaluation:
    source_issues = list(source.issues)
    transport_recognized = (
        isinstance(source.transport, str)
        and source.transport.strip().casefold() in KNOWN_TRANSPORT_LABELS
    )
    if not transport_recognized:
        source_issues.append(
            _issue(
                "canonical.transport_unrecognized",
                f"sources.{source.source_id}.transport",
                f"transport label {source.transport!r} is preserved but is not in "
                "the documented fixture transport labels; no hardware support is claimed",
                "warning",
            )
        )
    record_results: list[CanonicalRecordEvaluation] = []
    if source.status == "supplied":
        for index, record in records:
            record_results.append(_evaluate_record(record, source, index))
        if not record_results:
            source_issues.append(
                _issue(
                    "canonical.source_no_records",
                    f"sources.{source.source_id}.records",
                    "supplied source has no records to evaluate",
                    "warning",
                )
            )
    record_tuple = tuple(record_results)
    status = _source_evaluation_status(source, record_tuple)
    sampling = (
        _sampling_for_records(record_tuple, interval)
        if source.status == "supplied"
        else None
    )
    return CanonicalSourceEvaluation(
        source_id=source.source_id,
        role=source.role,
        source_status=source.status,
        status=status,
        provenance=source.provenance,
        transport=source.transport,
        device_kind=source.device_kind,
        source_root=source.source_root,
        transport_support="not_claimed",
        transport_recognized=transport_recognized,
        records=record_tuple,
        sampling=sampling,
        issues=tuple(source_issues),
    )


def _overall_status(source_statuses: Sequence[str]) -> str:
    if not source_statuses:
        return "unavailable"
    statuses = set(source_statuses)
    if statuses == {"evaluated"}:
        return "evaluated"
    if statuses == {"invalid"}:
        return "invalid"
    if statuses == {"unavailable"}:
        return "unavailable"
    if statuses == {"unsupported"}:
        return "unsupported"
    if "evaluated" not in statuses and "partial" not in statuses:
        return "invalid"
    return "partial"


def _unique_issues(issues: Sequence[TelemetryIssue]) -> tuple[TelemetryIssue, ...]:
    seen: set[tuple[str, str, str, str]] = set()
    result: list[TelemetryIssue] = []
    for issue in issues:
        key = (issue.code, issue.severity, issue.path, issue.message)
        if key in seen:
            continue
        seen.add(key)
        result.append(issue)
    return tuple(result)


def _payload_metadata(payload: Any) -> dict[str, Any]:
    if isinstance(payload, CaptureBundle):
        raw = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        raw = {}
    interval = raw.get("sampling_interval_seconds")
    if isinstance(interval, bool) or not isinstance(interval, (int, float)):
        interval = None
    return {
        "capture_id": raw.get("capture_id") if isinstance(raw.get("capture_id"), str) else None,
        "capture_origin": raw.get("capture_origin") if isinstance(raw.get("capture_origin"), str) else None,
        "capture_provenance": raw.get("provenance") if isinstance(raw.get("provenance"), str) else None,
        "capture_status": raw.get("status") if isinstance(raw.get("status"), str) else None,
        "sampling_interval_seconds": interval,
    }


def _invalid_result(
    payload: Any,
    issues: Sequence[TelemetryIssue],
    *,
    source_id: str | None,
    provenance_trust: Mapping[str, Any],
) -> CanonicalEvaluationResult:
    metadata = _payload_metadata(payload)
    return CanonicalEvaluationResult(
        valid=False,
        status="invalid",
        capture_id=metadata["capture_id"],
        capture_origin=metadata["capture_origin"],
        capture_provenance=metadata["capture_provenance"],
        capture_status=metadata["capture_status"],
        schema_version=CANONICAL_SCHEMA_VERSION,
        sampling_interval_seconds=metadata["sampling_interval_seconds"],
        source_id=source_id,
        sources=(),
        sampling=None,
        sampling_by_source={},
        issues=_unique_issues(issues),
        provenance_trust=copy.deepcopy(dict(provenance_trust)),
    )


def evaluate_canonical_capture(
    payload: Any,
    *,
    source_id: str | None = None,
) -> CanonicalEvaluationResult:
    """Evaluate validated canonical fixture telemetry independently of USB rules.

    The supplied bundle is validated by R2.1 first. Canonical evaluation never calls
    Phase 2's USB eligibility gate or fixture evaluator; transport labels are
    preserved diagnostics, not hardware support claims.
    """
    trust_source = payload.to_dict() if isinstance(payload, CaptureBundle) else payload
    findings = inspect_external_claims(trust_source, path="capture")
    provenance_trust = build_external_trust_summary(
        findings, input_kind="canonical_capture_evaluation"
    )
    validation = validate_capture_bundle(payload)
    if not validation.valid or validation.bundle is None:
        return _invalid_result(
            payload,
            validation.issues,
            source_id=source_id,
            provenance_trust=provenance_trust,
        )
    bundle = validation.bundle
    if bundle.status == "invalid":
        return _invalid_result(
            payload,
            (
                _issue(
                    "capture.invalid_status",
                    "status",
                    "capture status is invalid; no canonical evaluation was performed",
                ),
            ),
            source_id=source_id,
            provenance_trust=provenance_trust,
        )
    sources = list(bundle.sources)
    if source_id is not None:
        if not isinstance(source_id, str) or not source_id:
            return _invalid_result(
                payload,
                (
                    _issue(
                        "canonical.source_id_invalid",
                        "source_id",
                        "source_id must be a non-empty string",
                    ),
                ),
                source_id=source_id if isinstance(source_id, str) else None,
                provenance_trust=provenance_trust,
            )
        selected = [source for source in sources if source.source_id == source_id]
        if not selected:
            return _invalid_result(
                payload,
                (
                    _issue(
                        "canonical.source_not_found",
                        "source_id",
                        f"source_id {source_id!r} is not present in capture",
                    ),
                ),
                source_id=source_id,
                provenance_trust=provenance_trust,
            )
        sources = selected

    source_results: list[CanonicalSourceEvaluation] = []
    for source in sources:
        source_records = [
            (index, record)
            for index, record in enumerate(bundle.records)
            if record.source_id == source.source_id
        ]
        source_results.append(
            _evaluate_source(source, source_records, bundle.sampling_interval_seconds)
        )
    source_tuple = tuple(source_results)
    status = _overall_status([source.status for source in source_tuple])
    if status == "evaluated" and bundle.status in {"partial", "interrupted"}:
        status = "partial"
    issues: list[TelemetryIssue] = list(validation.issues)
    issues.extend(bundle.capture_issues)
    for source in source_tuple:
        issues.extend(source.issues)
        for record in source.records:
            issues.extend(record.issues)
    sampling_by_source = {
        source.source_id: copy.deepcopy(source.sampling) for source in source_tuple
    }
    sampling = source_tuple[0].sampling if len(source_tuple) == 1 else None
    return CanonicalEvaluationResult(
        valid=status != "invalid",
        status=status,
        capture_id=bundle.capture_id,
        capture_origin=bundle.capture_origin,
        capture_provenance=bundle.provenance,
        capture_status=bundle.status,
        schema_version=CANONICAL_SCHEMA_VERSION,
        sampling_interval_seconds=bundle.sampling_interval_seconds,
        source_id=source_id,
        sources=source_tuple,
        sampling=copy.deepcopy(sampling),
        sampling_by_source=sampling_by_source,
        issues=_unique_issues(issues),
        provenance_trust=copy.deepcopy(provenance_trust),
    )


evaluate_transport_neutral_capture = evaluate_canonical_capture


def canonical_result_to_json(result: Any, *, indent: int = 2) -> str:
    """Serialize a canonical evaluation result with deterministic strict JSON."""
    import json

    payload = result.to_dict() if hasattr(result, "to_dict") else json_native(result)
    return (
        json.dumps(
            payload,
            ensure_ascii=True,
            indent=indent,
            sort_keys=True,
            allow_nan=False,
        )
        + "\n"
    )
