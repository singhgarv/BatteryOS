"""Strict validation for R3.1 acquisition-contract payloads (no live access)."""

from collections.abc import Mapping
from datetime import datetime, timezone
import math
import re
from typing import Any

from batteryos.acquisition_contract.models import (
    ACQUISITION_SCHEMA_VERSION,
    ACQUISITION_SESSION_KIND,
    FRESHNESS_STATUSES,
    MEASUREMENT_STATUSES,
    ORIGINS,
    PROVENANCE_VALUES,
    SOURCE_ROLES,
    SOURCE_STATUSES,
    SESSION_STATUSES,
    AcquisitionContractValidationResult,
    AcquisitionDeviceIdentity,
    AcquisitionFreshness,
    AcquisitionMeasurement,
    AcquisitionSession,
    AcquisitionSessionIdentity,
    AcquisitionSourceIdentity,
)
from batteryos.integration.mappings import KNOWN_UNIT_NAMES
from batteryos.integration.validation import (
    MAX_FIELD_COUNT,
    MAX_ID_LENGTH,
    MAX_METADATA_DEPTH,
    MAX_METADATA_KEY,
    MAX_METADATA_NODES,
    MAX_METADATA_STRING,
    MAX_PATH_LENGTH,
    MAX_RECORDS,
    MAX_SOURCES,
    _bounded_identifier,
    _finite_number,
    _parse_issues,
    _strict_keys,
    _validate_metadata_value,
    _validate_source_root,
    _validate_timestamp,
)
from batteryos.reporting.provenance_trust import (
    FORBIDDEN_CLAIM_CODES,
    forbidden_claim_findings,
    inspect_external_claims,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue

MAX_DEVICES = 64
MAX_ACQUISITION_SOURCES = MAX_SOURCES
MAX_MEASUREMENTS = MAX_RECORDS
MAX_ACQUISITION_ISSUES = 1000
MAX_VALUE_STRING = MAX_METADATA_STRING
MAX_DESCRIPTOR_LENGTH = 256
_METRIC_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")
_NUMERIC_UNITS = frozenset(
    unit
    for unit in KNOWN_UNIT_NAMES
    if unit not in {"bool", "boolean", "flag", "status", "text", "enum", "unitless"}
)
_BOOLEAN_UNITS = frozenset({"bool", "boolean", "flag"})
_TEXT_UNITS = frozenset({"status", "text", "enum", "unitless"})

DEVICE_KEYS = frozenset(
    {
        "device_id",
        "device_kind",
        "transport",
        "vendor_id",
        "product_id",
        "model",
        "metadata",
    }
)
SOURCE_KEYS = frozenset(
    {
        "source_id",
        "device_id",
        "role",
        "status",
        "provenance",
        "source_root",
        "metadata",
    }
)
MEASUREMENT_KEYS = frozenset(
    {
        "metric",
        "value",
        "unit",
        "timestamp",
        "source_id",
        "device_id",
        "status",
        "provenance",
        "metadata",
        "issues",
    }
)
FRESHNESS_KEYS = frozenset(
    {"status", "max_age_seconds", "age_seconds", "assessed_at", "metadata"}
)
SESSION_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "session_id",
        "capture_origin",
        "start_timestamp",
        "end_timestamp",
        "sampling_interval_seconds",
        "status",
        "devices",
        "sources",
        "measurements",
        "freshness",
        "metadata",
        "issues",
        "read_only",
        "advisory_only",
        "execution_performed",
        "hardware_validated",
        "hardware_access_performed",
        "host_access_performed",
        "hardware_observed",
        "trusted_host_observation",
    }
)
SAFETY_FLAGS = {
    "read_only": True,
    "advisory_only": True,
    "execution_performed": False,
    "hardware_validated": False,
    "hardware_access_performed": False,
    "host_access_performed": False,
    "hardware_observed": False,
    "trusted_host_observation": False,
}


def _issue(code: str, path: str, message: str, severity: str = "error") -> TelemetryIssue:
    return TelemetryIssue(code, severity, path, message)


def _bounded_text(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    code: str,
    label: str,
    max_length: int = MAX_DESCRIPTOR_LENGTH,
) -> str | None:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > max_length
        or any(ord(char) < 32 for char in value)
    ):
        issues.append(
            _issue(
                code,
                path,
                f"{label} must be a bounded non-empty string without control characters",
            )
        )
        return None
    return value


def _parse_metadata(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        issues.append(_issue("metadata.invalid_structure", path, "metadata must be an object"))
        return {}
    metadata_issues: list[TelemetryIssue] = []
    result = _validate_metadata_value(
        value,
        path=path,
        issues=metadata_issues,
        depth=0,
        state={"nodes": 0},
    )
    issues.extend(metadata_issues)
    return result if isinstance(result, Mapping) else {}


def _parse_issues_strict(
    value: Any, path: str, issues: list[TelemetryIssue]
) -> tuple[TelemetryIssue, ...]:
    try:
        return _parse_issues(value, path, issues)
    except Exception as error:
        issues.append(
            _issue(
                "issue.validation_error",
                path,
                f"issues could not be validated: {type(error).__name__}",
            )
        )
        return ()


def _validate_provenance(
    value: Any, path: str, issues: list[TelemetryIssue]
) -> str | None:
    if value == "host_observed":
        issues.append(
            _issue(
                "provenance.host_observed_forbidden",
                path,
                "host_observed provenance is forbidden in the R3.1 acquisition contract",
            )
        )
        return None
    if not isinstance(value, str) or value not in PROVENANCE_VALUES:
        issues.append(
            _issue(
                "provenance.invalid_class",
                path,
                f"unsupported acquisition provenance class {value!r}",
            )
        )
        return None
    return value


def _timestamp_moment(value: str | None) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError, TypeError):
        return None


def _parse_device(
    entry: Any, index: int, issues: list[TelemetryIssue]
) -> AcquisitionDeviceIdentity | None:
    path = f"devices[{index}]"
    if not isinstance(entry, Mapping):
        issues.append(_issue("device.invalid_structure", path, "device must be an object"))
        return None
    before = len(issues)
    _strict_keys(entry, DEVICE_KEYS, ("device_id",), path, issues)
    device_id = entry.get("device_id")
    if not _bounded_identifier(device_id):
        issues.append(
            _issue(
                "device.id_invalid",
                f"{path}.device_id",
                "device_id must be an opaque bounded identifier",
            )
        )
        device_id = None
    device_kind = _bounded_text(
        entry.get("device_kind", "battery"),
        f"{path}.device_kind",
        issues,
        code="device.device_kind_invalid",
        label="device_kind",
        max_length=64,
    )
    transport = _bounded_text(
        entry.get("transport", "fixture"),
        f"{path}.transport",
        issues,
        code="device.transport_invalid",
        label="transport",
        max_length=64,
    )
    descriptors: dict[str, str | None] = {}
    for key in ("vendor_id", "product_id", "model"):
        value = entry.get(key)
        if value is None:
            descriptors[key] = None
        else:
            descriptors[key] = _bounded_text(
                value,
                f"{path}.{key}",
                issues,
                code="device.descriptor_invalid",
                label=key,
                max_length=128,
            )
    metadata = _parse_metadata(entry.get("metadata"), f"{path}.metadata", issues)
    if any(issue.severity == "error" for issue in issues[before:]):
        return None
    return AcquisitionDeviceIdentity(
        device_id=device_id,
        device_kind=device_kind,
        transport=transport,
        vendor_id=descriptors["vendor_id"],
        product_id=descriptors["product_id"],
        model=descriptors["model"],
        metadata=metadata,
    )


def _parse_source(
    entry: Any, index: int, issues: list[TelemetryIssue]
) -> AcquisitionSourceIdentity | None:
    path = f"sources[{index}]"
    if not isinstance(entry, Mapping):
        issues.append(_issue("source.invalid_structure", path, "source must be an object"))
        return None
    before = len(issues)
    _strict_keys(entry, SOURCE_KEYS, ("source_id", "device_id"), path, issues)
    source_id = entry.get("source_id")
    if not _bounded_identifier(source_id):
        issues.append(
            _issue(
                "source.id_invalid",
                f"{path}.source_id",
                "source_id must be an opaque bounded identifier",
            )
        )
        source_id = None
    device_id = entry.get("device_id")
    if not _bounded_identifier(device_id):
        issues.append(
            _issue(
                "source.device_id_invalid",
                f"{path}.device_id",
                "device_id must be an opaque bounded identifier",
            )
        )
        device_id = None
    role = entry.get("role", "battery")
    if role not in SOURCE_ROLES:
        issues.append(
            _issue("source.role_invalid", f"{path}.role", f"unsupported source role {role!r}")
        )
        role = None
    status = entry.get("status", "supplied")
    if status not in SOURCE_STATUSES:
        issues.append(
            _issue(
                "source.status_invalid",
                f"{path}.status",
                f"unsupported source status {status!r}",
            )
        )
        status = None
    provenance = _validate_provenance(
        entry.get("provenance", "fixture"), f"{path}.provenance", issues
    )
    source_root = _validate_source_root(entry.get("source_root"), f"{path}.source_root", issues)
    metadata = _parse_metadata(entry.get("metadata"), f"{path}.metadata", issues)
    if any(issue.severity == "error" for issue in issues[before:]):
        return None
    return AcquisitionSourceIdentity(
        source_id=source_id,
        device_id=device_id,
        role=role,
        status=status,
        provenance=provenance,
        source_root=source_root,
        metadata=metadata,
    )


def _validate_measurement_scalar(
    value: Any,
    status: str,
    unit: str | None,
    path: str,
    issues: list[TelemetryIssue],
) -> None:
    if status in {"missing", "unavailable"}:
        if value is not None:
            issues.append(
                _issue(
                    "measurement.value_conflict",
                    path,
                    f"{status} measurement must not carry a non-null value",
                )
            )
        return
    if status in {"invalid", "malformed"}:
        if value is None or isinstance(value, bool):
            return
        if isinstance(value, (int, float)):
            if isinstance(value, float) and not math.isfinite(value):
                issues.append(
                    _issue(
                        "measurement.value_non_finite",
                        path,
                        "measurement value must be finite",
                    )
                )
            elif isinstance(value, int) and value.bit_length() > 256:
                issues.append(
                    _issue(
                        "measurement.value_overflow",
                        path,
                        "measurement integer is too large",
                    )
                )
            return
        if isinstance(value, str):
            if len(value) > MAX_VALUE_STRING or any(
                ord(char) < 32 and char not in "\t\n\r" for char in value
            ):
                issues.append(
                    _issue(
                        "measurement.value_invalid",
                        path,
                        "measurement text is oversized or contains control characters",
                    )
                )
            return
        issues.append(
            _issue(
                "measurement.value_invalid",
                path,
                f"measurement value type {type(value).__name__} is not a JSON scalar",
            )
        )
        return
    if value is None:
        if status == "valid":
            issues.append(
                _issue("measurement.value_missing", path, "valid measurement requires a value")
            )
        return
    if isinstance(value, bool):
        if unit in _NUMERIC_UNITS:
            issues.append(
                _issue(
                    "measurement.value_invalid",
                    path,
                    "boolean is not accepted as a numeric measurement value",
                )
            )
        elif unit in _TEXT_UNITS and unit != "unitless":
            issues.append(
                _issue(
                    "measurement.value_invalid",
                    path,
                    f"unit {unit!r} requires a text measurement value",
                )
            )
        return
    if isinstance(value, (int, float)):
        if isinstance(value, int) and value.bit_length() > 256:
            issues.append(
                _issue(
                    "measurement.value_overflow", path, "measurement integer is too large"
                )
            )
            return
        if isinstance(value, float) and not math.isfinite(value):
            issues.append(
                _issue("measurement.value_non_finite", path, "measurement value must be finite")
            )
            return
        try:
            number = float(value)
        except (OverflowError, ValueError, TypeError):
            issues.append(
                _issue(
                    "measurement.value_invalid", path, "measurement value is not representable"
                )
            )
            return
        if not math.isfinite(number):
            issues.append(
                _issue("measurement.value_non_finite", path, "measurement value must be finite")
            )
            return
        if unit in _BOOLEAN_UNITS:
            issues.append(
                _issue(
                    "measurement.value_invalid",
                    path,
                    f"unit {unit!r} requires a boolean measurement value",
                )
            )
            return
        if unit in _TEXT_UNITS and unit != "unitless":
            issues.append(
                _issue(
                    "measurement.value_invalid",
                    path,
                    f"unit {unit!r} requires a text measurement value",
                )
            )
        return
    if isinstance(value, str):
        if len(value) > MAX_VALUE_STRING or any(ord(char) < 32 and char not in "\t\n\r" for char in value):
            issues.append(
                _issue(
                    "measurement.value_invalid",
                    path,
                    "measurement text is oversized or contains control characters",
                )
            )
            return
        if unit in _NUMERIC_UNITS or unit in _BOOLEAN_UNITS:
            issues.append(
                _issue(
                    "measurement.value_invalid",
                    path,
                    f"unit {unit!r} does not accept a text measurement value",
                )
            )
        return
    issues.append(
        _issue(
            "measurement.value_invalid",
            path,
            f"measurement value type {type(value).__name__} is not a JSON scalar",
        )
    )


def _parse_measurement(
    entry: Any, index: int, issues: list[TelemetryIssue]
) -> AcquisitionMeasurement | None:
    path = f"measurements[{index}]"
    if not isinstance(entry, Mapping):
        issues.append(
            _issue("measurement.invalid_structure", path, "measurement must be an object")
        )
        return None
    before = len(issues)
    _strict_keys(
        entry,
        MEASUREMENT_KEYS,
        ("metric", "source_id", "device_id"),
        path,
        issues,
    )
    metric = entry.get("metric")
    if (
        not isinstance(metric, str)
        or len(metric) > MAX_ID_LENGTH
        or _METRIC_PATTERN.match(metric) is None
    ):
        issues.append(
            _issue(
                "measurement.metric_invalid",
                f"{path}.metric",
                "metric must be a bounded identifier beginning with a letter",
            )
        )
        metric = None
    source_id = entry.get("source_id")
    if not _bounded_identifier(source_id):
        issues.append(
            _issue(
                "measurement.source_id_invalid",
                f"{path}.source_id",
                "source_id must be an opaque bounded identifier",
            )
        )
        source_id = None
    device_id = entry.get("device_id")
    if not _bounded_identifier(device_id):
        issues.append(
            _issue(
                "measurement.device_id_invalid",
                f"{path}.device_id",
                "device_id must be an opaque bounded identifier",
            )
        )
        device_id = None
    status = entry.get("status", "valid")
    if status not in MEASUREMENT_STATUSES:
        issues.append(
            _issue(
                "measurement.status_invalid",
                f"{path}.status",
                f"unsupported measurement status {status!r}",
            )
        )
        status = None
    provenance = _validate_provenance(
        entry.get("provenance", "fixture"), f"{path}.provenance", issues
    )
    unit = entry.get("unit")
    if unit is not None:
        if not isinstance(unit, str) or unit not in KNOWN_UNIT_NAMES:
            issues.append(
                _issue(
                    "measurement.unit_invalid",
                    f"{path}.unit",
                    f"unsupported measurement unit {unit!r}",
                )
            )
            unit = None
    elif status == "valid":
        issues.append(
            _issue(
                "measurement.unit_missing",
                f"{path}.unit",
                "valid measurement requires a known unit",
            )
        )
    value = entry.get("value")
    if status in MEASUREMENT_STATUSES:
        _validate_measurement_scalar(value, status, unit, f"{path}.value", issues)
    timestamp = _validate_timestamp(
        entry.get("timestamp"),
        f"{path}.timestamp",
        issues,
        required=status == "valid",
    )
    metadata = _parse_metadata(entry.get("metadata"), f"{path}.metadata", issues)
    parsed_issues = _parse_issues_strict(entry.get("issues"), f"{path}.issues", issues)
    if any(issue.severity == "error" for issue in issues[before:]):
        return None
    return AcquisitionMeasurement(
        metric=metric,
        source_id=source_id,
        device_id=device_id,
        value=value,
        unit=unit,
        timestamp=timestamp,
        status=status,
        provenance=provenance,
        metadata=metadata,
        issues=parsed_issues,
    )


def _parse_freshness(
    value: Any, path: str, issues: list[TelemetryIssue]
) -> AcquisitionFreshness | None:
    if value is None:
        return None
    if isinstance(value, AcquisitionFreshness):
        raw = value.to_dict()
    elif isinstance(value, Mapping):
        raw = value
    else:
        issues.append(
            _issue("freshness.invalid_structure", path, "freshness must be an object or null")
        )
        return None
    before = len(issues)
    _strict_keys(raw, FRESHNESS_KEYS, (), path, issues)
    status = raw.get("status", "unverified")
    if status not in FRESHNESS_STATUSES:
        issues.append(
            _issue(
                "freshness.status_invalid",
                f"{path}.status",
                f"unsupported freshness status {status!r}",
            )
        )
        status = None
    durations: dict[str, float | None] = {}
    for key in ("max_age_seconds", "age_seconds"):
        raw_value = raw.get(key)
        if raw_value is None:
            durations[key] = None
            continue
        number = _finite_number(raw_value)
        if number is None or number < 0:
            issues.append(
                _issue(
                    "freshness.duration_invalid",
                    f"{path}.{key}",
                    f"{key} must be a finite non-negative number or null",
                )
            )
            durations[key] = None
        else:
            durations[key] = number
    assessed_at = _validate_timestamp(
        raw.get("assessed_at"), f"{path}.assessed_at", issues, required=False
    )
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    if (
        status == "fresh"
        and durations["max_age_seconds"] is not None
        and durations["age_seconds"] is not None
        and durations["age_seconds"] > durations["max_age_seconds"]
    ):
        issues.append(
            _issue(
                "freshness.age_exceeds_max",
                f"{path}.age_seconds",
                "fresh status cannot have age_seconds greater than max_age_seconds",
            )
        )
    if any(issue.severity == "error" for issue in issues[before:]):
        return None
    return AcquisitionFreshness(
        status=status,
        max_age_seconds=durations["max_age_seconds"],
        age_seconds=durations["age_seconds"],
        assessed_at=assessed_at,
        metadata=metadata,
    )


def _dedupe_issues(issues: list[TelemetryIssue]) -> tuple[TelemetryIssue, ...]:
    unique: dict[tuple[str, str, str, str], TelemetryIssue] = {}
    for issue in issues:
        key = (issue.code, issue.severity, issue.path, issue.message)
        unique.setdefault(key, issue)
    return tuple(unique.values())


def _add_forbidden_claim_issues(
    payload: Any, path: str, issues: list[TelemetryIssue]
) -> None:
    try:
        findings = inspect_external_claims(payload, path=path)
    except Exception as error:
        issues.append(
            _issue(
                "provenance.scan_error",
                path,
                f"external claim scan failed: {type(error).__name__}",
            )
        )
        return
    seen = {
        (issue.code, issue.path)
        for issue in issues
        if issue.code in FORBIDDEN_CLAIM_CODES
    }
    for finding in forbidden_claim_findings(findings):
        key = (finding.code, finding.path)
        if key in seen:
            continue
        seen.add(key)
        issues.append(_issue(finding.code, finding.path, finding.message))


def _parse_device_collection(
    raw: Mapping[str, Any], issues: list[TelemetryIssue]
) -> tuple[tuple[AcquisitionDeviceIdentity, ...], set[str]]:
    value = raw.get("devices")
    if not isinstance(value, (list, tuple)):
        issues.append(_issue("session.devices_invalid", "devices", "devices must be a list"))
        return (), set()
    if len(value) > MAX_DEVICES:
        issues.append(
            _issue(
                "session.devices_too_many",
                "devices",
                f"at most {MAX_DEVICES} devices are supported",
            )
        )
        value = value[:MAX_DEVICES]
    parsed: list[AcquisitionDeviceIdentity] = []
    ids: set[str] = set()
    for index, entry in enumerate(value):
        device = _parse_device(entry, index, issues)
        if device is None:
            continue
        if device.device_id in ids:
            issues.append(
                _issue(
                    "device.duplicate_id",
                    f"devices[{index}].device_id",
                    f"duplicate device_id {device.device_id!r}",
                )
            )
            continue
        ids.add(device.device_id)
        parsed.append(device)
    return tuple(parsed), ids


def _parse_source_collection(
    raw: Mapping[str, Any],
    device_ids: set[str],
    issues: list[TelemetryIssue],
) -> tuple[tuple[AcquisitionSourceIdentity, ...], dict[str, AcquisitionSourceIdentity]]:
    value = raw.get("sources")
    if not isinstance(value, (list, tuple)):
        issues.append(_issue("session.sources_invalid", "sources", "sources must be a list"))
        return (), {}
    if len(value) > MAX_ACQUISITION_SOURCES:
        issues.append(
            _issue(
                "session.sources_too_many",
                "sources",
                f"at most {MAX_ACQUISITION_SOURCES} sources are supported",
            )
        )
        value = value[:MAX_ACQUISITION_SOURCES]
    parsed: list[AcquisitionSourceIdentity] = []
    by_id: dict[str, AcquisitionSourceIdentity] = {}
    for index, entry in enumerate(value):
        source = _parse_source(entry, index, issues)
        if source is None:
            continue
        if source.source_id in by_id:
            issues.append(
                _issue(
                    "source.duplicate_id",
                    f"sources[{index}].source_id",
                    f"duplicate source_id {source.source_id!r}",
                )
            )
            continue
        if source.device_id not in device_ids:
            issues.append(
                _issue(
                    "source.device_unknown",
                    f"sources[{index}].device_id",
                    f"source references undeclared device_id {source.device_id!r}",
                )
            )
        by_id[source.source_id] = source
        parsed.append(source)
    return tuple(parsed), by_id


def _parse_measurement_collection(
    raw: Mapping[str, Any],
    source_by_id: Mapping[str, AcquisitionSourceIdentity],
    device_ids: set[str],
    issues: list[TelemetryIssue],
) -> tuple[AcquisitionMeasurement, ...]:
    value = raw.get("measurements")
    if not isinstance(value, (list, tuple)):
        issues.append(
            _issue("session.measurements_invalid", "measurements", "measurements must be a list")
        )
        return ()
    if len(value) > MAX_MEASUREMENTS:
        issues.append(
            _issue(
                "session.measurements_too_many",
                "measurements",
                f"at most {MAX_MEASUREMENTS} measurements are supported",
            )
        )
        value = value[:MAX_MEASUREMENTS]
    parsed: list[AcquisitionMeasurement] = []
    seen_keys: set[tuple[str, str, str, str | None]] = set()
    for index, entry in enumerate(value):
        measurement = _parse_measurement(entry, index, issues)
        if measurement is None:
            continue
        path = f"measurements[{index}]"
        source = source_by_id.get(measurement.source_id)
        if source is None:
            issues.append(
                _issue(
                    "measurement.source_unknown",
                    f"{path}.source_id",
                    f"measurement references undeclared source_id {measurement.source_id!r}",
                )
            )
        elif measurement.device_id not in device_ids:
            issues.append(
                _issue(
                    "measurement.device_unknown",
                    f"{path}.device_id",
                    f"measurement references undeclared device_id {measurement.device_id!r}",
                )
            )
        elif measurement.device_id != source.device_id:
            issues.append(
                _issue(
                    "measurement.source_device_mismatch",
                    f"{path}.device_id",
                    "measurement device_id does not match its source binding",
                )
            )
        if (
            source is not None
            and source.status != "supplied"
            and measurement.status in {"valid", "partial"}
        ):
            issues.append(
                _issue(
                    "measurement.source_status_conflict",
                    f"{path}.source_id",
                    f"source {source.source_id!r} is {source.status!r} and cannot supply telemetry",
                )
            )
        duplicate_key = (
            measurement.source_id,
            measurement.device_id,
            measurement.metric,
            measurement.timestamp,
        )
        if duplicate_key in seen_keys:
            issues.append(
                _issue(
                    "measurement.duplicate",
                    path,
                    "duplicate measurement for the same source, device, metric, and timestamp",
                )
            )
        else:
            seen_keys.add(duplicate_key)
        parsed.append(measurement)
    return tuple(parsed)


def _validate_session_payload(
    payload: Any, *, path: str = "session"
) -> AcquisitionContractValidationResult:
    if isinstance(payload, AcquisitionSession):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        issue = _issue(
            "session.invalid_structure",
            path,
            "acquisition session must be an object or AcquisitionSession",
        )
        return AcquisitionContractValidationResult(False, None, (issue,))

    issues: list[TelemetryIssue] = []
    _strict_keys(
        raw,
        SESSION_KEYS,
        ("session_id", "schema_version", "devices", "sources", "measurements"),
        path,
        issues,
    )
    kind = raw.get("kind", ACQUISITION_SESSION_KIND)
    if kind != ACQUISITION_SESSION_KIND:
        issues.append(
            _issue(
                "session.kind_invalid",
                f"{path}.kind",
                f"kind must be {ACQUISITION_SESSION_KIND!r}",
            )
        )
    schema_version = raw.get("schema_version")
    if schema_version is not None:
        if isinstance(schema_version, bool) or not isinstance(schema_version, int):
            issues.append(
                _issue(
                    "schema.version_invalid",
                    f"{path}.schema_version",
                    "schema_version must be the exact integer 1",
                )
            )
        elif schema_version != ACQUISITION_SCHEMA_VERSION:
            issues.append(
                _issue(
                    "schema.unsupported_version",
                    f"{path}.schema_version",
                    f"unsupported acquisition schema version {schema_version}",
                )
            )
    session_id = raw.get("session_id")
    if not _bounded_identifier(session_id):
        issues.append(
            _issue(
                "session.id_invalid",
                f"{path}.session_id",
                "session_id must be an opaque bounded identifier",
            )
        )
        session_id = None
    capture_origin = raw.get("capture_origin", "fixture")
    if capture_origin not in ORIGINS:
        issues.append(
            _issue(
                "session.origin_invalid",
                f"{path}.capture_origin",
                f"unsupported capture_origin {capture_origin!r}",
            )
        )
        capture_origin = None
    status = raw.get("status", "complete")
    if status not in SESSION_STATUSES:
        issues.append(
            _issue(
                "session.status_invalid",
                f"{path}.status",
                f"unsupported session status {status!r}",
            )
        )
        status = None
    start_timestamp = _validate_timestamp(
        raw.get("start_timestamp"), f"{path}.start_timestamp", issues, required=False
    )
    end_timestamp = _validate_timestamp(
        raw.get("end_timestamp"), f"{path}.end_timestamp", issues, required=False
    )
    if start_timestamp is not None and end_timestamp is not None:
        start_moment = _timestamp_moment(start_timestamp)
        end_moment = _timestamp_moment(end_timestamp)
        if (
            start_moment is not None
            and end_moment is not None
            and end_moment < start_moment
        ):
            issues.append(
                _issue(
                    "session.timestamp_order_invalid",
                    f"{path}.end_timestamp",
                    "end_timestamp must not precede start_timestamp",
                )
            )
    interval = raw.get("sampling_interval_seconds")
    sampling_interval: float | None = None
    if interval is not None:
        number = _finite_number(interval)
        if number is None or number <= 0:
            issues.append(
                _issue(
                    "session.sampling_interval_invalid",
                    f"{path}.sampling_interval_seconds",
                    "sampling_interval_seconds must be a finite number greater than zero",
                )
            )
        else:
            sampling_interval = number
    devices, device_ids = _parse_device_collection(raw, issues)
    sources, source_by_id = _parse_source_collection(raw, device_ids, issues)
    measurements = _parse_measurement_collection(
        raw, source_by_id, device_ids, issues
    )
    freshness = _parse_freshness(raw.get("freshness"), f"{path}.freshness", issues)
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    parsed_issues = _parse_issues_strict(raw.get("issues"), f"{path}.issues", issues)
    for flag_name, expected in SAFETY_FLAGS.items():
        if flag_name in raw and raw.get(flag_name) is not expected:
            issues.append(
                _issue(
                    "safety.flag_invalid",
                    f"{path}.{flag_name}",
                    f"{flag_name} must be {expected!r}",
                )
            )
    if status == "complete":
        if not devices:
            issues.append(
                _issue(
                    "session.devices_empty",
                    f"{path}.devices",
                    "a complete session requires at least one declared device",
                )
            )
        if not sources:
            issues.append(
                _issue(
                    "session.sources_empty",
                    f"{path}.sources",
                    "a complete session requires at least one declared source",
                )
            )
        if not measurements:
            issues.append(
                _issue(
                    "session.measurements_empty",
                    f"{path}.measurements",
                    "a complete session requires at least one measurement",
                )
            )
    _add_forbidden_claim_issues(raw, path, issues)
    issue_tuple = _dedupe_issues(issues)
    if any(issue.severity == "error" for issue in issue_tuple):
        return AcquisitionContractValidationResult(False, None, issue_tuple)
    session = AcquisitionSession(
        session_id=session_id,
        schema_version=ACQUISITION_SCHEMA_VERSION,
        capture_origin=capture_origin,
        start_timestamp=start_timestamp,
        end_timestamp=end_timestamp,
        sampling_interval_seconds=sampling_interval,
        status=status,
        devices=devices,
        sources=sources,
        measurements=measurements,
        freshness=freshness,
        metadata=metadata,
        issues=parsed_issues,
        kind=ACQUISITION_SESSION_KIND,
    )
    return AcquisitionContractValidationResult(True, session, issue_tuple)


def validate_acquisition_session(
    payload: Any, *, path: str = "session"
) -> AcquisitionContractValidationResult:
    """Validate an acquisition-session mapping/model/JSON string without raising."""
    try:
        if isinstance(payload, (str, bytes)):
            from batteryos.acquisition_contract.serialization import (
                acquisition_session_from_json,
            )

            if isinstance(payload, bytes):
                try:
                    payload = payload.decode("utf-8")
                except UnicodeDecodeError:
                    return AcquisitionContractValidationResult(
                        False,
                        None,
                        (_issue("json.invalid_input", "json", "JSON input must be UTF-8 text"),),
                    )
            return acquisition_session_from_json(payload, path=path)
        return _validate_session_payload(payload, path=path)
    except Exception as error:
        issue = _issue(
            "session.validation_error",
            path,
            f"acquisition session validation failed: {type(error).__name__}",
        )
        return AcquisitionContractValidationResult(False, None, (issue,))


def acquisition_session_from_dict(
    payload: Any, *, path: str = "session"
) -> AcquisitionContractValidationResult:
    """Public alias for strict acquisition-session deserialization/validation."""
    return validate_acquisition_session(payload, path=path)


def validate_acquisition_contract(
    payload: Any, *, path: str = "session"
) -> AcquisitionContractValidationResult:
    return validate_acquisition_session(payload, path=path)
