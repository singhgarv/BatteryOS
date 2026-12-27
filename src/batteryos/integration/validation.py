"""Strict validation for fixture-only Linux capture bundles (R2.1)."""

from collections.abc import Mapping
from datetime import datetime, timezone
import math
import re
from typing import Any

from batteryos.integration.mappings import (
    CANONICAL_MEASUREMENT_FIELDS,
    KNOWN_UNIT_NAMES,
    convert_record_measurements,
    validate_source_units,
)
from batteryos.integration.models import (
    CAPTURE_KIND,
    CAPTURE_STATUSES,
    FIXTURE_ORIGINS,
    FIXTURE_PROVENANCE,
    ISSUE_SEVERITIES,
    ORIGINS,
    PROVENANCE_VALUES,
    RECORD_STATUSES,
    SCHEMA_VERSION,
    SOURCE_ROLES,
    SOURCE_STATUSES,
    CaptureBundle,
    CaptureRecord,
    CaptureSource,
    CaptureValidationResult,
)
from batteryos.reporting.provenance_trust import (
    FORBIDDEN_CLAIM_CODES,
    inspect_external_claims,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue

MAX_SOURCES = 64
MAX_RECORDS = 10000
MAX_ISSUES = 1000
MAX_METADATA_DEPTH = 8
MAX_METADATA_NODES = 2000
MAX_METADATA_STRING = 2048
MAX_METADATA_KEY = 128
MAX_FIELD_COUNT = 64
MAX_ID_LENGTH = 128
MAX_TEXT_LENGTH = 2048
MAX_PATH_LENGTH = 512

_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")

TOP_LEVEL_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "capture_id",
        "capture_origin",
        "provenance",
        "status",
        "capture_metadata",
        "sampling_interval_seconds",
        "sources",
        "records",
        "capture_issues",
        "read_only",
        "advisory_only",
        "execution_performed",
        "hardware_validated",
        "host_access_performed",
        "hardware_observed",
        "trusted_host_observation",
    }
)
SOURCE_KEYS = frozenset(
    {
        "source_id",
        "role",
        "status",
        "provenance",
        "transport",
        "device_kind",
        "source_root",
        "units",
        "attributes",
        "issues",
    }
)
RECORD_KEYS = frozenset(
    {
        "source_id",
        "status",
        "provenance",
        "timestamp",
        "measurements",
        "units",
        "field_provenance",
        "issues",
    }
)
ISSUE_KEYS = frozenset({"code", "severity", "path", "message"})
SAFETY_FLAGS = {
    "read_only": True,
    "advisory_only": True,
    "execution_performed": False,
    "hardware_validated": False,
    "host_access_performed": False,
    "hardware_observed": False,
    "trusted_host_observation": False,
}
REQUIRED_TOP_LEVEL = (
    "kind",
    "schema_version",
    "capture_id",
    "capture_origin",
    "status",
    "sources",
    "records",
)


def _issue(code: str, path: str, message: str, severity: str = "error") -> TelemetryIssue:
    return TelemetryIssue(code, severity, path, message)


def _non_empty_str(value: Any, max_length: int = MAX_TEXT_LENGTH) -> bool:
    return isinstance(value, str) and bool(value.strip()) and len(value) <= max_length


def _bounded_identifier(value: Any) -> bool:
    return isinstance(value, str) and len(value) <= MAX_ID_LENGTH and _ID_PATTERN.match(value) is not None


def _finite_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError, TypeError):
        return None
    return number if math.isfinite(number) else None


def _strict_keys(
    payload: Mapping,
    allowed: frozenset[str],
    required: tuple[str, ...],
    path: str,
    issues: list[TelemetryIssue],
) -> None:
    for key in payload:
        if not isinstance(key, str):
            issues.append(_issue("schema.non_string_key", path, "mapping keys must be strings"))
    keys = [key for key in payload if isinstance(key, str)]
    for key in sorted(set(keys) - set(allowed)):
        issues.append(
            _issue(
                "schema.unknown_field",
                f"{path}.{key}" if path else key,
                f"unknown field {key!r}",
            )
        )
    for key in required:
        if key not in payload:
            issues.append(
                _issue(
                    "schema.missing_field",
                    f"{path}.{key}" if path else key,
                    f"required field {key!r} is missing",
                )
            )


def _validate_metadata_value(
    value: Any,
    *,
    path: str,
    issues: list[TelemetryIssue],
    depth: int,
    state: dict[str, int],
) -> Any:
    if depth > MAX_METADATA_DEPTH:
        issues.append(_issue("metadata.too_deep", path, "capture metadata is too deeply nested"))
        return None
    state["nodes"] += 1
    if state["nodes"] > MAX_METADATA_NODES:
        if not state.get("node_issue"):
            issues.append(_issue("metadata.too_large", path, "capture metadata has too many nodes"))
            state["node_issue"] = 1
        return None
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            issues.append(_issue("metadata.non_finite", path, "metadata floats must be finite"))
            return None
        if isinstance(value, int) and value.bit_length() > 256:
            issues.append(_issue("metadata.integer_overflow", path, "metadata integer is too large"))
            return None
        return value
    if isinstance(value, str):
        if len(value) > MAX_METADATA_STRING:
            issues.append(_issue("metadata.string_too_long", path, "metadata string is too long"))
            return None
        return value
    if isinstance(value, (list, tuple)):
        if len(value) > MAX_METADATA_NODES:
            issues.append(_issue("metadata.too_large", path, "metadata list is too long"))
            return None
        result = []
        for index, item in enumerate(value):
            result.append(
                _validate_metadata_value(
                    item,
                    path=f"{path}[{index}]",
                    issues=issues,
                    depth=depth + 1,
                    state=state,
                )
            )
        return result
    if isinstance(value, Mapping):
        result = {}
        if len(value) > MAX_METADATA_NODES:
            issues.append(_issue("metadata.too_large", path, "metadata object is too large"))
            return None
        for key, item in value.items():
            if not isinstance(key, str) or not key or len(key) > MAX_METADATA_KEY:
                issues.append(
                    _issue(
                        "metadata.invalid_key",
                        path,
                        "metadata keys must be bounded non-empty strings",
                    )
                )
                continue
            result[key] = _validate_metadata_value(
                item,
                path=f"{path}.{key}",
                issues=issues,
                depth=depth + 1,
                state=state,
            )
        return result
    issues.append(
        _issue(
            "metadata.unsupported_value",
            path,
            f"metadata value of type {type(value).__name__} is not JSON-native",
        )
    )
    return None


def _parse_issues(value: Any, path: str, issues: list[TelemetryIssue]) -> tuple[TelemetryIssue, ...]:
    parsed: list[TelemetryIssue] = []
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        issues.append(_issue("issue.invalid_structure", path, "issues must be a list"))
        return ()
    if len(value) > MAX_ISSUES:
        issues.append(_issue("issue.too_many", path, "too many issues"))
        return ()
    for index, entry in enumerate(value):
        entry_path = f"{path}[{index}]"
        if not isinstance(entry, Mapping):
            issues.append(_issue("issue.invalid_structure", entry_path, "issue must be an object"))
            continue
        before = len(issues)
        _strict_keys(entry, ISSUE_KEYS, ("code", "severity", "path", "message"), entry_path, issues)
        if len(issues) != before:
            continue
        code = entry.get("code")
        severity = entry.get("severity")
        issue_path = entry.get("path")
        message = entry.get("message")
        entry_ok = True
        if not _non_empty_str(code, 128):
            issues.append(_issue("issue.invalid_code", f"{entry_path}.code", "issue code must be a bounded non-empty string"))
            entry_ok = False
        if severity not in ISSUE_SEVERITIES:
            issues.append(_issue("issue.invalid_severity", f"{entry_path}.severity", "invalid issue severity"))
            entry_ok = False
        if not isinstance(issue_path, str) or len(issue_path) > MAX_PATH_LENGTH:
            issues.append(_issue("issue.invalid_path", f"{entry_path}.path", "issue path must be a bounded string"))
            entry_ok = False
        if not _non_empty_str(message, 1024):
            issues.append(_issue("issue.invalid_message", f"{entry_path}.message", "issue message must be a bounded non-empty string"))
            entry_ok = False
        if entry_ok:
            parsed.append(TelemetryIssue(code, severity, issue_path, message))
    return tuple(parsed)


def _default_device_kind(role: Any) -> str:
    if role == "battery":
        return "battery"
    if role == "ac":
        return "ac"
    if role in {"thermal", "thermal_primary"}:
        return "thermal"
    if role == "environment":
        return "environment"
    return "other"


def _validate_provenance(value: Any, path: str, issues: list[TelemetryIssue]) -> str | None:
    if value == "host_observed":
        issues.append(
            _issue(
                "provenance.host_observed_forbidden",
                path,
                "host_observed provenance is rejected by the fixture-only ingestion API",
            )
        )
        return None
    if not isinstance(value, str) or value not in FIXTURE_PROVENANCE:
        issues.append(
            _issue(
                "provenance.invalid_class",
                path,
                f"unsupported fixture provenance class {value!r}",
            )
        )
        return None
    return value


def _validate_source_root(value: Any, path: str, issues: list[TelemetryIssue]) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_PATH_LENGTH:
        issues.append(
            _issue(
                "source.root_invalid",
                path,
                "source_root must be a bounded non-empty string or null",
            )
        )
        return None
    if any(ord(char) < 32 for char in value) or any(char in value for char in "*?[]"):
        issues.append(
            _issue(
                "source.root_invalid",
                path,
                "source_root contains control or wildcard characters",
            )
        )
        return None
    stripped = value.strip()
    if stripped in {"/", "\\", "."}:
        issues.append(_issue("source.root_broad", path, "source_root must not be a broad root"))
        return None
    if any(segment == ".." for segment in stripped.replace("\\", "/").split("/")):
        issues.append(
            _issue(
                "source.root_traversal",
                path,
                "source_root must not contain traversal segments",
            )
        )
        return None
    return stripped


def _validate_attributes(value: Any, path: str, issues: list[TelemetryIssue]) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        issues.append(_issue("source.attributes_invalid", path, "attributes must be an object"))
        return {}
    result: dict[str, str] = {}
    if len(value) > MAX_FIELD_COUNT:
        issues.append(_issue("source.attributes_too_many", path, "too many source attributes"))
        return result
    for key, attribute_path in value.items():
        if not isinstance(key, str) or not _non_empty_str(key, 64):
            issues.append(
                _issue(
                    "source.attribute_key_invalid",
                    path,
                    "attribute keys must be bounded non-empty strings",
                )
            )
            continue
        if not isinstance(attribute_path, str) or not attribute_path or len(attribute_path) > 128:
            issues.append(
                _issue(
                    "source.attribute_path_invalid",
                    f"{path}.{key}",
                    "attribute path must be a bounded non-empty string",
                )
            )
            continue
        normalized = attribute_path.replace("\\", "/")
        if (
            normalized.startswith("/")
            or ".." in normalized.split("/")
            or normalized in {"", "."}
            or any(char in normalized for char in "*?[]\x00")
            or any(ord(char) < 32 for char in normalized)
        ):
            issues.append(
                _issue(
                    "source.attribute_path_invalid",
                    f"{path}.{key}",
                    "attribute path must be a safe relative name",
                )
            )
            continue
        result[key] = attribute_path
    return result


def _parse_source(
    entry: Any,
    index: int,
    issues: list[TelemetryIssue],
    seen_ids: set[str],
) -> CaptureSource | None:
    path = f"sources[{index}]"
    if not isinstance(entry, Mapping):
        issues.append(_issue("source.invalid_structure", path, "source must be an object"))
        return None
    _strict_keys(
        entry,
        SOURCE_KEYS,
        ("source_id", "role", "status", "provenance"),
        path,
        issues,
    )
    source_id = entry.get("source_id")
    duplicate = False
    if not _bounded_identifier(source_id):
        issues.append(
            _issue(
                "source.id_invalid",
                f"{path}.source_id",
                "source_id must be an opaque bounded identifier",
            )
        )
    elif source_id in seen_ids:
        duplicate = True
        issues.append(
            _issue(
                "source.duplicate_id",
                f"{path}.source_id",
                f"duplicate source_id {source_id!r}",
            )
        )
    else:
        seen_ids.add(source_id)
    role = entry.get("role")
    if role not in SOURCE_ROLES:
        issues.append(_issue("source.role_invalid", f"{path}.role", f"unsupported source role {role!r}"))
    status = entry.get("status")
    if status not in SOURCE_STATUSES:
        issues.append(
            _issue(
                "source.status_invalid",
                f"{path}.status",
                f"unsupported source status {status!r}",
            )
        )
    provenance = _validate_provenance(entry.get("provenance"), f"{path}.provenance", issues)
    transport = entry.get("transport", "fixture")
    if not isinstance(transport, str) or not _non_empty_str(transport, 64):
        issues.append(
            _issue(
                "source.transport_invalid",
                f"{path}.transport",
                "transport must be a bounded non-empty string",
            )
        )
    device_kind = entry.get("device_kind", _default_device_kind(role))
    if not isinstance(device_kind, str) or not _non_empty_str(device_kind, 64):
        issues.append(
            _issue(
                "source.device_kind_invalid",
                f"{path}.device_kind",
                "device_kind must be a bounded non-empty string",
            )
        )
    source_root = _validate_source_root(entry.get("source_root"), f"{path}.source_root", issues)
    raw_units = entry.get("units", {})
    units_value: dict[str, str] = {}
    if not isinstance(raw_units, Mapping):
        issues.append(_issue("source.units_invalid", f"{path}.units", "units must be an object"))
    else:
        for key in raw_units:
            if not isinstance(key, str):
                issues.append(
                    _issue("schema.non_string_key", f"{path}.units", "unit keys must be strings")
                )
        units_value = {key: value for key, value in raw_units.items() if isinstance(key, str)}
        issues.extend(validate_source_units(units_value, f"{path}.units"))
    attributes = _validate_attributes(entry.get("attributes"), f"{path}.attributes", issues)
    parsed_issues = _parse_issues(entry.get("issues"), f"{path}.issues", issues)
    if (
        duplicate
        or not _bounded_identifier(source_id)
        or role not in SOURCE_ROLES
        or status not in SOURCE_STATUSES
        or provenance is None
        or not isinstance(transport, str)
        or not _non_empty_str(transport, 64)
        or not isinstance(device_kind, str)
        or not _non_empty_str(device_kind, 64)
    ):
        return None
    return CaptureSource(
        source_id=source_id,
        role=role,
        status=status,
        provenance=provenance,
        transport=transport,
        device_kind=device_kind,
        source_root=source_root,
        units=units_value,
        attributes=attributes,
        issues=parsed_issues,
    )


def _validate_timestamp(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    required: bool,
) -> str | None:
    if value is None:
        if required:
            issues.append(_issue("timestamp.missing", path, "valid timestamp is required"))
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > 64:
        issues.append(_issue("timestamp.invalid", path, "timestamp must be a bounded ISO-8601 string"))
        return None
    text = value.strip()
    if "T" not in text and "t" not in text and " " not in text:
        issues.append(_issue("timestamp.invalid", path, "timestamp must include a time component"))
        return None
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (ValueError, OverflowError, TypeError):
        issues.append(_issue("timestamp.invalid", path, "timestamp is not valid ISO-8601"))
        return None
    if parsed.tzinfo is None:
        issues.append(
            _issue(
                "timestamp.timezone_required",
                path,
                "timestamp must include an explicit UTC offset or Z",
            )
        )
        return None
    try:
        parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        issues.append(_issue("timestamp.invalid", path, "timestamp cannot be normalized"))
        return None
    return text


def _validate_record_units(
    value: Any,
    measurements: Mapping,
    path: str,
    issues: list[TelemetryIssue],
) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        issues.append(_issue("record.units_invalid", path, "units must be an object"))
        return {}
    result: dict[str, str] = {}
    for key, unit in value.items():
        if not isinstance(key, str):
            issues.append(_issue("schema.non_string_key", path, "unit keys must be strings"))
            continue
        if key not in measurements:
            issues.append(
                _issue(
                    "unit.unknown_measurement",
                    f"{path}.{key}",
                    "units must only describe measurements present in the record",
                )
            )
            continue
        if not isinstance(unit, str) or not unit or unit not in KNOWN_UNIT_NAMES:
            issues.append(
                _issue(
                    "unit.invalid",
                    f"{path}.{key}",
                    f"unsupported or missing unit {unit!r}",
                )
            )
            continue
        result[key] = unit
    return result


def _parse_field_provenance(
    value: Any, path: str, issues: list[TelemetryIssue]
) -> dict[str, str]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        issues.append(
            _issue("record.field_provenance_invalid", path, "field_provenance must be an object")
        )
        return {}
    if len(value) > MAX_FIELD_COUNT:
        issues.append(
            _issue("record.field_provenance_too_many", path, "too many field provenance entries")
        )
    result: dict[str, str] = {}
    for key, provenance in value.items():
        if not isinstance(key, str) or not key or len(key) > 128:
            issues.append(
                _issue(
                    "record.field_provenance_key_invalid",
                    path,
                    "field provenance keys must be bounded non-empty strings",
                )
            )
            continue
        parsed = _validate_provenance(provenance, f"{path}.{key}", issues)
        if parsed is not None:
            result[key] = parsed
    return result


def _parse_record(
    entry: Any,
    index: int,
    issues: list[TelemetryIssue],
    sources_by_id: Mapping[str, CaptureSource],
) -> CaptureRecord | None:
    path = f"records[{index}]"
    if not isinstance(entry, Mapping):
        issues.append(_issue("record.invalid_structure", path, "record must be an object"))
        return None
    _strict_keys(
        entry,
        RECORD_KEYS,
        ("source_id", "status", "provenance", "measurements"),
        path,
        issues,
    )
    source_id = entry.get("source_id")
    if not isinstance(source_id, str) or not source_id:
        issues.append(
            _issue(
                "record.source_id_invalid",
                f"{path}.source_id",
                "source_id must be a non-empty string",
            )
        )
        source_id = None
    elif source_id not in sources_by_id:
        issues.append(
            _issue(
                "record.unknown_source",
                f"{path}.source_id",
                f"record references unknown source_id {source_id!r}",
            )
        )
    status = entry.get("status")
    if status not in RECORD_STATUSES:
        issues.append(
            _issue("record.status_invalid", f"{path}.status", f"unsupported record status {status!r}")
        )
    provenance = _validate_provenance(entry.get("provenance"), f"{path}.provenance", issues)
    raw_measurements = entry.get("measurements")
    if not isinstance(raw_measurements, Mapping):
        issues.append(
            _issue("record.measurements_invalid", f"{path}.measurements", "measurements must be an object")
        )
        measurements: dict[Any, Any] = {}
    else:
        if len(raw_measurements) > MAX_FIELD_COUNT:
            issues.append(
                _issue("record.measurements_too_many", f"{path}.measurements", "too many measurements")
            )
        measurements = {key: value for key, value in raw_measurements.items() if isinstance(key, str)}
        for key in raw_measurements:
            if not isinstance(key, str):
                issues.append(
                    _issue(
                        "schema.non_string_key",
                        f"{path}.measurements",
                        "measurement keys must be strings",
                    )
                )
    units = _validate_record_units(entry.get("units"), measurements, f"{path}.units", issues)
    timestamp = _validate_timestamp(
        entry.get("timestamp"),
        f"{path}.timestamp",
        issues,
        required=status == "valid",
    )
    field_provenance = _parse_field_provenance(
        entry.get("field_provenance"), f"{path}.field_provenance", issues
    )
    source = sources_by_id.get(source_id) if source_id is not None else None
    if source is not None and source.status != "supplied" and status == "valid":
        issues.append(
            _issue(
                "record.source_not_supplied",
                f"{path}.status",
                "valid record cannot belong to a source whose status is not supplied",
            )
        )
    temporary = CaptureRecord(
        source_id=source_id or "",
        status=status if isinstance(status, str) else "invalid",
        provenance=provenance or "unknown",
        timestamp=timestamp,
        measurements=measurements,
        units=units,
        field_provenance=field_provenance,
    )
    converted, _conversions, _target_sources, conversion_issues = convert_record_measurements(
        temporary, source
    )
    issues.extend(conversion_issues)
    allowed_field_keys = set(measurements) | set(converted)
    filtered_field_provenance: dict[str, str] = {}
    for key, value in field_provenance.items():
        if key not in allowed_field_keys:
            issues.append(
                _issue(
                    "record.unknown_field_provenance",
                    f"{path}.field_provenance.{key}",
                    "field provenance must reference a supplied measurement or canonical target field",
                )
            )
            continue
        filtered_field_provenance[key] = value
    if provenance == "unavailable":
        if any(value is not None for value in measurements.values()):
            issues.append(
                _issue(
                    "provenance.value_conflict",
                    f"{path}.provenance",
                    "unavailable provenance cannot accompany a non-null measurement",
                )
            )
        if status == "valid":
            issues.append(
                _issue(
                    "provenance.value_conflict",
                    f"{path}.status",
                    "a valid record cannot have unavailable provenance",
                )
            )
    for key, field_prov in filtered_field_provenance.items():
        if field_prov != "unavailable":
            continue
        value = measurements.get(key) if key in measurements else converted.get(key)
        if value is not None:
            issues.append(
                _issue(
                    "provenance.value_conflict",
                    f"{path}.field_provenance.{key}",
                    "unavailable field provenance cannot accompany a non-null value",
                )
            )
    if status == "valid" and not any(value is not None for value in converted.values()):
        issues.append(
            _issue(
                "record.empty_valid",
                f"{path}.measurements",
                "valid record requires at least one measured value",
            )
        )
    parsed_issues = _parse_issues(entry.get("issues"), f"{path}.issues", issues)
    if source_id is None or status not in RECORD_STATUSES or provenance is None:
        return None
    if not isinstance(raw_measurements, Mapping):
        return None
    return CaptureRecord(
        source_id=source_id,
        status=status,
        provenance=provenance,
        timestamp=timestamp,
        measurements=measurements,
        units=units,
        field_provenance=filtered_field_provenance,
        issues=parsed_issues,
    )


def classify_capture_provenance(
    sources: Any,
    records: Any,
    capture_origin: str = "unknown",
) -> str:
    """Conservatively classify capture provenance from supplied evidence only."""
    source_list = list(sources)
    sources_by_id = {source.source_id: source for source in source_list}
    values: list[str] = []
    for source in source_list:
        if source.status == "supplied":
            values.append(source.provenance)
    for record in records:
        source = sources_by_id.get(record.source_id)
        if source is None or source.status != "supplied":
            continue
        values.append(record.provenance)
        values.extend(record.field_provenance.values())
    if not values:
        if source_list and all(source.status == "unavailable" for source in source_list):
            return "unavailable"
        return capture_origin if capture_origin in FIXTURE_PROVENANCE else "unknown"
    unique = sorted(set(values))
    if len(unique) == 1:
        return unique[0]
    return "mixed"


def validate_capture_bundle(payload: Any) -> CaptureValidationResult:
    """Validate a capture bundle and return structured issues; never access host data."""
    issues: list[TelemetryIssue] = []
    try:
        if isinstance(payload, CaptureBundle):
            payload = payload.to_dict()
        if not isinstance(payload, Mapping):
            return CaptureValidationResult(
                False,
                None,
                (
                    _issue(
                        "capture.invalid_structure",
                        "",
                        "capture bundle must be a mapping or CaptureBundle",
                    ),
                ),
            )
        _strict_keys(payload, TOP_LEVEL_KEYS, REQUIRED_TOP_LEVEL, "", issues)
        kind = payload.get("kind")
        if "kind" in payload and kind != CAPTURE_KIND:
            issues.append(_issue("capture.kind_invalid", "kind", f"kind must be {CAPTURE_KIND!r}"))
        version = payload.get("schema_version")
        if "schema_version" in payload:
            if isinstance(version, bool) or not isinstance(version, int):
                issues.append(
                    _issue("schema.version_invalid", "schema_version", "schema_version must be an integer")
                )
            elif version != SCHEMA_VERSION:
                issues.append(
                    _issue(
                        "schema.unsupported_version",
                        "schema_version",
                        f"unsupported schema_version {version}; expected {SCHEMA_VERSION}",
                    )
                )
        capture_id = payload.get("capture_id")
        if not _bounded_identifier(capture_id):
            issues.append(
                _issue("capture.id_invalid", "capture_id", "capture_id must be an opaque bounded identifier")
            )
        capture_origin = payload.get("capture_origin")
        if capture_origin == "host_observed":
            issues.append(
                _issue(
                    "provenance.host_observed_forbidden",
                    "capture_origin",
                    "host_observed capture origin is rejected by the fixture-only ingestion API",
                )
            )
        elif capture_origin not in ORIGINS:
            issues.append(
                _issue(
                    "capture.origin_invalid",
                    "capture_origin",
                    f"unsupported capture_origin {capture_origin!r}",
                )
            )
        status = payload.get("status")
        if status not in CAPTURE_STATUSES:
            issues.append(
                _issue("capture.status_invalid", "status", f"unsupported capture status {status!r}")
            )
        for flag_name, expected in SAFETY_FLAGS.items():
            if flag_name in payload:
                flag_value = payload.get(flag_name)
                if not isinstance(flag_value, bool) or flag_value is not expected:
                    issues.append(
                        _issue(
                            "safety.flag_invalid",
                            flag_name,
                            f"{flag_name} must be exactly {expected!r}",
                        )
                    )
        raw_metadata = payload.get("capture_metadata", {})
        if raw_metadata is None:
            raw_metadata = {}
        for finding in inspect_external_claims(
            raw_metadata, path="capture_metadata"
        ):
            if finding.code in FORBIDDEN_CLAIM_CODES:
                issues.append(_issue(finding.code, finding.path, finding.message))
        metadata_result: dict[str, Any] = {}
        if not isinstance(raw_metadata, Mapping):
            issues.append(
                _issue(
                    "capture.metadata_invalid",
                    "capture_metadata",
                    "capture_metadata must be an object",
                )
            )
        else:
            metadata_result = _validate_metadata_value(
                raw_metadata,
                path="capture_metadata",
                issues=issues,
                depth=0,
                state={"nodes": 0},
            )
            if not isinstance(metadata_result, dict):
                metadata_result = {}
        raw_interval = payload.get("sampling_interval_seconds")
        interval_result: float | None = None
        if "sampling_interval_seconds" in payload and raw_interval is not None:
            number = _finite_number(raw_interval)
            if number is None or number <= 0:
                issues.append(
                    _issue(
                        "sampling_interval.invalid",
                        "sampling_interval_seconds",
                        "sampling_interval_seconds must be finite and greater than zero or null",
                    )
                )
            else:
                interval_result = number
        raw_sources = payload.get("sources")
        parsed_sources: list[CaptureSource] = []
        if not isinstance(raw_sources, (list, tuple)):
            issues.append(_issue("sources.invalid_structure", "sources", "sources must be a list"))
        else:
            if len(raw_sources) > MAX_SOURCES:
                issues.append(_issue("sources.too_many", "sources", "too many sources"))
            seen_ids: set[str] = set()
            for index, entry in enumerate(raw_sources[:MAX_SOURCES]):
                source = _parse_source(entry, index, issues, seen_ids)
                if source is not None:
                    parsed_sources.append(source)
        sources_by_id = {source.source_id: source for source in parsed_sources}
        raw_records = payload.get("records")
        parsed_records: list[CaptureRecord] = []
        if not isinstance(raw_records, (list, tuple)):
            issues.append(_issue("records.invalid_structure", "records", "records must be a list"))
        else:
            if len(raw_records) > MAX_RECORDS:
                issues.append(_issue("records.too_many", "records", "too many records"))
            for index, entry in enumerate(raw_records[:MAX_RECORDS]):
                record = _parse_record(entry, index, issues, sources_by_id)
                if record is not None:
                    parsed_records.append(record)
        parsed_capture_issues = _parse_issues(payload.get("capture_issues"), "capture_issues", issues)
        if not raw_sources and status == "complete":
            issues.append(
                _issue(
                    "capture.sources_empty",
                    "sources",
                    "a complete capture requires at least one source binding",
                )
            )
        aggregate = classify_capture_provenance(
            parsed_sources,
            parsed_records,
            capture_origin if isinstance(capture_origin, str) else "unknown",
        )
        final_provenance = aggregate
        if "provenance" in payload:
            supplied_provenance = payload.get("provenance")
            validated_provenance = _validate_provenance(
                supplied_provenance, "provenance", issues
            )
            if validated_provenance is not None:
                if validated_provenance != aggregate and validated_provenance != "mixed":
                    issues.append(
                        _issue(
                            "provenance.capture_mismatch",
                            "provenance",
                            f"capture provenance {validated_provenance!r} conflicts with "
                            f"source/record aggregate {aggregate!r}",
                        )
                    )
                final_provenance = validated_provenance
        existing_claim_issues = {
            (issue.code, issue.path)
            for issue in issues
            if issue.code in FORBIDDEN_CLAIM_CODES
        }
        for finding in inspect_external_claims(payload, path=""):
            if finding.code not in FORBIDDEN_CLAIM_CODES:
                continue
            key = (finding.code, finding.path)
            if key in existing_claim_issues:
                continue
            existing_claim_issues.add(key)
            issues.append(_issue(finding.code, finding.path, finding.message))
        valid = not any(issue.severity == "error" for issue in issues)
        bundle = None
        if valid:
            bundle = CaptureBundle(
                capture_id=capture_id,
                capture_origin=capture_origin,
                provenance=final_provenance,
                status=status,
                sources=tuple(parsed_sources),
                records=tuple(parsed_records),
                capture_metadata=metadata_result,
                sampling_interval_seconds=interval_result,
                capture_issues=parsed_capture_issues,
            )
        return CaptureValidationResult(valid, bundle, tuple(issues))
    except Exception as error:
        issues.append(
            _issue(
                "capture.validation_error",
                "",
                f"capture validation failed: {type(error).__name__}: {str(error)[:200]}",
            )
        )
        return CaptureValidationResult(False, None, tuple(issues))


def capture_bundle_from_dict(payload: Any) -> CaptureValidationResult:
    """Public alias for strict fixture capture bundle parsing/validation."""
    return validate_capture_bundle(payload)
