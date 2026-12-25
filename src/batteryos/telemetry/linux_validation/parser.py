"""Parsing of raw fixture telemetry into typed measurements with explicit states.

The parser never guesses: a value is ``valid``, ``unavailable`` (absent or
``None``), or ``invalid``. Invalid values are never coerced, clamped, or
replaced with zero, and the original raw value stays attached to the parsed
measurement.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timezone
import math
from typing import Any

from batteryos.benchmark.validation import TEMPERATURE_MAX_C, TEMPERATURE_MIN_C
from batteryos.telemetry.linux_validation.model import (
    INVALID,
    UNAVAILABLE,
    VALID,
    RawTelemetryRecord,
    TelemetryIssue,
)

FIELD_SPECS: dict[str, dict[str, Any]] = {
    "battery_percent": {"unit": "percent", "kind": "number", "minimum": 0.0, "maximum": 100.0},
    "battery_health_percent": {"unit": "percent", "kind": "number", "minimum": 0.0, "maximum": 100.0},
    "energy_now_wh": {"unit": "Wh", "kind": "number", "minimum": 0.0, "maximum": None},
    "energy_full_wh": {"unit": "Wh", "kind": "number", "minimum": 0.0, "maximum": None},
    "energy_design_wh": {"unit": "Wh", "kind": "number", "minimum": 0.0, "maximum": None},
    "voltage_v": {"unit": "V", "kind": "number", "minimum": 0.0, "maximum": None},
    "current_a": {"unit": "A", "kind": "number", "minimum": 0.0, "maximum": None},
    "power_w": {"unit": "W", "kind": "number", "minimum": 0.0, "maximum": None},
    "temperature_c": {
        "unit": "C",
        "kind": "number",
        "minimum": TEMPERATURE_MIN_C,
        "maximum": TEMPERATURE_MAX_C,
    },
    "cpu_utilization_percent": {"unit": "percent", "kind": "number", "minimum": 0.0, "maximum": 100.0},
    "backlight_percent": {"unit": "percent", "kind": "number", "minimum": 0.0, "maximum": 100.0},
    "charging": {"unit": None, "kind": "boolean"},
    "ac_connected": {"unit": None, "kind": "boolean"},
    "wifi_connected": {"unit": None, "kind": "boolean"},
}


@dataclass(frozen=True)
class ParsedMeasurement:
    """One parsed field: normalized value, explicit state, and raw input."""

    name: str
    value: Any
    state: str
    raw: Any
    unit: str | None


@dataclass(frozen=True)
class ParsedRecord:
    """One parsed fixture record with its original raw values preserved."""

    device: Any
    timestamp_raw: Any
    timestamp: datetime | None
    timestamp_state: str
    timestamp_naive: bool
    measurements: dict[str, ParsedMeasurement]
    source: Any
    structural_ok: bool
    issues: tuple[TelemetryIssue, ...]


def parse_numeric(value: Any) -> tuple[str, float | None]:
    """Classify a numeric measurement as valid, unavailable, or invalid."""
    if value is None:
        return UNAVAILABLE, None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return INVALID, None
    try:
        number = float(value)
    except (OverflowError, ValueError, TypeError):
        return INVALID, None
    if not math.isfinite(number):
        return INVALID, None
    return VALID, number


def parse_boolean(value: Any) -> tuple[str, bool | None]:
    """Classify a boolean measurement as valid, unavailable, or invalid."""
    if value is None:
        return UNAVAILABLE, None
    if isinstance(value, bool):
        return VALID, value
    return INVALID, None


def parse_timestamp(value: Any) -> tuple[datetime | None, str, bool]:
    """Parse an ISO-8601 timestamp into a UTC datetime with an explicit state."""
    if value is None:
        return None, UNAVAILABLE, False
    if not isinstance(value, str) or not value:
        return None, INVALID, False
    if "T" not in value and "t" not in value and " " not in value:
        return None, INVALID, False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, OverflowError, TypeError):
        return None, INVALID, False
    naive = parsed.tzinfo is None
    if naive:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        normalized = parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None, INVALID, False
    return normalized, VALID, naive


def parse_raw_record(record: Any) -> ParsedRecord:
    """Parse one raw fixture record without touching the host or device."""
    if not isinstance(record, RawTelemetryRecord):
        issue = TelemetryIssue(
            "record.invalid_structure",
            "error",
            "record",
            "raw telemetry record must be a RawTelemetryRecord",
        )
        return ParsedRecord(
            device=None,
            timestamp_raw=None,
            timestamp=None,
            timestamp_state=INVALID,
            timestamp_naive=False,
            measurements={},
            source=None,
            structural_ok=False,
            issues=(issue,),
        )

    issues: list[TelemetryIssue] = []
    structural_ok = True
    timestamp, timestamp_state, timestamp_naive = parse_timestamp(record.timestamp)

    raw_measurements = record.measurements
    if not isinstance(raw_measurements, Mapping):
        issues.append(
            TelemetryIssue(
                "record.measurements_invalid",
                "error",
                "measurements",
                "measurements must be a mapping of telemetry field names to raw values",
            )
        )
        structural_ok = False
        raw_measurements = {}

    measurements: dict[str, ParsedMeasurement] = {}
    for name, spec in FIELD_SPECS.items():
        raw_value = raw_measurements.get(name)
        if spec["kind"] == "number":
            state, value = parse_numeric(raw_value)
            if state == INVALID:
                issues.append(
                    TelemetryIssue(
                        "measurement.invalid_number",
                        "error",
                        f"measurements.{name}",
                        f"{name} must be a finite number (unit: {spec['unit']})",
                    )
                )
        else:
            state, value = parse_boolean(raw_value)
            if state == INVALID:
                issues.append(
                    TelemetryIssue(
                        "measurement.invalid_type",
                        "error",
                        f"measurements.{name}",
                        f"{name} must be true, false, or null",
                    )
                )
        measurements[name] = ParsedMeasurement(
            name=name,
            value=value,
            state=state,
            raw=raw_value,
            unit=spec["unit"],
        )

    for name in sorted(raw_field for raw_field in raw_measurements if raw_field not in FIELD_SPECS):
        issues.append(
            TelemetryIssue(
                "field.unknown",
                "warning",
                f"measurements.{name}",
                "unknown measurement field is preserved in the raw record but ignored for normalization",
            )
        )

    return ParsedRecord(
        device=record.device,
        timestamp_raw=record.timestamp,
        timestamp=timestamp,
        timestamp_state=timestamp_state,
        timestamp_naive=timestamp_naive,
        measurements=measurements,
        source=record.source,
        structural_ok=structural_ok,
        issues=tuple(issues),
    )
