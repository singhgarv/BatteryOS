"""Safe unit/metric mapping for fixture capture records (R2.1).

Capture records may use canonical Phase 2 field names or a small explicitly
supported set of raw source attribute names. No unit is guessed: raw aliases
require an explicitly declared unit, and canonical fields declare their units
through this mapping table. Values are never coerced from strings to numbers
and ranges are checked against the existing Phase 2 ``FIELD_SPECS``.
"""

import math
from typing import Any

from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.telemetry.linux_validation.parser import FIELD_SPECS

PHASE2_FIELD_UNITS: dict[str, str | None] = {
    "battery_percent": "percent",
    "battery_health_percent": "percent",
    "energy_now_wh": "Wh",
    "energy_full_wh": "Wh",
    "energy_design_wh": "Wh",
    "voltage_v": "V",
    "current_a": "A",
    "power_w": "W",
    "temperature_c": "C",
    "cpu_utilization_percent": "percent",
    "backlight_percent": "percent",
    "charging": None,
    "ac_connected": None,
    "wifi_connected": None,
}
CANONICAL_MEASUREMENT_FIELDS = tuple(PHASE2_FIELD_UNITS)
BOOLEAN_MEASUREMENT_FIELDS = frozenset(
    name for name, unit in PHASE2_FIELD_UNITS.items() if unit is None
)

KNOWN_UNIT_NAMES = frozenset(
    {
        "percent",
        "Wh",
        "V",
        "A",
        "W",
        "C",
        "bool",
        "boolean",
        "flag",
        "status",
        "text",
        "enum",
        "unitless",
        "microvolt",
        "millivolt",
        "volt",
        "microampere",
        "milliampere",
        "ampere",
        "microwatt",
        "milliwatt",
        "watt",
        "microwatt_hour",
        "milliwatt_hour",
        "watt_hour",
        "tenth_degree_celsius",
        "degree_celsius",
        "millidegree_celsius",
        "microampere_hour",
        "milliampere_hour",
    }
)

# Raw alias -> (target Phase 2 field, unit -> (divisor, absolute), special kind)
RAW_ALIASES: dict[str, tuple[str, dict[str, tuple[float, bool]], str | None]] = {
    "capacity": ("battery_percent", {"percent": (1.0, False)}, None),
    "energy_now": (
        "energy_now_wh",
        {
            "microwatt_hour": (1_000_000.0, False),
            "milliwatt_hour": (1_000.0, False),
            "watt_hour": (1.0, False),
        },
        None,
    ),
    "energy_full": (
        "energy_full_wh",
        {
            "microwatt_hour": (1_000_000.0, False),
            "milliwatt_hour": (1_000.0, False),
            "watt_hour": (1.0, False),
        },
        None,
    ),
    "energy_design": (
        "energy_design_wh",
        {
            "microwatt_hour": (1_000_000.0, False),
            "milliwatt_hour": (1_000.0, False),
            "watt_hour": (1.0, False),
        },
        None,
    ),
    "energy_full_design": (
        "energy_design_wh",
        {
            "microwatt_hour": (1_000_000.0, False),
            "milliwatt_hour": (1_000.0, False),
            "watt_hour": (1.0, False),
        },
        None,
    ),
    "voltage_now": (
        "voltage_v",
        {
            "microvolt": (1_000_000.0, False),
            "millivolt": (1_000.0, False),
            "volt": (1.0, False),
        },
        None,
    ),
    "current_now": (
        "current_a",
        {
            "microampere": (1_000_000.0, True),
            "milliampere": (1_000.0, True),
            "ampere": (1.0, True),
        },
        None,
    ),
    "power_now": (
        "power_w",
        {
            "microwatt": (1_000_000.0, False),
            "milliwatt": (1_000.0, False),
            "watt": (1.0, False),
        },
        None,
    ),
    "temp": (
        "temperature_c",
        {
            "tenth_degree_celsius": (10.0, False),
            "degree_celsius": (1.0, False),
            "millidegree_celsius": (1_000.0, False),
        },
        None,
    ),
    "status": ("charging", {}, "status"),
    "online": ("ac_connected", {}, "online"),
}

_STATUS_MAP = {
    "charging": True,
    "discharging": False,
    "full": False,
    "not charging": False,
    "unknown": None,
    "": None,
}


def is_known_measurement_key(key: str) -> bool:
    return key in PHASE2_FIELD_UNITS or key in RAW_ALIASES


def _issue(code: str, path: str, message: str, severity: str = "error") -> TelemetryIssue:
    return TelemetryIssue(code, severity, path, message)


def validate_source_units(units: Any, path: str) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = []
    if not isinstance(units, dict):
        return [_issue("source.units_invalid", path, "units must be an object")]
    for key in sorted(units, key=str):
        value = units[key]
        if not isinstance(key, str) or not key or len(key) > 64:
            issues.append(
                _issue("source.unit_key_invalid", path, "unit keys must be bounded non-empty strings")
            )
            continue
        if not isinstance(value, str) or not value or value not in KNOWN_UNIT_NAMES:
            issues.append(
                _issue(
                    "source.unit_unknown",
                    f"{path}.{key}",
                    f"unsupported or missing unit {value!r}",
                )
            )
    return issues


def validate_target_value(target: str, value: Any, path: str) -> list[TelemetryIssue]:
    """Validate a value destined for a Phase 2 field without phase mutation."""
    spec = FIELD_SPECS.get(target)
    if spec is None:
        return [_issue("record.unknown_measurement", path, f"unknown target field {target!r}")]
    if value is None:
        return []
    if spec["kind"] == "boolean":
        if not isinstance(value, bool):
            return [
                _issue(
                    "record.measurement_invalid_type",
                    path,
                    f"{target} must be true, false, or null",
                )
            ]
        return []
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return [
            _issue(
                "record.measurement_invalid_type",
                path,
                f"{target} must be a finite number or null",
            )
        ]
    try:
        number = float(value)
    except (OverflowError, ValueError, TypeError):
        return [
            _issue("record.measurement_invalid_type", path, f"{target} is not representable")
        ]
    if not math.isfinite(number):
        return [_issue("record.measurement_non_finite", path, f"{target} must be finite")]
    minimum = spec.get("minimum")
    maximum = spec.get("maximum")
    if minimum is not None and number < minimum:
        return [
            _issue(
                "record.measurement_out_of_range",
                path,
                f"{target} must be >= {minimum:g}",
            )
        ]
    if maximum is not None and number > maximum:
        return [
            _issue(
                "record.measurement_out_of_range",
                path,
                f"{target} must be <= {maximum:g}",
            )
        ]
    return []


def _raw_status_value(value: Any) -> tuple[bool | None, str | None]:
    if value is None:
        return None, None
    if not isinstance(value, str):
        return None, "status value must be text or null"
    folded = value.strip().casefold()
    if folded not in _STATUS_MAP:
        return None, f"unrecognized status value {value[:40]!r}"
    return _STATUS_MAP[folded], None


def _raw_online_value(value: Any) -> tuple[bool | None, str | None]:
    if value is None:
        return None, None
    if isinstance(value, bool):
        return value, None
    if isinstance(value, int) and value in (0, 1):
        return value == 1, None
    if isinstance(value, str):
        folded = value.strip().casefold()
        if folded in {"1", "true"}:
            return True, None
        if folded in {"0", "false"}:
            return False, None
    return None, "online value must be boolean, 0/1, or null"


def _duplicate_target(
    target: str, key: str, path: str, target_sources: dict[str, str]
) -> TelemetryIssue | None:
    if target in target_sources:
        return _issue(
            "record.duplicate_measurement_target",
            path,
            f"measurement {key!r} maps to duplicate target {target!r}",
        )
    return None


def convert_record_measurements(
    record: Any,
    source: Any,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, str], list[TelemetryIssue]]:
    """Convert one record's measurements to canonical Phase 2 field names."""
    issues: list[TelemetryIssue] = []
    converted: dict[str, Any] = {}
    conversions: dict[str, Any] = {}
    target_sources: dict[str, str] = {}
    measurements = record.measurements
    record_units = record.units
    source_units = source.units if source is not None else {}

    for key in sorted(measurements, key=str):
        if not isinstance(key, str) or not key:
            issues.append(
                _issue(
                    "record.measurement_key_invalid",
                    "measurements",
                    "measurement keys must be non-empty strings",
                )
            )
            continue
        path = f"measurements.{key}"
        if not is_known_measurement_key(key):
            issues.append(
                _issue(
                    "record.unknown_measurement",
                    path,
                    f"measurement key {key!r} is not a supported canonical field or alias",
                )
            )
            continue
        record_unit = record_units.get(key) if isinstance(record_units, dict) else None
        source_unit = source_units.get(key) if isinstance(source_units, dict) else None
        if record_unit is not None and source_unit is not None and record_unit != source_unit:
            issues.append(
                _issue(
                    "unit.conflict",
                    path,
                    f"record unit {record_unit!r} conflicts with source binding unit "
                    f"{source_unit!r}",
                )
            )
            continue
        unit = record_unit if record_unit is not None else source_unit
        value = measurements[key]

        if key in PHASE2_FIELD_UNITS:
            target = key
            expected_unit = PHASE2_FIELD_UNITS[key]
            if expected_unit is None:
                if unit is not None and unit not in {"bool", "boolean"}:
                    issues.append(
                        _issue("unit.invalid", path, f"{key} does not accept unit {unit!r}")
                    )
                    continue
            elif unit is not None and unit != expected_unit:
                issues.append(
                    _issue(
                        "unit.invalid",
                        path,
                        f"{key} requires unit {expected_unit!r}, got {unit!r}",
                    )
                )
                continue
            value_issues = validate_target_value(target, value, path)
            if value_issues:
                issues.extend(value_issues)
                continue
            duplicate = _duplicate_target(target, key, path, target_sources)
            if duplicate is not None:
                issues.append(duplicate)
                continue
            target_sources[target] = key
            converted[target] = value
            if expected_unit is not None:
                conversions[target] = {
                    "method": "canonical",
                    "source_key": key,
                    "source_unit": expected_unit,
                    "target_unit": expected_unit,
                    "divisor": 1.0,
                    "absolute": False,
                    "raw_value": value,
                    "converted_value": value,
                }
            continue

        target, unit_map, special = RAW_ALIASES[key]
        if special == "status":
            if unit is not None and unit not in {"status", "text", "enum"}:
                issues.append(
                    _issue("unit.invalid", path, f"status does not accept unit {unit!r}")
                )
                continue
            converted_value, error = _raw_status_value(value)
            if error is not None:
                issues.append(_issue("record.measurement_invalid_type", path, error))
                continue
            duplicate = _duplicate_target(target, key, path, target_sources)
            if duplicate is not None:
                issues.append(duplicate)
                continue
            target_sources[target] = key
            converted[target] = converted_value
            conversions[target] = {
                "method": "status_value_map",
                "source_key": key,
                "source_unit": unit,
                "target_unit": "bool",
                "raw_value": value,
                "converted_value": converted_value,
            }
            continue
        if special == "online":
            if unit is not None and unit not in {"flag", "status", "boolean", "bool"}:
                issues.append(
                    _issue("unit.invalid", path, f"online does not accept unit {unit!r}")
                )
                continue
            converted_value, error = _raw_online_value(value)
            if error is not None:
                issues.append(_issue("record.measurement_invalid_type", path, error))
                continue
            duplicate = _duplicate_target(target, key, path, target_sources)
            if duplicate is not None:
                issues.append(duplicate)
                continue
            target_sources[target] = key
            converted[target] = converted_value
            conversions[target] = {
                "method": "flag_value_map",
                "source_key": key,
                "source_unit": unit,
                "target_unit": "bool",
                "raw_value": value,
                "converted_value": converted_value,
            }
            continue

        if unit is None:
            issues.append(
                _issue(
                    "unit.missing",
                    path,
                    f"raw measurement {key!r} requires an explicit declared unit",
                )
            )
            continue
        if unit not in unit_map:
            issues.append(
                _issue(
                    "unit.invalid",
                    path,
                    f"raw measurement {key!r} does not accept unit {unit!r}",
                )
            )
            continue
        duplicate = _duplicate_target(target, key, path, target_sources)
        if duplicate is not None:
            issues.append(duplicate)
            continue
        if value is None:
            target_sources[target] = key
            converted[target] = None
            conversions[target] = {
                "method": "unavailable",
                "source_key": key,
                "source_unit": unit,
                "target_unit": PHASE2_FIELD_UNITS[target],
                "divisor": unit_map[unit][0],
                "absolute": unit_map[unit][1],
                "raw_value": None,
                "converted_value": None,
            }
            continue
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            issues.append(
                _issue(
                    "record.measurement_invalid_type",
                    path,
                    f"{key} must be a finite number or null",
                )
            )
            continue
        try:
            raw_number = float(value)
        except (OverflowError, ValueError, TypeError):
            issues.append(
                _issue("record.measurement_invalid_type", path, f"{key} is not representable")
            )
            continue
        if not math.isfinite(raw_number):
            issues.append(_issue("record.measurement_non_finite", path, f"{key} must be finite"))
            continue
        divisor, absolute = unit_map[unit]
        converted_value = raw_number / divisor
        if absolute:
            converted_value = abs(converted_value)
        if not math.isfinite(converted_value):
            issues.append(
                _issue("record.measurement_non_finite", path, f"converted {key} is not finite")
            )
            continue
        value_issues = validate_target_value(target, converted_value, path)
        if value_issues:
            issues.extend(value_issues)
            continue
        if target in target_sources:
            issues.append(
                _issue("record.duplicate_measurement_target", path, f"duplicate target {target!r}")
            )
            continue
        target_sources[target] = key
        converted[target] = converted_value
        conversions[target] = {
            "method": "absolute_divide" if absolute else "divide",
            "source_key": key,
            "source_unit": unit,
            "target_unit": PHASE2_FIELD_UNITS[target],
            "divisor": divisor,
            "absolute": absolute,
            "raw_value": raw_number,
            "converted_value": converted_value,
        }
    return converted, conversions, target_sources, issues
