"""Deterministic validation for parsed Linux fixture telemetry.

Validation separates structural validity from sampling sufficiency, reuses the
benchmark sampling analysis for cadence checks, and reports every issue instead
of dropping records. Electronically it is pure: no device, file, or host access.
"""

from datetime import datetime, timezone
import math
from typing import Any

from batteryos.benchmark.analysis import analyze_sampling
from batteryos.telemetry.linux_validation.devices import check_device_eligibility
from batteryos.telemetry.linux_validation.model import (
    INVALID,
    UNAVAILABLE,
    VALID,
    TelemetryIssue,
)
from batteryos.telemetry.linux_validation.parser import FIELD_SPECS, ParsedRecord

SCOPE = "linux_telemetry_fixture_validation"


def _prefixed(issue: TelemetryIssue, prefix: str) -> TelemetryIssue:
    path = f"{prefix}.{issue.path}" if issue.path else prefix
    return TelemetryIssue(issue.code, issue.severity, path, issue.message)


def _timestamp_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _valid_interval(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError, TypeError):
        return None
    if not math.isfinite(number) or number <= 0:
        return None
    return number


def _field_value(record: ParsedRecord, name: str) -> Any:
    measurement = record.measurements.get(name)
    if measurement is None or measurement.state != VALID:
        return None
    return measurement.value


def validate_telemetry(
    parsed_records: Any,
    *,
    expected_interval_seconds: Any = None,
    acquisition_issues: tuple[TelemetryIssue, ...] | list[TelemetryIssue] = (),
) -> dict[str, Any]:
    """Validate parsed fixture records without mutating them or touching hardware."""
    issues: list[TelemetryIssue] = []
    for acquisition_issue in acquisition_issues:
        if isinstance(acquisition_issue, TelemetryIssue):
            issues.append(acquisition_issue)

    if isinstance(parsed_records, (list, tuple)):
        entries = list(parsed_records)
    else:
        entries = []
        issues.append(
            TelemetryIssue(
                "telemetry.invalid_structure",
                "error",
                "records",
                "parsed records must be provided as a list",
            )
        )

    interval_value: float | None = None
    if expected_interval_seconds is not None:
        interval_value = _valid_interval(expected_interval_seconds)
        if interval_value is None:
            issues.append(
                TelemetryIssue(
                    "configuration.interval_invalid",
                    "error",
                    "expected_interval_seconds",
                    "expected_interval_seconds must be a finite number greater than zero",
                )
            )

    field_state_counts = {
        name: {VALID: 0, UNAVAILABLE: 0, INVALID: 0} for name in FIELD_SPECS
    }
    eligible_record_count = 0
    rejected_record_count = 0
    usable_record_count = 0
    timestamps_for_sampling: list[str | None] = []
    seen_timestamps: set[datetime] = set()
    previous_timestamp: datetime | None = None
    previous_energy: float | None = None
    previous_power_state: dict[str, Any] = {}

    for index, entry in enumerate(entries):
        prefix = f"records[{index}]"
        if not isinstance(entry, ParsedRecord):
            issues.append(
                TelemetryIssue(
                    "record.invalid_structure",
                    "error",
                    prefix,
                    "entry is not a ParsedRecord",
                )
            )
            rejected_record_count += 1
            timestamps_for_sampling.append(None)
            previous_energy = None
            previous_power_state = {}
            continue

        for record_issue in entry.issues:
            issues.append(_prefixed(record_issue, prefix))

        eligibility = check_device_eligibility(entry.device, path=f"{prefix}.device")
        issues.extend(eligibility.issues)
        if eligibility.eligible:
            eligible_record_count += 1
        else:
            rejected_record_count += 1

        timestamp_valid = entry.timestamp_state == VALID and entry.timestamp is not None
        timestamps_for_sampling.append(_timestamp_iso(entry.timestamp) if timestamp_valid else None)
        if entry.timestamp_state == INVALID:
            issues.append(
                TelemetryIssue(
                    "timestamp.invalid",
                    "error",
                    f"{prefix}.timestamp",
                    "record timestamp is invalid",
                )
            )
        elif entry.timestamp_state == UNAVAILABLE:
            issues.append(
                TelemetryIssue(
                    "timestamp.unavailable",
                    "error",
                    f"{prefix}.timestamp",
                    "record timestamp is missing",
                )
            )
        elif timestamp_valid:
            if entry.timestamp_naive:
                issues.append(
                    TelemetryIssue(
                        "timestamp.naive",
                        "warning",
                        f"{prefix}.timestamp",
                        "naive timestamp treated as UTC",
                    )
                )
            if entry.timestamp in seen_timestamps:
                issues.append(
                    TelemetryIssue(
                        "timestamp.duplicate",
                        "error",
                        f"{prefix}.timestamp",
                        "record timestamp is duplicated",
                    )
                )
            if previous_timestamp is not None and entry.timestamp < previous_timestamp:
                issues.append(
                    TelemetryIssue(
                        "timestamp.non_monotonic",
                        "error",
                        f"{prefix}.timestamp",
                        "record timestamps are not monotonic",
                    )
                )
            seen_timestamps.add(entry.timestamp)
            previous_timestamp = entry.timestamp

        record_has_invalid_field = False
        for name, measurement in entry.measurements.items():
            counts = field_state_counts.setdefault(
                name, {VALID: 0, UNAVAILABLE: 0, INVALID: 0}
            )
            counts[measurement.state] = counts.get(measurement.state, 0) + 1
            if measurement.state == INVALID:
                record_has_invalid_field = True
                continue
            if measurement.state != VALID:
                continue
            spec = FIELD_SPECS.get(name)
            if spec is None or spec["kind"] != "number":
                continue
            number = measurement.value
            minimum = spec["minimum"]
            maximum = spec["maximum"]
            if minimum is not None and number < minimum:
                issues.append(
                    TelemetryIssue(
                        "measurement.out_of_range",
                        "error",
                        f"{prefix}.measurements.{name}",
                        f"{name} must be >= {minimum:g} {spec['unit']}",
                    )
                )
            elif maximum is not None and number > maximum:
                issues.append(
                    TelemetryIssue(
                        "measurement.out_of_range",
                        "error",
                        f"{prefix}.measurements.{name}",
                        f"{name} must be <= {maximum:g} {spec['unit']}",
                    )
                )

        energy_now = _field_value(entry, "energy_now_wh")
        energy_full = _field_value(entry, "energy_full_wh")
        if (
            energy_now is not None
            and energy_full is not None
            and energy_full > 0
            and energy_now > energy_full
        ):
            issues.append(
                TelemetryIssue(
                    "energy.now_exceeds_full",
                    "warning",
                    f"{prefix}.measurements.energy_now_wh",
                    "remaining energy exceeds full-charge energy; check calibration and provenance",
                )
            )
        charging = _field_value(entry, "charging")
        ac_connected = _field_value(entry, "ac_connected")
        if charging is True and ac_connected is False:
            issues.append(
                TelemetryIssue(
                    "power_state.inconsistent",
                    "warning",
                    f"{prefix}.measurements.charging",
                    "charging is true while ac_connected is false",
                )
            )

        if energy_now is None:
            previous_energy = None
            previous_power_state = {}
        else:
            if (
                previous_energy is not None
                and energy_now > previous_energy
                and charging is False
                and ac_connected is False
                and previous_power_state.get("charging") is False
                and previous_power_state.get("ac_connected") is False
            ):
                issues.append(
                    TelemetryIssue(
                        "energy.increased_while_discharging",
                        "warning",
                        f"{prefix}.measurements.energy_now_wh",
                        "energy increased while consecutive records reported battery operation and not charging",
                    )
                )
            previous_energy = energy_now
            previous_power_state = {"charging": charging, "ac_connected": ac_connected}

        now_usable = (
            entry.structural_ok
            and eligibility.eligible
            and timestamp_valid
            and not record_has_invalid_field
        )
        if now_usable:
            usable_record_count += 1

    sampling = analyze_sampling(
        {
            "telemetry_samples": [{"timestamp": timestamp} for timestamp in timestamps_for_sampling],
            "configuration": (
                {"telemetry_schema_version": 1, "telemetry_interval_seconds": interval_value}
                if interval_value is not None
                else {"telemetry_schema_version": 1}
            ),
        }
    )

    error_count = sum(issue.severity == "error" for issue in issues)
    warning_count = sum(issue.severity == "warning" for issue in issues)
    return {
        "valid": error_count == 0,
        "scope": SCOPE,
        "usb_only_eligibility_enforced": True,
        "hardware_validated": False,
        "sampling": sampling,
        "summary": {
            "record_count": len(entries),
            "eligible_record_count": eligible_record_count,
            "rejected_record_count": rejected_record_count,
            "usable_record_count": usable_record_count,
            "field_state_counts": field_state_counts,
            "error_count": error_count,
            "warning_count": warning_count,
        },
        "issues": [issue.to_dict() for issue in issues],
    }
