"""Fixture-only Linux telemetry validation layer (Phase 2).

This package parses, validates, and normalizes synthetic telemetry fixtures. It
never enumerates USB devices, reads sysfs or /dev, executes commands, changes
power settings, or writes to hardware. USB-only device eligibility is a software
rule over supplied metadata, not a hardware compatibility proof.
"""

from typing import Any

from batteryos.telemetry.linux_validation.acquisition import (
    StaticFixtureAcquisition,
    TelemetryAcquisition,
    acquire_records,
    public_method_names,
    verify_read_only_acquisition,
)
from batteryos.telemetry.linux_validation.devices import (
    ELIGIBILITY_RULE,
    SUPPORTED_DEVICE_KINDS,
    USB_TRANSPORT,
    EligibilityResult,
    check_device_eligibility,
)
from batteryos.telemetry.linux_validation.model import (
    FIXTURE_SCOPE,
    INVALID,
    UNAVAILABLE,
    VALID,
    DeviceIdentity,
    RawTelemetryRecord,
    TelemetryIssue,
)
from batteryos.telemetry.linux_validation.normalize import (
    normalize_record,
    normalize_records,
)
from batteryos.telemetry.linux_validation.parser import (
    FIELD_SPECS,
    ParsedMeasurement,
    ParsedRecord,
    parse_raw_record,
)
from batteryos.telemetry.linux_validation.validation import validate_telemetry

__all__ = [
    "ELIGIBILITY_RULE",
    "FIELD_SPECS",
    "FIXTURE_SCOPE",
    "INVALID",
    "SUPPORTED_DEVICE_KINDS",
    "UNAVAILABLE",
    "USB_TRANSPORT",
    "VALID",
    "DeviceIdentity",
    "EligibilityResult",
    "ParsedMeasurement",
    "ParsedRecord",
    "RawTelemetryRecord",
    "StaticFixtureAcquisition",
    "TelemetryAcquisition",
    "TelemetryIssue",
    "acquire_records",
    "check_device_eligibility",
    "evaluate_fixture_acquisition",
    "evaluate_fixture_telemetry",
    "normalize_record",
    "normalize_records",
    "parse_raw_record",
    "public_method_names",
    "validate_telemetry",
    "verify_read_only_acquisition",
]


def evaluate_fixture_telemetry(
    records: Any,
    *,
    expected_interval_seconds: Any = None,
) -> dict[str, Any]:
    """Parse, validate, and normalize fixture records without touching hardware."""
    entries = list(records) if isinstance(records, (list, tuple)) else [records]
    parsed = [parse_raw_record(record) for record in entries]
    validation = validate_telemetry(parsed, expected_interval_seconds=expected_interval_seconds)
    return {
        "scope": FIXTURE_SCOPE,
        "read_only": True,
        "usb_only_eligibility_enforced": True,
        "hardware_validated": False,
        "record_count": len(parsed),
        "normalized_samples": normalize_records(parsed),
        "raw_records": [
            record.to_dict() if isinstance(record, RawTelemetryRecord) else record
            for record in entries
        ],
        "validation": validation,
    }


def evaluate_fixture_acquisition(
    acquisition: Any,
    *,
    expected_interval_seconds: Any = None,
) -> dict[str, Any]:
    """Acquire fixture records through a read-only interface and evaluate them."""
    records, issues = acquire_records(acquisition)
    if records is None:
        return {
            "scope": FIXTURE_SCOPE,
            "read_only": True,
            "usb_only_eligibility_enforced": True,
            "hardware_validated": False,
            "record_count": 0,
            "normalized_samples": [],
            "raw_records": [],
            "validation": validate_telemetry(
                [],
                expected_interval_seconds=expected_interval_seconds,
                acquisition_issues=issues,
            ),
        }
    return evaluate_fixture_telemetry(records, expected_interval_seconds=expected_interval_seconds)
