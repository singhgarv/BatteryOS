"""Normalization of parsed records into benchmark-compatible samples.

Unavailable and invalid readings are emitted as ``None`` (never zero) and the
per-field state stays visible in ``measurement_states``. A plain string record
source keeps the honest ``synthetic_fixture`` provenance default. When a record
carries mapping source metadata (Phase 4 acquisition), only explicitly supplied
known provenance classes are used, and conversion metadata is preserved under
``source``. No class is ever inferred from the presence of a backend.
"""

from collections.abc import Mapping
from datetime import timezone
from typing import Any

from batteryos.telemetry.linux_validation.model import (
    VALID,
    DeviceIdentity,
    descriptor_value,
    preserve_value,
)
from batteryos.telemetry.linux_validation.parser import ParsedRecord

PROVENANCE = "synthetic_fixture"
_RECORD_PROVENANCE_CLASSES = (
    "synthetic_fixture",
    "kernel_reported",
    "calculated_estimate",
    "mixed",
)

_PROVENANCE_FIELDS = {
    "battery_level": "battery_percent",
    "battery_health": "battery_health_percent",
    "energy_now_wh": "energy_now_wh",
    "energy_full_wh": "energy_full_wh",
    "energy_design_wh": "energy_design_wh",
    "voltage_v": "voltage_v",
    "current_a": "current_a",
    "power_w": "power_w",
    "charging": "charging",
    "ac_connected": "ac_connected",
}


def _value(record: ParsedRecord, name: str) -> Any:
    measurement = record.measurements.get(name)
    if measurement is None or measurement.state != VALID:
        return None
    return measurement.value


def _state(record: ParsedRecord, name: str) -> str:
    measurement = record.measurements.get(name)
    return measurement.state if measurement is not None else "unavailable"


def _timestamp(record: ParsedRecord) -> str | None:
    if record.timestamp_state != VALID or record.timestamp is None:
        return None
    return record.timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _source_metadata(record: ParsedRecord) -> tuple[Any, Any, Any]:
    """Return ``(record_source, measurement_provenance, acquisition_metadata)``."""
    source = record.source
    if isinstance(source, Mapping):
        record_source = source.get("record_source")
        provenance = source.get("measurement_provenance")
        provenance = provenance if isinstance(provenance, Mapping) else None
        acquisition = source.get("acquisition")
        acquisition = acquisition if isinstance(acquisition, Mapping) else None
        return record_source, provenance, acquisition
    return source, None, None


def _field_provenance(provenance: Any, field_name: str, state: str) -> str | None:
    if state != VALID:
        return None
    if isinstance(provenance, Mapping):
        value = provenance.get(field_name)
        if isinstance(value, str) and value in _RECORD_PROVENANCE_CLASSES:
            return value
    return PROVENANCE


def normalize_record(record: Any) -> dict[str, Any]:
    """Normalize one parsed record; malformed entries become an explicit empty sample."""
    if not isinstance(record, ParsedRecord):
        return {
            "schema_version": 1,
            "timestamp": None,
            "battery": None,
            "cpu": None,
            "thermal": None,
            "devices": None,
            "errors": [],
            "measurement_states": {},
            "source": {"record_source": "malformed"},
        }

    temperature = _value(record, "temperature_c")
    ac_connected = _value(record, "ac_connected")
    device = record.device if isinstance(record.device, DeviceIdentity) else None
    record_source, provenance_map, acquisition_metadata = _source_metadata(record)
    source_block: dict[str, Any] = {
        "device_id": descriptor_value(device.device_id) if device else None,
        "transport": descriptor_value(device.transport) if device else None,
        "device_kind": descriptor_value(device.device_kind) if device else None,
        "record_source": descriptor_value(record_source),
        "raw_timestamp": descriptor_value(record.timestamp_raw),
    }
    if acquisition_metadata is not None:
        source_block["acquisition"] = preserve_value(acquisition_metadata)
    return {
        "schema_version": 1,
        "timestamp": _timestamp(record),
        "battery": {
            "battery_level": _value(record, "battery_percent"),
            "battery_health": _value(record, "battery_health_percent"),
            "charging": _value(record, "charging"),
            "ac_connected": ac_connected,
            "power_source": (
                "ac" if ac_connected is True else "battery" if ac_connected is False else "unknown"
            ),
            "energy_now_wh": _value(record, "energy_now_wh"),
            "energy_full_wh": _value(record, "energy_full_wh"),
            "energy_design_wh": _value(record, "energy_design_wh"),
            "voltage_v": _value(record, "voltage_v"),
            "current_a": _value(record, "current_a"),
            "power_w": _value(record, "power_w"),
            "external_power_supplies": [],
            "measurement_provenance": {
                key: _field_provenance(
                    provenance_map, field_name, _state(record, field_name)
                )
                for key, field_name in _PROVENANCE_FIELDS.items()
            },
        },
        "cpu": {"utilization_percent": _value(record, "cpu_utilization_percent")},
        "thermal": {
            "hottest_temperature_c": temperature,
            "zones": [{"name": "synthetic", "temperature_c": temperature}],
        },
        "devices": {
            "wifi_connected": _value(record, "wifi_connected"),
            "backlight_percent": _value(record, "backlight_percent"),
        },
        "errors": [],
        "measurement_states": {
            name: measurement.state for name, measurement in record.measurements.items()
        },
        "source": source_block,
    }


def normalize_records(records: Any) -> list[dict[str, Any]]:
    """Normalize parsed records in order; malformed entries are kept, not dropped."""
    if not isinstance(records, (list, tuple)):
        records = [records] if records is not None else []
    return [normalize_record(record) for record in records]
