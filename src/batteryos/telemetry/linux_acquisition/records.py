"""Construction of Phase 2 ``RawTelemetryRecord`` values (Phase 4).

Records reuse the Phase 2 representation and carry conversion, supplementary,
and provenance metadata under ``source``. Only relative attribute names are
recorded; absolute host paths are never embedded in telemetry records.
"""

from collections.abc import Mapping
import copy
from typing import Any

from batteryos.telemetry.linux_validation.model import DeviceIdentity, RawTelemetryRecord

BACKEND_NAME = "batteryos.telemetry.linux_acquisition"


def build_raw_record(
    *,
    identity: Any,
    timestamp: str | None,
    measurements: Any,
    source_provenance: Any,
    field_provenance: Any,
    conversions: Any,
    supplementary: Any,
    attribute_states: Any,
    hardware_observed: bool = False,
) -> RawTelemetryRecord:
    """Build one Phase 2 raw record with provenance and conversion metadata."""
    acquisition_metadata: dict[str, Any] = {
        "backend": BACKEND_NAME,
        "read_only": True,
        "hardware_observed": bool(hardware_observed),
        "source_provenance": source_provenance,
        "conversions": copy.deepcopy(conversions)
        if isinstance(conversions, Mapping)
        else {},
        "supplementary": copy.deepcopy(supplementary)
        if isinstance(supplementary, Mapping)
        else {},
        "attribute_states": dict(attribute_states)
        if isinstance(attribute_states, Mapping)
        else {},
    }
    source = {
        "record_source": source_provenance,
        "measurement_provenance": dict(field_provenance)
        if isinstance(field_provenance, Mapping)
        else {},
        "acquisition": acquisition_metadata,
    }
    return RawTelemetryRecord(
        device=identity if isinstance(identity, DeviceIdentity) else identity,
        timestamp=timestamp,
        measurements=copy.deepcopy(dict(measurements))
        if isinstance(measurements, Mapping)
        else {},
        source=source,
    )
