"""Read-only Linux USB telemetry acquisition backend (Phase 4).

This package implements a read-only acquisition adapter behind the Phase 2
``batteryos.telemetry.linux_validation`` protocol. It preserves USB-only device
eligibility, performs strictly bounded read-only attribute reads from an
explicitly configured source root, converts values with preserved metadata,
and never performs device discovery, writes, power changes, or privileged
operations.

Live host device paths (sysfs/procfs/dev/run) are blocked by default. Fixture
sources remain labelled ``synthetic_fixture``; ``kernel_reported`` provenance is
refused without an explicitly approved future host-access policy. No hardware
compatibility claim is made.
"""

from batteryos.telemetry.linux_acquisition.acquisition import (
    ACQUISITION_SCOPE,
    AcquisitionCapture,
    LinuxUsbAcquisition,
    acquire_linux_telemetry,
    capture_once,
)
from batteryos.telemetry.linux_acquisition.attributes import (
    MAX_ATTRIBUTE_BYTES,
    AttributeReadResult,
    ReadOnlyAttributeReader,
    is_within_root,
    resolve_source_root,
    validate_relative_path,
)
from batteryos.telemetry.linux_acquisition.config import (
    ALLOWED_SOURCE_PROVENANCE,
    HOST_SYSTEM_PATH_PREFIXES,
    AcquisitionPolicy,
    LinuxSourceConfig,
    Phase4HostAccessPolicy,
    is_host_system_path,
    normalized_host_path,
)
from batteryos.telemetry.linux_acquisition.conversion import (
    ConversionResult,
    convert_attribute_value,
    derive_power_from_voltage_current,
    parse_numeric_text,
)
from batteryos.telemetry.linux_acquisition.mapping import (
    DEFAULT_FIELD_MAPPINGS,
    DEFAULT_SUPPLEMENTARY_MAPPINGS,
    KNOWN_UNIT_DIVISORS,
    FieldMapping,
    resolve_mappings,
    validate_mappings,
)
from batteryos.telemetry.linux_acquisition.records import BACKEND_NAME, build_raw_record
from batteryos.telemetry.linux_acquisition.timestamps import (
    normalize_timestamp,
    utc_now_iso,
)

__all__ = [
    "ACQUISITION_SCOPE",
    "ALLOWED_SOURCE_PROVENANCE",
    "BACKEND_NAME",
    "DEFAULT_FIELD_MAPPINGS",
    "DEFAULT_SUPPLEMENTARY_MAPPINGS",
    "HOST_SYSTEM_PATH_PREFIXES",
    "KNOWN_UNIT_DIVISORS",
    "MAX_ATTRIBUTE_BYTES",
    "AcquisitionCapture",
    "AcquisitionPolicy",
    "AttributeReadResult",
    "Phase4HostAccessPolicy",
    "ConversionResult",
    "FieldMapping",
    "LinuxSourceConfig",
    "LinuxUsbAcquisition",
    "ReadOnlyAttributeReader",
    "acquire_linux_telemetry",
    "build_raw_record",
    "capture_once",
    "convert_attribute_value",
    "derive_power_from_voltage_current",
    "is_host_system_path",
    "is_within_root",
    "normalize_timestamp",
    "normalized_host_path",
    "parse_numeric_text",
    "resolve_mappings",
    "resolve_source_root",
    "utc_now_iso",
    "validate_mappings",
    "validate_relative_path",
]
