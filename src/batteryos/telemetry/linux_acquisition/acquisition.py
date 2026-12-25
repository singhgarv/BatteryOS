"""Read-only Linux USB telemetry acquisition backend (Phase 4).

Behind the Phase 2 ``TelemetryAcquisition`` protocol, this module composes:
explicit source configuration, Phase 2 USB-only eligibility, bounded read-only
attribute access, configurable mappings, strict parsing/unit conversion,
timestamp generation, Phase 2 RawTelemetryRecord construction, and structured
issue reporting.

Live host paths (sysfs/procfs/dev/run) are blocked unless an approved
``AcquisitionPolicy`` is supplied; this milestone never enables that. There is
no device enumeration, no internal battery access, no writes, no configuration
change, and no power-management action.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from batteryos.telemetry.linux_acquisition.attributes import (
    ReadOnlyAttributeReader,
    resolve_source_root,
)
from batteryos.telemetry.linux_acquisition.config import (
    ALLOWED_SOURCE_PROVENANCE,
    AcquisitionPolicy,
    LinuxSourceConfig,
)
from batteryos.telemetry.linux_acquisition.conversion import (
    convert_attribute_value,
    derive_power_from_voltage_current,
)
from batteryos.telemetry.linux_acquisition.mapping import (
    resolve_mappings,
    validate_mappings,
)
from batteryos.telemetry.linux_acquisition.records import build_raw_record
from batteryos.telemetry.linux_acquisition.timestamps import (
    normalize_timestamp,
    utc_now_iso,
)
from batteryos.telemetry.linux_validation.devices import check_device_eligibility
from batteryos.telemetry.linux_validation.model import (
    INVALID,
    UNAVAILABLE,
    VALID,
    DeviceIdentity,
    RawTelemetryRecord,
    TelemetryIssue,
)
from batteryos.telemetry.linux_validation.parser import parse_numeric

ACQUISITION_SCOPE = "linux_usb_telemetry_acquisition_read_only"


@dataclass(frozen=True)
class AcquisitionCapture:
    """Structured result of one read-only acquisition attempt."""

    eligible: bool
    host_access_approved: bool
    source_provenance: Any
    device_identity: Any
    source_root: Any
    timestamp: str | None
    hardware_observed: bool
    issues: tuple[TelemetryIssue, ...]
    attributes: dict[str, Any]
    observations: dict[str, Any]
    supplementary: dict[str, Any]
    measurements: dict[str, Any]
    raw_records: tuple[RawTelemetryRecord, ...]

    @property
    def record_count(self) -> int:
        return len(self.raw_records)

    @property
    def error_count(self) -> int:
        return sum(issue.severity == "error" for issue in self.issues)

    @property
    def warning_count(self) -> int:
        return sum(issue.severity == "warning" for issue in self.issues)

    @property
    def valid(self) -> bool:
        return self.error_count == 0

    def to_dict(self) -> dict[str, Any]:
        identity = self.device_identity
        return {
            "scope": ACQUISITION_SCOPE,
            "read_only": True,
            "eligible": self.eligible,
            "host_access_approved": self.host_access_approved,
            "source_provenance": self.source_provenance,
            "hardware_observed": self.hardware_observed,
            "device": {
                "device_id": getattr(identity, "device_id", None),
                "transport": getattr(identity, "transport", None),
                "device_kind": getattr(identity, "device_kind", None),
                "vendor_id": getattr(identity, "vendor_id", None),
                "product_id": getattr(identity, "product_id", None),
                "model": getattr(identity, "model", None),
            }
            if isinstance(identity, DeviceIdentity)
            else None,
            "source_root": self.source_root,
            "timestamp": self.timestamp,
            "valid": self.valid,
            "error_count": self.error_count,
            "warning_count": self.warning_count,
            "issues": [issue.to_dict() for issue in self.issues],
            "attributes": self.attributes,
            "observations": self.observations,
            "supplementary": self.supplementary,
            "measurements": self.measurements,
            "raw_records": [
                record.to_dict() if isinstance(record, RawTelemetryRecord) else record
                for record in self.raw_records
            ],
        }


def _capture(
    *,
    eligible: bool = False,
    host_access_approved: bool = False,
    source_provenance: Any = None,
    device_identity: Any = None,
    source_root: Any = None,
    timestamp: str | None = None,
    hardware_observed: bool = False,
    issues: list[TelemetryIssue] | tuple[TelemetryIssue, ...] = (),
    attributes: dict[str, Any] | None = None,
    observations: dict[str, Any] | None = None,
    supplementary: dict[str, Any] | None = None,
    measurements: dict[str, Any] | None = None,
    raw_records: tuple[RawTelemetryRecord, ...] | list[RawTelemetryRecord] = (),
) -> AcquisitionCapture:
    return AcquisitionCapture(
        eligible=eligible,
        host_access_approved=host_access_approved,
        source_provenance=source_provenance,
        device_identity=device_identity,
        source_root=source_root,
        timestamp=timestamp,
        hardware_observed=hardware_observed,
        issues=tuple(issues),
        attributes=dict(attributes or {}),
        observations=dict(observations or {}),
        supplementary=dict(supplementary or {}),
        measurements=dict(measurements or {}),
        raw_records=tuple(raw_records),
    )


def capture_once(
    config: Any,
    *,
    policy: AcquisitionPolicy | None = None,
    timestamp_provider: Any = None,
) -> AcquisitionCapture:
    """Perform one read-only acquisition attempt with full issue reporting."""
    if not isinstance(config, LinuxSourceConfig):
        return _capture(
            issues=[
                TelemetryIssue(
                    "configuration.invalid_structure",
                    "error",
                    "configuration",
                    "config must be a LinuxSourceConfig record",
                )
            ]
        )
    if policy is None:
        policy = AcquisitionPolicy()
    elif not isinstance(policy, AcquisitionPolicy):
        return _capture(
            issues=[
                TelemetryIssue(
                    "configuration.invalid_policy",
                    "error",
                    "policy",
                    "policy must be an AcquisitionPolicy instance",
                )
            ]
        )

    identity = DeviceIdentity(
        device_id=config.device_id,
        transport=config.transport,
        device_kind=config.device_kind,
        vendor_id=config.vendor_id,
        product_id=config.product_id,
        model=config.model,
    )
    eligibility = check_device_eligibility(identity)
    issues: list[TelemetryIssue] = list(eligibility.issues)
    approved = policy.host_access_approved()
    base = {
        "host_access_approved": approved,
        "device_identity": identity,
        "source_root": config.source_root,
    }
    if not eligibility.eligible:
        return _capture(
            eligible=False,
            source_provenance=config.source_provenance,
            issues=issues,
            **base,
        )

    if (
        not isinstance(config.source_provenance, str)
        or config.source_provenance not in ALLOWED_SOURCE_PROVENANCE
    ):
        issues.append(
            TelemetryIssue(
                "provenance.invalid_class",
                "error",
                "source_provenance",
                f"source_provenance {config.source_provenance!r} is not an allowed provenance class",
            )
        )
        return _capture(
            eligible=True,
            source_provenance=config.source_provenance,
            issues=issues,
            **base,
        )
    if config.source_provenance == "kernel_reported" and not approved:
        issues.append(
            TelemetryIssue(
                "provenance.kernel_reported_not_approved",
                "error",
                "source_provenance",
                "kernel_reported provenance requires an explicitly approved host access "
                "policy; fixture sources must remain synthetic_fixture",
            )
        )
        return _capture(
            eligible=True,
            source_provenance=config.source_provenance,
            issues=issues,
            **base,
        )

    field_mappings, supplementary_mappings, mapping_issues = resolve_mappings(
        config.field_mapping, config.supplementary_mapping
    )
    issues.extend(mapping_issues)
    issues.extend(validate_mappings(field_mappings, supplementary_mappings))
    if any(issue.severity == "error" for issue in issues):
        return _capture(
            eligible=True,
            source_provenance=config.source_provenance,
            issues=issues,
            **base,
        )

    if not isinstance(config.attributes, Mapping):
        issues.append(
            TelemetryIssue(
                "configuration.invalid_attributes",
                "error",
                "attributes",
                "attributes must be a mapping of logical attribute names to relative paths",
            )
        )
        return _capture(
            eligible=True,
            source_provenance=config.source_provenance,
            issues=issues,
            **base,
        )

    root_real, root_issues = resolve_source_root(config.source_root, policy)
    issues.extend(root_issues)
    if root_real is None:
        return _capture(
            eligible=True,
            source_provenance=config.source_provenance,
            issues=issues,
            **base,
        )

    provider = timestamp_provider if callable(timestamp_provider) else utc_now_iso
    try:
        raw_timestamp = provider()
    except Exception as error:
        issues.append(
            TelemetryIssue(
                "timestamp.provider_failed",
                "error",
                "timestamp",
                f"timestamp provider raised {type(error).__name__}: {error}",
            )
        )
        return _capture(
            eligible=True,
            source_provenance=config.source_provenance,
            issues=issues,
            **base,
        )
    timestamp, timestamp_error = normalize_timestamp(raw_timestamp)
    if timestamp is None:
        issues.append(
            TelemetryIssue(
                "timestamp.invalid",
                "error",
                "timestamp",
                timestamp_error or "timestamp is invalid",
            )
        )
        return _capture(
            eligible=True,
            source_provenance=config.source_provenance,
            issues=issues,
            **base,
        )

    configured_attributes = dict(config.attributes)
    reader = ReadOnlyAttributeReader(root_real)
    read_cache: dict[str, Any] = {}
    reported_read_logicals: set[str] = set()

    def _read(logical_attribute: str) -> Any:
        if logical_attribute in read_cache:
            return read_cache[logical_attribute]
        result = reader.read(
            logical_attribute, configured_attributes.get(logical_attribute)
        )
        read_cache[logical_attribute] = result
        return result

    direct_provenance = config.source_provenance
    attribute_states: dict[str, Any] = {}
    observations: dict[str, Any] = {}
    conversions: dict[str, Any] = {}
    measurements: dict[str, Any] = {}
    field_provenance: dict[str, Any] = {}

    for field_name in sorted(field_mappings):
        mapping = field_mappings[field_name]
        logical = mapping.logical_attribute
        if logical not in configured_attributes:
            attribute_states[logical] = UNAVAILABLE
            observations[field_name] = {
                "state": UNAVAILABLE,
                "logical_attribute": logical,
                "raw_text": None,
                "converted_value": None,
                "conversion": None,
                "derived": False,
                "code": "attribute.not_configured",
            }
            issues.append(
                TelemetryIssue(
                    "attribute.not_configured",
                    "warning",
                    f"attributes.{logical}",
                    f"no approved source path configured for logical attribute {logical!r} "
                    f"(needed by {field_name})",
                )
            )
            continue
        read = _read(logical)
        attribute_states[logical] = read.state
        if read.issue is not None:
            issues.append(read.issue)
            reported_read_logicals.add(logical)
        if read.state != VALID:
            observations[field_name] = {
                "state": read.state,
                "logical_attribute": logical,
                "raw_text": read.text,
                "converted_value": None,
                "conversion": None,
                "derived": False,
                "code": read.issue.code if read.issue else None,
            }
            continue
        outcome = convert_attribute_value(mapping, read.text)
        if outcome.state == VALID:
            measurements[mapping.field] = outcome.value
            field_provenance[mapping.field] = direct_provenance
            conversions[mapping.field] = outcome.metadata
            observations[field_name] = {
                "state": VALID,
                "logical_attribute": logical,
                "raw_text": read.text,
                "converted_value": outcome.value,
                "conversion": outcome.metadata,
                "derived": False,
                "code": None,
            }
        elif outcome.state == UNAVAILABLE:
            observations[field_name] = {
                "state": UNAVAILABLE,
                "logical_attribute": logical,
                "raw_text": read.text,
                "converted_value": None,
                "conversion": outcome.metadata,
                "derived": False,
                "code": "attribute.unavailable_value",
            }
            issues.append(
                TelemetryIssue(
                    "attribute.unavailable_value",
                    "warning",
                    f"attributes.{logical}",
                    outcome.message
                    or f"logical attribute {logical!r} reports an unavailable state",
                )
            )
        else:
            # Preserve raw text so Phase 2 parsing marks the field invalid
            # instead of silently treating it as unavailable.
            measurements[mapping.field] = read.text
            observations[field_name] = {
                "state": INVALID,
                "logical_attribute": logical,
                "raw_text": read.text,
                "converted_value": None,
                "conversion": None,
                "derived": False,
                "code": outcome.code or "attribute.invalid_value",
            }
            issues.append(
                TelemetryIssue(
                    outcome.code or "attribute.invalid_value",
                    "error",
                    f"attributes.{logical}",
                    outcome.message or "attribute value is invalid",
                )
            )

    supplementary: dict[str, Any] = {}
    for name in sorted(supplementary_mappings):
        mapping = supplementary_mappings[name]
        logical = mapping.logical_attribute
        if logical not in configured_attributes:
            continue
        read = _read(logical)
        attribute_states.setdefault(logical, read.state)
        if read.issue is not None and logical not in reported_read_logicals:
            issues.append(
                TelemetryIssue(
                    read.issue.code,
                    "warning",
                    read.issue.path,
                    f"supplementary attribute: {read.issue.message}",
                )
            )
            reported_read_logicals.add(logical)
        if read.state != VALID:
            continue
        outcome = convert_attribute_value(mapping, read.text)
        if outcome.state == VALID:
            supplementary[name] = {
                "value": outcome.value,
                "unit": mapping.target_unit,
                "logical_attribute": logical,
                "raw_text": read.text,
                "conversion": outcome.metadata,
            }
        elif outcome.state == INVALID:
            issues.append(
                TelemetryIssue(
                    "supplementary.invalid_value",
                    "warning",
                    f"supplementary.{name}",
                    outcome.message or "supplementary attribute value is invalid",
                )
            )

    if (
        config.derive_missing_power is True
        and "power_w" in field_mappings
        and "power_w" not in measurements
    ):
        voltage_state, voltage = parse_numeric(measurements.get("voltage_v"))
        current_state, current = parse_numeric(measurements.get("current_a"))
        if (
            voltage_state == VALID
            and current_state == VALID
            and voltage is not None
            and current is not None
        ):
            outcome = derive_power_from_voltage_current(voltage, current)
            if outcome.state == VALID:
                measurements["power_w"] = outcome.value
                field_provenance["power_w"] = "calculated_estimate"
                conversions["power_w"] = outcome.metadata
                observations["power_w"] = {
                    "state": VALID,
                    "logical_attribute": "derived",
                    "raw_text": None,
                    "converted_value": outcome.value,
                    "conversion": outcome.metadata,
                    "derived": True,
                    "code": None,
                }
                issues.append(
                    TelemetryIssue(
                        "observation.power_estimated",
                        "warning",
                        "observations.power_w",
                        "power_w was estimated from voltage_v and current_a because no "
                        "direct power attribute value was available",
                    )
                )
            else:
                issues.append(
                    TelemetryIssue(
                        "observation.derivation_failed",
                        "error",
                        "observations.power_w",
                        outcome.message or "derived power is invalid",
                    )
                )

    charging = measurements.get("charging")
    ac_connected = measurements.get("ac_connected")
    if charging is True and ac_connected is False:
        issues.append(
            TelemetryIssue(
                "observation.inconsistent_power_state",
                "warning",
                "observations.charging",
                "charging is true while ac_connected is false",
            )
        )

    hardware_observed = direct_provenance == "kernel_reported" and approved
    record = build_raw_record(
        identity=identity,
        timestamp=timestamp,
        measurements=measurements,
        source_provenance=direct_provenance,
        field_provenance=field_provenance,
        conversions=conversions,
        supplementary=supplementary,
        attribute_states=attribute_states,
        hardware_observed=hardware_observed,
    )
    return _capture(
        eligible=True,
        source_provenance=direct_provenance,
        timestamp=timestamp,
        hardware_observed=hardware_observed,
        issues=issues,
        attributes=attribute_states,
        observations=observations,
        supplementary=supplementary,
        measurements=measurements,
        raw_records=(record,),
        **base,
    )


class LinuxUsbAcquisition:
    """Read-only Linux acquisition adapter compatible with the Phase 2 protocol.

    The only public method is ``acquire()``. Live host access is governed by
    ``policy`` and stays disabled by default. ``last_capture`` exposes the most
    recent structured capture for reporting without adding public methods.
    """

    def __init__(
        self,
        config: Any,
        *,
        policy: AcquisitionPolicy | None = None,
        timestamp_provider: Any = None,
    ) -> None:
        self._config = config
        self._policy = policy
        self._timestamp_provider = timestamp_provider
        self.last_capture: AcquisitionCapture | None = None

    def acquire(self) -> list[Any]:
        capture = capture_once(
            self._config,
            policy=self._policy,
            timestamp_provider=self._timestamp_provider,
        )
        self.last_capture = capture
        return list(capture.raw_records)


def acquire_linux_telemetry(
    config: Any,
    *,
    policy: AcquisitionPolicy | None = None,
    timestamp_provider: Any = None,
) -> AcquisitionCapture:
    """Convenience wrapper returning the full structured capture."""
    return capture_once(
        config, policy=policy, timestamp_provider=timestamp_provider
    )
