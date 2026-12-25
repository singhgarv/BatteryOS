"""Condition extraction and comparison for baseline runs.

Conditions are read from manifest metadata only. Unknown metadata stays ``None``
and is never inferred; two unknown values are recorded as unknown, not matched.
"""

from typing import Any, Mapping

from batteryos.baseline.model import (
    CONDITION_FIELDS,
    ConditionPolicy,
    MeasurementConditions,
    finite_number,
)

_RELATIVE_TOLERANCE_FIELDS = {
    "duration_seconds": "duration_relative_tolerance",
    "sampling_interval_seconds": "interval_relative_tolerance",
}
_ABSOLUTE_TOLERANCE_FIELDS = {
    "screen_brightness_percent_at_start": "brightness_absolute_tolerance",
    "ambient_temperature_c": "ambient_temperature_tolerance_c",
}


def _mapping(value: Any) -> Mapping:
    return value if isinstance(value, Mapping) else {}


def _uniform_strings(values: list[Any]) -> Any:
    cleaned = [value.strip() for value in values if isinstance(value, str) and value.strip()]
    if not cleaned:
        return None
    first = cleaned[0]
    if all(value == first for value in cleaned[1:]):
        return first
    return "mixed"


def _sample_source_value(samples: list[Any], field: str) -> Any:
    values = []
    for sample in samples:
        if not isinstance(sample, Mapping):
            continue
        source = sample.get("source")
        if isinstance(source, Mapping):
            values.append(source.get(field))
    return _uniform_strings(values)


def _environment_string(environment: Mapping, *keys: str) -> Any:
    for key in keys:
        value = environment.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def classify_measurement(provenance_values: list[Any], record_sources: list[Any]) -> str:
    """Classify supplied provenance metadata without assuming real hardware."""
    classes = {
        value.strip().casefold()
        for value in provenance_values
        if isinstance(value, str) and value.strip()
    }
    sources = {
        value.strip().casefold()
        for value in record_sources
        if isinstance(value, str) and value.strip()
    }
    if "synthetic_fixture" in classes or "synthetic_fixture" in sources:
        return "synthetic_fixture"
    if not classes and not sources:
        return "unknown"
    combined = classes | sources
    if combined == {"kernel_reported"}:
        return "kernel_reported"
    if combined == {"calculated_estimate"}:
        return "calculated_estimate"
    if combined <= {"unknown"}:
        return "unknown"
    return "mixed"


def extract_conditions(manifest: Any, analysis: Any = None) -> MeasurementConditions:
    """Extract descriptive measurement conditions from an already-validated run."""
    manifest = _mapping(manifest)
    analysis = _mapping(analysis)
    workload = _mapping(manifest.get("workload"))
    environment = _mapping(manifest.get("environment"))
    configuration = _mapping(manifest.get("configuration"))
    initial_battery = _mapping(manifest.get("initial_battery_state"))
    samples = manifest.get("telemetry_samples")
    samples = samples if isinstance(samples, list) else []

    workload_name = workload.get("name")
    workload_name = (
        workload_name.strip()
        if isinstance(workload_name, str) and workload_name.strip()
        else None
    )

    provenance_values: list[Any] = []
    record_sources: list[Any] = []
    for sample in samples:
        if not isinstance(sample, Mapping):
            continue
        battery = _mapping(sample.get("battery"))
        provenance = _mapping(battery.get("measurement_provenance"))
        provenance_values.extend(provenance.values())
        source = _mapping(sample.get("source"))
        if source.get("record_source") is not None:
            record_sources.append(source.get("record_source"))
    measurement_class = classify_measurement(provenance_values, record_sources)
    record_source = _uniform_strings(record_sources)

    ac_connected = environment.get("ac_connected_at_start")
    ac_connected_at_start = ac_connected if isinstance(ac_connected, bool) else None
    charging = initial_battery.get("charging")
    charging_at_start = charging if isinstance(charging, bool) else None

    interval = finite_number(configuration.get("telemetry_interval_seconds"))
    sampling_interval_seconds = interval if interval is not None and interval > 0 else None
    duration = finite_number(analysis.get("duration_seconds"))
    duration_seconds = duration if duration is not None and duration >= 0 else None

    brightness = finite_number(environment.get("screen_brightness_percent_at_start"))
    screen_brightness = (
        brightness if brightness is not None and 0 <= brightness <= 100 else None
    )
    network = environment.get("network_state_at_start")
    network_state_at_start = network if isinstance(network, bool) else None
    ambient_temperature_c = finite_number(environment.get("ambient_temperature_c"))

    device_kind = _sample_source_value(samples, "device_kind") or _environment_string(
        environment, "device_kind", "device_class"
    )
    device_id = _sample_source_value(samples, "device_id") or _environment_string(
        environment, "device_id"
    )

    return MeasurementConditions(
        workload_name=workload_name,
        measurement_class=measurement_class,
        ac_connected_at_start=ac_connected_at_start,
        charging_at_start=charging_at_start,
        sampling_interval_seconds=sampling_interval_seconds,
        duration_seconds=duration_seconds,
        screen_brightness_percent_at_start=screen_brightness,
        network_state_at_start=network_state_at_start,
        ambient_temperature_c=ambient_temperature_c,
        device_kind=device_kind,
        device_id=device_id,
        record_source=record_source,
    )


def _relative_match(reference: Any, candidate: Any, tolerance: float) -> bool:
    first = finite_number(reference)
    second = finite_number(candidate)
    if first is None or second is None:
        return False
    scale = max(abs(first), abs(second))
    if scale == 0:
        return True
    return abs(first - second) <= tolerance * scale


def fields_match(
    field_name: str, reference: Any, candidate: Any, policy: ConditionPolicy
) -> bool:
    """Return True only when two known values are within the configured tolerance."""
    if reference == candidate:
        return True
    if field_name in _RELATIVE_TOLERANCE_FIELDS:
        tolerance = getattr(policy, _RELATIVE_TOLERANCE_FIELDS[field_name])
        return _relative_match(reference, candidate, tolerance)
    if field_name in _ABSOLUTE_TOLERANCE_FIELDS:
        tolerance = getattr(policy, _ABSOLUTE_TOLERANCE_FIELDS[field_name])
        first = finite_number(reference)
        second = finite_number(candidate)
        if first is None or second is None:
            return False
        return abs(first - second) <= tolerance
    return False


def _difference(
    field: str, kind: str, severity: str, reference_value: Any, candidate_value: Any
) -> dict[str, Any]:
    return {
        "field": field,
        "kind": kind,
        "severity": severity,
        "reference": reference_value,
        "candidate": candidate_value,
    }


def compare_conditions(
    reference: MeasurementConditions,
    candidate: MeasurementConditions,
    *,
    policy: ConditionPolicy,
    required_fields: tuple[str, ...] | list[str] = (),
) -> dict[str, Any]:
    """Compare candidate conditions against reference conditions."""
    required = set(required_fields or ())
    differences: list[dict[str, Any]] = []
    for field in CONDITION_FIELDS:
        reference_value = reference.value(field)
        candidate_value = candidate.value(field)
        is_required = field in required
        if reference_value is None and candidate_value is None:
            if is_required:
                differences.append(
                    _difference(field, "unknown_required", "error", None, None)
                )
            else:
                differences.append(_difference(field, "both_unknown", "note", None, None))
            continue
        if reference_value == candidate_value:
            continue
        if fields_match(field, reference_value, candidate_value, policy):
            continue
        if is_required:
            if reference_value is None:
                kind = "reference_unknown"
            elif candidate_value is None:
                kind = "unknown_required"
            else:
                kind = "known_mismatch"
            severity = "error"
        elif reference_value is None:
            kind, severity = "reference_unknown", "warning"
        elif candidate_value is None:
            kind, severity = "unknown_optional", "warning"
        else:
            kind, severity = "known_mismatch", "error"
        differences.append(
            _difference(field, kind, severity, reference_value, candidate_value)
        )
    return {
        "differences": differences,
        "unknown_required_fields": [
            entry["field"] for entry in differences if entry["kind"] == "unknown_required"
        ],
        "known_mismatch_fields": [
            entry["field"] for entry in differences if entry["kind"] == "known_mismatch"
        ],
        "unknown_optional_fields": [
            entry["field"]
            for entry in differences
            if entry["kind"] in {"unknown_optional", "both_unknown"}
        ],
        "reference_unknown_fields": [
            entry["field"] for entry in differences if entry["kind"] == "reference_unknown"
        ],
    }
