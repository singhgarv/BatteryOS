"""Fixture capture to Phase 2 adapter (R2.1).

Only one explicitly selected battery source is adapted to existing Phase 2
``RawTelemetryRecord``/``DeviceIdentity`` models. Auxiliary sources are never
merged or reinterpreted. No filesystem, host, subprocess, or legacy access is
performed; Phase 2 fixture validation/normalization is reused unchanged.
"""

from typing import Any

from batteryos.integration.mappings import convert_record_measurements
from batteryos.integration.models import (
    CaptureBundle,
    CapturePhase2Result,
)
from batteryos.integration.validation import validate_capture_bundle
from batteryos.reporting.provenance_trust import build_external_trust_summary
from batteryos.telemetry.linux_validation import (
    DeviceIdentity,
    RawTelemetryRecord,
    evaluate_fixture_telemetry,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue

BACKEND = "batteryos.integration.fixture_only_capture"
PHASE2_PROVENANCE = {
    "synthetic": "synthetic_fixture",
    "fixture": "synthetic_fixture",
    "replay": "synthetic_fixture",
    "estimated": "calculated_estimate",
    "derived": "calculated_estimate",
    "unknown": "mixed",
    "mixed": "mixed",
    "unavailable": "mixed",
}
MAPPING_NOTES = (
    "Phase 2 eligibility is USB-only: source transport/device_kind are preserved verbatim and never reinterpreted.",
    "Fixture, replay, and synthetic provenance are conservatively represented as synthetic_fixture in Phase 2 normalization; original provenance remains in acquisition/integration metadata.",
    "Auxiliary non-battery sources are preserved in capture metadata and never merged into the battery candidate.",
)


def _issue(code: str, severity: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, severity, path, message)


def _capture_id_of(payload: Any) -> str:
    if isinstance(payload, CaptureBundle):
        return payload.capture_id
    if isinstance(payload, dict):
        value = payload.get("capture_id")
        return value if isinstance(value, str) else ""
    return ""


def _phase2_provenance(value: str) -> str:
    return PHASE2_PROVENANCE.get(value, "mixed")


def _field_provenance_map(record: Any, target_sources: dict[str, str]) -> dict[str, str]:
    result: dict[str, str] = {}
    for target, original_key in target_sources.items():
        source_value = record.field_provenance.get(original_key)
        if source_value is None:
            source_value = record.field_provenance.get(target)
        if source_value is None:
            source_value = record.provenance
        result[target] = _phase2_provenance(source_value)
    return result


def _acquisition_source(
    bundle: CaptureBundle,
    source: Any,
    record: Any,
    conversions: dict[str, Any],
    field_provenance: dict[str, str],
) -> dict[str, Any]:
    return {
        "record_source": record.provenance,
        "measurement_provenance": field_provenance,
        "acquisition": {
            "backend": BACKEND,
            "read_only": True,
            "hardware_observed": False,
            "provenance_trust": build_external_trust_summary(
                input_kind="linux_capture_bundle"
            ),
            "source_provenance": record.provenance,
            "original_provenance": record.provenance,
            "source_binding_provenance": source.provenance,
            "capture_id": bundle.capture_id,
            "capture_origin": bundle.capture_origin,
            "capture_provenance": bundle.provenance,
            "capture_status": bundle.status,
            "source_id": source.source_id,
            "source_role": source.role,
            "units": dict(record.units),
            "conversions": conversions,
            "original_field_provenance": dict(record.field_provenance),
            "record_issue_count": len(record.issues),
            "source_issue_count": len(source.issues),
            "host_access_performed": False,
        },
    }


def adapt_capture_to_phase2(
    payload: Any,
    *,
    source_id: str | None = None,
) -> CapturePhase2Result:
    """Adapt one validated battery source to existing Phase 2 fixture models."""
    capture_id = _capture_id_of(payload)
    validation = validate_capture_bundle(payload)
    if not validation.valid or validation.bundle is None:
        return CapturePhase2Result(
            capture_id=capture_id,
            source_id=source_id,
            phase2_valid=False,
            issues=validation.issues,
        )
    bundle = validation.bundle
    issues: list[TelemetryIssue] = []
    battery_sources = [source for source in bundle.sources if source.role == "battery"]
    selected = None
    if source_id is not None:
        if not isinstance(source_id, str) or not source_id:
            issues.append(
                _issue(
                    "phase2.source_id_invalid",
                    "error",
                    "source_id",
                    "source_id must be a non-empty string",
                )
            )
        else:
            selected = next(
                (source for source in bundle.sources if source.source_id == source_id),
                None,
            )
            if selected is None:
                issues.append(
                    _issue(
                        "phase2.source_not_found",
                        "error",
                        "source_id",
                        f"source_id {source_id!r} is not present in capture",
                    )
                )
            elif selected.role != "battery":
                issues.append(
                    _issue(
                        "phase2.source_not_battery",
                        "error",
                        "source_id",
                        "Phase 2 adapter requires a battery source",
                    )
                )
                selected = None
    else:
        if not battery_sources:
            issues.append(
                _issue(
                    "phase2.no_battery_source",
                    "error",
                    "sources",
                    "no battery source is available for Phase 2 adaptation",
                )
            )
        elif len(battery_sources) > 1:
            issues.append(
                _issue(
                    "phase2.multiple_battery_sources",
                    "error",
                    "sources",
                    "multiple battery sources require an explicit source_id; no automatic selection",
                )
            )
        else:
            selected = battery_sources[0]
    if selected is None or any(issue.severity == "error" for issue in issues):
        auxiliary = tuple(
            source.source_id
            for source in bundle.sources
            if selected is None or source.source_id != selected.source_id
        )
        return CapturePhase2Result(
            capture_id=bundle.capture_id,
            source_id=selected.source_id if selected is not None else source_id,
            phase2_valid=False,
            auxiliary_source_ids=auxiliary,
            mapping_notes=MAPPING_NOTES,
            issues=tuple(issues),
        )
    auxiliary = tuple(
        source.source_id for source in bundle.sources if source.source_id != selected.source_id
    )
    if selected.status != "supplied":
        issues.append(
            _issue(
                "phase2.source_not_supplied",
                "error",
                "sources",
                f"source {selected.source_id!r} has status {selected.status!r}; no records adapted",
            )
        )
        return CapturePhase2Result(
            capture_id=bundle.capture_id,
            source_id=selected.source_id,
            phase2_valid=False,
            auxiliary_source_ids=auxiliary,
            mapping_notes=MAPPING_NOTES,
            issues=tuple(issues),
        )
    raw_records: list[RawTelemetryRecord] = []
    included = 0
    excluded = 0
    for index, record in enumerate(bundle.records):
        if record.source_id != selected.source_id:
            continue
        path = f"records[{index}]"
        if record.status not in {"valid", "partial"}:
            excluded += 1
            issues.append(
                _issue(
                    "phase2.record_excluded",
                    "warning",
                    path,
                    f"record status {record.status!r} is not adapted to Phase 2 evidence",
                )
            )
            continue
        if record.timestamp is None:
            excluded += 1
            issues.append(
                _issue(
                    "phase2.record_missing_timestamp",
                    "warning",
                    path,
                    "record without a valid timestamp is not adapted",
                )
            )
            continue
        converted, conversions, target_sources, conversion_issues = convert_record_measurements(
            record, selected
        )
        if conversion_issues:
            excluded += 1
            issues.extend(conversion_issues)
            continue
        if not converted:
            excluded += 1
            issues.append(
                _issue(
                    "phase2.record_empty",
                    "warning",
                    path,
                    "record has no adapted measurements",
                )
            )
            continue
        field_provenance = _field_provenance_map(record, target_sources)
        identity = DeviceIdentity(
            device_id=selected.source_id,
            transport=selected.transport,
            device_kind=selected.device_kind,
            vendor_id=None,
            product_id=None,
            model=None,
        )
        raw_records.append(
            RawTelemetryRecord(
                device=identity,
                timestamp=record.timestamp,
                measurements=converted,
                source=_acquisition_source(
                    bundle,
                    selected,
                    record,
                    conversions,
                    field_provenance,
                ),
            )
        )
        included += 1
    if not raw_records:
        issues.append(
            _issue(
                "phase2.no_usable_records",
                "error",
                "records",
                "no valid or partial battery records were available for Phase 2",
            )
        )
        return CapturePhase2Result(
            capture_id=bundle.capture_id,
            source_id=selected.source_id,
            phase2_valid=False,
            expected_interval_seconds=bundle.sampling_interval_seconds,
            included_record_count=included,
            excluded_record_count=excluded,
            auxiliary_source_ids=auxiliary,
            mapping_notes=MAPPING_NOTES,
            issues=tuple(issues),
        )
    try:
        evaluation = evaluate_fixture_telemetry(
            raw_records,
            expected_interval_seconds=bundle.sampling_interval_seconds,
        )
    except (TypeError, ValueError, OverflowError) as error:
        issues.append(
            _issue(
                "phase2.evaluation_error",
                "error",
                "phase2",
                f"Phase 2 fixture evaluation failed: {type(error).__name__}: {error}",
            )
        )
        return CapturePhase2Result(
            capture_id=bundle.capture_id,
            source_id=selected.source_id,
            phase2_valid=False,
            raw_records=tuple(raw_records),
            expected_interval_seconds=bundle.sampling_interval_seconds,
            included_record_count=included,
            excluded_record_count=excluded,
            auxiliary_source_ids=auxiliary,
            mapping_notes=MAPPING_NOTES,
            issues=tuple(issues),
        )
    validation_payload = (
        evaluation.get("validation") if isinstance(evaluation, dict) else None
    )
    phase2_valid = (
        isinstance(validation_payload, dict)
        and validation_payload.get("valid") is True
    )
    return CapturePhase2Result(
        capture_id=bundle.capture_id,
        source_id=selected.source_id,
        phase2_valid=phase2_valid,
        raw_records=tuple(raw_records),
        expected_interval_seconds=bundle.sampling_interval_seconds,
        evaluation=evaluation,
        included_record_count=included,
        excluded_record_count=excluded,
        auxiliary_source_ids=auxiliary,
        mapping_notes=MAPPING_NOTES,
        issues=tuple(issues),
    )
