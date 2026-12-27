"""Fixture-only capture bundle to R1 reporting bridge (R2.1).

The bridge never collects telemetry, reads host interfaces, enumerates devices,
executes commands, falls back to legacy readers, creates a baseline, or
promotes provenance. R1 behavior for existing input formats is unchanged; this
module only constructs an explicit fixture wrapper from a validated capture and
preserves capture metadata/issues alongside the resulting report.
"""

from collections.abc import Mapping
import copy
from typing import Any
import uuid

from batteryos.integration.canonical_evaluation import evaluate_canonical_capture
from batteryos.integration.models import (
    CaptureBridgeResult,
    CaptureBundle,
    CapturePhase2Result,
)
from batteryos.integration.phase2_adapter import adapt_capture_to_phase2
from batteryos.integration.validation import (
    _validate_metadata_value,
    validate_capture_bundle,
)
from batteryos.reporting import (
    PIPELINE_DEFERRED,
    PIPELINE_INVALID_INPUT,
    PIPELINE_PARTIAL,
    PIPELINE_SUCCESSFUL,
    PIPELINE_UNAVAILABLE_EVIDENCE,
    AnalysisTrustState,
    analyze_trust_aware_report,
)
from batteryos.reporting.provenance_trust import (
    FORBIDDEN_CLAIM_CODES,
    build_external_trust_summary,
    forbidden_claim_findings,
    inspect_external_claims,
    kernel_claim_findings,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue

BRIDGE_LIMITATIONS = (
    "R1 report schema version 1 does not natively represent capture origin, fixture/replay distinction, capture session metadata, freshness, or capture-level issues; these are preserved in integration_metadata and manifest data_errors.",
    "Phase 2 fixture normalization represents fixture, replay, and synthetic provenance conservatively as synthetic_fixture; original provenance is preserved in acquisition/integration metadata.",
    "Auxiliary non-battery sources are preserved in integration metadata and are not merged into the R1 benchmark candidate.",
    "No benchmark workload, baseline, environment, or measurement was fabricated; missing run metadata is reported as deferred.",
)


def _issue(code: str, severity: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, severity, path, message)


def _copy(value: Any) -> Any:
    try:
        return copy.deepcopy(value)
    except Exception:
        return value


def _bundle_issues(bundle: CaptureBundle) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = list(bundle.capture_issues)
    for source in bundle.sources:
        issues.extend(source.issues)
    for record in bundle.records:
        issues.extend(record.issues)
    return issues


def _source_summary(bundle: CaptureBundle) -> list[dict[str, Any]]:
    return [
        {
            "source_id": source.source_id,
            "role": source.role,
            "status": source.status,
            "provenance": source.provenance,
            "transport": source.transport,
            "device_kind": source.device_kind,
            "source_root": source.source_root,
            "units": _copy(dict(source.units)),
            "attributes": _copy(dict(source.attributes)),
            "issue_count": len(source.issues),
        }
        for source in bundle.sources
    ]


def _canonical_summary(canonical: Any) -> dict[str, Any] | None:
    if canonical is None:
        return None
    return {
        "status": getattr(canonical, "status", None),
        "valid": getattr(canonical, "valid", None),
        "evaluation_boundary": getattr(canonical, "evaluation_boundary", None),
        "source_count": getattr(canonical, "source_count", None),
        "record_count": getattr(canonical, "record_count", None),
        "source_ids": [
            getattr(source, "source_id", None)
            for source in getattr(canonical, "sources", ())
        ],
        "transport_support": "not_claimed",
        "provenance_trust": _copy(
            getattr(canonical, "provenance_trust", {})
        ),
        "issues": [
            issue.to_dict() if hasattr(issue, "to_dict") else _copy(issue)
            for issue in getattr(canonical, "issues", ())
        ],
    }


def _metadata_claim_findings(
    bundle: CaptureBundle,
    report_metadata: Any = None,
) -> tuple[Any, ...]:
    findings = list(
        inspect_external_claims(bundle.capture_metadata, path="capture_metadata")
    )
    if isinstance(report_metadata, Mapping):
        findings.extend(
            inspect_external_claims(report_metadata, path="report_metadata")
        )
    return tuple(findings)


def _integration_metadata(
    bundle: CaptureBundle,
    phase2_result: CapturePhase2Result | None,
    *,
    report_status: str | None = None,
    bridge_partial: bool = False,
    extra_issues: list[TelemetryIssue] | None = None,
    canonical_evaluation: Any = None,
    report_metadata: Any = None,
) -> dict[str, Any]:
    trust_findings = kernel_claim_findings(
        _metadata_claim_findings(bundle, report_metadata)
    )
    metadata = {
        "capture_id": bundle.capture_id,
        "provenance_trust": build_external_trust_summary(
            trust_findings,
            input_kind="linux_capture_bundle",
        ),
        "capture_origin": bundle.capture_origin,
        "capture_provenance": bundle.provenance,
        "capture_status": bundle.status,
        "capture_metadata": _copy(dict(bundle.capture_metadata)),
        "sampling_interval_seconds": bundle.sampling_interval_seconds,
        "source_summary": _source_summary(bundle),
        "supplied_sources": [s.source_id for s in bundle.sources if s.status == "supplied"],
        "unsupported_sources": [s.source_id for s in bundle.sources if s.status == "unsupported"],
        "unavailable_sources": [s.source_id for s in bundle.sources if s.status == "unavailable"],
        "invalid_sources": [s.source_id for s in bundle.sources if s.status == "invalid"],
        "original_provenance_by_source": {
            source.source_id: source.provenance for source in bundle.sources
        },
        "capture_issues": [issue.to_dict() for issue in bundle.capture_issues],
        "bridge_limitations": list(BRIDGE_LIMITATIONS),
        "r1_report_status": report_status,
        "bridge_partial": bridge_partial,
        "hardware_validated": False,
        "hardware_observed": False,
        "host_access_performed": False,
        "trusted_host_observation": False,
        "execution_performed": False,
        "read_only": True,
        "advisory_only": True,
    }
    if canonical_evaluation is not None:
        metadata["canonical_evaluation"] = _canonical_summary(canonical_evaluation)
    if phase2_result is not None:
        metadata.update(
            {
                "selected_battery_source_id": phase2_result.source_id,
                "auxiliary_source_ids": list(phase2_result.auxiliary_source_ids),
                "phase2_included_record_count": phase2_result.included_record_count,
                "phase2_excluded_record_count": phase2_result.excluded_record_count,
                "phase2_issue_count": len(phase2_result.issues),
                "phase2_mapping_notes": list(phase2_result.mapping_notes),
            }
        )
    if extra_issues:
        metadata["bridge_issues"] = [issue.to_dict() for issue in extra_issues]
    return metadata


def _data_errors(
    bundle: CaptureBundle,
    phase2_result: CapturePhase2Result,
    limit: int = 1000,
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for issue in bundle.capture_issues:
        entries.append({**issue.to_dict(), "scope": "capture"})
    for source in bundle.sources:
        for issue in source.issues:
            entries.append({**issue.to_dict(), "scope": f"source:{source.source_id}"})
    for index, record in enumerate(bundle.records):
        for issue in record.issues:
            entries.append(
                {
                    **issue.to_dict(),
                    "scope": f"record[{index}]:{record.source_id}",
                }
            )
    for issue in phase2_result.issues:
        entries.append({**issue.to_dict(), "scope": "phase2_adapter"})
    if len(entries) > limit:
        entries = entries[:limit]
        entries.append(
            {
                "code": "bridge.data_errors_truncated",
                "severity": "warning",
                "path": "data_errors",
                "message": "additional capture issues were omitted from manifest data_errors",
                "scope": "bridge",
            }
        )
    return entries


def _merged_report_metadata(
    bundle: CaptureBundle,
    report_metadata: Any,
    issues: list[TelemetryIssue],
) -> dict[str, Any]:
    merged = _copy(dict(bundle.capture_metadata))
    if not isinstance(merged, dict):
        merged = {}
    if report_metadata is None:
        return merged
    if not isinstance(report_metadata, Mapping):
        issues.append(
            _issue(
                "report.metadata_invalid",
                "error",
                "report_metadata",
                "report_metadata must be an object",
            )
        )
        return merged
    findings = inspect_external_claims(report_metadata, path="report_metadata")
    for finding in forbidden_claim_findings(findings):
        issues.append(_issue(finding.code, "error", finding.path, finding.message))
    node_state = {"nodes": 0}
    for key, value in report_metadata.items():
        if not isinstance(key, str) or not key:
            issues.append(
                _issue(
                    "report.metadata_invalid_key",
                    "error",
                    "report_metadata",
                    "report_metadata keys must be non-empty strings",
                )
            )
            continue
        value_issues: list[TelemetryIssue] = []
        validated = _validate_metadata_value(
            value,
            path=f"report_metadata.{key}",
            issues=value_issues,
            depth=0,
            state=node_state,
        )
        if value_issues:
            for value_issue in value_issues:
                issues.append(
                    _issue(
                        "report.metadata_invalid_value",
                        "error",
                        value_issue.path,
                        value_issue.message,
                    )
                )
            continue
        merged[key] = validated
    return merged


def _build_fixture_wrapper(
    bundle: CaptureBundle,
    phase2_result: CapturePhase2Result,
    merged: dict[str, Any],
    issues: list[TelemetryIssue],
) -> dict[str, Any] | None:
    workload = merged.get("workload")
    if workload is None or (isinstance(workload, str) and not workload.strip()):
        issues.append(
            _issue(
                "report.workload_missing",
                "error",
                "capture_metadata.workload",
                "explicit workload metadata is required for the R1 fixture wrapper; no workload was fabricated",
            )
        )
        return None
    run_id = merged.get("run_id", bundle.capture_id)
    if not isinstance(run_id, str) or not run_id.strip():
        issues.append(
            _issue(
                "report.run_id_missing",
                "error",
                "capture_metadata.run_id",
                "R1 requires an explicit UUID run_id; supply capture_metadata.run_id or a UUID capture_id",
            )
        )
        return None
    try:
        parsed_run_id = uuid.UUID(run_id)
    except (ValueError, AttributeError, TypeError):
        issues.append(
            _issue(
                "report.run_id_missing",
                "error",
                "capture_metadata.run_id",
                "R1 requires an explicit UUID run_id; no run identifier was fabricated",
            )
        )
        return None
    run_id = str(parsed_run_id)
    test_name = merged.get("test_name", bundle.capture_id)
    if not isinstance(test_name, str) or not test_name.strip():
        issues.append(
            _issue(
                "report.test_name_invalid",
                "error",
                "capture_metadata.test_name",
                "test_name must be a non-empty string when supplied",
            )
        )
        return None
    wrapper: dict[str, Any] = {
        "kind": "linux_telemetry_fixture",
        "run_id": run_id,
        "test_name": test_name,
        "workload": _copy(workload),
        "records": [
            record.to_dict() if hasattr(record, "to_dict") else _copy(record)
            for record in phase2_result.raw_records
        ],
        "data_errors": _data_errors(bundle, phase2_result),
    }
    if bundle.sampling_interval_seconds is not None:
        wrapper["interval_seconds"] = bundle.sampling_interval_seconds
    if "description" in merged:
        wrapper["description"] = _copy(merged.get("description"))
    if "environment" in merged:
        wrapper["environment"] = _copy(merged.get("environment"))
    return wrapper


def _phase2_evaluation_issues(phase2_result: CapturePhase2Result) -> list[TelemetryIssue]:
    evaluation = phase2_result.evaluation
    if not isinstance(evaluation, Mapping):
        return []
    validation = evaluation.get("validation")
    if not isinstance(validation, Mapping):
        return []
    raw_issues = validation.get("issues")
    if not isinstance(raw_issues, (list, tuple)):
        return []
    result: list[TelemetryIssue] = []
    for entry in raw_issues[:200]:
        if not isinstance(entry, Mapping):
            continue
        code = entry.get("code")
        severity = entry.get("severity")
        path = entry.get("path")
        message = entry.get("message")
        if all(isinstance(item, str) for item in (code, severity, path, message)):
            result.append(TelemetryIssue(code, severity, path, message))
    return result


def _canonical_battery_source(bundle: CaptureBundle) -> Any | None:
    candidates = [
        source
        for source in bundle.sources
        if source.role == "battery" and source.status == "supplied"
    ]
    if len(candidates) != 1:
        return None
    source = candidates[0]
    transport = source.transport.strip().casefold() if isinstance(source.transport, str) else ""
    kind = source.device_kind.strip().casefold() if isinstance(source.device_kind, str) else ""
    if transport in {"platform", "acpi"} and kind == "battery":
        return source
    return None


def _build_canonical_manifest(
    bundle: CaptureBundle,
    canonical_result: Any,
    merged: Mapping[str, Any],
    issues: list[TelemetryIssue],
) -> dict[str, Any] | None:
    workload = merged.get("workload")
    if workload is None or (isinstance(workload, str) and not workload.strip()):
        issues.append(
            _issue(
                "report.workload_missing",
                "error",
                "capture_metadata.workload",
                "explicit workload metadata is required for the canonical report bridge; no workload was fabricated",
            )
        )
        return None
    run_id = merged.get("run_id", bundle.capture_id)
    if not isinstance(run_id, str) or not run_id.strip():
        issues.append(
            _issue(
                "report.run_id_missing",
                "error",
                "capture_metadata.run_id",
                "R1 requires an explicit UUID run_id; supply capture_metadata.run_id or a UUID capture_id",
            )
        )
        return None
    try:
        run_id = str(uuid.UUID(run_id))
    except (ValueError, AttributeError, TypeError):
        issues.append(
            _issue(
                "report.run_id_missing",
                "error",
                "capture_metadata.run_id",
                "R1 requires an explicit UUID run_id; no run identifier was fabricated",
            )
        )
        return None
    test_name = merged.get("test_name", bundle.capture_id)
    if not isinstance(test_name, str) or not test_name.strip():
        issues.append(
            _issue(
                "report.test_name_invalid",
                "error",
                "capture_metadata.test_name",
                "test_name must be a non-empty string when supplied",
            )
        )
        return None
    environment = merged.get("environment")
    if environment is not None and not isinstance(environment, Mapping):
        issues.append(
            _issue(
                "report.environment_invalid",
                "error",
                "capture_metadata.environment",
                "environment must be an object when supplied",
            )
        )
        return None
    try:
        manifest = canonical_result.to_benchmark_manifest(
            run_id=run_id,
            test_name=test_name,
            workload=workload,
            environment=environment,
        )
    except ValueError as error:
        issues.append(
            _issue(
                "canonical.manifest_invalid",
                "error",
                "canonical_evaluation",
                str(error),
            )
        )
        return None
    for issue in bundle.capture_issues:
        manifest["data_errors"].append({**issue.to_dict(), "scope": "capture"})
    for source in bundle.sources:
        for issue in source.issues:
            manifest["data_errors"].append(
                {**issue.to_dict(), "scope": f"source:{source.source_id}"}
            )
    return manifest


def _phase2_failure_status(
    bundle: CaptureBundle,
    phase2_result: CapturePhase2Result,
) -> str:
    codes = {issue.code for issue in phase2_result.issues}
    if "phase2.source_not_supplied" in codes:
        selected = next(
            (source for source in bundle.sources if source.source_id == phase2_result.source_id),
            None,
        )
        if selected is not None and selected.status == "unavailable":
            return PIPELINE_UNAVAILABLE_EVIDENCE
        return PIPELINE_DEFERRED
    if codes & {
        "phase2.source_not_found",
        "phase2.source_not_battery",
        "phase2.no_battery_source",
        "phase2.multiple_battery_sources",
        "phase2.evaluation_error",
    }:
        return PIPELINE_DEFERRED
    if "phase2.no_usable_records" in codes:
        selected_records = [
            record
            for record in bundle.records
            if record.source_id == phase2_result.source_id
        ]
        if any(record.status == "invalid" for record in selected_records):
            return PIPELINE_INVALID_INPUT
        return PIPELINE_UNAVAILABLE_EVIDENCE
    if phase2_result.evaluation is not None and not phase2_result.phase2_valid:
        return PIPELINE_INVALID_INPUT
    return PIPELINE_DEFERRED


def _unique_issues(groups: Any) -> tuple[TelemetryIssue, ...]:
    seen: set[tuple[str, str, str, str]] = set()
    result: list[TelemetryIssue] = []
    for group in groups:
        for issue in group:
            key = (issue.code, issue.severity, issue.path, issue.message)
            if key in seen:
                continue
            seen.add(key)
            result.append(issue)
    return tuple(result)


def _bridge_capture_to_report(
    payload: Any,
    report_metadata: Any = None,
) -> CaptureBridgeResult:
    validation = validate_capture_bundle(payload)
    if not validation.valid or validation.bundle is None:
        metadata = {
            "validation_valid": False,
            "validation_issues": [issue.to_dict() for issue in validation.issues],
            "bridge_limitations": list(BRIDGE_LIMITATIONS),
            "hardware_validated": False,
            "hardware_observed": False,
            "execution_performed": False,
            "host_access_performed": False,
            "trusted_host_observation": False,
            "read_only": True,
            "advisory_only": True,
        }
        return CaptureBridgeResult(
            PIPELINE_INVALID_INPUT,
            None,
            integration_metadata=metadata,
            issues=validation.issues,
        )
    bundle = validation.bundle
    if bundle.status == "invalid":
        issue = _issue(
            "capture.invalid_status",
            "error",
            "status",
            "capture status is invalid; no report analysis was performed",
        )
        issues = _unique_issues((validation.issues, _bundle_issues(bundle), (issue,)))
        return CaptureBridgeResult(
            PIPELINE_INVALID_INPUT,
            bundle,
            integration_metadata=_integration_metadata(
                bundle,
                None,
                bridge_partial=True,
                extra_issues=list(issues),
            ),
            issues=issues,
        )
    canonical_source = _canonical_battery_source(bundle)
    canonical_result = None
    phase2_result = None
    if canonical_source is not None:
        canonical_result = evaluate_canonical_capture(
            bundle, source_id=canonical_source.source_id
        )
        if canonical_result.status in {"invalid", "unavailable", "unsupported"}:
            issues = _unique_issues(
                (validation.issues, _bundle_issues(bundle), canonical_result.issues)
            )
            if canonical_result.status == "invalid":
                status = PIPELINE_INVALID_INPUT
            elif canonical_result.status == "unavailable":
                status = PIPELINE_UNAVAILABLE_EVIDENCE
            else:
                status = PIPELINE_DEFERRED
            return CaptureBridgeResult(
                status,
                bundle,
                canonical_evaluation=canonical_result,
                integration_metadata=_integration_metadata(
                    bundle,
                    None,
                    bridge_partial=True,
                    extra_issues=list(issues),
                    canonical_evaluation=canonical_result,
                ),
                issues=issues,
            )
    else:
        phase2_result = adapt_capture_to_phase2(bundle)
        if not phase2_result.phase2_valid:
            status = _phase2_failure_status(bundle, phase2_result)
            issues = _unique_issues(
                (
                    validation.issues,
                    _bundle_issues(bundle),
                    phase2_result.issues,
                    _phase2_evaluation_issues(phase2_result),
                )
            )
            return CaptureBridgeResult(
                status,
                bundle,
                phase2_evaluation=phase2_result.evaluation,
                integration_metadata=_integration_metadata(
                    bundle,
                    phase2_result,
                    bridge_partial=True,
                    extra_issues=list(issues),
                ),
                issues=issues,
            )
    phase2_evaluation = phase2_result.evaluation if phase2_result is not None else None
    bridge_issues: list[TelemetryIssue] = (
        list(phase2_result.issues) if phase2_result is not None else []
    )
    if canonical_result is not None:
        bridge_issues.extend(canonical_result.issues)
    merged = _merged_report_metadata(bundle, report_metadata, bridge_issues)
    if any(
        issue.code in FORBIDDEN_CLAIM_CODES
        or issue.code
        in {
            "report.metadata_invalid",
            "report.metadata_invalid_key",
            "report.metadata_invalid_value",
        }
        for issue in bridge_issues
    ):
        issues = _unique_issues(
            (validation.issues, _bundle_issues(bundle), bridge_issues)
        )
        return CaptureBridgeResult(
            PIPELINE_INVALID_INPUT,
            bundle,
            phase2_evaluation=phase2_evaluation,
            canonical_evaluation=canonical_result,
            integration_metadata=_integration_metadata(
                bundle,
                phase2_result,
                bridge_partial=True,
                extra_issues=list(issues),
                canonical_evaluation=canonical_result,
            ),
            issues=issues,
        )
    if canonical_result is not None:
        wrapper = _build_canonical_manifest(bundle, canonical_result, merged, bridge_issues)
    else:
        wrapper = _build_fixture_wrapper(bundle, phase2_result, merged, bridge_issues)
    if wrapper is None:
        issues = _unique_issues(
            (validation.issues, _bundle_issues(bundle), bridge_issues)
        )
        return CaptureBridgeResult(
            PIPELINE_DEFERRED,
            bundle,
            phase2_evaluation=phase2_evaluation,
            canonical_evaluation=canonical_result,
            integration_metadata=_integration_metadata(
                bundle,
                phase2_result,
                bridge_partial=True,
                extra_issues=list(issues),
                canonical_evaluation=canonical_result,
            ),
            issues=issues,
        )
    try:
        capture_trust_state = AnalysisTrustState.from_findings(
            kernel_claim_findings(_metadata_claim_findings(bundle, report_metadata)),
            input_kind="linux_capture_bundle",
        )
        report = analyze_trust_aware_report(
            wrapper, trust_state=capture_trust_state
        )
    except Exception as error:
        bridge_issues.append(
            _issue(
                "bridge.report_error",
                "error",
                "report",
                f"R1 report failed: {type(error).__name__}: {str(error)[:200]}",
            )
        )
        issues = _unique_issues(
            (validation.issues, _bundle_issues(bundle), bridge_issues)
        )
        return CaptureBridgeResult(
            PIPELINE_DEFERRED,
            bundle,
            phase2_evaluation=phase2_evaluation,
            canonical_evaluation=canonical_result,
            integration_metadata=_integration_metadata(
                bundle,
                phase2_result,
                bridge_partial=True,
                extra_issues=list(issues),
                canonical_evaluation=canonical_result,
            ),
            issues=issues,
        )
    report_status = report.overall_status
    capture_partial = (
        bundle.status != "complete"
        or any(source.status != "supplied" for source in bundle.sources)
        or any(record.status != "valid" for record in bundle.records)
        or (phase2_result is not None and phase2_result.excluded_record_count > 0)
        or (
            canonical_result is not None
            and (
                canonical_result.status != "evaluated"
                or any(record.status != "evaluated" for record in canonical_result.records)
            )
        )
    )
    limitation_issue = _issue(
        "report.capture_metadata_limited",
        "warning",
        "evidence_provenance",
        "R1 schema version 1 cannot natively represent all capture metadata/provenance distinctions; see integration_metadata",
    )
    bridge_issues.append(limitation_issue)
    if report_status in {PIPELINE_INVALID_INPUT, PIPELINE_UNAVAILABLE_EVIDENCE}:
        bridge_status = report_status
    elif capture_partial:
        bridge_status = PIPELINE_PARTIAL
    else:
        bridge_status = report_status
    issues = _unique_issues(
        (
            validation.issues,
            _bundle_issues(bundle),
            phase2_result.issues if phase2_result is not None else (),
            canonical_result.issues if canonical_result is not None else (),
            bridge_issues,
        )
    )
    metadata = _integration_metadata(
        bundle,
        phase2_result,
        report_status=report_status,
        bridge_partial=capture_partial or bridge_status == PIPELINE_PARTIAL,
        extra_issues=list(issues),
        canonical_evaluation=canonical_result,
        report_metadata=report_metadata,
    )
    metadata["r1_bridge_status"] = bridge_status
    metadata["r1_wrapper_data_error_count"] = len(wrapper.get("data_errors", []))
    return CaptureBridgeResult(
        bridge_status,
        bundle,
        phase2_evaluation=phase2_evaluation,
        canonical_evaluation=canonical_result,
        report=report,
        integration_metadata=metadata,
        issues=issues,
    )


def bridge_capture_to_report(
    payload: Any,
    *,
    report_metadata: Any = None,
) -> CaptureBridgeResult:
    """Bridge a validated fixture capture bundle to the existing R1 report pipeline."""
    try:
        return _bridge_capture_to_report(payload, report_metadata)
    except Exception as error:
        return CaptureBridgeResult(
            PIPELINE_DEFERRED,
            None,
            integration_metadata={
                "bridge_limitations": list(BRIDGE_LIMITATIONS),
                "hardware_validated": False,
                "hardware_observed": False,
                "execution_performed": False,
                "host_access_performed": False,
                "trusted_host_observation": False,
                "read_only": True,
                "advisory_only": True,
            },
            issues=(
                _issue(
                    "bridge.unexpected_error",
                    "error",
                    "bridge",
                    f"capture report bridge failed: {type(error).__name__}: {str(error)[:200]}",
                ),
            ),
        )


adapt_capture_to_report = bridge_capture_to_report
