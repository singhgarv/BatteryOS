"""Single R3.6 reporting bridge over R3.1--R3.5 synthetic results."""

from collections.abc import Mapping
from typing import Any

from batteryos.acquisition_contract.models import AcquisitionSession
from batteryos.acquisition_contract.validation import validate_acquisition_session
from batteryos.acquisition_session.models import SimulatedSessionResult
from batteryos.attestation.models import (
    EvidenceBundle,
    EvidenceValidationResult,
)
from batteryos.attestation.validation import validate_evidence_bundle
from batteryos.integration.mappings import KNOWN_UNIT_NAMES
from batteryos.reporting.provenance_trust import (
    FORBIDDEN_CLAIM_CODES,
    forbidden_claim_findings,
    inspect_external_claims,
)
from batteryos.reporting.r3_canonical import (
    canonical_r3_report_text,
    seal_r3_acquisition_report,
)
from batteryos.reporting.r3_models import (
    R3_DATA_STATE_ABSENT,
    R3_DATA_STATE_FAILED,
    R3_DATA_STATE_INVALID,
    R3_DATA_STATE_NOT_EXECUTED,
    R3_DATA_STATE_REPORTED,
    R3_DATA_STATE_UNAVAILABLE,
    R3_DATA_STATES,
    R3_FAILURE_APPROVAL_FAILURE,
    R3_FAILURE_EVIDENCE_ABSENT,
    R3_FAILURE_EVIDENCE_CONFLICT,
    R3_FAILURE_EVIDENCE_DIGEST_MISMATCH,
    R3_FAILURE_EVIDENCE_FORGED_CLAIM,
    R3_FAILURE_EVIDENCE_INCOMPLETE,
    R3_FAILURE_EVIDENCE_INVALID,
    R3_FAILURE_EVIDENCE_MISSING,
    R3_FAILURE_EVIDENCE_PROVENANCE,
    R3_FAILURE_EVIDENCE_STALE,
    R3_FAILURE_EVIDENCE_UNVERIFIABLE,
    R3_FAILURE_FAILED_READ_PROMOTED,
    R3_FAILURE_MEASUREMENT_INVALID,
    R3_FAILURE_MEASUREMENT_MISSING,
    R3_FAILURE_MEASUREMENT_UNIT_INVALID,
    R3_FAILURE_POLICY_DENIED,
    R3_FAILURE_REPORT_FORGED_CLAIM,
    R3_FAILURE_REPORT_IDENTITY_MISMATCH,
    R3_FAILURE_REPORT_INVALID,
    R3_FAILURE_REPORT_LIMIT,
    R3_FAILURE_REPORT_SESSION_INCONSISTENT,
    R3_FAILURE_REPORT_EVIDENCE_INCONSISTENT,
    R3_FAILURE_SESSION_CANCELLED,
    R3_FAILURE_SESSION_DEADLINE_EXPIRED,
    R3_FAILURE_SESSION_EMPTY,
    R3_FAILURE_SESSION_FAILED,
    R3_FAILURE_SESSION_INVALID,
    R3_FAILURE_SESSION_PARTIAL,
    R3_OUTCOME_CANCELLED,
    R3_OUTCOME_CLASSIFICATIONS,
    R3_OUTCOME_COMPLETE_EVIDENCE_ISSUE,
    R3_OUTCOME_COMPLETE_VALID,
    R3_OUTCOME_DEADLINE_EXPIRED,
    R3_OUTCOME_EMPTY,
    R3_OUTCOME_FAILED,
    R3_OUTCOME_INVALID_REPORT,
    R3_OUTCOME_INVALID_SESSION,
    R3_OUTCOME_PARTIAL,
    R3_REPORT_LIMITATION_NOTE,
    R3_REPORT_STATUS_INVALID,
    R3_REPORT_STATUS_VALID,
    R3AcquisitionReport,
    R3ClaimReference,
    R3EvidenceSummary,
    R3MeasurementSummary,
    R3PolicyDecisionSummary,
    R3PolicySummary,
    R3ReportLimitError,
    R3ReportLimits,
    R3SessionOutcomeSummary,
    R3SessionSummary,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue

_SESSION_FLAGS = (
    ("simulated", True),
    ("offline_only", True),
    ("real_filesystem_access_performed", False),
    ("hardware_observed", False),
    ("hardware_validated", False),
    ("host_access_performed", False),
    ("trusted_host_observation", False),
    ("read_only", True),
    ("advisory_only", True),
    ("execution_performed", False),
    ("grants_hardware_access", False),
)
_EVIDENCE_FLAGS = _SESSION_FLAGS + (
    ("authenticity_verified", False),
    ("hardware_attestation_available", False),
)


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _unique(values: Any) -> tuple[str, ...]:
    return tuple(dict.fromkeys(value for value in values if value))


def _valid_flags(value: Any, expected: tuple[tuple[str, Any], ...]) -> bool:
    return all(getattr(value, name, object()) is flag for name, flag in expected)


def _has_forged_claims(value: Any) -> bool:
    payload = value.to_dict() if hasattr(value, "to_dict") else value
    try:
        findings = inspect_external_claims(payload, path="report_input")
    except Exception:
        return True
    return any(
        finding.code in FORBIDDEN_CLAIM_CODES
        for finding in forbidden_claim_findings(findings)
    )


def _limits_valid(limits: R3ReportLimits) -> bool:
    if not isinstance(limits, R3ReportLimits):
        return False
    return all(
        isinstance(value, int) and not isinstance(value, bool) and value > 0
        for value in limits.to_dict().values()
    )


def _measurement_matches_record(measurement: Any, record: Any) -> bool:
    return (
        measurement.device_id == record.device_id
        and measurement.source_id == record.source_id
        and measurement.metric == record.metric
        and measurement.timestamp == record.timestamp
        and measurement.value == record.value
        and measurement.unit == record.unit
        and measurement.status == record.status
        and measurement.provenance == record.provenance == "synthetic"
        and record.status == "valid"
        and record.unit in KNOWN_UNIT_NAMES
    )


def _claim_references(validation: EvidenceValidationResult) -> tuple[R3ClaimReference, ...]:
    return tuple(
        R3ClaimReference(
            claim_id=trace.claim_id,
            claim_type=trace.claim_type,
            subject_id=trace.subject_id,
            evidence_ids=tuple(trace.evidence_ids),
            complete=trace.complete,
        )
        for trace in validation.claim_traces
    )


def _session_summary(session: SimulatedSessionResult) -> R3SessionSummary:
    contract = session.acquisition_session
    contract_id = contract.session_id if isinstance(contract, AcquisitionSession) else None
    contract_status = contract.status if isinstance(contract, AcquisitionSession) else None
    contract_origin = (
        contract.capture_origin if isinstance(contract, AcquisitionSession) else None
    )
    return R3SessionSummary(
        session_id=session.session_id,
        status=session.status,
        success=session.success,
        request_count=session.request_count,
        processed_count=session.processed_count,
        success_count=session.success_count,
        failure_count=session.failure_count,
        cancelled_count=session.cancelled_count,
        deadline_expired_count=session.deadline_expired_count,
        resource_limited_count=session.resource_limited_count,
        not_executed_count=session.not_executed_count,
        reason_codes=session.reason_codes,
        issues=session.issues,
        contract_session_id=contract_id,
        contract_session_status=contract_status,
        contract_session_capture_origin=contract_origin,
        metadata={"simulated": True, "source": "r3_4_session_result"},
    )


def _policy_summary(session: SimulatedSessionResult) -> R3PolicySummary:
    decisions: list[R3PolicyDecisionSummary] = []
    for outcome in session.outcomes:
        read_result = outcome.read_result
        decision = (
            getattr(read_result, "policy_decision", None)
            if read_result is not None
            else None
        )
        if decision is None:
            continue
        decisions.append(
            R3PolicyDecisionSummary(
                request_id=outcome.request_id,
                decision=decision.decision,
                allowed=decision.allowed,
                policy_id=decision.policy_id,
                policy_version=decision.policy_version,
                approval_id=decision.approval_id,
                approval_status=decision.approval_status,
                reason_codes=decision.reason_codes,
                issues=decision.issues,
                metadata={"simulated": True},
            )
        )
    allowed_count = sum(1 for item in decisions if item.allowed)
    denial_count = sum(
        1
        for item in decisions
        if item.decision == "denied" or not item.allowed and "approval" not in item.decision
    )
    approval_failure_count = sum(
        1
        for item in decisions
        if item.decision
        in {"approval_required", "approval_expired", "approval_revoked"}
        or any(code.startswith("approval.") for code in item.reason_codes)
    )
    reason_codes = _unique(
        code for item in decisions for code in item.reason_codes
    )
    return R3PolicySummary(
        policy_id=session.policy_id,
        policy_version=session.policy_version,
        approval_id=session.approval_id,
        decisions=tuple(decisions),
        denial_count=denial_count,
        approval_failure_count=approval_failure_count,
        allowed_count=allowed_count,
        reason_codes=reason_codes,
        metadata={"simulated": True, "source": "r3_2_policy_decisions"},
    )


def _evidence_summary(
    validation: EvidenceValidationResult, bundle: EvidenceBundle | None
) -> R3EvidenceSummary:
    refs = _claim_references(validation)
    bundle_id = bundle.bundle_id if bundle is not None else validation.bundle_id
    session_id = bundle.session_id if bundle is not None else None
    record_count = len(bundle.records) if bundle is not None else 0
    if bundle is None:
        raw_count = validation.metadata.get("record_count", 0)
        if isinstance(raw_count, int) and not isinstance(raw_count, bool) and raw_count >= 0:
            record_count = raw_count
    return R3EvidenceSummary(
        bundle_id=bundle_id,
        session_id=session_id,
        classification=validation.classification,
        validation_valid=validation.valid,
        integrity_verified=validation.integrity_verified,
        digest_algorithm=validation.digest_algorithm,
        expected_digest=validation.expected_digest,
        actual_digest=validation.actual_digest,
        record_count=record_count,
        claim_count=len(refs),
        reason_codes=validation.reason_codes,
        issues=validation.issues,
        claim_references=refs,
        metadata={"simulated": True, "source": "r3_5_evidence_validation"},
    )


def _outcome_data_state(
    outcome: Any, *, report_invalid: bool, traced: bool
) -> str:
    measurement = outcome.measurement
    if not outcome.success:
        if measurement is not None:
            return R3_DATA_STATE_INVALID
        if outcome.status in {"cancelled", "deadline_expired", "not_executed"}:
            return R3_DATA_STATE_NOT_EXECUTED
        if outcome.status in {"malformed_content", "invalid_virtual_path"}:
            return R3_DATA_STATE_INVALID
        return R3_DATA_STATE_FAILED
    if measurement is None:
        return R3_DATA_STATE_ABSENT
    if report_invalid or not traced:
        return R3_DATA_STATE_UNAVAILABLE
    return R3_DATA_STATE_REPORTED


def _outcome_summary(
    outcome: Any,
    index: int,
    evidence_ids: tuple[str, ...],
    *,
    report_invalid: bool,
    traced: bool,
) -> R3SessionOutcomeSummary:
    read_result = outcome.read_result
    decision = (
        getattr(read_result, "policy_decision", None)
        if read_result is not None
        else None
    )
    measurement_present = outcome.measurement is not None
    failed_read_measurement_present = (
        not outcome.success and measurement_present
    )
    return R3SessionOutcomeSummary(
        request_id=outcome.request_id,
        index=index,
        status=outcome.status,
        success=outcome.success,
        data_state=_outcome_data_state(
            outcome, report_invalid=report_invalid, traced=traced
        ),
        reason_codes=outcome.reason_codes,
        issues=outcome.issues,
        device_id=outcome.device_id,
        source_id=outcome.source_id,
        metric=outcome.metric,
        interface_id=outcome.interface_id,
        evidence_ids=evidence_ids if traced else (),
        policy_decision=decision.decision if decision is not None else None,
        policy_allowed=decision.allowed if decision is not None else None,
        measurement_present=measurement_present,
        failed_read_measurement_present=failed_read_measurement_present,
        metadata={"simulated": True},
    )


def _measurement_summary(
    measurement: Any,
    *,
    evidence_id: str,
    claim_ids: tuple[str, ...],
    session_id: str,
    request_id: str | None,
    interface_id: str | None,
    evidence_integrity_verified: bool,
) -> R3MeasurementSummary:
    return R3MeasurementSummary(
        evidence_id=evidence_id,
        claim_ids=claim_ids,
        session_id=session_id,
        request_id=request_id,
        device_id=measurement.device_id,
        source_id=measurement.source_id,
        interface_id=interface_id,
        metric=measurement.metric,
        timestamp=measurement.timestamp,
        value=measurement.value,
        unit=measurement.unit,
        measurement_status=measurement.status,
        provenance=measurement.provenance,
        data_state=R3_DATA_STATE_REPORTED,
        evidence_integrity_verified=evidence_integrity_verified,
        traceability_status="traced",
        metadata={"simulated": True},
    )


def _data_state_counts(
    outcomes: tuple[R3SessionOutcomeSummary, ...] | list[R3SessionOutcomeSummary],
) -> dict[str, int]:
    counts = {state: 0 for state in R3_DATA_STATES}
    for outcome in outcomes:
        counts[outcome.data_state] = counts.get(outcome.data_state, 0) + 1
    return counts


def _error_report(
    session_result: Any,
    evidence_validation: Any,
    bundle: Any,
    *,
    reason: str,
    failure: str,
    issues: tuple[TelemetryIssue, ...],
    created_at: str | None,
) -> R3AcquisitionReport:
    session_id = (
        session_result.session_id
        if isinstance(session_result, SimulatedSessionResult)
        else "invalid-session"
    )
    if isinstance(session_result, SimulatedSessionResult):
        session_summary = _session_summary(session_result)
        policy_summary = _policy_summary(session_result)
        outcome_summaries = tuple(
            _outcome_summary(
                outcome,
                index,
                (),
                report_invalid=True,
                traced=False,
            )
            for index, outcome in enumerate(session_result.outcomes[:256])
        )
    else:
        session_summary = R3SessionSummary(
            session_id=session_id,
            status="invalid",
            success=False,
            metadata={"simulated": True, "unavailable": True},
        )
        policy_summary = R3PolicySummary(metadata={"simulated": True, "unavailable": True})
        outcome_summaries = ()
    if isinstance(evidence_validation, EvidenceValidationResult):
        evidence_summary = _evidence_summary(
            evidence_validation,
            bundle if isinstance(bundle, EvidenceBundle) else None,
        )
    else:
        evidence_summary = R3EvidenceSummary(
            classification="unavailable",
            metadata={"simulated": True, "unavailable": True},
        )
    all_issues = list(issues) + [_issue(reason, "report", reason)]
    validation_reasons = (
        evidence_validation.reason_codes
        if isinstance(evidence_validation, EvidenceValidationResult)
        else ()
    )
    report = R3AcquisitionReport(
        report_id="",
        report_digest="",
        session_summary=session_summary,
        policy_summary=policy_summary,
        evidence_summary=evidence_summary,
        measurement_summaries=(),
        outcome_summaries=outcome_summaries,
        claim_references=evidence_summary.claim_references,
        report_status=R3_REPORT_STATUS_INVALID,
        outcome_classification=R3_OUTCOME_INVALID_REPORT,
        data_state_counts=_data_state_counts(outcome_summaries),
        failure_classifications=_unique((failure, R3_FAILURE_REPORT_INVALID)),
        issues=tuple(all_issues),
        reason_codes=_unique((reason, *(item.code for item in all_issues), *validation_reasons)),
        created_at=created_at,
        metadata={"simulated": True, "limitation": R3_REPORT_LIMITATION_NOTE},
    )
    return seal_r3_acquisition_report(report)


def _evidence_failure_code(classification: str) -> str | None:
    mapping = {
        "incomplete": R3_FAILURE_EVIDENCE_INCOMPLETE,
        "invalid_malformed": R3_FAILURE_EVIDENCE_INVALID,
        "digest_mismatch": R3_FAILURE_EVIDENCE_DIGEST_MISMATCH,
        "forged_trust_claim": R3_FAILURE_EVIDENCE_FORGED_CLAIM,
        "missing_record": R3_FAILURE_EVIDENCE_MISSING,
        "conflicting_identity": R3_FAILURE_EVIDENCE_CONFLICT,
        "invalid_provenance": R3_FAILURE_EVIDENCE_PROVENANCE,
        "stale_or_inconsistent": R3_FAILURE_EVIDENCE_STALE,
        "unverifiable": R3_FAILURE_EVIDENCE_UNVERIFIABLE,
        "resource_limit_exceeded": R3_FAILURE_REPORT_LIMIT,
        "future_hardware_attestation_required": R3_FAILURE_EVIDENCE_UNVERIFIABLE,
    }
    return mapping.get(classification)


def build_r3_acquisition_report(
    session_result: Any,
    evidence_validation: Any,
    *,
    bundle: Any = None,
    limits: R3ReportLimits | None = None,
    created_at: str | None = None,
) -> R3AcquisitionReport:
    """Build one deterministic report from R3.4 result and R3.5 validation."""
    limits = limits or R3ReportLimits()
    if not _limits_valid(limits):
        raise R3ReportLimitError("invalid report limits")
    if not isinstance(session_result, SimulatedSessionResult):
        return _error_report(
            session_result,
            evidence_validation,
            bundle,
            reason="report.session_result_invalid",
            failure=R3_FAILURE_REPORT_SESSION_INCONSISTENT,
            issues=(
                _issue(
                    "report.session_result_invalid",
                    "report.session_result",
                    "session_result must be a SimulatedSessionResult",
                ),
            ),
            created_at=created_at,
        )
    if not isinstance(evidence_validation, EvidenceValidationResult):
        return _error_report(
            session_result,
            evidence_validation,
            bundle,
            reason="report.evidence_validation_invalid",
            failure=R3_FAILURE_REPORT_EVIDENCE_INCONSISTENT,
            issues=(
                _issue(
                    "report.evidence_validation_invalid",
                    "report.evidence_validation",
                    "evidence_validation must be an EvidenceValidationResult",
                ),
            ),
            created_at=created_at,
        )
    if bundle is not None and not isinstance(bundle, EvidenceBundle):
        return _error_report(
            session_result,
            evidence_validation,
            bundle,
            reason="report.bundle_invalid",
            failure=R3_FAILURE_REPORT_EVIDENCE_INCONSISTENT,
            issues=(
                _issue(
                    "report.bundle_invalid",
                    "report.bundle",
                    "bundle must be an EvidenceBundle or null",
                ),
            ),
            created_at=created_at,
        )
    if not _valid_flags(session_result, _SESSION_FLAGS):
        return _error_report(
            session_result,
            evidence_validation,
            bundle,
            reason="report.session_safety_violation",
            failure=R3_FAILURE_REPORT_FORGED_CLAIM,
            issues=(
                _issue(
                    "report.session_safety_violation",
                    "report.session_result",
                    "session result safety invariants are invalid",
                ),
            ),
            created_at=created_at,
        )
    if not _valid_flags(evidence_validation, _EVIDENCE_FLAGS):
        return _error_report(
            session_result,
            evidence_validation,
            bundle,
            reason="report.evidence_safety_violation",
            failure=R3_FAILURE_REPORT_FORGED_CLAIM,
            issues=(
                _issue(
                    "report.evidence_safety_violation",
                    "report.evidence_validation",
                    "evidence validation safety or authenticity flags are invalid",
                ),
            ),
            created_at=created_at,
        )
    for label, value in (
        ("session_result", session_result),
        ("evidence_validation", evidence_validation),
        ("bundle", bundle),
    ):
        if value is not None and _has_forged_claims(value):
            return _error_report(
                session_result,
                evidence_validation,
                bundle,
                reason="report.forged_trust_claim",
                failure=R3_FAILURE_REPORT_FORGED_CLAIM,
                issues=(
                    _issue(
                        "report.forged_trust_claim",
                        f"report.{label}",
                        "forged host/attestation/validation claim in report input",
                    ),
                ),
                created_at=created_at,
            )
    if (
        len(session_result.outcomes) > limits.max_outcomes
        or len(session_result.measurements) > limits.max_measurements
        or len(evidence_validation.claim_traces) > limits.max_claims
        or (
            bundle is not None
            and len(bundle.records) > limits.max_evidence_records
        )
    ):
        raise R3ReportLimitError("report input exceeds configured resource limits")
    outcomes = list(session_result.outcomes)
    accepted: list[tuple[int, Any, Any]] = []
    for index, outcome in enumerate(outcomes):
        if outcome.success and outcome.measurement is None:
            return _error_report(
                session_result,
                evidence_validation,
                bundle,
                reason=R3_FAILURE_MEASUREMENT_MISSING,
                failure=R3_FAILURE_MEASUREMENT_MISSING,
                issues=(
                    _issue(
                        "report.measurement_missing",
                        f"report.session_result.outcomes[{index}]",
                        "successful outcome is missing a measurement",
                    ),
                ),
                created_at=created_at,
            )
        if not outcome.success and outcome.measurement is not None:
            return _error_report(
                session_result,
                evidence_validation,
                bundle,
                reason=R3_FAILURE_FAILED_READ_PROMOTED,
                failure=R3_FAILURE_FAILED_READ_PROMOTED,
                issues=(
                    _issue(
                        "report.failed_read_measurement_promoted",
                        f"report.session_result.outcomes[{index}]",
                        "failed outcome carries a measurement; promotion rejected",
                    ),
                ),
                created_at=created_at,
            )
        if outcome.success:
            accepted.append((index, outcome, outcome.measurement))
    accepted_measurements = tuple(item[2] for item in accepted)
    if tuple(measurement.to_dict() for measurement in accepted_measurements) != tuple(
        measurement.to_dict() for measurement in session_result.measurements
    ):
        return _error_report(
            session_result,
            evidence_validation,
            bundle,
            reason=R3_FAILURE_REPORT_SESSION_INCONSISTENT,
            failure=R3_FAILURE_REPORT_SESSION_INCONSISTENT,
            issues=(
                _issue(
                    "report.session_measurement_inconsistent",
                    "report.session_result.measurements",
                    "session measurements do not match successful outcomes",
                ),
            ),
            created_at=created_at,
        )
    if (
        session_result.request_count != len(outcomes)
        or session_result.success_count != len(accepted_measurements)
    ):
        return _error_report(
            session_result,
            evidence_validation,
            bundle,
            reason=R3_FAILURE_REPORT_SESSION_INCONSISTENT,
            failure=R3_FAILURE_REPORT_SESSION_INCONSISTENT,
            issues=(
                _issue(
                    "report.session_counts_inconsistent",
                    "report.session_result",
                    "session counts do not match outcome/measurement data",
                ),
            ),
            created_at=created_at,
        )
    status = session_result.status
    if status == "complete" and len(accepted_measurements) != len(outcomes):
        return _error_report(
            session_result,
            evidence_validation,
            bundle,
            reason=R3_FAILURE_REPORT_SESSION_INCONSISTENT,
            failure=R3_FAILURE_REPORT_SESSION_INCONSISTENT,
            issues=(
                _issue(
                    "report.complete_session_incomplete",
                    "report.session_result.status",
                    "complete session contains failed outcomes",
                ),
            ),
            created_at=created_at,
        )
    if status in {"failed", "invalid"} and accepted_measurements:
        return _error_report(
            session_result,
            evidence_validation,
            bundle,
            reason=R3_FAILURE_FAILED_READ_PROMOTED,
            failure=R3_FAILURE_FAILED_READ_PROMOTED,
            issues=(
                _issue(
                    "report.failed_session_measurement_promoted",
                    "report.session_result.measurements",
                    "failed/invalid session cannot carry measurements",
                ),
            ),
            created_at=created_at,
        )
    if status == "empty" and outcomes:
        return _error_report(
            session_result,
            evidence_validation,
            bundle,
            reason=R3_FAILURE_REPORT_SESSION_INCONSISTENT,
            failure=R3_FAILURE_REPORT_SESSION_INCONSISTENT,
            issues=(
                _issue(
                    "report.empty_session_inconsistent",
                    "report.session_result.outcomes",
                    "empty session cannot contain outcomes",
                ),
            ),
            created_at=created_at,
        )
    for measurement in accepted_measurements:
        if measurement.provenance != "synthetic":
            return _error_report(
                session_result,
                evidence_validation,
                bundle,
                reason=R3_FAILURE_EVIDENCE_PROVENANCE,
                failure=R3_FAILURE_EVIDENCE_PROVENANCE,
                issues=(
                    _issue(
                        "report.measurement_provenance_invalid",
                        "report.session_result.measurements",
                        "measurement provenance must remain synthetic",
                    ),
                ),
                created_at=created_at,
            )
        if measurement.status != "valid":
            return _error_report(
                session_result,
                evidence_validation,
                bundle,
                reason=R3_FAILURE_MEASUREMENT_INVALID,
                failure=R3_FAILURE_MEASUREMENT_INVALID,
                issues=(
                    _issue(
                        "report.measurement_status_invalid",
                        "report.session_result.measurements",
                        "reported measurement status must be valid",
                    ),
                ),
                created_at=created_at,
            )
        if not isinstance(measurement.unit, str) or measurement.unit not in KNOWN_UNIT_NAMES:
            return _error_report(
                session_result,
                evidence_validation,
                bundle,
                reason=R3_FAILURE_MEASUREMENT_UNIT_INVALID,
                failure=R3_FAILURE_MEASUREMENT_UNIT_INVALID,
                issues=(
                    _issue(
                        "report.measurement_unit_invalid",
                        "report.session_result.measurements",
                        "reported measurement requires a known explicit unit",
                    ),
                ),
                created_at=created_at,
            )
        if measurement.timestamp is None or measurement.value is None:
            return _error_report(
                session_result,
                evidence_validation,
                bundle,
                reason=R3_FAILURE_MEASUREMENT_MISSING,
                failure=R3_FAILURE_MEASUREMENT_MISSING,
                issues=(
                    _issue(
                        "report.measurement_incomplete",
                        "report.session_result.measurements",
                        "reported measurement requires timestamp and value",
                    ),
                ),
                created_at=created_at,
            )
    contract = session_result.acquisition_session
    if contract is not None:
        if not isinstance(contract, AcquisitionSession):
            return _error_report(
                session_result,
                evidence_validation,
                bundle,
                reason=R3_FAILURE_REPORT_SESSION_INCONSISTENT,
                failure=R3_FAILURE_REPORT_SESSION_INCONSISTENT,
                issues=(
                    _issue(
                        "report.session_contract_invalid",
                        "report.session_result.acquisition_session",
                        "acquisition_session must be an R3.1 AcquisitionSession",
                    ),
                ),
                created_at=created_at,
            )
        contract_validation = validate_acquisition_session(contract)
        if not contract_validation.valid or contract.capture_origin != "synthetic":
            return _error_report(
                session_result,
                evidence_validation,
                bundle,
                reason=R3_FAILURE_REPORT_SESSION_INCONSISTENT,
                failure=R3_FAILURE_REPORT_SESSION_INCONSISTENT,
                issues=(
                    _issue(
                        "report.session_contract_invalid",
                        "report.session_result.acquisition_session",
                        "R3.1 contract session is invalid or non-synthetic",
                    ),
                ),
                created_at=created_at,
            )
    allowed_evidence = {
        "complete": {"valid_synthetic"},
        "partial": {"incomplete"},
        "cancelled": {"incomplete"},
        "deadline_expired": {"incomplete"},
        "empty": {"incomplete"},
        "failed": {"invalid_malformed"},
        "invalid": {"invalid_malformed"},
    }.get(status)
    if allowed_evidence is None or evidence_validation.classification not in allowed_evidence:
        failure = (
            _evidence_failure_code(evidence_validation.classification)
            or R3_FAILURE_REPORT_EVIDENCE_INCONSISTENT
        )
        return _error_report(
            session_result,
            evidence_validation,
            bundle,
            reason=R3_FAILURE_REPORT_EVIDENCE_INCONSISTENT,
            failure=failure,
            issues=(
                _issue(
                    "report.evidence_session_inconsistent",
                    "report.evidence_validation.classification",
                    "evidence classification does not match session status",
                ),
            ),
            created_at=created_at,
        )
    if bundle is not None:
        bundle_validation = validate_evidence_bundle(bundle)
        if (
            bundle_validation.classification != evidence_validation.classification
            or bundle_validation.valid != evidence_validation.valid
            or bundle_validation.actual_digest != evidence_validation.actual_digest
        ):
            failure = (
                _evidence_failure_code(evidence_validation.classification)
                or R3_FAILURE_REPORT_EVIDENCE_INCONSISTENT
            )
            return _error_report(
                session_result,
                evidence_validation,
                bundle,
                reason=R3_FAILURE_REPORT_EVIDENCE_INCONSISTENT,
                failure=failure,
                issues=(
                    _issue(
                        "report.evidence_bundle_inconsistent",
                        "report.bundle",
                        "supplied evidence validation does not match revalidated bundle",
                    ),
                ),
                created_at=created_at,
            )
        if bundle.session_id != session_result.session_id:
            return _error_report(
                session_result,
                evidence_validation,
                bundle,
                reason=R3_FAILURE_REPORT_IDENTITY_MISMATCH,
                failure=R3_FAILURE_REPORT_IDENTITY_MISMATCH,
                issues=(
                    _issue(
                        "report.session_evidence_identity_mismatch",
                        "report.bundle.session_id",
                        "evidence bundle session_id does not match session result",
                    ),
                ),
                created_at=created_at,
            )
    claim_refs = _claim_references(evidence_validation)
    evidence_to_claims: dict[str, list[str]] = {}
    for reference in claim_refs:
        for evidence_id in reference.evidence_ids:
            evidence_to_claims.setdefault(evidence_id, []).append(reference.claim_id)
    measurement_summaries: list[R3MeasurementSummary] = []
    outcome_evidence: dict[int, tuple[str, ...]] = {}
    seen_evidence_ids: set[str] = set()
    if bundle is not None:
        record_ids: set[str] = set()
        for record in bundle.records:
            if record.evidence_id in record_ids:
                return _error_report(
                    session_result,
                    evidence_validation,
                    bundle,
                    reason=R3_FAILURE_EVIDENCE_CONFLICT,
                    failure=R3_FAILURE_EVIDENCE_CONFLICT,
                    issues=(
                        _issue(
                            "report.duplicate_evidence_record",
                            "report.bundle.records",
                            "duplicate evidence record id",
                        ),
                    ),
                    created_at=created_at,
                )
            record_ids.add(record.evidence_id)
    for index, outcome, measurement in accepted:
        if bundle is not None:
            matches = [
                record
                for record in bundle.records
                if record.session_id == session_result.session_id
                and _measurement_matches_record(measurement, record)
            ]
            if len(matches) != 1:
                failure = (
                    R3_FAILURE_EVIDENCE_CONFLICT
                    if len(matches) > 1
                    else R3_FAILURE_EVIDENCE_MISSING
                )
                return _error_report(
                    session_result,
                    evidence_validation,
                    bundle,
                    reason=failure,
                    failure=failure,
                    issues=(
                        _issue(
                            "report.measurement_evidence_missing"
                            if len(matches) == 0
                            else "report.measurement_evidence_ambiguous",
                            f"report.session_result.outcomes[{index}]",
                            "measurement cannot be traced uniquely to synthetic evidence",
                        ),
                    ),
                    created_at=created_at,
                )
            evidence_id = matches[0].evidence_id
        else:
            refs = [
                reference
                for reference in claim_refs
                if reference.claim_type == "synthetic_measurement"
                and reference.subject_id == outcome.request_id
            ]
            referenced = tuple(
                evidence_id
                for reference in refs
                for evidence_id in reference.evidence_ids
            )
            if len(refs) != 1 or len(referenced) != 1 or not refs[0].complete:
                return _error_report(
                    session_result,
                    evidence_validation,
                    bundle,
                    reason=R3_FAILURE_EVIDENCE_MISSING,
                    failure=R3_FAILURE_EVIDENCE_MISSING,
                    issues=(
                        _issue(
                            "report.measurement_evidence_missing",
                            f"report.session_result.outcomes[{index}]",
                            "no unique claim-to-evidence trace for measurement",
                        ),
                    ),
                    created_at=created_at,
                )
            evidence_id = referenced[0]
        if evidence_id in seen_evidence_ids:
            return _error_report(
                session_result,
                evidence_validation,
                bundle,
                reason=R3_FAILURE_EVIDENCE_CONFLICT,
                failure=R3_FAILURE_EVIDENCE_CONFLICT,
                issues=(
                    _issue(
                        "report.duplicate_measurement_evidence",
                        f"report.session_result.outcomes[{index}]",
                        "multiple measurements reference the same evidence record",
                    ),
                ),
                created_at=created_at,
            )
        seen_evidence_ids.add(evidence_id)
        claim_ids = tuple(evidence_to_claims.get(evidence_id, ()))
        if not claim_ids:
            return _error_report(
                session_result,
                evidence_validation,
                bundle,
                reason=R3_FAILURE_EVIDENCE_MISSING,
                failure=R3_FAILURE_EVIDENCE_MISSING,
                issues=(
                    _issue(
                        "report.claim_reference_missing",
                        f"report.session_result.outcomes[{index}]",
                        "measurement evidence has no claim-to-evidence reference",
                    ),
                ),
                created_at=created_at,
            )
        measurement_summaries.append(
            _measurement_summary(
                measurement,
                evidence_id=evidence_id,
                claim_ids=claim_ids,
                session_id=session_result.session_id,
                request_id=outcome.request_id,
                interface_id=outcome.interface_id,
                evidence_integrity_verified=evidence_validation.integrity_verified,
            )
        )
        outcome_evidence[index] = (evidence_id,)
    session_summary = _session_summary(session_result)
    policy_summary = _policy_summary(session_result)
    evidence_summary = _evidence_summary(evidence_validation, bundle)
    outcome_summaries = tuple(
        _outcome_summary(
            outcome,
            index,
            outcome_evidence.get(index, ()),
            report_invalid=False,
            traced=index in outcome_evidence,
        )
        for index, outcome in enumerate(outcomes)
    )
    failure_codes: list[str] = []
    status_failure = {
        "partial": R3_FAILURE_SESSION_PARTIAL,
        "failed": R3_FAILURE_SESSION_FAILED,
        "cancelled": R3_FAILURE_SESSION_CANCELLED,
        "deadline_expired": R3_FAILURE_SESSION_DEADLINE_EXPIRED,
        "empty": R3_FAILURE_SESSION_EMPTY,
        "invalid": R3_FAILURE_SESSION_INVALID,
    }.get(status)
    if status_failure is not None:
        failure_codes.append(status_failure)
    if policy_summary.denial_count:
        failure_codes.append(R3_FAILURE_POLICY_DENIED)
    if policy_summary.approval_failure_count:
        failure_codes.append(R3_FAILURE_APPROVAL_FAILURE)
    evidence_failure = _evidence_failure_code(evidence_validation.classification)
    if evidence_validation.classification != "valid_synthetic" and evidence_failure:
        failure_codes.append(evidence_failure)
    all_reason_codes = _unique(
        (
            *session_result.reason_codes,
            *evidence_validation.reason_codes,
            *policy_summary.reason_codes,
            *(code for outcome in outcome_summaries for code in outcome.reason_codes),
        )
    )
    if any(code.startswith("approval.") for code in all_reason_codes):
        failure_codes.append(R3_FAILURE_APPROVAL_FAILURE)
    if any(
        (code.startswith("policy.") and code != "policy.allowed")
        or code.startswith("allowlist.")
        for code in all_reason_codes
    ):
        failure_codes.append(R3_FAILURE_POLICY_DENIED)
    outcome_classification = {
        "complete": R3_OUTCOME_COMPLETE_VALID
        if evidence_validation.classification == "valid_synthetic"
        else R3_OUTCOME_COMPLETE_EVIDENCE_ISSUE,
        "partial": R3_OUTCOME_PARTIAL,
        "failed": R3_OUTCOME_FAILED,
        "cancelled": R3_OUTCOME_CANCELLED,
        "deadline_expired": R3_OUTCOME_DEADLINE_EXPIRED,
        "empty": R3_OUTCOME_EMPTY,
        "invalid": R3_OUTCOME_INVALID_SESSION,
    }.get(status, R3_OUTCOME_INVALID_SESSION)
    issues = (
        tuple(session_result.issues)
        + tuple(evidence_validation.issues)
        + tuple(
            issue
            for decision in policy_summary.decisions
            for issue in decision.issues
        )
    )[:256]
    report = R3AcquisitionReport(
        report_id="",
        report_digest="",
        session_summary=session_summary,
        policy_summary=policy_summary,
        evidence_summary=evidence_summary,
        measurement_summaries=tuple(measurement_summaries),
        outcome_summaries=outcome_summaries,
        claim_references=claim_refs,
        report_status=R3_REPORT_STATUS_VALID,
        outcome_classification=outcome_classification,
        data_state_counts=_data_state_counts(outcome_summaries),
        failure_classifications=_unique(failure_codes),
        issues=issues,
        reason_codes=all_reason_codes,
        created_at=created_at,
        metadata={"simulated": True, "limitation": R3_REPORT_LIMITATION_NOTE},
    )
    sealed = seal_r3_acquisition_report(report)
    if len(canonical_r3_report_text(sealed).encode("utf-8")) > limits.max_report_bytes:
        raise R3ReportLimitError("report exceeds configured canonical byte limit")
    return sealed
