"""R3.1--R3.6 integration adapters for deterministic R3.7 readiness checks."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from batteryos.acquisition_contract.models import (
    AcquisitionMeasurement,
    AcquisitionSession,
)
from batteryos.acquisition_contract.validation import validate_acquisition_session
from batteryos.acquisition_policy.models import (
    DECISION_ALLOWED,
    DECISION_STATUSES,
    AcquisitionPolicyDecision,
)
from batteryos.acquisition_policy.validation import (
    _timestamp_moment,
    validate_acquisition_allowlist,
    validate_acquisition_approval,
    validate_acquisition_policy,
    validate_policy_allowlist_consistency,
)
from batteryos.acquisition_session.models import (
    OUTCOME_STATUS_CANCELLED,
    OUTCOME_STATUS_DEADLINE_EXPIRED,
    OUTCOME_STATUS_NOT_EXECUTED,
    OUTCOME_STATUS_RESOURCE_LIMIT,
    OUTCOME_STATUS_SAFETY_VIOLATION,
    SESSION_FINAL_STATUSES,
    SESSION_STATUS_CANCELLED,
    SESSION_STATUS_COMPLETE,
    SESSION_STATUS_DEADLINE_EXPIRED,
    SESSION_STATUS_EMPTY,
    SESSION_STATUS_FAILED,
    SESSION_STATUS_INVALID,
    SESSION_STATUS_PARTIAL,
    SimulatedSessionRequestOutcome,
    SimulatedSessionResult,
)
from batteryos.acquisition_simulator.sim_models import (
    SIMULATED_READ_OK,
    SIMULATED_READ_STATUSES,
    SimulatedReadResult,
)
from batteryos.attestation.models import (
    EVIDENCE_CONFLICTING_IDENTITY,
    EVIDENCE_DIGEST_MISMATCH,
    EVIDENCE_DUPLICATE_RECORD,
    EVIDENCE_FORGED_TRUST_CLAIM,
    EVIDENCE_FUTURE_HARDWARE_ATTESTATION_REQUIRED,
    EVIDENCE_INCOMPLETE,
    EVIDENCE_INVALID_MALFORMED,
    EVIDENCE_INVALID_PROVENANCE,
    EVIDENCE_MISSING_RECORD,
    EVIDENCE_RESOURCE_LIMIT_EXCEEDED,
    EVIDENCE_STALE_OR_INCONSISTENT,
    EVIDENCE_UNVERIFIABLE,
    EVIDENCE_VALID_SYNTHETIC,
    EvidenceBundle,
    EvidenceLimits,
    EvidenceValidationResult,
)
from batteryos.attestation.validation import validate_evidence_bundle
from batteryos.integration.mappings import KNOWN_UNIT_NAMES
from batteryos.integration.validation import _bounded_identifier
from batteryos.reporting.provenance_trust import (
    FORBIDDEN_CLAIM_CODES,
    forbidden_claim_findings,
    inspect_external_claims,
)
from batteryos.reporting.r3_models import (
    R3_OUTCOME_CANCELLED,
    R3_OUTCOME_COMPLETE_EVIDENCE_ISSUE,
    R3_OUTCOME_COMPLETE_VALID,
    R3_OUTCOME_DEADLINE_EXPIRED,
    R3_OUTCOME_EMPTY,
    R3_OUTCOME_FAILED,
    R3_OUTCOME_INVALID_REPORT,
    R3_OUTCOME_INVALID_SESSION,
    R3_OUTCOME_PARTIAL,
    R3_REPORT_STATUS_INVALID,
    R3_REPORT_STATUS_VALID,
    R3AcquisitionReport,
    R3ReportLimits,
)
from batteryos.reporting.r3_validation import validate_r3_acquisition_report
from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.validation_readiness import reasons as r
from batteryos.validation_readiness.limits import ReadinessLimits
from batteryos.validation_readiness.models import ValidationReadinessInput
from batteryos.validation_readiness.requirements import (
    REQUIRED_PREREQUISITE_NAMES,
)

FLAG_EXPECTED = {
    "simulated": True,
    "offline_only": True,
    "real_filesystem_access_performed": False,
    "hardware_observed": False,
    "hardware_validated": False,
    "host_access_performed": False,
    "trusted_host_observation": False,
    "read_only": True,
    "advisory_only": True,
    "execution_performed": False,
    "authenticity_verified": False,
    "hardware_attestation_available": False,
    "grants_hardware_access": False,
    "software_readiness_only": True,
    "separate_validation_authorization_required": True,
    "hardware_validation_phase_authorized": False,
}
_TRUTHY_CLAIM_KEYS = frozenset(
    {
        "trusted",
        "host_trusted",
        "attestation_verified",
        "host_observed",
        "authenticity_verified",
        "hardware_attestation_available",
        "hardware_observed",
        "hardware_validated",
        "host_access_performed",
        "execution_performed",
        "grants_hardware_access",
    }
)
MAX_SCAN_DEPTH = 64
MAX_SCAN_NODES = 50000


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _unique(values: Any) -> tuple[str, ...]:
    return tuple(dict.fromkeys(value for value in values if value))


def _dedupe_issues(issues: list[TelemetryIssue]) -> tuple[TelemetryIssue, ...]:
    unique: dict[tuple[str, str, str, str], TelemetryIssue] = {}
    for issue in issues:
        unique.setdefault((issue.code, issue.severity, issue.path, issue.message), issue)
    return tuple(unique.values())


@dataclass(frozen=True)
class AdapterOutcome:
    status: str
    failure_classifications: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    affected_inputs: tuple[str, ...] = ()
    missing_inputs: tuple[str, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "failure_classifications", _unique(self.failure_classifications))
        object.__setattr__(self, "reason_codes", _unique(self.reason_codes))
        object.__setattr__(self, "issues", _dedupe_issues(list(self.issues)))
        object.__setattr__(self, "affected_inputs", _unique(self.affected_inputs))
        object.__setattr__(self, "missing_inputs", _unique(self.missing_inputs))


def _outcome(
    status: str,
    *,
    failures: Any = (),
    reasons: Any = (),
    issues: Any = (),
    affected: Any = (),
    missing: Any = (),
    metadata: dict[str, Any] | None = None,
) -> AdapterOutcome:
    issue_tuple = _dedupe_issues(list(issues))
    reason_values = list(reasons) + [issue.code for issue in issue_tuple] + list(failures)
    return AdapterOutcome(
        status=status,
        failure_classifications=_unique(failures),
        reason_codes=_unique(reason_values),
        issues=issue_tuple,
        affected_inputs=_unique(affected),
        missing_inputs=_unique(missing),
        metadata=metadata or {},
    )


def _raw_payload(value: Any) -> Any:
    if isinstance(value, Mapping):
        return value
    if hasattr(value, "to_dict"):
        return value.to_dict()
    return value


def _is_truthy_claim(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().casefold() not in {
            "",
            "false",
            "0",
            "no",
            "none",
            "null",
            "unavailable",
            "unverified",
            "not_attested",
            "external_claim",
        }
    return bool(value)


def _walk_payload(
    value: Any,
    *,
    path: str,
    visit: Any,
    seen: set[int] | None = None,
    depth: int = 0,
    state: dict[str, int] | None = None,
) -> None:
    seen = seen if seen is not None else set()
    state = state if state is not None else {"nodes": 0}
    state["nodes"] += 1
    if state["nodes"] > MAX_SCAN_NODES or depth > MAX_SCAN_DEPTH:
        return
    if isinstance(value, Mapping):
        identity = id(value)
        if identity in seen:
            return
        seen.add(identity)
        try:
            for key, item in value.items():
                child = f"{path}.{key}"
                visit(child, key, item)
                _walk_payload(item, path=child, visit=visit, seen=seen, depth=depth + 1, state=state)
        finally:
            seen.remove(identity)
        return
    if isinstance(value, (list, tuple)):
        identity = id(value)
        if identity in seen:
            return
        seen.add(identity)
        try:
            for index, item in enumerate(value):
                child = f"{path}[{index}]"
                _walk_payload(item, path=child, visit=visit, seen=seen, depth=depth + 1, state=state)
        finally:
            seen.remove(identity)


def _scan_flags(payload: Any, path: str) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = []

    def visit(child: str, key: Any, item: Any) -> None:
        if isinstance(key, str) and key in FLAG_EXPECTED:
            expected = FLAG_EXPECTED[key]
            if item is not expected:
                issues.append(_issue("safety.flag_invalid", child, f"{key} must be {expected!r}"))

    _walk_payload(payload, path=path, visit=visit)
    return issues


def _scan_truthy_claims(payload: Any, path: str) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = []

    def visit(child: str, key: Any, item: Any) -> None:
        if (
            isinstance(key, str)
            and key.casefold() in _TRUTHY_CLAIM_KEYS
            and _is_truthy_claim(item)
        ):
            issues.append(
                _issue(
                    "trust.unsupported_claim",
                    child,
                    f"unsupported trust/authenticity claim key {key!r} must not be truthy",
                )
            )

    _walk_payload(payload, path=path, visit=visit)
    return issues


def _forged_claim_issues(payload: Any, path: str) -> list[TelemetryIssue]:
    try:
        findings = inspect_external_claims(payload, path=path)
    except Exception as error:
        return [
            _issue("trust.scan_error", path, f"external claim scan failed: {type(error).__name__}")
        ]
    issues: list[TelemetryIssue] = []
    for finding in forbidden_claim_findings(findings):
        if finding.code in FORBIDDEN_CLAIM_CODES:
            issues.append(
                _issue(
                    finding.code,
                    finding.path,
                    "forged host/attestation/validation claim is forbidden in R3.7 readiness inputs",
                )
            )
    return issues


def _present_artifacts(input_value: ValidationReadinessInput) -> tuple[tuple[str, Any], ...]:
    return tuple(
        (name, input_value.artifact(name))
        for name in REQUIRED_PREREQUISITE_NAMES
        if input_value.artifact(name) is not None
    )


def contract_session_not_applicable(input_value: ValidationReadinessInput) -> bool:
    """True when a real terminal R3.4 result legitimately has no R3.1 contract."""
    session = input_value.artifact("session_result")
    if not isinstance(session, SimulatedSessionResult):
        return False
    if session.acquisition_session is not None:
        return False
    return session.status in {
        SESSION_STATUS_FAILED,
        SESSION_STATUS_EMPTY,
        SESSION_STATUS_CANCELLED,
        SESSION_STATUS_DEADLINE_EXPIRED,
        SESSION_STATUS_INVALID,
    }


def evaluate_prerequisites(input_value: ValidationReadinessInput) -> AdapterOutcome:
    missing = tuple(
        name
        for name in REQUIRED_PREREQUISITE_NAMES
        if input_value.artifact(name) is None
        and not (
            name == "acquisition_session"
            and contract_session_not_applicable(input_value)
        )
    )
    if not missing:
        return _outcome(r.STATUS_SATISFIED, metadata={"required_count": len(REQUIRED_PREREQUISITE_NAMES)})
    issues = tuple(
        _issue(
            "readiness.prerequisite_missing",
            f"input.{name}",
            f"required prerequisite {name!r} is missing",
        )
        for name in missing
    )
    return _outcome(
        r.STATUS_MISSING,
        failures=(r.FAILURE_PREREQUISITE_MISSING,),
        reasons=("prerequisite.missing",),
        issues=issues,
        missing=missing,
        metadata={
            "required_count": len(REQUIRED_PREREQUISITE_NAMES),
            "missing_count": len(missing),
        },
    )


def evaluate_safety(input_value: ValidationReadinessInput) -> AdapterOutcome:
    artifacts = _present_artifacts(input_value)
    if not artifacts:
        return _outcome(r.STATUS_MISSING, failures=(r.FAILURE_PREREQUISITE_MISSING,), missing=REQUIRED_PREREQUISITE_NAMES)
    issues: list[TelemetryIssue] = []
    affected: list[str] = []
    for name, artifact in artifacts:
        raw = _raw_payload(artifact)
        found = _scan_flags(raw, f"input.{name}")
        if found:
            issues.extend(found)
            affected.append(name)
    if issues:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_SAFETY_FLAG_MODIFIED, r.FAILURE_SAFETY_INVARIANT),
            reasons=("safety.invariant_violation",),
            issues=issues,
            affected=affected,
            metadata={"checked_artifacts": len(artifacts)},
        )
    return _outcome(r.STATUS_SATISFIED, metadata={"checked_artifacts": len(artifacts)})


def evaluate_trust(input_value: ValidationReadinessInput) -> AdapterOutcome:
    artifacts = _present_artifacts(input_value)
    if not artifacts:
        return _outcome(r.STATUS_MISSING, failures=(r.FAILURE_PREREQUISITE_MISSING,), missing=REQUIRED_PREREQUISITE_NAMES)
    issues: list[TelemetryIssue] = []
    affected: list[str] = []
    for name, artifact in artifacts:
        raw = _raw_payload(artifact)
        found = _forged_claim_issues(raw, f"input.{name}")
        truthy = _scan_truthy_claims(raw, f"input.{name}")
        combined = found + truthy
        if combined:
            issues.extend(combined)
            affected.append(name)
        if (
            name == "evidence_validation"
            and isinstance(artifact, EvidenceValidationResult)
            and artifact.classification == EVIDENCE_FUTURE_HARDWARE_ATTESTATION_REQUIRED
        ):
            issues.append(
                _issue(
                    "trust.authenticity_unavailable",
                    "input.evidence_validation.classification",
                    "hardware authenticity attestation is unavailable and future-gated",
                )
            )
            affected.append(name)
    if issues:
        status = (
            r.STATUS_INCOMPLETE
            if all(issue.code == "trust.authenticity_unavailable" for issue in issues)
            else r.STATUS_INVALID
        )
        failures = (
            (r.FAILURE_TRUST_AUTHENTICITY_UNAVAILABLE,)
            if status == r.STATUS_INCOMPLETE
            else (r.FAILURE_TRUST_UNSUPPORTED_CLAIM,)
        )
        return _outcome(
            status,
            failures=failures,
            reasons=("trust.unsupported_claim",) if status == r.STATUS_INVALID else ("trust.authenticity_unavailable",),
            issues=issues,
            affected=affected,
            metadata={"checked_artifacts": len(artifacts)},
        )
    return _outcome(r.STATUS_SATISFIED, metadata={"checked_artifacts": len(artifacts)})


def _timestamp_conflicts(session: AcquisitionSession) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = []
    start = _timestamp_moment(session.start_timestamp) if session.start_timestamp else None
    end = _timestamp_moment(session.end_timestamp) if session.end_timestamp else None
    for index, measurement in enumerate(session.measurements):
        if measurement.timestamp is None:
            continue
        moment = _timestamp_moment(measurement.timestamp)
        if moment is None:
            issues.append(
                _issue(
                    "timestamp.conflict",
                    f"input.acquisition_session.measurements[{index}].timestamp",
                    "measurement timestamp is not a valid timezone-aware timestamp",
                )
            )
            continue
        if (start is not None and moment < start) or (end is not None and moment > end):
            issues.append(
                _issue(
                    "timestamp.conflict",
                    f"input.acquisition_session.measurements[{index}].timestamp",
                    "measurement timestamp is outside acquisition-session bounds",
                )
            )
    return issues


def evaluate_contract(input_value: ValidationReadinessInput) -> AdapterOutcome:
    value = input_value.artifact("acquisition_session")
    if value is None:
        if contract_session_not_applicable(input_value):
            return _outcome(
                r.STATUS_INCOMPLETE,
                failures=(r.FAILURE_PREREQUISITE_INCOMPLETE,),
                reasons=("contract.not_applicable_no_contract_session",),
                issues=(
                    _issue(
                        "contract.not_applicable_no_contract_session",
                        "input.acquisition_session",
                        "terminal session result legitimately has no R3.1 contract session",
                    ),
                ),
                affected=("acquisition_session", "session_result"),
            )
        return _outcome(
            r.STATUS_MISSING,
            failures=(r.FAILURE_PREREQUISITE_MISSING,),
            missing=("acquisition_session",),
        )
    validation = validate_acquisition_session(value)
    if not validation.valid or validation.session is None:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_CONTRACT_INVALID,),
            reasons=("contract.invalid",),
            issues=validation.issues,
            affected=("acquisition_session",),
        )
    session = validation.session
    issues = list(validation.issues)
    if session.capture_origin != "synthetic":
        return _outcome(
            r.STATUS_INCOMPLETE,
            failures=(r.FAILURE_PREREQUISITE_INCOMPLETE,),
            reasons=("contract.capture_origin_not_synthetic",),
            issues=(
                _issue(
                    "contract.capture_origin_not_synthetic",
                    "input.acquisition_session.capture_origin",
                    "R3.7 readiness is limited to synthetic capture-origin contracts",
                ),
            ),
            affected=("acquisition_session",),
        )
    timestamp_issues = _timestamp_conflicts(session)
    if timestamp_issues:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_TIMESTAMP_CONFLICT,),
            reasons=("timestamp.conflict",),
            issues=timestamp_issues,
            affected=("acquisition_session",),
        )
    invalid_measurements = [
        index
        for index, measurement in enumerate(session.measurements)
        if measurement.status != "valid" or measurement.provenance != "synthetic"
    ]
    if invalid_measurements:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_CONTRACT_INCONSISTENT,),
            reasons=("contract.measurement_not_valid",),
            issues=tuple(
                _issue(
                    "contract.measurement_not_valid",
                    f"input.acquisition_session.measurements[{index}]",
                    "complete synthetic contract measurement must be valid and synthetic",
                )
                for index in invalid_measurements
            ),
            affected=("acquisition_session",),
        )
    metadata = {
        "session_id": session.session_id,
        "status": session.status,
        "device_count": len(session.devices),
        "source_count": len(session.sources),
        "measurement_count": len(session.measurements),
    }
    if session.status != "complete":
        status = r.STATUS_FAILED if session.status == "invalid" else r.STATUS_INCOMPLETE
        failure = (
            r.FAILURE_SESSION_INVALID
            if session.status == "invalid"
            else r.FAILURE_PREREQUISITE_INCOMPLETE
        )
        return _outcome(
            status,
            failures=(failure,),
            reasons=(f"contract.status_{session.status}",),
            issues=issues,
            affected=("acquisition_session",),
            metadata=metadata,
        )
    return _outcome(r.STATUS_SATISFIED, issues=issues, metadata=metadata)



_OUTCOME_STATUSES = (
    {SIMULATED_READ_OK}
    | set(SIMULATED_READ_STATUSES)
    | {
        OUTCOME_STATUS_CANCELLED,
        OUTCOME_STATUS_DEADLINE_EXPIRED,
        OUTCOME_STATUS_RESOURCE_LIMIT,
        OUTCOME_STATUS_SAFETY_VIOLATION,
        OUTCOME_STATUS_NOT_EXECUTED,
        SESSION_STATUS_FAILED,
    }
)


def _nonnegative_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _measurement_matches_outcome(measurement: Any, outcome: Any) -> bool:
    if not isinstance(measurement, AcquisitionMeasurement):
        return False
    if measurement.provenance != "synthetic" or measurement.status != "valid":
        return False
    if measurement.metric != outcome.metric:
        return False
    if measurement.device_id != outcome.device_id:
        return False
    if measurement.source_id != outcome.source_id:
        return False
    if measurement.unit not in KNOWN_UNIT_NAMES:
        return False
    if measurement.value is None or measurement.timestamp is None:
        return False
    if _timestamp_moment(measurement.timestamp) is None:
        return False
    metadata = measurement.metadata if isinstance(measurement.metadata, Mapping) else {}
    return metadata.get("simulated") is True


def _validate_session_result_structure(
    result: SimulatedSessionResult,
) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = []

    def add(path: str, message: str) -> None:
        issues.append(_issue("session.inconsistent", path, message))

    if not _bounded_identifier(result.session_id):
        add("input.session_result.session_id", "session_id must be a bounded identifier")
    if result.status not in tuple(SESSION_FINAL_STATUSES) + ("pending", "running"):
        add("input.session_result.status", f"unsupported session status {result.status!r}")
    if not isinstance(result.success, bool):
        add("input.session_result.success", "success must be boolean")
    for name in (
        "request_count",
        "processed_count",
        "success_count",
        "failure_count",
        "cancelled_count",
        "deadline_expired_count",
        "resource_limited_count",
        "not_executed_count",
    ):
        if not _nonnegative_int(getattr(result, name, None)):
            add(f"input.session_result.{name}", f"{name} must be a non-negative integer")
    for name in ("cancelled", "deadline_expired", "resource_limit_exceeded"):
        if not isinstance(getattr(result, name, None), bool):
            add(f"input.session_result.{name}", f"{name} must be boolean")
    if result.evaluated_at is not None and _timestamp_moment(result.evaluated_at) is None:
        add("input.session_result.evaluated_at", "evaluated_at must be timezone-aware ISO-8601 or null")
    for name in ("policy_id", "approval_id"):
        value = getattr(result, name, None)
        if value is not None and not _bounded_identifier(value):
            add(f"input.session_result.{name}", f"{name} must be a bounded identifier or null")
    version = getattr(result, "policy_version", None)
    if version is not None and (
        isinstance(version, bool) or not isinstance(version, int) or version <= 0
    ):
        add("input.session_result.policy_version", "policy_version must be a positive integer or null")
    if not isinstance(result.outcomes, tuple):
        add("input.session_result.outcomes", "outcomes must be a tuple")
        return issues
    if not isinstance(result.measurements, tuple):
        add("input.session_result.measurements", "measurements must be a tuple")
        return issues
    outcome_statuses: list[str] = []
    success_measurements: list[Any] = []
    failed_count = 0
    for index, outcome in enumerate(result.outcomes):
        path = f"input.session_result.outcomes[{index}]"
        if not isinstance(outcome, SimulatedSessionRequestOutcome):
            add(path, "outcome must be a SimulatedSessionRequestOutcome")
            continue
        if outcome.index != index:
            add(f"{path}.index", "outcome index must match deterministic position")
        if not isinstance(outcome.status, str) or outcome.status not in _OUTCOME_STATUSES:
            add(f"{path}.status", f"unsupported outcome status {outcome.status!r}")
        outcome_statuses.append(outcome.status)
        expected_success = outcome.status == SIMULATED_READ_OK
        if outcome.success is not expected_success:
            add(f"{path}.success", "outcome success must match status == ok")
        if expected_success:
            if outcome.measurement is None:
                add(f"{path}.measurement", "successful outcome must carry a measurement")
            elif not _measurement_matches_outcome(outcome.measurement, outcome):
                add(f"{path}.measurement", "measurement does not match successful outcome identity/state")
            else:
                success_measurements.append(outcome.measurement)
        elif outcome.measurement is not None:
            add(f"{path}.measurement", "failed/cancelled/unexecuted outcome cannot carry a measurement")
        if (
            not outcome.success
            and outcome.status
            not in {
                OUTCOME_STATUS_CANCELLED,
                OUTCOME_STATUS_DEADLINE_EXPIRED,
                OUTCOME_STATUS_RESOURCE_LIMIT,
                OUTCOME_STATUS_NOT_EXECUTED,
            }
        ):
            failed_count += 1
    if result.request_count != len(result.outcomes):
        add("input.session_result.request_count", "request_count must equal outcome count")
    if result.processed_count > result.request_count:
        add("input.session_result.processed_count", "processed_count cannot exceed request_count")
    if result.success_count != len(success_measurements):
        add("input.session_result.success_count", "success_count must equal successful outcomes")
    if result.failure_count != failed_count:
        add("input.session_result.failure_count", "failure_count must match failed outcomes")
    if result.cancelled_count != outcome_statuses.count(OUTCOME_STATUS_CANCELLED):
        add("input.session_result.cancelled_count", "cancelled_count mismatch")
    if result.deadline_expired_count != outcome_statuses.count(OUTCOME_STATUS_DEADLINE_EXPIRED):
        add("input.session_result.deadline_expired_count", "deadline_expired_count mismatch")
    if result.resource_limited_count != outcome_statuses.count(OUTCOME_STATUS_RESOURCE_LIMIT):
        add("input.session_result.resource_limited_count", "resource_limited_count mismatch")
    if result.not_executed_count != outcome_statuses.count(OUTCOME_STATUS_NOT_EXECUTED):
        add("input.session_result.not_executed_count", "not_executed_count mismatch")
    if tuple(item.to_dict() for item in success_measurements) != tuple(
        item.to_dict() for item in result.measurements
    ):
        add("input.session_result.measurements", "session measurements must match successful outcomes")
    return issues



def _contract_session_issues(result: SimulatedSessionResult) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = []
    contract = result.acquisition_session
    expected_contract_status = {
        SESSION_STATUS_COMPLETE: "complete",
        SESSION_STATUS_PARTIAL: "partial",
        SESSION_STATUS_CANCELLED: "interrupted",
        SESSION_STATUS_DEADLINE_EXPIRED: "interrupted",
    }.get(result.status)
    requires_contract = (
        result.status
        in {
            SESSION_STATUS_COMPLETE,
            SESSION_STATUS_PARTIAL,
            SESSION_STATUS_CANCELLED,
            SESSION_STATUS_DEADLINE_EXPIRED,
        }
        and bool(result.measurements)
    )
    if contract is None:
        if requires_contract:
            issues.append(
                _issue(
                    "session.contract_session_missing",
                    "input.session_result.acquisition_session",
                    "non-empty complete/partial/interrupted session requires an R3.1 contract session",
                )
            )
        return issues
    if result.status in {SESSION_STATUS_FAILED, SESSION_STATUS_INVALID, SESSION_STATUS_EMPTY}:
        issues.append(
            _issue(
                "session.contract_session_unexpected",
                "input.session_result.acquisition_session",
                "failed/invalid/empty session cannot carry an acquisition contract session",
            )
        )
        return issues
    if not isinstance(contract, AcquisitionSession):
        issues.append(
            _issue(
                "session.contract_session_invalid",
                "input.session_result.acquisition_session",
                "acquisition_session must be an R3.1 AcquisitionSession",
            )
        )
        return issues
    validation = validate_acquisition_session(contract)
    if not validation.valid:
        issues.extend(validation.issues)
    if contract.capture_origin != "synthetic":
        issues.append(
            _issue(
                "session.contract_origin_invalid",
                "input.session_result.acquisition_session.capture_origin",
                "session contract capture_origin must remain synthetic",
            )
        )
    if contract.session_id != result.session_id:
        issues.append(
            _issue(
                "identity.conflict",
                "input.session_result.acquisition_session.session_id",
                "contract session_id must match session result session_id",
            )
        )
    if expected_contract_status is not None and contract.status != expected_contract_status:
        issues.append(
            _issue(
                "session.contract_status_conflict",
                "input.session_result.acquisition_session.status",
                f"contract status must be {expected_contract_status!r} for session status {result.status!r}",
            )
        )
    if tuple(item.to_dict() for item in contract.measurements) != tuple(
        item.to_dict() for item in result.measurements
    ):
        issues.append(
            _issue(
                "session.contract_measurements_mismatch",
                "input.session_result.acquisition_session.measurements",
                "contract measurements must match session result measurements",
            )
        )
    return issues



def evaluate_session(input_value: ValidationReadinessInput) -> AdapterOutcome:
    value = input_value.artifact("session_result")
    if value is None:
        return _outcome(
            r.STATUS_MISSING,
            failures=(r.FAILURE_PREREQUISITE_MISSING,),
            missing=("session_result",),
        )
    if not isinstance(value, SimulatedSessionResult):
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_STRUCTURE_MALFORMED,),
            reasons=("session.invalid_structure",),
            issues=(
                _issue(
                    "session.invalid_structure",
                    "input.session_result",
                    "session_result must be a SimulatedSessionResult",
                ),
            ),
            affected=("session_result",),
        )
    issues = _validate_session_result_structure(value)
    if not issues:
        issues.extend(_contract_session_issues(value))
    if value.status == SESSION_STATUS_COMPLETE:
        if value.success is not True or value.failure_count != 0:
            issues.append(_issue("session.inconsistent", "input.session_result", "complete session must be successful"))
        if any(not outcome.success for outcome in value.outcomes):
            issues.append(_issue("session.inconsistent", "input.session_result.outcomes", "complete session contains failed outcome"))
        if value.request_count == 0 or value.success_count != value.request_count:
            issues.append(_issue("session.inconsistent", "input.session_result.success_count", "complete session must have all requests successful"))
    elif value.status == SESSION_STATUS_EMPTY:
        if value.success is not True or value.request_count != 0 or value.outcomes or value.measurements:
            issues.append(_issue("session.inconsistent", "input.session_result", "empty session must be successful with no outcomes/measurements"))
    elif value.status == SESSION_STATUS_FAILED:
        if value.success is not False or value.measurements or value.acquisition_session is not None:
            issues.append(_issue("session.inconsistent", "input.session_result", "failed session must be unsuccessful with no measurements or contract"))
    elif value.status == SESSION_STATUS_INVALID:
        if value.success is not False or value.outcomes or value.measurements or value.acquisition_session is not None:
            issues.append(_issue("session.inconsistent", "input.session_result", "invalid session must be unsuccessful with no outcomes/measurements/contract"))
    elif value.status in {SESSION_STATUS_PARTIAL, SESSION_STATUS_CANCELLED, SESSION_STATUS_DEADLINE_EXPIRED}:
        if value.success is not False:
            issues.append(_issue("session.inconsistent", "input.session_result.success", "partial/cancelled/deadline session cannot be successful"))
    if issues:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_SESSION_INCONSISTENT,),
            reasons=("session.inconsistent",),
            issues=issues,
            affected=("session_result",),
        )
    metadata = {
        "session_id": value.session_id,
        "status": value.status,
        "request_count": value.request_count,
        "success_count": value.success_count,
        "failure_count": value.failure_count,
        "measurement_count": len(value.measurements),
    }
    failures: list[str] = []
    reasons: list[str] = []
    if value.resource_limit_exceeded:
        failures.append(r.FAILURE_SESSION_RESOURCE_LIMIT)
        reasons.append("session.resource_limit_exceeded")
    if value.status == SESSION_STATUS_COMPLETE:
        return _outcome(r.STATUS_SATISFIED, metadata=metadata)
    if value.status in {"pending", "running"}:
        return _outcome(
            r.STATUS_INCOMPLETE,
            failures=(r.FAILURE_PREREQUISITE_INCOMPLETE,),
            reasons=("session.not_final",),
            affected=("session_result",),
            metadata=metadata,
        )
    status_map = {
        SESSION_STATUS_PARTIAL: (r.STATUS_INCOMPLETE, r.FAILURE_SESSION_PARTIAL, "session.partial"),
        SESSION_STATUS_CANCELLED: (r.STATUS_INCOMPLETE, r.FAILURE_SESSION_CANCELLED, "session.cancelled"),
        SESSION_STATUS_DEADLINE_EXPIRED: (r.STATUS_INCOMPLETE, r.FAILURE_SESSION_DEADLINE_EXPIRED, "session.deadline_expired"),
        SESSION_STATUS_EMPTY: (r.STATUS_INCOMPLETE, r.FAILURE_SESSION_EMPTY, "session.empty"),
        SESSION_STATUS_FAILED: (r.STATUS_FAILED, r.FAILURE_SESSION_FAILED, "session.failed"),
        SESSION_STATUS_INVALID: (r.STATUS_FAILED, r.FAILURE_SESSION_INVALID, "session.invalid"),
    }
    status, failure, reason = status_map.get(
        value.status, (r.STATUS_FAILED, r.FAILURE_SESSION_FAILED, "session.failed")
    )
    return _outcome(
        status,
        failures=(failure, *failures),
        reasons=tuple(reasons + [reason]),
        affected=("session_result",),
        metadata=metadata,
    )



def _reader_result_issues(
    result: SimulatedSessionResult,
    outcome: Any,
    read_result: Any,
    *,
    path: str,
) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = []
    if not isinstance(read_result, SimulatedReadResult):
        return [_issue("reader.inconsistent", path, "read_result must be a SimulatedReadResult")]
    issues.extend(_scan_flags(_raw_payload(read_result), path))
    if read_result.status not in SIMULATED_READ_STATUSES:
        issues.append(_issue("reader.inconsistent", f"{path}.status", "unsupported simulated read status"))
    if not isinstance(read_result.success, bool):
        issues.append(_issue("reader.inconsistent", f"{path}.success", "read success must be boolean"))
    if read_result.success is not (read_result.status == SIMULATED_READ_OK):
        issues.append(_issue("reader.inconsistent", f"{path}.success", "read success must match status == ok"))
    if read_result.session_id != result.session_id:
        issues.append(_issue("identity.conflict", f"{path}.session_id", "read_result session_id must match session"))
    if outcome.request_id is not None and read_result.request_id != outcome.request_id:
        issues.append(_issue("identity.conflict", f"{path}.request_id", "read_result request_id must match outcome"))
    for attribute in ("device_id", "source_id", "metric", "interface_id"):
        expected = getattr(outcome, attribute, None)
        actual = getattr(read_result, attribute, None)
        if expected is not None and actual != expected:
            issues.append(
                _issue(
                    "reader.inconsistent",
                    f"{path}.{attribute}",
                    f"read_result {attribute} must match outcome",
                )
            )
    expected_success = outcome.success
    if read_result.success is not expected_success:
        issues.append(
            _issue(
                "reader.inconsistent",
                f"{path}.success",
                "read_result success must match outcome success",
            )
        )
    if expected_success:
        if read_result.status != SIMULATED_READ_OK:
            issues.append(_issue("reader.inconsistent", f"{path}.status", "successful outcome requires ok read_result"))
        if read_result.measurement is None or outcome.measurement is None:
            issues.append(_issue("reader.inconsistent", f"{path}.measurement", "successful read requires matching measurement"))
        elif read_result.measurement.to_dict() != outcome.measurement.to_dict():
            issues.append(_issue("reader.inconsistent", f"{path}.measurement", "read_result measurement must match outcome measurement"))
        if not isinstance(read_result.session, AcquisitionSession):
            issues.append(_issue("reader.inconsistent", f"{path}.session", "successful read requires an R3.3/R3.1 contract session"))
        else:
            validation = validate_acquisition_session(read_result.session)
            if not validation.valid:
                issues.extend(validation.issues)
            if read_result.session.capture_origin != "synthetic":
                issues.append(_issue("reader.inconsistent", f"{path}.session.capture_origin", "read result contract session must be synthetic"))
            if outcome.measurement is not None and not any(
                candidate.to_dict() == outcome.measurement.to_dict()
                for candidate in read_result.session.measurements
            ):
                issues.append(_issue("reader.inconsistent", f"{path}.session.measurements", "read result contract must contain the outcome measurement"))
    else:
        if read_result.measurement is not None or read_result.session is not None:
            issues.append(
                _issue(
                    "reader.inconsistent",
                    path,
                    "failed read_result cannot carry a measurement or contract session",
                )
            )
    decision = read_result.policy_decision
    if not isinstance(decision, AcquisitionPolicyDecision):
        issues.append(_issue("reader.inconsistent", f"{path}.policy_decision", "read_result requires an explicit policy decision"))
    else:
        if decision.decision not in DECISION_STATUSES:
            issues.append(_issue("reader.inconsistent", f"{path}.policy_decision.decision", "unsupported policy decision status"))
        if decision.allowed is not (decision.decision == DECISION_ALLOWED):
            issues.append(_issue("reader.inconsistent", f"{path}.policy_decision.allowed", "policy decision allowed must match decision status"))
        if outcome.request_id is not None and decision.request_id != outcome.request_id:
            issues.append(_issue("identity.conflict", f"{path}.policy_decision.request_id", "policy decision request_id must match outcome"))
        if read_result.success and not decision.allowed:
            issues.append(_issue("reader.inconsistent", f"{path}.policy_decision", "successful read cannot have a denied policy decision"))
    return issues



def evaluate_reader(input_value: ValidationReadinessInput) -> AdapterOutcome:
    value = input_value.artifact("session_result")
    if value is None:
        return _outcome(
            r.STATUS_MISSING,
            failures=(r.FAILURE_PREREQUISITE_MISSING,),
            missing=("session_result",),
        )
    if not isinstance(value, SimulatedSessionResult) or not isinstance(value.outcomes, tuple):
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_READER_INVALID,),
            reasons=("reader.invalid_structure",),
            issues=(
                _issue(
                    "reader.invalid_structure",
                    "input.session_result",
                    "reader consistency requires a SimulatedSessionResult with tuple outcomes",
                ),
            ),
            affected=("session_result",),
        )
    issues: list[TelemetryIssue] = []
    missing_results = 0
    present_results = 0
    for index, outcome in enumerate(value.outcomes):
        path = f"input.session_result.outcomes[{index}].read_result"
        read_result = getattr(outcome, "read_result", None)
        if read_result is None:
            if bool(getattr(outcome, "success", False)):
                issues.append(
                    _issue(
                        "reader.inconsistent",
                        path,
                        "successful outcome is missing its simulated read result",
                    )
                )
            else:
                missing_results += 1
            continue
        present_results += 1
        issues.extend(_reader_result_issues(value, outcome, read_result, path=path))
    if issues:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_READER_INCONSISTENT,),
            reasons=("reader.inconsistent",),
            issues=issues,
            affected=("session_result",),
            metadata={
                "outcome_count": len(value.outcomes),
                "read_result_count": present_results,
                "missing_read_results": missing_results,
            },
        )
    metadata = {
        "outcome_count": len(value.outcomes),
        "read_result_count": present_results,
        "missing_read_results": missing_results,
    }
    if present_results == 0:
        return _outcome(
            r.STATUS_INCOMPLETE,
            failures=(r.FAILURE_PREREQUISITE_INCOMPLETE,),
            reasons=("reader.no_results",),
            issues=(
                _issue(
                    "reader.no_results",
                    "input.session_result.outcomes",
                    "no simulated reader results are available for consistency checking",
                ),
            ),
            affected=("session_result",),
            metadata=metadata,
        )
    if missing_results:
        return _outcome(
            r.STATUS_INCOMPLETE,
            failures=(r.FAILURE_PREREQUISITE_INCOMPLETE,),
            reasons=("reader.incomplete_results",),
            issues=(
                _issue(
                    "reader.incomplete_results",
                    "input.session_result.outcomes",
                    "some failed outcomes have no preserved simulated read result",
                ),
            ),
            affected=("session_result",),
            metadata=metadata,
        )
    return _outcome(r.STATUS_SATISFIED, metadata=metadata)



def _decision_issues(
    result: SimulatedSessionResult,
    outcome: Any,
    decision: Any,
    policy: Any,
    approval: Any,
    path: str,
) -> tuple[list[TelemetryIssue], bool, bool]:
    issues: list[TelemetryIssue] = []
    denied = False
    approval_failure = False
    if not isinstance(decision, AcquisitionPolicyDecision):
        return [
            _issue("policy.inconsistent", path, "policy_decision must be an AcquisitionPolicyDecision")
        ], False, False
    if decision.decision not in DECISION_STATUSES:
        issues.append(_issue("policy.inconsistent", f"{path}.decision", "unsupported policy decision status"))
    if decision.allowed is not (decision.decision == DECISION_ALLOWED):
        issues.append(_issue("policy.inconsistent", f"{path}.allowed", "allowed must match decision status"))
    if decision.policy_id is not None and decision.policy_id != policy.policy_id:
        issues.append(_issue("identity.conflict", f"{path}.policy_id", "decision policy_id does not match policy"))
    if decision.policy_version is not None and decision.policy_version != policy.policy_version:
        issues.append(_issue("identity.conflict", f"{path}.policy_version", "decision policy_version does not match policy"))
    if decision.request_id is not None and decision.request_id != outcome.request_id:
        issues.append(_issue("identity.conflict", f"{path}.request_id", "decision request_id does not match outcome"))
    if approval is not None and decision.approval_id is not None and decision.approval_id != approval.approval_id:
        issues.append(_issue("identity.conflict", f"{path}.approval_id", "decision approval_id does not match approval"))
    if getattr(outcome, "success", False) and not decision.allowed:
        issues.append(_issue("policy.inconsistent", path, "successful outcome cannot have a non-allowed policy decision"))
    if not decision.allowed:
        approval_codes = {
            "approval_required",
            "approval_expired",
            "approval_revoked",
        }
        if decision.decision in approval_codes or any(
            code.startswith("approval.") for code in decision.reason_codes
        ):
            approval_failure = True
        if decision.decision == "denied" or any(
            code.startswith("allowlist.") or (code.startswith("policy.") and code != "policy.allowed")
            for code in decision.reason_codes
        ):
            denied = True
        if not approval_failure and not denied and decision.decision != "invalid_request":
            denied = True
    return issues, denied, approval_failure


def _policy_decision_scan(
    result: SimulatedSessionResult,
    policy: Any,
    approval: Any,
) -> tuple[list[TelemetryIssue], bool, bool, int, list[str]]:
    issues: list[TelemetryIssue] = []
    denied = False
    approval_failure = False
    decision_count = 0
    decision_reasons: list[str] = []
    for index, outcome in enumerate(result.outcomes):
        read_result = getattr(outcome, "read_result", None)
        decision = getattr(read_result, "policy_decision", None) if read_result is not None else None
        if decision is None:
            continue
        decision_count += 1
        found, item_denied, item_approval = _decision_issues(
            result,
            outcome,
            decision,
            policy,
            approval,
            f"input.session_result.outcomes[{index}].read_result.policy_decision",
        )
        issues.extend(found)
        if not decision.allowed:
            decision_reasons.extend(decision.reason_codes)
        denied = denied or item_denied
        approval_failure = approval_failure or item_approval
    return issues, denied, approval_failure, decision_count, decision_reasons



def evaluate_policy(input_value: ValidationReadinessInput) -> AdapterOutcome:
    policy_value = input_value.artifact("policy")
    allowlist_value = input_value.artifact("allowlist")
    approval_value = input_value.artifact("approval")
    missing = tuple(
        name
        for name, value in (
            ("policy", policy_value),
            ("allowlist", allowlist_value),
            ("approval", approval_value),
        )
        if value is None
    )
    if missing:
        return _outcome(
            r.STATUS_MISSING,
            failures=(r.FAILURE_PREREQUISITE_MISSING,),
            missing=missing,
        )
    policy_result = validate_acquisition_policy(policy_value)
    allowlist_result = validate_acquisition_allowlist(allowlist_value)
    approval_result = validate_acquisition_approval(approval_value)
    issues = list(policy_result.issues) + list(allowlist_result.issues) + list(approval_result.issues)
    if not policy_result.valid or policy_result.policy is None:
        issues.append(_issue("policy.invalid", "input.policy", "policy contract is invalid"))
    if not allowlist_result.valid or allowlist_result.allowlist is None:
        issues.append(_issue("policy.invalid", "input.allowlist", "allowlist contract is invalid"))
    if not approval_result.valid or approval_result.approval is None:
        issues.append(_issue("policy.invalid", "input.approval", "approval contract is invalid"))
    if issues:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_POLICY_INVALID,),
            reasons=("policy.invalid",),
            issues=issues,
            affected=("policy", "allowlist", "approval"),
        )
    policy = policy_result.policy
    allowlist = allowlist_result.allowlist
    approval = approval_result.approval
    consistency = validate_policy_allowlist_consistency(policy, allowlist)
    if not consistency.valid:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_POLICY_INCONSISTENT,),
            reasons=("policy.allowlist_inconsistent",),
            issues=consistency.issues,
            affected=("policy", "allowlist"),
        )
    session_result = input_value.artifact("session_result")
    session = session_result if isinstance(session_result, SimulatedSessionResult) else None
    if session is not None:
        identity_issues: list[TelemetryIssue] = []
        if session.policy_id != policy.policy_id:
            identity_issues.append(_issue("identity.conflict", "input.session_result.policy_id", "session policy_id must match policy"))
        if session.policy_version != policy.policy_version:
            identity_issues.append(_issue("identity.conflict", "input.session_result.policy_version", "session policy_version must match policy"))
        if approval.approval_id is not None and session.approval_id != approval.approval_id:
            identity_issues.append(_issue("identity.conflict", "input.session_result.approval_id", "session approval_id must match approval"))
        if identity_issues:
            return _outcome(
                r.STATUS_INVALID,
                failures=(r.FAILURE_IDENTITY_CONFLICT, r.FAILURE_POLICY_INCONSISTENT),
                reasons=("policy.session_identity_mismatch",),
                issues=identity_issues,
                affected=("session_result", "policy", "approval"),
            )
    if approval.status != "approved" or approval.revoked:
        return _outcome(
            r.STATUS_FAILED,
            failures=(r.FAILURE_POLICY_APPROVAL,),
            reasons=("approval.failure", f"approval.{approval.status}"),
            issues=(
                _issue(
                    "approval.not_approved",
                    "input.approval",
                    "readiness requires an approved, non-revoked scoped approval representation",
                ),
            ),
            affected=("approval",),
            metadata={"approval_status": approval.status, "revoked": approval.revoked},
        )
    if approval.policy_id != policy.policy_id or approval.policy_version != policy.policy_version:
        return _outcome(
            r.STATUS_FAILED,
            failures=(r.FAILURE_POLICY_APPROVAL,),
            reasons=("approval.policy_mismatch",),
            issues=(
                _issue(
                    "approval.policy_mismatch",
                    "input.approval",
                    "approval policy ID/version must match the supplied policy",
                ),
            ),
            affected=("approval", "policy"),
        )

    evaluation_time = session.evaluated_at if session is not None else None
    if evaluation_time is None and session is not None:
        for outcome in session.outcomes:
            read_result = getattr(outcome, "read_result", None)
            decision = getattr(read_result, "policy_decision", None) if read_result is not None else None
            if decision is not None and decision.evaluation_time is not None:
                evaluation_time = decision.evaluation_time
                break
    moment = _timestamp_moment(evaluation_time) if evaluation_time is not None else None
    if evaluation_time is not None and moment is None:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_TIMESTAMP_CONFLICT,),
            reasons=("timestamp.conflict",),
            issues=(
                _issue(
                    "timestamp.conflict",
                    "input.session_result.evaluated_at",
                    "evaluation timestamp must be timezone-aware ISO-8601",
                ),
            ),
            affected=("session_result",),
        )
    time_bounded = any(
        value is not None
        for value in (
            policy.valid_from,
            policy.expires_at,
            approval.created_at,
            approval.expires_at,
        )
    )
    if time_bounded and moment is None:
        return _outcome(
            r.STATUS_INCOMPLETE,
            failures=(r.FAILURE_PREREQUISITE_INCOMPLETE,),
            reasons=("evaluation.time_missing",),
            issues=(
                _issue(
                    "evaluation.time_missing",
                    "input.session_result.evaluated_at",
                    "time-bounded policy/approval requires an evaluation timestamp",
                ),
            ),
            affected=("session_result", "policy", "approval"),
        )
    if moment is not None:
        valid_from = _timestamp_moment(policy.valid_from) if policy.valid_from else None
        expires_at = _timestamp_moment(policy.expires_at) if policy.expires_at else None
        if valid_from is not None and moment < valid_from:
            return _outcome(
                r.STATUS_FAILED,
                failures=(r.FAILURE_POLICY_DENIED,),
                reasons=("policy.not_yet_valid",),
                issues=(_issue("policy.not_yet_valid", "input.policy.valid_from", "policy is not yet valid at evaluation time"),),
                affected=("policy",),
            )
        if expires_at is not None and moment > expires_at:
            return _outcome(
                r.STATUS_FAILED,
                failures=(r.FAILURE_POLICY_DENIED,),
                reasons=("policy.expired",),
                issues=(_issue("policy.expired", "input.policy.expires_at", "policy is expired at evaluation time"),),
                affected=("policy",),
            )
        approval_expires = _timestamp_moment(approval.expires_at) if approval.expires_at else None
        if approval_expires is not None and moment > approval_expires:
            return _outcome(
                r.STATUS_FAILED,
                failures=(r.FAILURE_POLICY_APPROVAL,),
                reasons=("approval.expired",),
                issues=(_issue("approval.expired", "input.approval.expires_at", "approval is expired at evaluation time"),),
                affected=("approval",),
            )
    if session is None:
        return _outcome(
            r.STATUS_SATISFIED,
            metadata={
                "policy_id": policy.policy_id,
                "policy_version": policy.policy_version,
                "decision_count": 0,
            },
        )
    decision_issues, denied, approval_failure, decision_count, decision_reasons = _policy_decision_scan(
        session, policy, approval
    )
    if decision_issues:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_POLICY_INCONSISTENT,),
            reasons=("policy.decision_inconsistent",),
            issues=decision_issues,
            affected=("session_result", "policy", "approval"),
        )
    metadata = {
        "policy_id": policy.policy_id,
        "policy_version": policy.policy_version,
        "approval_id": approval.approval_id,
        "decision_count": decision_count,
        "denied": denied,
        "approval_failure": approval_failure,
    }
    failures: list[str] = []
    reasons: list[str] = list(decision_reasons)
    if denied:
        failures.append(r.FAILURE_POLICY_DENIED)
        reasons.append("policy.denied")
    if approval_failure:
        failures.append(r.FAILURE_POLICY_APPROVAL)
        reasons.append("approval.failure")
    if failures:
        return _outcome(
            r.STATUS_FAILED,
            failures=failures,
            reasons=reasons,
            affected=("session_result", "policy", "approval"),
            metadata=metadata,
        )
    return _outcome(r.STATUS_SATISFIED, metadata=metadata)



_EVIDENCE_INVALID_CLASSIFICATIONS = frozenset(
    {
        EVIDENCE_FORGED_TRUST_CLAIM,
        EVIDENCE_CONFLICTING_IDENTITY,
        EVIDENCE_DIGEST_MISMATCH,
        EVIDENCE_DUPLICATE_RECORD,
        EVIDENCE_INVALID_PROVENANCE,
        EVIDENCE_STALE_OR_INCONSISTENT,
        EVIDENCE_RESOURCE_LIMIT_EXCEEDED,
        EVIDENCE_UNVERIFIABLE,
    }
)


def _evidence_limits(limits: ReadinessLimits) -> EvidenceLimits:
    return EvidenceLimits(
        max_records=limits.max_evidence_records,
        max_claims=limits.max_evidence_claims,
        max_bundle_bytes=limits.max_assessment_bytes,
        max_metadata_size=limits.max_metadata_size,
    )


def _supplied_validation_issues(
    supplied: EvidenceValidationResult,
    revalidated: Any,
    bundle_id: Any,
) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = []
    if not isinstance(supplied, EvidenceValidationResult):
        return [
            _issue(
                "evidence.validation_invalid_structure",
                "input.evidence_validation",
                "evidence_validation must be an EvidenceValidationResult",
            )
        ]
    if not isinstance(supplied.valid, bool) or not isinstance(supplied.integrity_verified, bool):
        issues.append(_issue("evidence.validation_mismatch", "input.evidence_validation", "validation boolean flags must be boolean"))
    if supplied.valid is not (supplied.classification == EVIDENCE_VALID_SYNTHETIC):
        issues.append(_issue("evidence.validation_mismatch", "input.evidence_validation.valid", "valid must match classification == valid_synthetic"))
    if supplied.valid and supplied.integrity_verified is not True:
        issues.append(_issue("evidence.validation_mismatch", "input.evidence_validation.integrity_verified", "valid evidence requires verified integrity"))
    if supplied.bundle_id != bundle_id:
        issues.append(_issue("identity.conflict", "input.evidence_validation.bundle_id", "validation bundle_id must match bundle"))
    if supplied.classification != revalidated.classification:
        issues.append(_issue("evidence.validation_mismatch", "input.evidence_validation.classification", "supplied classification does not match revalidated bundle"))
    if supplied.valid != revalidated.valid:
        issues.append(_issue("evidence.validation_mismatch", "input.evidence_validation.valid", "supplied validity does not match revalidated bundle"))
    if supplied.integrity_verified != revalidated.integrity_verified:
        issues.append(_issue("evidence.validation_mismatch", "input.evidence_validation.integrity_verified", "supplied integrity flag does not match revalidated bundle"))
    if supplied.actual_digest != revalidated.actual_digest:
        issues.append(_issue("evidence.digest_mismatch", "input.evidence_validation.actual_digest", "supplied actual digest does not match revalidated bundle"))
    expected = supplied.expected_digest
    if expected is not None and revalidated.actual_digest is not None and expected != revalidated.actual_digest:
        issues.append(_issue("evidence.digest_mismatch", "input.evidence_validation.expected_digest", "expected digest does not match bundle digest"))
    if tuple(trace.to_dict() for trace in supplied.claim_traces) != tuple(
        trace.to_dict() for trace in revalidated.claim_traces
    ):
        issues.append(_issue("evidence.validation_mismatch", "input.evidence_validation.claim_traces", "supplied claim traces do not match revalidated bundle"))
    if supplied.authenticity_verified is not False or supplied.hardware_attestation_available is not False:
        issues.append(_issue("evidence.validation_mismatch", "input.evidence_validation", "authenticity and hardware attestation flags must remain false"))
    return issues



def _record_matches_measurement(
    record: Mapping[str, Any], measurement: Any, session_id: str
) -> bool:
    return (
        record.get("session_id") == session_id
        and record.get("device_id") == measurement.device_id
        and record.get("source_id") == measurement.source_id
        and record.get("metric") == measurement.metric
        and record.get("timestamp") == measurement.timestamp
        and record.get("value") == measurement.value
        and record.get("unit") == measurement.unit
        and record.get("status") == measurement.status == "valid"
        and record.get("provenance") == measurement.provenance == "synthetic"
    )


def _evidence_trace_issues(
    raw_bundle: Mapping[str, Any],
    revalidated: Any,
    session_result: SimulatedSessionResult,
) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = []
    records = raw_bundle.get("records")
    if not isinstance(records, (list, tuple)):
        return [_issue("evidence.tampered", "input.evidence_bundle.records", "records must be a list")]
    record_by_id: dict[str, Mapping[str, Any]] = {}
    for index, record in enumerate(records):
        if not isinstance(record, Mapping):
            issues.append(_issue("evidence.tampered", f"input.evidence_bundle.records[{index}]", "record must be an object"))
            continue
        evidence_id = record.get("evidence_id")
        if isinstance(evidence_id, str):
            record_by_id[evidence_id] = record
    referenced: set[str] = set()
    completeness_ids: set[str] = set()
    for index, trace in enumerate(revalidated.claim_traces):
        path = f"input.evidence_validation.claim_traces[{index}]"
        if trace.complete is not True:
            issues.append(_issue("evidence.untraced", path, "claim trace must be complete"))
        for evidence_id in trace.evidence_ids:
            if evidence_id not in record_by_id:
                issues.append(_issue("evidence.untraced", path, "claim trace references unknown evidence record"))
            referenced.add(evidence_id)
        if trace.claim_type == "synthetic_measurement":
            if len(trace.evidence_ids) != 1:
                issues.append(_issue("evidence.untraced", path, "measurement claim must reference exactly one record"))
            else:
                record = record_by_id.get(trace.evidence_ids[0])
                if record is not None and record.get("request_id") != trace.subject_id:
                    issues.append(_issue("evidence.untraced", path, "measurement claim subject must match record request_id"))
        elif trace.claim_type == "synthetic_completeness":
            completeness_ids.update(trace.evidence_ids)
            if trace.subject_id != session_result.session_id:
                issues.append(_issue("identity.conflict", path, "completeness claim subject must match session_id"))
    for evidence_id in record_by_id:
        if evidence_id not in referenced:
            issues.append(
                _issue(
                    "evidence.untraced",
                    "input.evidence_bundle.records",
                    f"evidence record {evidence_id!r} is not referenced by any claim",
                )
            )
    if session_result.status == SESSION_STATUS_COMPLETE and record_by_id:
        if completeness_ids != set(record_by_id):
            issues.append(
                _issue(
                    "evidence.untraced",
                    "input.evidence_bundle.claims",
                    "complete session evidence requires a completeness claim covering every record",
                )
            )
    seen_evidence_ids: set[str] = set()
    for outcome_index, outcome in enumerate(session_result.outcomes):
        if not outcome.success or outcome.measurement is None:
            continue
        matches = [
            record
            for record in record_by_id.values()
            if _record_matches_measurement(record, outcome.measurement, session_result.session_id)
        ]
        path = f"input.session_result.outcomes[{outcome_index}]"
        if len(matches) == 0:
            issues.append(_issue("evidence.missing", path, "session measurement has no matching evidence record"))
            continue
        if len(matches) > 1:
            issues.append(_issue("evidence.duplicate", path, "session measurement matches multiple evidence records"))
            continue
        record = matches[0]
        evidence_id = record.get("evidence_id")
        if isinstance(evidence_id, str):
            if evidence_id in seen_evidence_ids:
                issues.append(_issue("evidence.duplicate", path, "multiple measurements reference the same evidence record"))
            seen_evidence_ids.add(evidence_id)
        if outcome.request_id is not None and record.get("request_id") != outcome.request_id:
            issues.append(_issue("identity.conflict", path, "evidence record request_id must match outcome"))
        if outcome.interface_id is not None and record.get("interface_id") != outcome.interface_id:
            issues.append(_issue("identity.conflict", path, "evidence record interface_id must match outcome"))
    if len(record_by_id) != len(session_result.measurements):
        issues.append(
            _issue(
                "evidence.measurement_mismatch",
                "input.evidence_bundle.records",
                "evidence record count must match accepted synthetic session measurement count",
            )
        )
    return issues



def _evidence_failure_for_classification(classification: str) -> str:
    return {
        EVIDENCE_FORGED_TRUST_CLAIM: r.FAILURE_EVIDENCE_TAMPERED,
        EVIDENCE_DIGEST_MISMATCH: r.FAILURE_EVIDENCE_DIGEST_MISMATCH,
        EVIDENCE_CONFLICTING_IDENTITY: r.FAILURE_EVIDENCE_CONFLICT,
        EVIDENCE_DUPLICATE_RECORD: r.FAILURE_EVIDENCE_DUPLICATE,
        EVIDENCE_INVALID_PROVENANCE: r.FAILURE_EVIDENCE_PROVENANCE,
        EVIDENCE_STALE_OR_INCONSISTENT: r.FAILURE_EVIDENCE_TAMPERED,
        EVIDENCE_RESOURCE_LIMIT_EXCEEDED: r.FAILURE_RESOURCE_LIMIT,
        EVIDENCE_UNVERIFIABLE: r.FAILURE_EVIDENCE_UNVERIFIABLE,
        EVIDENCE_MISSING_RECORD: r.FAILURE_EVIDENCE_MISSING,
        EVIDENCE_INCOMPLETE: r.FAILURE_EVIDENCE_INCOMPLETE,
        EVIDENCE_INVALID_MALFORMED: r.FAILURE_EVIDENCE_INVALID,
    }.get(classification, r.FAILURE_EVIDENCE_TAMPERED)


def evaluate_evidence(
    input_value: ValidationReadinessInput,
    limits: ReadinessLimits | None = None,
) -> AdapterOutcome:
    limits = limits or ReadinessLimits()
    bundle = input_value.artifact("evidence_bundle")
    supplied = input_value.artifact("evidence_validation")
    missing = tuple(
        name
        for name, value in (
            ("evidence_bundle", bundle),
            ("evidence_validation", supplied),
        )
        if value is None
    )
    if missing:
        return _outcome(
            r.STATUS_MISSING,
            failures=(r.FAILURE_PREREQUISITE_MISSING,),
            missing=missing,
        )
    if not isinstance(supplied, EvidenceValidationResult):
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_EVIDENCE_VALIDATION_MISMATCH,),
            reasons=("evidence.validation_invalid_structure",),
            issues=(
                _issue(
                    "evidence.validation_invalid_structure",
                    "input.evidence_validation",
                    "evidence_validation must be an EvidenceValidationResult",
                ),
            ),
            affected=("evidence_validation",),
        )
    raw_bundle = _raw_payload(bundle)
    if not isinstance(raw_bundle, Mapping):
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_EVIDENCE_TAMPERED,),
            reasons=("evidence.invalid_structure",),
            issues=(
                _issue(
                    "evidence.invalid_structure",
                    "input.evidence_bundle",
                    "evidence_bundle must be an EvidenceBundle or mapping",
                ),
            ),
            affected=("evidence_bundle",),
        )
    revalidated = validate_evidence_bundle(bundle, limits=_evidence_limits(limits))
    bundle_id = revalidated.bundle_id or raw_bundle.get("bundle_id")
    supplied_issues = _supplied_validation_issues(supplied, revalidated, bundle_id)
    if supplied_issues:
        codes = {issue.code for issue in supplied_issues}
        if "evidence.digest_mismatch" in codes:
            failures = (r.FAILURE_EVIDENCE_DIGEST_MISMATCH,)
        elif "identity.conflict" in codes:
            failures = (r.FAILURE_IDENTITY_CONFLICT,)
        else:
            failures = (r.FAILURE_EVIDENCE_VALIDATION_MISMATCH,)
        return _outcome(
            r.STATUS_INVALID,
            failures=failures,
            reasons=("evidence.validation_mismatch",),
            issues=supplied_issues,
            affected=("evidence_bundle", "evidence_validation"),
            metadata={"classification": revalidated.classification},
        )
    session_result = input_value.artifact("session_result")
    session = session_result if isinstance(session_result, SimulatedSessionResult) else None
    acquisition_session = input_value.artifact("acquisition_session")
    contract = acquisition_session if isinstance(acquisition_session, AcquisitionSession) else None
    identity_issues: list[TelemetryIssue] = []
    raw_session_id = raw_bundle.get("session_id")
    if contract is not None and raw_session_id != contract.session_id:
        identity_issues.append(_issue("identity.conflict", "input.evidence_bundle.session_id", "evidence bundle session_id must match R3.1 contract session"))
    if session is not None:
        if raw_session_id != session.session_id:
            identity_issues.append(_issue("identity.conflict", "input.evidence_bundle.session_id", "evidence bundle session_id must match session result"))
        if raw_bundle.get("source_session_status") != session.status:
            identity_issues.append(_issue("evidence.session_inconsistent", "input.evidence_bundle.source_session_status", "evidence source session status must match session result"))
        if raw_bundle.get("source_session_success") is not session.success:
            identity_issues.append(_issue("evidence.session_inconsistent", "input.evidence_bundle.source_session_success", "evidence source session success must match session result"))
    if raw_bundle.get("source_simulated") is not True:
        identity_issues.append(_issue("evidence.invalid_provenance", "input.evidence_bundle.source_simulated", "evidence source_simulated must remain true"))
    if identity_issues:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_IDENTITY_CONFLICT, r.FAILURE_EVIDENCE_SESSION_INCONSISTENT),
            reasons=("evidence.session_inconsistent",),
            issues=identity_issues,
            affected=("evidence_bundle", "session_result"),
        )

    classification = revalidated.classification
    metadata = {
        "classification": classification,
        "bundle_id": bundle_id,
        "actual_digest": revalidated.actual_digest,
        "integrity_verified": revalidated.integrity_verified,
        "record_count": revalidated.metadata.get("record_count"),
        "claim_count": revalidated.metadata.get("claim_count"),
    }
    if classification in _EVIDENCE_INVALID_CLASSIFICATIONS:
        failure = _evidence_failure_for_classification(classification)
        return _outcome(
            r.STATUS_INVALID,
            failures=(failure,),
            reasons=(f"evidence.{classification}",),
            issues=revalidated.issues,
            affected=("evidence_bundle", "evidence_validation"),
            metadata=metadata,
        )
    if classification == EVIDENCE_INVALID_MALFORMED:
        if session is not None and session.status in {SESSION_STATUS_FAILED, SESSION_STATUS_INVALID}:
            return _outcome(
                r.STATUS_FAILED,
                failures=(r.FAILURE_EVIDENCE_INVALID,),
                reasons=("evidence.invalid",),
                issues=revalidated.issues,
                affected=("evidence_bundle", "evidence_validation"),
                metadata=metadata,
            )
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_EVIDENCE_TAMPERED,),
            reasons=("evidence.invalid_malformed",),
            issues=revalidated.issues,
            affected=("evidence_bundle", "evidence_validation"),
            metadata=metadata,
        )
    if classification == EVIDENCE_MISSING_RECORD:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_EVIDENCE_MISSING,),
            reasons=("evidence.missing",),
            issues=revalidated.issues,
            affected=("evidence_bundle", "evidence_validation", "session_result"),
            metadata=metadata,
        )
    if classification == EVIDENCE_INCOMPLETE:
        if session is not None and session.status in {
            SESSION_STATUS_PARTIAL,
            SESSION_STATUS_CANCELLED,
            SESSION_STATUS_DEADLINE_EXPIRED,
            SESSION_STATUS_EMPTY,
        }:
            trace_issues = _evidence_trace_issues(raw_bundle, revalidated, session)
            if trace_issues:
                codes = {issue.code for issue in trace_issues}
                failure = (
                    r.FAILURE_EVIDENCE_MISSING
                    if "evidence.missing" in codes
                    else r.FAILURE_EVIDENCE_DUPLICATE
                    if "evidence.duplicate" in codes
                    else r.FAILURE_EVIDENCE_UNTRACED
                    if "evidence.untraced" in codes
                    else r.FAILURE_IDENTITY_CONFLICT
                    if "identity.conflict" in codes
                    else r.FAILURE_EVIDENCE_MEASUREMENT_MISMATCH
                )
                return _outcome(
                    r.STATUS_INVALID,
                    failures=(failure,),
                    reasons=("evidence.traceability_invalid",),
                    issues=trace_issues,
                    affected=("evidence_bundle", "evidence_validation", "session_result"),
                    metadata=metadata,
                )
            return _outcome(
                r.STATUS_INCOMPLETE,
                failures=(r.FAILURE_EVIDENCE_INCOMPLETE,),
                reasons=("evidence.incomplete",),
                issues=revalidated.issues,
                affected=("evidence_bundle", "evidence_validation"),
                metadata=metadata,
            )
        if session is None:
            return _outcome(
                r.STATUS_INCOMPLETE,
                failures=(r.FAILURE_PREREQUISITE_INCOMPLETE,),
                reasons=("evidence.session_unavailable",),
                issues=revalidated.issues,
                affected=("evidence_bundle", "evidence_validation"),
                metadata=metadata,
            )
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_EVIDENCE_INCOMPLETE,),
            reasons=("evidence.complete_session_incomplete",),
            issues=revalidated.issues,
            affected=("evidence_bundle", "evidence_validation", "session_result"),
            metadata=metadata,
        )

    if classification != EVIDENCE_VALID_SYNTHETIC:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_EVIDENCE_TAMPERED,),
            reasons=("evidence.unexpected_classification",),
            issues=revalidated.issues,
            affected=("evidence_bundle", "evidence_validation"),
            metadata=metadata,
        )
    if session is None:
        return _outcome(
            r.STATUS_INCOMPLETE,
            failures=(r.FAILURE_PREREQUISITE_INCOMPLETE,),
            reasons=("evidence.session_unavailable",),
            issues=(
                _issue(
                    "evidence.session_unavailable",
                    "input.session_result",
                    "valid evidence cannot be cross-checked without the session result",
                ),
            ),
            affected=("evidence_bundle", "evidence_validation"),
            metadata=metadata,
        )
    if session.status != SESSION_STATUS_COMPLETE:
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_EVIDENCE_SESSION_INCONSISTENT,),
            reasons=("evidence.valid_for_incomplete_session",),
            issues=(
                _issue(
                    "evidence.valid_for_incomplete_session",
                    "input.session_result.status",
                    "valid_synthetic evidence conflicts with a non-complete session",
                ),
            ),
            affected=("evidence_bundle", "session_result"),
            metadata=metadata,
        )
    trace_issues = _evidence_trace_issues(raw_bundle, revalidated, session)
    if trace_issues:
        codes = {issue.code for issue in trace_issues}
        failure = (
            r.FAILURE_EVIDENCE_MISSING
            if "evidence.missing" in codes
            else r.FAILURE_EVIDENCE_DUPLICATE
            if "evidence.duplicate" in codes
            else r.FAILURE_EVIDENCE_UNTRACED
            if "evidence.untraced" in codes
            else r.FAILURE_IDENTITY_CONFLICT
            if "identity.conflict" in codes
            else r.FAILURE_EVIDENCE_MEASUREMENT_MISMATCH
        )
        return _outcome(
            r.STATUS_INVALID,
            failures=(failure,),
            reasons=("evidence.traceability_invalid",),
            issues=trace_issues,
            affected=("evidence_bundle", "evidence_validation", "session_result"),
            metadata=metadata,
        )
    return _outcome(r.STATUS_SATISFIED, issues=revalidated.issues, metadata=metadata)




def _report_session_issues(report: R3AcquisitionReport, session: SimulatedSessionResult) -> list[TelemetryIssue]:
    summary = report.session_summary
    issues: list[TelemetryIssue] = []
    checks = {
        "session_id": session.session_id,
        "status": session.status,
        "success": session.success,
        "request_count": session.request_count,
        "processed_count": session.processed_count,
        "success_count": session.success_count,
        "failure_count": session.failure_count,
        "cancelled_count": session.cancelled_count,
        "deadline_expired_count": session.deadline_expired_count,
        "resource_limited_count": session.resource_limited_count,
        "not_executed_count": session.not_executed_count,
    }
    contract = session.acquisition_session if isinstance(session.acquisition_session, AcquisitionSession) else None
    checks["contract_session_id"] = contract.session_id if contract is not None else None
    checks["contract_session_status"] = contract.status if contract is not None else None
    checks["contract_session_capture_origin"] = contract.capture_origin if contract is not None else None
    for name, expected in checks.items():
        if getattr(summary, name, None) != expected:
            code = "identity.conflict" if name in {"session_id", "contract_session_id"} else "report.session_inconsistent"
            issues.append(_issue(code, f"input.report.session_summary.{name}", "report session summary does not match supplied session result"))
    return issues


def _report_policy_issues(report: R3AcquisitionReport, session: SimulatedSessionResult) -> list[TelemetryIssue]:
    summary = report.policy_summary
    issues: list[TelemetryIssue] = []
    if summary.policy_id != session.policy_id:
        issues.append(_issue("identity.conflict", "input.report.policy_summary.policy_id", "report policy_id must match session"))
    if summary.policy_version != session.policy_version:
        issues.append(_issue("identity.conflict", "input.report.policy_summary.policy_version", "report policy_version must match session"))
    if summary.approval_id != session.approval_id:
        issues.append(_issue("identity.conflict", "input.report.policy_summary.approval_id", "report approval_id must match session"))
    expected: list[tuple[Any, ...]] = []
    for outcome in session.outcomes:
        read_result = getattr(outcome, "read_result", None)
        decision = getattr(read_result, "policy_decision", None) if read_result is not None else None
        if decision is None:
            continue
        expected.append(
            (
                outcome.request_id,
                decision.decision,
                decision.allowed,
                decision.policy_id,
                decision.policy_version,
                decision.approval_id,
                decision.approval_status,
                tuple(decision.reason_codes),
            )
        )
    actual = [
        (
            item.request_id,
            item.decision,
            item.allowed,
            item.policy_id,
            item.policy_version,
            item.approval_id,
            item.approval_status,
            tuple(item.reason_codes),
        )
        for item in summary.decisions
    ]
    if actual != expected:
        issues.append(_issue("report.policy_inconsistent", "input.report.policy_summary.decisions", "report policy decisions do not match session outcomes"))
    allowed_count = sum(1 for item in summary.decisions if item.allowed)
    denial_count = sum(
        1 for item in summary.decisions
        if item.decision == "denied" or (not item.allowed and "approval" not in item.decision)
    )
    approval_failure_count = sum(
        1 for item in summary.decisions
        if item.decision in {"approval_required", "approval_expired", "approval_revoked"}
        or any(code.startswith("approval.") for code in item.reason_codes)
    )
    if summary.allowed_count != allowed_count or summary.denial_count != denial_count or summary.approval_failure_count != approval_failure_count:
        issues.append(_issue("report.policy_inconsistent", "input.report.policy_summary", "report policy counts do not match decisions"))
    return issues


def _trace_reference_dict(trace: Any) -> dict[str, Any]:
    return {
        "claim_id": trace.claim_id,
        "claim_type": trace.claim_type,
        "subject_id": trace.subject_id,
        "evidence_ids": list(trace.evidence_ids),
        "complete": trace.complete,
    }


def _report_evidence_issues(
    report: R3AcquisitionReport,
    supplied: EvidenceValidationResult,
    raw_bundle: Mapping[str, Any],
) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = []
    summary = report.evidence_summary
    records = raw_bundle.get("records")
    record_count = len(records) if isinstance(records, (list, tuple)) else 0
    checks = {
        "bundle_id": raw_bundle.get("bundle_id"),
        "session_id": raw_bundle.get("session_id"),
        "classification": supplied.classification,
        "validation_valid": supplied.valid,
        "integrity_verified": supplied.integrity_verified,
        "digest_algorithm": supplied.digest_algorithm,
        "expected_digest": supplied.expected_digest,
        "actual_digest": supplied.actual_digest,
        "record_count": record_count,
        "claim_count": len(supplied.claim_traces),
    }
    for name, expected in checks.items():
        if getattr(summary, name, None) != expected:
            code = "identity.conflict" if name in {"bundle_id", "session_id", "actual_digest"} else "report.evidence_inconsistent"
            issues.append(_issue(code, f"input.report.evidence_summary.{name}", "report evidence summary does not match supplied evidence artifacts"))
    expected_refs = [_trace_reference_dict(trace) for trace in supplied.claim_traces]
    if [_trace_reference_dict(ref) for ref in report.claim_references] != expected_refs:
        issues.append(_issue("report.traceability_broken", "input.report.claim_references", "report claim references do not match supplied evidence claim traces"))
    if [_trace_reference_dict(ref) for ref in summary.claim_references] != expected_refs:
        issues.append(_issue("report.traceability_broken", "input.report.evidence_summary.claim_references", "evidence-summary claim references must match supplied evidence claim traces"))
    return issues



def _report_measurement_outcome_issues(
    report: R3AcquisitionReport,
    raw_bundle: Mapping[str, Any],
    session: SimulatedSessionResult,
) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = []
    records = raw_bundle.get("records")
    record_by_id = {
        record.get("evidence_id"): record
        for record in (records if isinstance(records, (list, tuple)) else ())
        if isinstance(record, Mapping) and isinstance(record.get("evidence_id"), str)
    }
    for index, summary in enumerate(report.measurement_summaries):
        path = f"input.report.measurement_summaries[{index}]"
        record = record_by_id.get(summary.evidence_id)
        if record is None:
            issues.append(_issue("report.traceability_broken", path, "reported measurement evidence_id does not exist in supplied bundle"))
            continue
        record_fields = {
            "session_id": summary.session_id,
            "device_id": summary.device_id,
            "source_id": summary.source_id,
            "metric": summary.metric,
            "timestamp": summary.timestamp,
            "value": summary.value,
            "unit": summary.unit,
            "status": summary.measurement_status,
            "provenance": summary.provenance,
        }
        for name, expected in record_fields.items():
            if record.get(name) != expected:
                code = "identity.conflict" if name == "session_id" else "report.traceability_broken"
                issues.append(_issue(code, f"{path}.{name}", "reported measurement does not match supplied evidence record"))
        expected_claim_ids = tuple(
            reference.claim_id
            for reference in report.claim_references
            if summary.evidence_id in reference.evidence_ids
        )
        if tuple(summary.claim_ids) != expected_claim_ids:
            issues.append(_issue("report.traceability_broken", f"{path}.claim_ids", "measurement claim_ids must match report claim references"))
        matches = [
            outcome
            for outcome in session.outcomes
            if outcome.success
            and outcome.measurement is not None
            and outcome.measurement.device_id == summary.device_id
            and outcome.measurement.source_id == summary.source_id
            and outcome.measurement.metric == summary.metric
            and outcome.measurement.timestamp == summary.timestamp
            and outcome.measurement.value == summary.value
            and outcome.measurement.unit == summary.unit
            and outcome.measurement.status == summary.measurement_status
            and outcome.measurement.provenance == summary.provenance == "synthetic"
            and outcome.request_id == summary.request_id
        ]
        if len(matches) != 1:
            issues.append(_issue("report.traceability_broken", path, "reported measurement must match exactly one successful session outcome"))
    if len(report.measurement_summaries) != len(session.measurements):
        issues.append(_issue("report.traceability_broken", "input.report.measurement_summaries", "reported measurement count must match session measurement count"))
    if len(report.outcome_summaries) != len(session.outcomes):
        issues.append(_issue("report.session_inconsistent", "input.report.outcome_summaries", "report outcome count must match session outcome count"))
        return issues
    for index, (summary, outcome) in enumerate(zip(report.outcome_summaries, session.outcomes)):
        path = f"input.report.outcome_summaries[{index}]"
        checks = {
            "request_id": outcome.request_id,
            "index": outcome.index,
            "status": outcome.status,
            "success": outcome.success,
            "device_id": outcome.device_id,
            "source_id": outcome.source_id,
            "metric": outcome.metric,
            "interface_id": outcome.interface_id,
            "measurement_present": outcome.measurement is not None,
            "failed_read_measurement_present": (not outcome.success and outcome.measurement is not None),
        }
        for name, expected in checks.items():
            if getattr(summary, name, None) != expected:
                issues.append(_issue("report.session_inconsistent", f"{path}.{name}", "report outcome summary does not match session outcome"))
        if outcome.success and outcome.measurement is not None:
            matching_measurements = [
                measurement
                for measurement in report.measurement_summaries
                if measurement.request_id == outcome.request_id
                and measurement.device_id == outcome.measurement.device_id
                and measurement.source_id == outcome.measurement.source_id
                and measurement.metric == outcome.measurement.metric
                and measurement.timestamp == outcome.measurement.timestamp
                and measurement.value == outcome.measurement.value
                and measurement.unit == outcome.measurement.unit
            ]
            if len(matching_measurements) != 1 or tuple(summary.evidence_ids) != (
                matching_measurements[0].evidence_id,
            ):
                issues.append(_issue("report.traceability_broken", f"{path}.evidence_ids", "successful outcome must trace to its unique measurement evidence"))
        elif tuple(summary.evidence_ids) != ():
            issues.append(_issue("report.traceability_broken", f"{path}.evidence_ids", "non-reported outcome cannot carry evidence ids"))
    return issues



def _report_limits(limits: ReadinessLimits) -> R3ReportLimits:
    return R3ReportLimits(
        max_outcomes=limits.max_report_outcomes,
        max_measurements=limits.max_report_measurements,
        max_evidence_records=limits.max_evidence_records,
        max_claims=limits.max_report_claims,
        max_metadata_size=limits.max_metadata_size,
        max_report_bytes=limits.max_assessment_bytes,
    )


def _report_classification_issues(
    report: R3AcquisitionReport,
    session: SimulatedSessionResult,
    supplied: EvidenceValidationResult,
) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = []
    if report.report_status == R3_REPORT_STATUS_INVALID:
        if report.outcome_classification != R3_OUTCOME_INVALID_REPORT:
            issues.append(_issue("report.session_inconsistent", "input.report.outcome_classification", "invalid report must use invalid_report"))
        return issues
    expected_classification = {
        SESSION_STATUS_COMPLETE: (
            R3_OUTCOME_COMPLETE_VALID
            if supplied.classification == EVIDENCE_VALID_SYNTHETIC
            else R3_OUTCOME_COMPLETE_EVIDENCE_ISSUE
        ),
        SESSION_STATUS_PARTIAL: R3_OUTCOME_PARTIAL,
        SESSION_STATUS_FAILED: R3_OUTCOME_FAILED,
        SESSION_STATUS_CANCELLED: R3_OUTCOME_CANCELLED,
        SESSION_STATUS_DEADLINE_EXPIRED: R3_OUTCOME_DEADLINE_EXPIRED,
        SESSION_STATUS_EMPTY: R3_OUTCOME_EMPTY,
        SESSION_STATUS_INVALID: R3_OUTCOME_INVALID_SESSION,
    }.get(session.status, R3_OUTCOME_INVALID_SESSION)
    if report.outcome_classification != expected_classification:
        issues.append(_issue("report.session_inconsistent", "input.report.outcome_classification", "report outcome_classification does not match session/evidence state"))
    expected_failures: set[str] = set()
    status_failure = {
        SESSION_STATUS_PARTIAL: "session.partial",
        SESSION_STATUS_FAILED: "session.failed",
        SESSION_STATUS_CANCELLED: "session.cancelled",
        SESSION_STATUS_DEADLINE_EXPIRED: "session.deadline_expired",
        SESSION_STATUS_EMPTY: "session.empty",
        SESSION_STATUS_INVALID: "session.invalid",
    }.get(session.status)
    if status_failure:
        expected_failures.add(status_failure)
    if report.policy_summary.denial_count:
        expected_failures.add("policy.denied")
    if report.policy_summary.approval_failure_count:
        expected_failures.add("approval.failure")
    evidence_failure = {
        EVIDENCE_INCOMPLETE: "evidence.incomplete",
        EVIDENCE_INVALID_MALFORMED: "evidence.invalid",
        EVIDENCE_FORGED_TRUST_CLAIM: "evidence.forged_trust_claim",
        EVIDENCE_DIGEST_MISMATCH: "evidence.digest_mismatch",
        EVIDENCE_MISSING_RECORD: "evidence.missing",
        EVIDENCE_CONFLICTING_IDENTITY: "evidence.conflicting_identity",
        EVIDENCE_INVALID_PROVENANCE: "evidence.invalid_provenance",
        EVIDENCE_STALE_OR_INCONSISTENT: "evidence.stale_or_inconsistent",
        EVIDENCE_UNVERIFIABLE: "evidence.unverifiable",
        EVIDENCE_RESOURCE_LIMIT_EXCEEDED: "report.resource_limit_exceeded",
        EVIDENCE_FUTURE_HARDWARE_ATTESTATION_REQUIRED: "evidence.unverifiable",
    }.get(supplied.classification)
    if supplied.classification != EVIDENCE_VALID_SYNTHETIC and evidence_failure:
        expected_failures.add(evidence_failure)
    for failure in sorted(expected_failures):
        if failure not in report.failure_classifications:
            issues.append(_issue("report.session_inconsistent", "input.report.failure_classifications", f"report is missing expected failure classification {failure!r}"))
    if (
        session.status == SESSION_STATUS_COMPLETE
        and supplied.classification == EVIDENCE_VALID_SYNTHETIC
        and report.failure_classifications
    ):
        issues.append(_issue("report.tampered", "input.report.failure_classifications", "complete valid report cannot carry failure classifications"))
    return issues



def evaluate_report(
    input_value: ValidationReadinessInput,
    limits: ReadinessLimits | None = None,
) -> AdapterOutcome:
    limits = limits or ReadinessLimits()
    report_value = input_value.artifact("report")
    if report_value is None:
        return _outcome(
            r.STATUS_MISSING,
            failures=(r.FAILURE_PREREQUISITE_MISSING,),
            missing=("report",),
        )
    validation = validate_r3_acquisition_report(
        report_value, limits=_report_limits(limits)
    )
    if not validation.valid or validation.report is None:
        if validation.classification == "forged_trust_claim":
            failure = r.FAILURE_REPORT_TAMPERED
        elif validation.classification == "resource_limit_exceeded":
            failure = r.FAILURE_RESOURCE_LIMIT
        elif validation.classification == "tampered":
            failure = r.FAILURE_REPORT_TAMPERED
        elif any(code in {"report.digest_mismatch", "report.id_mismatch"} for code in validation.reason_codes):
            failure = r.FAILURE_REPORT_TAMPERED
        elif any(issue.code.startswith("safety.") for issue in validation.issues):
            failure = r.FAILURE_SAFETY_FLAG_MODIFIED
        else:
            failure = r.FAILURE_REPORT_VALIDATION
        return _outcome(
            r.STATUS_INVALID,
            failures=(failure,),
            reasons=("report.validation_failed",),
            issues=validation.issues,
            affected=("report",),
            metadata={"classification": validation.classification},
        )
    report = validation.report
    dependencies = {
        "session_result": input_value.artifact("session_result"),
        "acquisition_session": input_value.artifact("acquisition_session"),
        "evidence_bundle": input_value.artifact("evidence_bundle"),
        "evidence_validation": input_value.artifact("evidence_validation"),
        "policy": input_value.artifact("policy"),
        "allowlist": input_value.artifact("allowlist"),
        "approval": input_value.artifact("approval"),
    }
    missing_dependencies = tuple(name for name, value in dependencies.items() if value is None)
    if missing_dependencies == ("acquisition_session",) and contract_session_not_applicable(input_value):
        missing_dependencies = ()
    if missing_dependencies:
        return _outcome(
            r.STATUS_INCOMPLETE,
            failures=(r.FAILURE_PREREQUISITE_INCOMPLETE,),
            reasons=("report.cross_check_unavailable",),
            issues=(
                _issue(
                    "report.cross_check_unavailable",
                    "input",
                    "report traceability cannot be fully verified without all prerequisites",
                ),
            ),
            missing=missing_dependencies,
            affected=("report",),
            metadata={
                "report_id": report.report_id,
                "report_digest": report.report_digest,
                "outcome_classification": report.outcome_classification,
            },
        )
    session_result = dependencies["session_result"]
    if not isinstance(session_result, SimulatedSessionResult):
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_REPORT_SESSION_INCONSISTENT,),
            reasons=("report.session_invalid",),
            issues=(
                _issue(
                    "report.session_invalid",
                    "input.session_result",
                    "report cross-check requires a SimulatedSessionResult",
                ),
            ),
            affected=("report", "session_result"),
        )
    supplied = dependencies["evidence_validation"]
    if not isinstance(supplied, EvidenceValidationResult):
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_REPORT_EVIDENCE_INCONSISTENT,),
            reasons=("report.evidence_validation_invalid",),
            issues=(
                _issue(
                    "report.evidence_validation_invalid",
                    "input.evidence_validation",
                    "report cross-check requires an EvidenceValidationResult",
                ),
            ),
            affected=("report", "evidence_validation"),
        )
    raw_bundle = _raw_payload(dependencies["evidence_bundle"])
    if not isinstance(raw_bundle, Mapping):
        return _outcome(
            r.STATUS_INVALID,
            failures=(r.FAILURE_REPORT_EVIDENCE_INCONSISTENT,),
            reasons=("report.evidence_bundle_invalid",),
            issues=(
                _issue(
                    "report.evidence_bundle_invalid",
                    "input.evidence_bundle",
                    "report cross-check requires an EvidenceBundle or mapping",
                ),
            ),
            affected=("report", "evidence_bundle"),
        )

    cross_issues: list[TelemetryIssue] = []
    cross_issues.extend(_report_session_issues(report, session_result))
    cross_issues.extend(_report_policy_issues(report, session_result))
    cross_issues.extend(_report_evidence_issues(report, supplied, raw_bundle))
    cross_issues.extend(
        _report_measurement_outcome_issues(report, raw_bundle, session_result)
    )
    cross_issues.extend(
        _report_classification_issues(report, session_result, supplied)
    )
    cross_issues = list(_dedupe_issues(cross_issues))
    if cross_issues:
        codes = {issue.code for issue in cross_issues}
        failures: list[str] = []
        if "identity.conflict" in codes:
            failures.append(r.FAILURE_REPORT_IDENTITY_MISMATCH)
        if "report.traceability_broken" in codes:
            failures.append(r.FAILURE_REPORT_TRACEABILITY)
        if "report.policy_inconsistent" in codes:
            failures.append(r.FAILURE_REPORT_POLICY_INCONSISTENT)
        if "report.evidence_inconsistent" in codes:
            failures.append(r.FAILURE_REPORT_EVIDENCE_INCONSISTENT)
        if "report.session_inconsistent" in codes:
            failures.append(r.FAILURE_REPORT_SESSION_INCONSISTENT)
        if "report.tampered" in codes:
            failures.append(r.FAILURE_REPORT_TAMPERED)
        if not failures:
            failures.append(r.FAILURE_REPORT_SESSION_INCONSISTENT)
        return _outcome(
            r.STATUS_INVALID,
            failures=failures,
            reasons=("report.cross_check_failed",),
            issues=cross_issues,
            affected=("report", "session_result", "evidence_bundle", "evidence_validation"),
            metadata={
                "report_id": report.report_id,
                "report_digest": report.report_digest,
                "outcome_classification": report.outcome_classification,
            },
        )
    metadata = {
        "report_id": report.report_id,
        "report_digest": report.report_digest,
        "report_status": report.report_status,
        "outcome_classification": report.outcome_classification,
        "measurement_count": len(report.measurement_summaries),
        "outcome_count": len(report.outcome_summaries),
        "claim_reference_count": len(report.claim_references),
    }
    if report.report_status == R3_REPORT_STATUS_INVALID:
        return _outcome(
            r.STATUS_FAILED,
            failures=(r.FAILURE_REPORT_NOT_READY,),
            reasons=("report.invalid_status",),
            affected=("report",),
            metadata=metadata,
        )
    if report.outcome_classification != R3_OUTCOME_COMPLETE_VALID:
        status = (
            r.STATUS_INCOMPLETE
            if report.outcome_classification
            in {R3_OUTCOME_PARTIAL, R3_OUTCOME_CANCELLED, R3_OUTCOME_DEADLINE_EXPIRED, R3_OUTCOME_EMPTY}
            else r.STATUS_FAILED
        )
        return _outcome(
            status,
            failures=(r.FAILURE_REPORT_NOT_READY,),
            reasons=("report.outcome_not_ready",),
            affected=("report",),
            metadata=metadata,
        )
    return _outcome(r.STATUS_SATISFIED, metadata=metadata)
