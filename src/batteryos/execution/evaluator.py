"""Deterministic R4.0 controlled-execution simulation orchestrator."""

from typing import Any

from batteryos.execution import reasons as r
from batteryos.execution.audit import (
    AUDIT_AUTHORIZATION_CHECKED,
    AUDIT_INPUT_REJECTED,
    AUDIT_PLAN_VALIDATED,
    AUDIT_PRECONDITION_EVALUATED,
    AUDIT_RECOVERY_EVALUATED,
    AUDIT_REQUEST_RECEIVED,
    AUDIT_SIMULATION_COMPLETED,
    AUDIT_SIMULATION_STARTED,
    AUDIT_STATE_TRANSITION,
    build_audit_event,
)
from batteryos.execution.canonical import (
    canonical_execution_report_text,
    seal_execution_report,
    seal_execution_result,
)
from batteryos.execution.limits import (
    ExecutionLimits,
    validate_execution_limits,
)
from batteryos.execution.models import (
    ExecutionArchitectureInput,
    ExecutionAuthorization,
    ExecutionPlan,
    ExecutionPreconditionResult,
    ExecutionReport,
    ExecutionRequest,
    ExecutionResult,
    ExecutionStateTransition,
)
from batteryos.execution.preconditions import evaluate_execution_preconditions
from batteryos.execution.rollback import build_recovery_proposal
from batteryos.execution.simulation import DEFAULT_SIMULATION_BACKEND
from batteryos.execution.state_machine import transition
from batteryos.execution.validation import (
    validate_execution_authorization,
    validate_execution_plan,
    validate_execution_request,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _unique(values: Any) -> tuple[str, ...]:
    return tuple(dict.fromkeys(value for value in values if value))


def _dedupe_issues(issues: list[TelemetryIssue]) -> tuple[TelemetryIssue, ...]:
    unique: dict[tuple[str, str, str, str], TelemetryIssue] = {}
    for issue in issues:
        unique.setdefault((issue.code, issue.severity, issue.path, issue.message), issue)
    return tuple(unique.values())


def _safe_field(value: Any, name: str) -> Any:
    if value is None:
        return None
    if hasattr(value, name):
        return getattr(value, name)
    if isinstance(value, dict):
        return value.get(name)
    return None


def _request_model(input_value: Any, limits: ExecutionLimits) -> ExecutionRequest | None:
    value = _safe_field(input_value, "execution_request")
    if isinstance(value, ExecutionRequest):
        return value
    validation = validate_execution_request(value, limits=limits)
    return validation.artifact


def _plan_model(input_value: Any, limits: ExecutionLimits) -> ExecutionPlan | None:
    value = _safe_field(input_value, "execution_plan")
    if isinstance(value, ExecutionPlan):
        return value
    validation = validate_execution_plan(value, limits=limits)
    return validation.artifact


def _authorization_model(
    input_value: Any, limits: ExecutionLimits
) -> ExecutionAuthorization | None:
    value = _safe_field(input_value, "execution_authorization")
    if value is None:
        return None
    if isinstance(value, ExecutionAuthorization):
        return value
    validation = validate_execution_authorization(value, limits=limits)
    return validation.artifact


def _invalid_precondition(
    reason_code: str,
    message: str,
    *,
    failure: str = r.FAILURE_INPUT_INVALID,
) -> ExecutionPreconditionResult:
    return ExecutionPreconditionResult(
        passed=False,
        input_valid=False,
        failure_classifications=(failure,),
        reason_codes=(reason_code,),
        issues=(_issue(reason_code, "execution_input", message),),
        checked_conditions=(),
        metadata={"input_valid": False},
    )


def _build_invalid_report(
    input_value: Any,
    precondition: ExecutionPreconditionResult,
    limits: ExecutionLimits,
    *,
    scenario_reason: str | None = None,
    timestamp: str | None = None,
) -> ExecutionReport:
    request = None
    plan = None
    auth = None
    if isinstance(input_value, ExecutionArchitectureInput):
        request = _request_model(input_value, limits)
        plan = _plan_model(input_value, limits)
        auth = _authorization_model(input_value, limits)
    failures = precondition.failure_classifications or (r.FAILURE_INPUT_INVALID,)
    reasons = _unique(
        precondition.reason_codes
        if precondition.reason_codes
        else ("precondition.input_invalid",)
    )
    issues = list(precondition.issues)
    if scenario_reason is not None:
        reasons = _unique((*reasons, scenario_reason))
        issues = list(
            _dedupe_issues(
                issues
                + [_issue(scenario_reason, "simulation", "simulation scenario is invalid")]
            )
        )
    events: list[Any] = []
    if limits.max_audit_events >= 1:
        events.append(
            build_audit_event(
                sequence=1,
                event_type=AUDIT_INPUT_REJECTED,
                state=None,
                message="execution input rejected before simulation",
                request_id=getattr(request, "request_id", None),
                plan_id=getattr(plan, "plan_id", None),
                reason_codes=tuple(reasons),
                timestamp=timestamp,
            )
        )
    report = ExecutionReport(
        report_id="",
        report_digest="",
        report_status=r.REPORT_STATUS_INVALID,
        outcome_classification=r.OUTCOME_INVALID_INPUT,
        request_id=getattr(request, "request_id", None),
        request_digest=getattr(request, "request_digest", None),
        plan_id=getattr(plan, "plan_id", None),
        plan_digest=getattr(plan, "plan_digest", None),
        authorization_id=getattr(auth, "authorization_id", None),
        readiness_assessment_id=getattr(request, "readiness_assessment_id", None),
        readiness_assessment_digest=getattr(request, "readiness_assessment_digest", None),
        upstream_report_id=getattr(request, "report_id", None),
        upstream_report_digest=getattr(request, "report_digest", None),
        evidence_bundle_id=getattr(request, "evidence_bundle_id", None),
        evidence_digest=getattr(request, "evidence_digest", None),
        policy_request_id=getattr(request, "policy_request_id", None),
        policy_id=getattr(request, "policy_id", None),
        policy_version=getattr(request, "policy_version", None),
        authorization_status=getattr(auth, "status", None),
        precondition_result=precondition,
        state_history=(),
        execution_result=None,
        simulated_outcome=None,
        rollback_plan=getattr(plan, "rollback_plan", None),
        recovery_proposal=None,
        audit_events=tuple(events),
        failure_classifications=tuple(failures),
        reason_codes=tuple(reasons),
        issues=tuple(issues[: limits.max_issues]),
        created_at=timestamp,
        metadata={"simulated": True, "real_execution_performed": False},
    )
    return seal_execution_report(report)



def _add_event(
    events: list[Any],
    limits: ExecutionLimits,
    *,
    event_type: str,
    state: str | None,
    message: str,
    request_id: str | None,
    plan_id: str | None,
    reason_codes: tuple[str, ...] = (),
    timestamp: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> None:
    if len(events) >= limits.max_audit_events:
        return
    events.append(
        build_audit_event(
            sequence=len(events) + 1,
            event_type=event_type,
            state=state,
            message=message,
            request_id=request_id,
            plan_id=plan_id,
            reason_codes=reason_codes,
            timestamp=timestamp,
            metadata=metadata or {},
        )
    )


def _add_transition_event(
    events: list[Any],
    limits: ExecutionLimits,
    transition_item: ExecutionStateTransition,
    *,
    request_id: str | None,
    plan_id: str | None,
    timestamp: str | None,
) -> None:
    _add_event(
        events,
        limits,
        event_type=AUDIT_STATE_TRANSITION,
        state=transition_item.to_state,
        message=f"state transition {transition_item.from_state!r} -> {transition_item.to_state!r}",
        request_id=request_id,
        plan_id=plan_id,
        reason_codes=(transition_item.reason_code,),
        timestamp=timestamp,
        metadata={"transition_sequence": transition_item.sequence},
    )


def _seal_report_size_checked(
    report: ExecutionReport,
    input_value: Any,
    limits: ExecutionLimits,
) -> ExecutionReport:
    sealed = seal_execution_report(report)
    try:
        encoded_size = len(canonical_execution_report_text(sealed).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        encoded_size = limits.max_report_bytes + 1
    if encoded_size > limits.max_report_bytes:
        return _build_invalid_report(
            input_value,
            _invalid_precondition(
                "execution.resource_limit_exceeded",
                "sealed execution report exceeds configured canonical byte limit",
                failure=r.FAILURE_RESOURCE_LIMIT,
            ),
            limits,
            timestamp=getattr(input_value, "evaluation_time", None),
        )
    return sealed



def _precondition_failure_report(
    input_value: ExecutionArchitectureInput,
    precondition: ExecutionPreconditionResult,
    limits: ExecutionLimits,
) -> ExecutionReport:
    request = _request_model(input_value, limits)
    plan = _plan_model(input_value, limits)
    auth = _authorization_model(input_value, limits)
    if request is None or plan is None:
        return _build_invalid_report(
            input_value,
            _invalid_precondition(
                "precondition.execution_model_invalid",
                "request/plan model is unavailable for precondition failure report",
            ),
            limits,
            timestamp=input_value.evaluation_time,
        )
    timestamp = input_value.evaluation_time
    failures = set(precondition.failure_classifications)
    reasons = set(precondition.reason_codes)
    expired = bool(failures & {r.FAILURE_APPROVAL_EXPIRED}) or bool(
        {"approval.expired", "precondition.request_expired"} & reasons
    )
    pending = auth is None or any(
        failure in failures
        for failure in (r.FAILURE_APPROVAL_MISSING, r.FAILURE_APPROVAL_PENDING)
    )
    binding_failures = {
        r.FAILURE_APPROVAL_MISSING,
        r.FAILURE_APPROVAL_PENDING,
        r.FAILURE_APPROVAL_DENIED,
        r.FAILURE_APPROVAL_EXPIRED,
        r.FAILURE_APPROVAL_REVOKED,
        r.FAILURE_APPROVAL_MISMATCH,
    }
    approved_binding = (
        auth is not None
        and auth.status == r.APPROVAL_APPROVED
        and not (failures & binding_failures)
    )
    history: list[ExecutionStateTransition] = []

    def add_transition(from_state: str, to_state: str, reason_code: str) -> None:
        history.append(
            transition(
                from_state,
                to_state,
                sequence=len(history) + 1,
                reason_code=reason_code,
                timestamp=timestamp,
            )
        )

    add_transition(
        r.STATE_PROPOSED, r.STATE_AWAITING_APPROVAL, "execution.proposal_accepted"
    )
    if expired:
        add_transition(
            r.STATE_AWAITING_APPROVAL, r.STATE_EXPIRED, "execution.expired"
        )
        final_state = r.STATE_EXPIRED
    elif pending:
        final_state = r.STATE_AWAITING_APPROVAL
    elif approved_binding:
        add_transition(
            r.STATE_AWAITING_APPROVAL, r.STATE_APPROVED, "approval.approved"
        )
        add_transition(
            r.STATE_APPROVED,
            r.STATE_PRECONDITION_FAILED,
            "precondition.failed",
        )
        final_state = r.STATE_PRECONDITION_FAILED
    else:
        add_transition(
            r.STATE_AWAITING_APPROVAL,
            r.STATE_PRECONDITION_FAILED,
            "precondition.failed",
        )
        final_state = r.STATE_PRECONDITION_FAILED

    transition_reasons = tuple(item.reason_code for item in history if item.reason_code)
    all_reasons = _unique((*precondition.reason_codes, *transition_reasons))
    events: list[Any] = []
    _add_event(
        events,
        limits,
        event_type=AUDIT_REQUEST_RECEIVED,
        state=r.STATE_PROPOSED,
        message="execution proposal received",
        request_id=request.request_id,
        plan_id=plan.plan_id,
        reason_codes=("execution.proposal_received",),
        timestamp=timestamp,
    )
    _add_event(
        events,
        limits,
        event_type=AUDIT_PLAN_VALIDATED,
        state=r.STATE_PROPOSED,
        message="execution plan validated for simulation-only architecture",
        request_id=request.request_id,
        plan_id=plan.plan_id,
        reason_codes=("execution.plan_validated",),
        timestamp=timestamp,
    )
    for item in history:
        _add_transition_event(
            events,
            limits,
            item,
            request_id=request.request_id,
            plan_id=plan.plan_id,
            timestamp=timestamp,
        )
    _add_event(
        events,
        limits,
        event_type=AUDIT_AUTHORIZATION_CHECKED,
        state=r.STATE_AWAITING_APPROVAL,
        message="execution authorization evaluated",
        request_id=request.request_id,
        plan_id=plan.plan_id,
        reason_codes=tuple(precondition.reason_codes),
        timestamp=timestamp,
        metadata={"authorization_status": auth.status if auth is not None else None},
    )
    _add_event(
        events,
        limits,
        event_type=AUDIT_PRECONDITION_EVALUATED,
        state=final_state,
        message="execution preconditions failed closed",
        request_id=request.request_id,
        plan_id=plan.plan_id,
        reason_codes=tuple(precondition.reason_codes),
        timestamp=timestamp,
        metadata={
            "passed": False,
            "checked_condition_count": len(precondition.checked_conditions),
        },
    )

    execution_result = None
    if final_state != r.STATE_AWAITING_APPROVAL:
        execution_result = seal_execution_result(
            ExecutionResult(
                result_id="",
                result_digest="",
                request_id=request.request_id,
                plan_id=plan.plan_id,
                authorization_id=auth.authorization_id if auth is not None else None,
                final_state=final_state,
                simulated_outcome=None,
                state_history=tuple(history),
                failure_classifications=precondition.failure_classifications,
                reason_codes=all_reasons,
                issues=precondition.issues,
                metadata={
                    "simulated": True,
                    "simulation_started": False,
                    "real_execution_performed": False,
                },
            )
        )
    report = ExecutionReport(
        report_id="",
        report_digest="",
        report_status=r.REPORT_STATUS_VALID,
        outcome_classification=r.execution_outcome_for_state(final_state),
        request_id=request.request_id,
        request_digest=request.request_digest,
        plan_id=plan.plan_id,
        plan_digest=plan.plan_digest,
        authorization_id=auth.authorization_id if auth is not None else None,
        readiness_assessment_id=request.readiness_assessment_id,
        readiness_assessment_digest=request.readiness_assessment_digest,
        upstream_report_id=request.report_id,
        upstream_report_digest=request.report_digest,
        evidence_bundle_id=request.evidence_bundle_id,
        evidence_digest=request.evidence_digest,
        policy_request_id=request.policy_request_id,
        policy_id=request.policy_id,
        policy_version=request.policy_version,
        authorization_status=auth.status if auth is not None else None,
        precondition_result=precondition,
        state_history=tuple(history),
        execution_result=execution_result,
        simulated_outcome=None,
        rollback_plan=plan.rollback_plan,
        recovery_proposal=None,
        audit_events=tuple(events),
        failure_classifications=precondition.failure_classifications,
        reason_codes=all_reasons,
        issues=precondition.issues,
        created_at=timestamp,
        metadata={
            "simulated": True,
            "simulation_started": False,
            "real_execution_performed": False,
            "execution_backend": "disabled_not_invoked",
        },
    )
    return _seal_report_size_checked(report, input_value, limits)



def _simulation_report(
    input_value: ExecutionArchitectureInput,
    precondition: ExecutionPreconditionResult,
    limits: ExecutionLimits,
    *,
    scenario: str,
    cancellation_requested: bool,
) -> ExecutionReport:
    request = _request_model(input_value, limits)
    plan = _plan_model(input_value, limits)
    auth = _authorization_model(input_value, limits)
    if request is None or plan is None or auth is None:
        return _build_invalid_report(
            input_value,
            _invalid_precondition(
                "precondition.execution_model_invalid",
                "request/plan/authorization model is unavailable for simulation report",
            ),
            limits,
            timestamp=input_value.evaluation_time,
        )
    timestamp = input_value.evaluation_time
    history: list[ExecutionStateTransition] = []

    def add_transition(from_state: str, to_state: str, reason_code: str) -> None:
        history.append(
            transition(
                from_state,
                to_state,
                sequence=len(history) + 1,
                reason_code=reason_code,
                timestamp=timestamp,
            )
        )

    add_transition(
        r.STATE_PROPOSED, r.STATE_AWAITING_APPROVAL, "execution.proposal_accepted"
    )
    add_transition(
        r.STATE_AWAITING_APPROVAL, r.STATE_APPROVED, "approval.approved"
    )
    add_transition(
        r.STATE_APPROVED, r.STATE_READY_FOR_SIMULATION, "precondition.passed"
    )
    add_transition(
        r.STATE_READY_FOR_SIMULATION, r.STATE_SIMULATING, "simulation.started"
    )
    outcome = DEFAULT_SIMULATION_BACKEND.simulate(
        request,
        plan,
        scenario=scenario,
        cancellation_requested=cancellation_requested,
        timestamp=timestamp,
    )
    final_state = {
        r.SIMULATED_OUTCOME_SUCCESS: r.STATE_SIMULATED,
        r.SIMULATED_OUTCOME_FAILURE: r.STATE_FAILED,
        r.SIMULATED_OUTCOME_TIMEOUT: r.STATE_TIMED_OUT,
        r.SIMULATED_OUTCOME_CANCELLED: r.STATE_CANCELLED,
    }[outcome.outcome_status]
    add_transition(
        r.STATE_SIMULATING,
        final_state,
        outcome.reason_codes[0] if outcome.reason_codes else "simulation.completed",
    )
    recovery = build_recovery_proposal(plan, outcome, timestamp=timestamp)
    failures: list[str] = []
    if outcome.outcome_status == r.SIMULATED_OUTCOME_FAILURE:
        failures.append(r.FAILURE_SIMULATION_FAILED)
    elif outcome.outcome_status == r.SIMULATED_OUTCOME_TIMEOUT:
        failures.append(r.FAILURE_SIMULATION_TIMEOUT)
    elif outcome.outcome_status == r.SIMULATED_OUTCOME_CANCELLED:
        failures.append(r.FAILURE_SIMULATION_CANCELLED)
    if recovery.status in {r.RECOVERY_INCOMPLETE, r.RECOVERY_FAILED}:
        failures.append(r.FAILURE_RECOVERY_INCOMPLETE)
    failure_tuple = _unique(failures)
    reason_codes = _unique(
        (
            *outcome.reason_codes,
            *recovery.reason_codes,
            *(item.reason_code for item in history if item.reason_code),
        )
    )
    issues = list(recovery.issues)
    if outcome.outcome_status == r.SIMULATED_OUTCOME_FAILURE:
        issues.append(
            _issue(r.REASON_SIMULATION_INJECTED_FAILURE, "simulation", "simulated execution failure was injected deterministically")
        )
    elif outcome.outcome_status == r.SIMULATED_OUTCOME_TIMEOUT:
        issues.append(
            _issue(r.REASON_SIMULATION_TIMEOUT, "simulation", "simulated execution timeout was injected deterministically")
        )
    elif outcome.outcome_status == r.SIMULATED_OUTCOME_CANCELLED:
        issues.append(
            _issue(r.REASON_SIMULATION_CANCELLED, "simulation", "simulated execution was cancelled deterministically")
        )
    issue_tuple = _dedupe_issues(issues)[: limits.max_issues]
    execution_result = seal_execution_result(
        ExecutionResult(
            result_id="",
            result_digest="",
            request_id=request.request_id,
            plan_id=plan.plan_id,
            authorization_id=auth.authorization_id,
            final_state=final_state,
            simulated_outcome=outcome,
            state_history=tuple(history),
            failure_classifications=failure_tuple,
            reason_codes=reason_codes,
            issues=issue_tuple,
            metadata={
                "simulated": True,
                "simulation_backend": "in_memory_deterministic",
                "real_execution_performed": False,
                "scenario": scenario,
            },
        )
    )

    events: list[Any] = []
    _add_event(
        events,
        limits,
        event_type=AUDIT_REQUEST_RECEIVED,
        state=r.STATE_PROPOSED,
        message="execution proposal received",
        request_id=request.request_id,
        plan_id=plan.plan_id,
        reason_codes=("execution.proposal_received",),
        timestamp=timestamp,
    )
    _add_event(
        events,
        limits,
        event_type=AUDIT_PLAN_VALIDATED,
        state=r.STATE_PROPOSED,
        message="execution plan validated for simulation-only architecture",
        request_id=request.request_id,
        plan_id=plan.plan_id,
        reason_codes=("execution.plan_validated",),
        timestamp=timestamp,
    )
    _add_transition_event(
        events,
        limits,
        history[0],
        request_id=request.request_id,
        plan_id=plan.plan_id,
        timestamp=timestamp,
    )
    _add_event(
        events,
        limits,
        event_type=AUDIT_AUTHORIZATION_CHECKED,
        state=r.STATE_AWAITING_APPROVAL,
        message="execution authorization approved and exactly bound",
        request_id=request.request_id,
        plan_id=plan.plan_id,
        reason_codes=("approval.approved",),
        timestamp=timestamp,
        metadata={"authorization_status": auth.status},
    )
    _add_transition_event(
        events,
        limits,
        history[1],
        request_id=request.request_id,
        plan_id=plan.plan_id,
        timestamp=timestamp,
    )
    _add_event(
        events,
        limits,
        event_type=AUDIT_PRECONDITION_EVALUATED,
        state=r.STATE_APPROVED,
        message="all execution preconditions passed for simulation",
        request_id=request.request_id,
        plan_id=plan.plan_id,
        reason_codes=("precondition.passed",),
        timestamp=timestamp,
        metadata={
            "passed": True,
            "checked_condition_count": len(precondition.checked_conditions),
        },
    )
    _add_transition_event(
        events,
        limits,
        history[2],
        request_id=request.request_id,
        plan_id=plan.plan_id,
        timestamp=timestamp,
    )
    _add_transition_event(
        events,
        limits,
        history[3],
        request_id=request.request_id,
        plan_id=plan.plan_id,
        timestamp=timestamp,
    )
    _add_event(
        events,
        limits,
        event_type=AUDIT_SIMULATION_STARTED,
        state=r.STATE_SIMULATING,
        message="deterministic simulation backend started",
        request_id=request.request_id,
        plan_id=plan.plan_id,
        reason_codes=("simulation.started",),
        timestamp=timestamp,
        metadata={
            "simulation_backend": "in_memory_deterministic",
            "real_execution_available": False,
        },
    )
    _add_transition_event(
        events,
        limits,
        history[4],
        request_id=request.request_id,
        plan_id=plan.plan_id,
        timestamp=timestamp,
    )
    _add_event(
        events,
        limits,
        event_type=AUDIT_SIMULATION_COMPLETED,
        state=final_state,
        message="deterministic simulation backend completed",
        request_id=request.request_id,
        plan_id=plan.plan_id,
        reason_codes=outcome.reason_codes,
        timestamp=timestamp,
        metadata={
            "outcome_status": outcome.outcome_status,
            "success": outcome.success,
            "real_execution_performed": False,
        },
    )
    _add_event(
        events,
        limits,
        event_type=AUDIT_RECOVERY_EVALUATED,
        state=final_state,
        message="rollback/recovery proposal evaluated without real recovery",
        request_id=request.request_id,
        plan_id=plan.plan_id,
        reason_codes=recovery.reason_codes,
        timestamp=timestamp,
        metadata={
            "recovery_status": recovery.status,
            "reversibility": recovery.reversibility,
            "real_rollback_performed": False,
        },
    )
    report = ExecutionReport(
        report_id="",
        report_digest="",
        report_status=r.REPORT_STATUS_VALID,
        outcome_classification=outcome.outcome_status,
        request_id=request.request_id,
        request_digest=request.request_digest,
        plan_id=plan.plan_id,
        plan_digest=plan.plan_digest,
        authorization_id=auth.authorization_id,
        readiness_assessment_id=request.readiness_assessment_id,
        readiness_assessment_digest=request.readiness_assessment_digest,
        upstream_report_id=request.report_id,
        upstream_report_digest=request.report_digest,
        evidence_bundle_id=request.evidence_bundle_id,
        evidence_digest=request.evidence_digest,
        policy_request_id=request.policy_request_id,
        policy_id=request.policy_id,
        policy_version=request.policy_version,
        authorization_status=auth.status,
        precondition_result=precondition,
        state_history=tuple(history),
        execution_result=execution_result,
        simulated_outcome=outcome,
        rollback_plan=plan.rollback_plan,
        recovery_proposal=recovery,
        audit_events=tuple(events),
        failure_classifications=failure_tuple,
        reason_codes=reason_codes,
        issues=issue_tuple,
        created_at=timestamp,
        metadata={
            "simulated": True,
            "simulation_started": True,
            "simulation_backend": "in_memory_deterministic",
            "real_execution_performed": False,
            "execution_backend": "disabled_not_invoked",
            "scenario": scenario,
        },
    )
    return _seal_report_size_checked(report, input_value, limits)



def evaluate_controlled_execution(
    input_value: Any,
    *,
    scenario: str = r.SCENARIO_SUCCESS,
    cancellation_requested: bool = False,
    limits: ExecutionLimits | None = None,
) -> ExecutionReport:
    """Deterministically evaluate and simulate an R4.0 execution proposal."""
    effective_limits = limits if limits is not None else ExecutionLimits()
    valid_limits, limit_issues = validate_execution_limits(effective_limits)
    if not valid_limits:
        return _build_invalid_report(
            input_value,
            ExecutionPreconditionResult(
                passed=False,
                input_valid=False,
                failure_classifications=(r.FAILURE_RESOURCE_LIMIT,),
                reason_codes=("execution.limits_invalid",),
                issues=tuple(limit_issues),
                checked_conditions=(),
                metadata={"input_valid": False},
            ),
            ExecutionLimits(),
            timestamp=getattr(input_value, "evaluation_time", None),
        )
    try:
        precondition = evaluate_execution_preconditions(
            input_value, limits=effective_limits
        )
        if not precondition.input_valid:
            return _build_invalid_report(
                input_value,
                precondition,
                effective_limits,
                timestamp=getattr(input_value, "evaluation_time", None),
            )
        if not precondition.passed:
            return _precondition_failure_report(
                input_value, precondition, effective_limits
            )
        if scenario not in r.SIMULATION_SCENARIOS:
            return _build_invalid_report(
                input_value,
                _invalid_precondition(
                    r.REASON_SIMULATION_INVALID_SCENARIO,
                    "simulation scenario must be one of success/failure/timeout/cancelled",
                ),
                effective_limits,
                timestamp=getattr(input_value, "evaluation_time", None),
            )
        return _simulation_report(
            input_value,
            precondition,
            effective_limits,
            scenario=scenario,
            cancellation_requested=bool(cancellation_requested),
        )
    except Exception as error:
        return _build_invalid_report(
            input_value,
            _invalid_precondition(
                "precondition.component_error",
                f"execution evaluation failed closed: {type(error).__name__}",
                failure=r.FAILURE_COMPONENT_ERROR,
            ),
            ExecutionLimits(),
            timestamp=getattr(input_value, "evaluation_time", None),
        )


run_simulated_execution = evaluate_controlled_execution
