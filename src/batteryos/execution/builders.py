"""Deterministic builders for R4.0 requests, plans, rollback and authorization."""

from typing import Any

from batteryos.execution import reasons as r
from batteryos.execution.canonical import (
    seal_execution_plan,
    seal_execution_request,
    seal_rollback_plan,
)
from batteryos.execution.models import (
    ExecutionAuthorization,
    ExecutionPlan,
    ExecutionRequest,
    RollbackPlan,
    RollbackStep,
)
from batteryos.execution.registry import (
    ActionDefinition,
    get_action_definition,
    validate_request_against_registry,
)


class ExecutionBuildError(ValueError):
    """Raised when a deterministic execution artifact cannot be constructed."""

    def __init__(self, reason_codes: tuple[str, ...], message: str) -> None:
        super().__init__(message)
        self.reason_codes = tuple(dict.fromkeys(reason_codes))


def build_rollback_plan(
    action_id: str,
    *,
    timeout_seconds: float = 30.0,
    metadata: dict[str, Any] | None = None,
) -> RollbackPlan:
    definition = get_action_definition(action_id)
    if definition is None:
        raise ExecutionBuildError(
            ("execution.action_unknown",),
            f"unknown execution action {action_id!r}",
        )
    steps = tuple(
        RollbackStep(
            step_id=r.ROLLBACK_STEP_ID_PREFIX + template.step_suffix,
            description=template.description,
            target_kind=template.target_kind,
            verification_required=template.verification_required,
        )
        for template in definition.rollback_steps
    )
    plan = RollbackPlan(
        rollback_plan_id="",
        rollback_plan_digest="",
        action_id=action_id,
        reversibility=definition.reversibility,
        preconditions=("rollback_plan_present", "simulation_only_no_host_change"),
        steps=steps,
        verification_requirements=definition.verification_requirements,
        timeout_seconds=timeout_seconds,
        metadata=metadata or {},
    )
    return seal_rollback_plan(plan)


def build_execution_request(
    *,
    action_id: str,
    target_kind: str,
    target_id: str,
    scope: str,
    parameters: dict[str, Any],
    readiness_assessment_id: str,
    readiness_assessment_digest: str,
    report_id: str,
    report_digest: str,
    evidence_bundle_id: str,
    evidence_digest: str,
    policy_request_id: str,
    policy_id: str,
    policy_version: int,
    requested_timeout_seconds: float = 30.0,
    max_actions: int = 1,
    requested_mode: str = r.EXECUTION_MODE_SIMULATED,
    requester_label: str = "synthetic-fixture",
    created_at: str | None = None,
    expires_at: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> ExecutionRequest:
    validation = validate_request_against_registry(
        action_id,
        target_kind,
        target_id,
        scope,
        parameters,
        max_actions=max_actions,
        requested_mode=requested_mode,
        timeout_seconds=requested_timeout_seconds,
    )
    if not validation.valid:
        raise ExecutionBuildError(
            validation.reason_codes,
            "execution request is not permitted by the action registry",
        )
    request = ExecutionRequest(
        request_id="",
        request_digest="",
        action_id=action_id,
        target_kind=target_kind,
        target_id=target_id,
        scope=scope,
        readiness_assessment_id=readiness_assessment_id,
        readiness_assessment_digest=readiness_assessment_digest,
        report_id=report_id,
        report_digest=report_digest,
        evidence_bundle_id=evidence_bundle_id,
        evidence_digest=evidence_digest,
        policy_request_id=policy_request_id,
        policy_id=policy_id,
        policy_version=policy_version,
        parameters=dict(parameters),
        requested_timeout_seconds=requested_timeout_seconds,
        max_actions=max_actions,
        requested_mode=requested_mode,
        requester_label=requester_label,
        created_at=created_at,
        expires_at=expires_at,
        metadata=metadata or {},
    )
    return seal_execution_request(request)


def build_execution_plan(
    request: ExecutionRequest,
    *,
    created_at: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> ExecutionPlan:
    if not isinstance(request, ExecutionRequest):
        raise ExecutionBuildError(
            ("execution.input_invalid",),
            "request must be an ExecutionRequest",
        )
    definition = get_action_definition(request.action_id)
    if definition is None:
        raise ExecutionBuildError(
            ("execution.action_unknown",),
            f"unknown execution action {request.action_id!r}",
        )
    rollback_plan = build_rollback_plan(
        request.action_id,
        timeout_seconds=request.requested_timeout_seconds,
    )
    plan = ExecutionPlan(
        plan_id="",
        plan_digest="",
        request_id=request.request_id,
        request_digest=request.request_digest,
        action_id=request.action_id,
        target_kind=request.target_kind,
        target_id=request.target_id,
        scope=request.scope,
        parameters=dict(request.parameters),
        timeout_seconds=request.requested_timeout_seconds,
        max_actions=request.max_actions,
        rollback_plan=rollback_plan,
        prerequisite_checks=definition.prerequisites,
        created_at=created_at,
        metadata=metadata or {},
    )
    return seal_execution_plan(plan)


def build_execution_authorization(
    request: ExecutionRequest,
    plan: ExecutionPlan,
    *,
    authorization_id: str = "execution-authorization-1",
    status: str = r.APPROVAL_APPROVED,
    issued_by: str = "synthetic-authority",
    created_at: str | None = None,
    issued_at: str | None = None,
    valid_from: str | None = None,
    expires_at: str | None = None,
    revoked: bool = False,
    revoked_at: str | None = None,
    revocation_reason: str | None = None,
    max_actions: int | None = None,
    clock_assumption: str = r.AUTHORIZATION_CLOCK_ASSUMPTION_SIGNED_TRUSTED_TIME,
    metadata: dict[str, Any] | None = None,
) -> ExecutionAuthorization:
    if not isinstance(request, ExecutionRequest) or not isinstance(plan, ExecutionPlan):
        raise ExecutionBuildError(
            ("execution.input_invalid",),
            "request and plan must be execution models",
        )
    effective_issued_at = issued_at if issued_at is not None else created_at
    authorization = ExecutionAuthorization(
        authorization_id=authorization_id,
        request_id=request.request_id,
        request_digest=request.request_digest,
        plan_id=plan.plan_id,
        plan_digest=plan.plan_digest,
        report_id=request.report_id,
        report_digest=request.report_digest,
        evidence_bundle_id=request.evidence_bundle_id,
        evidence_digest=request.evidence_digest,
        readiness_assessment_id=request.readiness_assessment_id,
        readiness_assessment_digest=request.readiness_assessment_digest,
        policy_request_id=request.policy_request_id,
        policy_id=request.policy_id,
        policy_version=request.policy_version,
        issued_at=effective_issued_at,
        clock_assumption=clock_assumption,
        approved_action_ids=(plan.action_id,),
        approved_target_ids=(plan.target_id,),
        approved_scopes=(plan.scope,),
        max_actions=plan.max_actions if max_actions is None else max_actions,
        status=status,
        issued_by=issued_by,
        created_at=created_at,
        valid_from=valid_from,
        expires_at=expires_at,
        revoked=revoked,
        revoked_at=revoked_at,
        revocation_reason=revocation_reason,
        metadata=metadata or {},
    )
    from batteryos.execution.canonical import seal_execution_authorization

    return seal_execution_authorization(authorization)


def action_definition_or_error(action_id: str) -> ActionDefinition:
    definition = get_action_definition(action_id)
    if definition is None:
        raise ExecutionBuildError(
            ("execution.action_unknown",),
            f"unknown execution action {action_id!r}",
        )
    return definition
