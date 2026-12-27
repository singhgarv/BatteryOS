"""Exact-binding offline authorization checks for R4.0 execution proposals."""

from dataclasses import dataclass
from typing import Any

from batteryos.acquisition_policy.validation import _timestamp_moment
from batteryos.execution import reasons as r
from batteryos.execution.models import (
    ExecutionAuthorization,
    ExecutionPlan,
    ExecutionRequest,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.trust.models import (
    TRUST_REASON_AUTH_EXPIRED,
    TRUST_REASON_AUTH_REQUEST_REUSE,
    TRUST_REASON_AUTH_REVOKED,
    TRUST_REASON_AUTH_TIME_INCONSISTENT,
    TRUST_REASON_AUTH_TIME_MISSING,
    TRUST_REASON_AUTH_UPSTREAM_MISMATCH,
)
from batteryos.trust.provenance import verify_trusted_time


@dataclass(frozen=True)
class AuthorizationEvaluation:
    passed: bool
    failure_classifications: tuple[str, ...] = ()
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    metadata: dict[str, Any] | None = None


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def evaluate_execution_authorization(
    authorization: Any,
    request: Any,
    plan: Any,
    *,
    evaluation_time: str | None,
    trust_store: Any = None,
    trusted_time: Any = None,
) -> AuthorizationEvaluation:
    if not isinstance(authorization, ExecutionAuthorization):
        return AuthorizationEvaluation(
            False,
            (r.FAILURE_APPROVAL_MISSING,),
            ("approval.missing",),
            (_issue("approval.missing", "execution_authorization", "execution authorization is missing or invalid"),),
        )
    if not isinstance(request, ExecutionRequest) or not isinstance(plan, ExecutionPlan):
        return AuthorizationEvaluation(
            False,
            (r.FAILURE_APPROVAL_MISMATCH,),
            ("approval.binding_invalid",),
            (_issue("approval.binding_invalid", "execution_authorization", "request/plan required for authorization binding"),),
        )
    failures: list[str] = []
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []

    def binding_mismatch(code: str, path: str, message: str) -> None:
        failures.append(r.FAILURE_APPROVAL_MISMATCH)
        reasons.append("approval.binding_mismatch")
        issues.append(_issue(code, path, message))

    if authorization.request_id != request.request_id:
        binding_mismatch("approval.request_id_mismatch", "execution_authorization.request_id", "authorization must bind exact request_id")
        reasons.append(TRUST_REASON_AUTH_REQUEST_REUSE)
    if authorization.request_digest != request.request_digest:
        binding_mismatch("approval.request_digest_mismatch", "execution_authorization.request_digest", "authorization must bind exact request_digest")
        reasons.append(TRUST_REASON_AUTH_REQUEST_REUSE)
    if authorization.plan_id != plan.plan_id:
        binding_mismatch("approval.plan_id_mismatch", "execution_authorization.plan_id", "authorization must bind exact plan_id")
    if authorization.plan_digest != plan.plan_digest:
        binding_mismatch("approval.plan_digest_mismatch", "execution_authorization.plan_digest", "authorization must bind exact plan_digest")
    upstream_checks = (
        ("report_id", request.report_id, authorization.report_id),
        ("report_digest", request.report_digest, authorization.report_digest),
        ("evidence_bundle_id", request.evidence_bundle_id, authorization.evidence_bundle_id),
        ("evidence_digest", request.evidence_digest, authorization.evidence_digest),
        ("readiness_assessment_id", request.readiness_assessment_id, authorization.readiness_assessment_id),
        ("readiness_assessment_digest", request.readiness_assessment_digest, authorization.readiness_assessment_digest),
        ("policy_request_id", request.policy_request_id, authorization.policy_request_id),
        ("policy_id", request.policy_id, authorization.policy_id),
        ("policy_version", request.policy_version, authorization.policy_version),
    )
    for name, expected, actual in upstream_checks:
        if actual != expected:
            binding_mismatch(
                "approval.upstream_mismatch",
                f"execution_authorization.{name}",
                f"authorization {name} must match request upstream binding",
            )
            reasons.append(TRUST_REASON_AUTH_UPSTREAM_MISMATCH)
    if tuple(authorization.approved_action_ids) != (plan.action_id,):
        binding_mismatch("approval.action_scope_mismatch", "execution_authorization.approved_action_ids", "authorization must approve exactly the plan action")
    if tuple(authorization.approved_target_ids) != (plan.target_id,):
        binding_mismatch("approval.target_scope_mismatch", "execution_authorization.approved_target_ids", "authorization must approve exactly the plan target")
    if tuple(authorization.approved_scopes) != (plan.scope,):
        binding_mismatch("approval.scope_mismatch", "execution_authorization.approved_scopes", "authorization must approve exactly the plan scope")
    if isinstance(authorization.max_actions, bool) or not isinstance(authorization.max_actions, int) or authorization.max_actions < 1:
        binding_mismatch("approval.action_limit_invalid", "execution_authorization.max_actions", "authorization action limit must be >= 1")
    elif authorization.max_actions < plan.max_actions:
        binding_mismatch("approval.action_limit_exceeded", "execution_authorization.max_actions", "authorization limit is below plan max_actions")

    trusted_time_result = verify_trusted_time(
        trusted_time,
        trust_store=trust_store,
        expected_evaluation_time=evaluation_time,
    )
    if not trusted_time_result.valid:
        failures.append(r.FAILURE_PRECONDITION_FAILED)
        reasons.extend(trusted_time_result.reason_codes or ("v03.trusted_time.missing",))
        issues.extend(trusted_time_result.issues)

    if authorization.revoked or authorization.status == r.APPROVAL_REVOKED:
        failures.append(r.FAILURE_APPROVAL_REVOKED)
        reasons.append("approval.revoked")
        reasons.append(TRUST_REASON_AUTH_REVOKED)
        issues.append(_issue("approval.revoked", "execution_authorization.status", "authorization is revoked"))
    elif authorization.status == r.APPROVAL_EXPIRED:
        failures.append(r.FAILURE_APPROVAL_EXPIRED)
        reasons.append("approval.expired")
        reasons.append(TRUST_REASON_AUTH_EXPIRED)
        issues.append(_issue("approval.expired", "execution_authorization.status", "authorization status is expired"))
    elif authorization.status == r.APPROVAL_DENIED:
        failures.append(r.FAILURE_APPROVAL_DENIED)
        reasons.append("approval.denied")
        issues.append(_issue("approval.denied", "execution_authorization.status", "authorization was denied"))
    elif authorization.status == r.APPROVAL_NOT_REQUESTED:
        failures.append(r.FAILURE_APPROVAL_MISSING)
        reasons.append("approval.not_requested")
        issues.append(_issue("approval.not_requested", "execution_authorization.status", "authorization was not requested"))
    elif authorization.status == r.APPROVAL_PENDING:
        failures.append(r.FAILURE_APPROVAL_PENDING)
        reasons.append("approval.pending")
        issues.append(_issue("approval.pending", "execution_authorization.status", "authorization is pending"))
    elif authorization.status != r.APPROVAL_APPROVED:
        failures.append(r.FAILURE_APPROVAL_MISMATCH)
        reasons.append("approval.status_invalid")
        issues.append(_issue("approval.status_invalid", "execution_authorization.status", "unsupported authorization status"))
    elif evaluation_time is None:
        failures.append(r.FAILURE_APPROVAL_EXPIRED)
        reasons.append("approval.evaluation_time_missing")
        issues.append(_issue("approval.evaluation_time_missing", "evaluation_time", "evaluation_time is required to verify approval validity"))
    else:
        moment = _timestamp_moment(evaluation_time)
        if moment is None:
            failures.append(r.FAILURE_APPROVAL_EXPIRED)
            reasons.append("approval.evaluation_time_invalid")
            issues.append(_issue("approval.evaluation_time_invalid", "evaluation_time", "evaluation_time must be timezone-aware ISO-8601"))
        else:
            issued_at = _timestamp_moment(authorization.issued_at) if authorization.issued_at else None
            valid_from = _timestamp_moment(authorization.valid_from) if authorization.valid_from else None
            expires_at = _timestamp_moment(authorization.expires_at) if authorization.expires_at else None
            if issued_at is None or valid_from is None or expires_at is None:
                failures.append(r.FAILURE_APPROVAL_MISMATCH)
                reasons.append(TRUST_REASON_AUTH_TIME_MISSING)
                issues.append(
                    _issue(
                        "approval.time_missing",
                        "execution_authorization.validity",
                        "issued_at, valid_from and expires_at are required for approved authorization",
                    )
                )
            else:
                if valid_from < issued_at or expires_at < valid_from:
                    failures.append(r.FAILURE_APPROVAL_MISMATCH)
                    reasons.append(TRUST_REASON_AUTH_TIME_INCONSISTENT)
                    issues.append(
                        _issue(
                            "approval.time_inconsistent",
                            "execution_authorization.validity",
                            "authorization issued_at/valid_from/expires_at ordering is inconsistent",
                        )
                    )
                if moment < issued_at:
                    failures.append(r.FAILURE_APPROVAL_PENDING)
                    reasons.append("approval.future_dated")
                    reasons.append(TRUST_REASON_AUTH_TIME_INCONSISTENT)
                    issues.append(
                        _issue(
                            "approval.future_dated",
                            "execution_authorization.issued_at",
                            "authorization issued_at is in the future",
                        )
                    )
                if moment < valid_from:
                    failures.append(r.FAILURE_APPROVAL_PENDING)
                    reasons.append("approval.not_yet_valid")
                    issues.append(_issue("approval.not_yet_valid", "execution_authorization.valid_from", "authorization is not yet valid at evaluation time"))
                if moment > expires_at:
                    failures.append(r.FAILURE_APPROVAL_EXPIRED)
                    reasons.append("approval.expired")
                    reasons.append(TRUST_REASON_AUTH_EXPIRED)
                    issues.append(_issue("approval.expired", "execution_authorization.expires_at", "authorization is expired at evaluation time"))
    passed = not failures and trusted_time_result.valid
    return AuthorizationEvaluation(
        passed,
        tuple(dict.fromkeys(failures)),
        tuple(dict.fromkeys(reasons)),
        tuple(issues),
        {
            "authorization_id": authorization.authorization_id,
            "authorization_digest": authorization.authorization_digest,
            "status": authorization.status,
            "trusted_time_verified": trusted_time_result.valid,
            "trusted_time_source": trusted_time_result.trusted_time_source,
            "clock_assumption": authorization.clock_assumption,
        },
    )
