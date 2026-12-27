"""Read-only traceability helpers for R4.0 execution artifacts."""

from typing import Any

from batteryos.execution import reasons as r
from batteryos.execution.models import (
    ExecutionAuthorization,
    ExecutionPlan,
    ExecutionReport,
    ExecutionRequest,
)


def execution_request_reference(request: ExecutionRequest) -> dict[str, Any]:
    return {
        "request_id": request.request_id,
        "request_digest": request.request_digest,
        "action_id": request.action_id,
        "target_kind": request.target_kind,
        "target_id": request.target_id,
        "scope": request.scope,
        "readiness_assessment_id": request.readiness_assessment_id,
        "readiness_assessment_digest": request.readiness_assessment_digest,
        "report_id": request.report_id,
        "report_digest": request.report_digest,
        "evidence_bundle_id": request.evidence_bundle_id,
        "evidence_digest": request.evidence_digest,
        "policy_request_id": request.policy_request_id,
        "policy_id": request.policy_id,
        "policy_version": request.policy_version,
        "real_execution_available": False,
    }


def execution_plan_reference(plan: ExecutionPlan) -> dict[str, Any]:
    return {
        "plan_id": plan.plan_id,
        "plan_digest": plan.plan_digest,
        "request_id": plan.request_id,
        "request_digest": plan.request_digest,
        "action_id": plan.action_id,
        "timeout_seconds": plan.timeout_seconds,
        "max_actions": plan.max_actions,
        "rollback_plan_id": (
            plan.rollback_plan.rollback_plan_id
            if plan.rollback_plan is not None
            else None
        ),
        "real_execution_available": False,
    }


def execution_authorization_reference(
    authorization: ExecutionAuthorization,
) -> dict[str, Any]:
    return {
        "authorization_id": authorization.authorization_id,
        "status": authorization.status,
        "request_id": authorization.request_id,
        "request_digest": authorization.request_digest,
        "plan_id": authorization.plan_id,
        "plan_digest": authorization.plan_digest,
        "expires_at": authorization.expires_at,
        "revoked": authorization.revoked,
        "grants_os_privileges": False,
        "real_execution_available": False,
    }


def execution_report_traceability(report: ExecutionReport) -> dict[str, Any]:
    """Return a deterministic compact trace of report references."""
    return {
        "report_id": report.report_id,
        "report_digest": report.report_digest,
        "report_status": report.report_status,
        "outcome_classification": report.outcome_classification,
        "request_id": report.request_id,
        "plan_id": report.plan_id,
        "authorization_id": report.authorization_id,
        "readiness_assessment_id": report.readiness_assessment_id,
        "readiness_assessment_digest": report.readiness_assessment_digest,
        "upstream_report_id": report.upstream_report_id,
        "upstream_report_digest": report.upstream_report_digest,
        "evidence_bundle_id": report.evidence_bundle_id,
        "evidence_digest": report.evidence_digest,
        "policy_request_id": report.policy_request_id,
        "policy_id": report.policy_id,
        "policy_version": report.policy_version,
        "execution_result_id": (
            report.execution_result.result_id
            if report.execution_result is not None
            else None
        ),
        "simulated_outcome_id": (
            report.simulated_outcome.outcome_id
            if report.simulated_outcome is not None
            else None
        ),
        "audit_event_count": len(report.audit_events),
        "state_count": len(report.state_history),
        "simulation_only": True,
        "real_execution_available": False,
        "execution_performed": False,
        "limitation": r.EXECUTION_LIMITATION_NOTE,
    }
