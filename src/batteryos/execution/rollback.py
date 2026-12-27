"""Rollback/recovery proposal modelling for R4.0; no real recovery exists."""

from typing import Any

from batteryos.execution import reasons as r
from batteryos.execution.canonical import _digest
from batteryos.execution.models import (
    ExecutionPlan,
    RecoveryProposal,
    RollbackPlan,
    SimulatedActionOutcome,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue


def build_recovery_proposal(
    plan: ExecutionPlan,
    outcome: SimulatedActionOutcome | None = None,
    *,
    timestamp: str | None = None,
) -> RecoveryProposal:
    rollback_plan = plan.rollback_plan
    status = r.RECOVERY_NOT_REQUIRED
    steps = ()
    verification_required: tuple[str, ...] = ()
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    reversibility = (
        rollback_plan.reversibility
        if isinstance(rollback_plan, RollbackPlan)
        else r.REVERSIBILITY_UNKNOWN
    )
    if outcome is not None and outcome.success:
        reasons.append(r.REASON_RECOVERY_NOT_REQUIRED)
    elif not isinstance(rollback_plan, RollbackPlan) or not rollback_plan.steps:
        status = r.RECOVERY_FAILED
        reasons.append("recovery.rollback_plan_missing")
        issues.append(
            TelemetryIssue(
                "recovery.rollback_plan_missing",
                "error",
                "recovery",
                "rollback plan is missing or has no conceptual steps",
            )
        )
    elif reversibility in {
        r.REVERSIBILITY_IRREVERSIBLE,
        r.REVERSIBILITY_UNKNOWN,
    }:
        status = r.RECOVERY_FAILED
        reasons.append("recovery.reversibility_unsupported")
        issues.append(
            TelemetryIssue(
                "recovery.reversibility_unsupported",
                "error",
                "recovery.reversibility",
                "irreversible or unknown reversibility cannot be recovered in architecture-only mode",
            )
        )
    elif reversibility == r.REVERSIBILITY_PARTIALLY_REVERSIBLE:
        status = r.RECOVERY_INCOMPLETE
        steps = rollback_plan.steps
        verification_required = rollback_plan.verification_requirements
        reasons.extend(
            (r.REASON_RECOVERY_PROPOSED, r.REASON_RECOVERY_INCOMPLETE)
        )
        issues.append(
            TelemetryIssue(
                r.REASON_RECOVERY_INCOMPLETE,
                "error",
                "recovery.verification",
                "partially reversible proposal requires manual verification; recovery is incomplete",
            )
        )
    else:
        status = r.RECOVERY_PROPOSED
        steps = rollback_plan.steps
        verification_required = rollback_plan.verification_requirements
        reasons.append(r.REASON_RECOVERY_PROPOSED)

    payload = {
        "plan_id": plan.plan_id,
        "action_id": plan.action_id,
        "status": status,
        "reversibility": reversibility,
        "step_ids": [step.step_id for step in steps],
        "verification_required": list(verification_required),
        "reason_codes": reasons,
        "timestamp": timestamp,
    }
    try:
        recovery_id = r.RECOVERY_ID_PREFIX + _digest(payload)[:24]
    except (TypeError, ValueError):
        recovery_id = r.RECOVERY_ID_PREFIX + "invalid"
    return RecoveryProposal(
        recovery_id=recovery_id,
        plan_id=plan.plan_id,
        action_id=plan.action_id,
        status=status,
        reversibility=reversibility,
        steps=steps,
        verification_required=verification_required,
        reason_codes=tuple(reasons),
        issues=tuple(issues),
        metadata={
            "simulation_only": True,
            "real_rollback_performed": False,
            "rollback_plan_id": (
                rollback_plan.rollback_plan_id
                if isinstance(rollback_plan, RollbackPlan)
                else None
            ),
            "timestamp": timestamp,
        },
    )


def rollback_plan_summary(plan: RollbackPlan | None) -> dict[str, Any]:
    if not isinstance(plan, RollbackPlan):
        return {"present": False}
    return {
        "present": True,
        "rollback_plan_id": plan.rollback_plan_id,
        "reversibility": plan.reversibility,
        "step_count": len(plan.steps),
        "verification_requirements": list(plan.verification_requirements),
    }
