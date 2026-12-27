"""Deterministic audit-event construction for R4.0 execution reports."""

from typing import Any

from batteryos.execution.canonical import seal_execution_audit_event
from batteryos.execution.models import ExecutionAuditEvent

AUDIT_REQUEST_RECEIVED = "request_received"
AUDIT_PLAN_VALIDATED = "plan_validated"
AUDIT_AUTHORIZATION_CHECKED = "authorization_checked"
AUDIT_PRECONDITION_EVALUATED = "precondition_evaluated"
AUDIT_STATE_TRANSITION = "state_transition"
AUDIT_SIMULATION_STARTED = "simulation_started"
AUDIT_SIMULATION_COMPLETED = "simulation_completed"
AUDIT_RECOVERY_EVALUATED = "recovery_evaluated"
AUDIT_INPUT_REJECTED = "input_rejected"

AUDIT_EVENT_TYPES = (
    AUDIT_REQUEST_RECEIVED,
    AUDIT_PLAN_VALIDATED,
    AUDIT_AUTHORIZATION_CHECKED,
    AUDIT_PRECONDITION_EVALUATED,
    AUDIT_STATE_TRANSITION,
    AUDIT_SIMULATION_STARTED,
    AUDIT_SIMULATION_COMPLETED,
    AUDIT_RECOVERY_EVALUATED,
    AUDIT_INPUT_REJECTED,
)


def build_audit_event(
    *,
    sequence: int,
    event_type: str,
    state: str | None,
    message: str,
    request_id: str | None = None,
    plan_id: str | None = None,
    reason_codes: tuple[str, ...] = (),
    timestamp: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> ExecutionAuditEvent:
    event = ExecutionAuditEvent(
        event_id="",
        event_digest="",
        sequence=sequence,
        event_type=event_type,
        state=state,
        message=message,
        request_id=request_id,
        plan_id=plan_id,
        reason_codes=tuple(reason_codes),
        timestamp=timestamp,
        metadata=metadata or {},
    )
    return seal_execution_audit_event(event)


def transition_event(
    *,
    sequence: int,
    transition: Any,
    timestamp: str | None = None,
) -> ExecutionAuditEvent:
    return build_audit_event(
        sequence=sequence,
        event_type=AUDIT_STATE_TRANSITION,
        state=getattr(transition, "to_state", None),
        message=(
            f"state transition {getattr(transition, 'from_state', None)!r} -> "
            f"{getattr(transition, 'to_state', None)!r}"
        ),
        reason_codes=(getattr(transition, "reason_code", ""),),
        timestamp=timestamp,
        metadata={"transition_sequence": getattr(transition, "sequence", None)},
    )
