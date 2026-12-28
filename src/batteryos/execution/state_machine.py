"""Explicit R4.0 execution state machine with simulation-only terminal states."""

from collections.abc import Mapping
from typing import Any

from batteryos.execution import reasons as r
from batteryos.execution.models import ExecutionStateTransition

VALID_TRANSITIONS: Mapping[str, tuple[str, ...]] = {
    r.STATE_PROPOSED: (
        r.STATE_AWAITING_APPROVAL,
        r.STATE_CANCELLED,
    ),
    r.STATE_AWAITING_APPROVAL: (
        r.STATE_APPROVED,
        r.STATE_PRECONDITION_FAILED,
        r.STATE_CANCELLED,
        r.STATE_EXPIRED,
    ),
    r.STATE_APPROVED: (
        r.STATE_READY_FOR_SIMULATION,
        r.STATE_PRECONDITION_FAILED,
        r.STATE_CANCELLED,
        r.STATE_EXPIRED,
    ),
    r.STATE_READY_FOR_SIMULATION: (
        r.STATE_SIMULATING,
        r.STATE_CANCELLED,
        r.STATE_EXPIRED,
    ),
    r.STATE_SIMULATING: (
        r.STATE_SIMULATED,
        r.STATE_FAILED,
        r.STATE_CANCELLED,
        r.STATE_EXPIRED,
        r.STATE_TIMED_OUT,
    ),
    r.STATE_PRECONDITION_FAILED: (),
    r.STATE_SIMULATED: (),
    r.STATE_CANCELLED: (),
    r.STATE_EXPIRED: (),
    r.STATE_TIMED_OUT: (),
    r.STATE_FAILED: (),
    r.STATE_COMPLETED: (),
}


class InvalidExecutionTransition(ValueError):
    """Raised when an illegal execution state transition is attempted."""

    def __init__(self, reason_code: str, message: str) -> None:
        super().__init__(message)
        self.reason_code = reason_code
        self.failure_classification = r.FAILURE_STATE_ILLEGAL_TRANSITION


def transition_rejection_reason(current_state: Any, next_state: Any) -> str | None:
    """Return an explicit rejection reason for an illegal transition, else None."""
    if next_state == r.STATE_COMPLETED:
        return r.REASON_REAL_COMPLETION_DISABLED
    if current_state not in r.EXECUTION_STATES:
        return r.REASON_ILLEGAL_TRANSITION
    if next_state not in r.EXECUTION_STATES:
        return r.REASON_ILLEGAL_TRANSITION
    if current_state in r.TERMINAL_STATES:
        return r.REASON_ILLEGAL_TRANSITION
    if next_state not in VALID_TRANSITIONS.get(current_state, ()):
        return r.REASON_ILLEGAL_TRANSITION
    return None


def is_valid_transition(current_state: Any, next_state: Any) -> bool:
    return transition_rejection_reason(current_state, next_state) is None


def transition(
    current_state: str,
    next_state: str,
    *,
    sequence: int,
    reason_code: str = "",
    timestamp: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> ExecutionStateTransition:
    """Create a validated state transition or reject it explicitly."""
    rejection = transition_rejection_reason(current_state, next_state)
    if rejection is not None:
        raise InvalidExecutionTransition(
            rejection,
            f"illegal execution transition {current_state!r} -> {next_state!r}: {rejection}",
        )
    return ExecutionStateTransition(
        sequence=sequence,
        from_state=current_state,
        to_state=next_state,
        reason_code=reason_code,
        timestamp=timestamp,
        metadata=metadata or {},
    )


def state_is_terminal(state: str) -> bool:
    return state in r.TERMINAL_STATES


def state_is_simulated_terminal(state: str) -> bool:
    return state in r.SIMULATED_TERMINAL_STATES


def transition_table_to_dict() -> dict[str, list[str]]:
    return {
        state: list(VALID_TRANSITIONS.get(state, ()))
        for state in r.EXECUTION_STATES
    }
