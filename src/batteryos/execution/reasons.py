"""R4.0 controlled-execution states, classifications, limits and safety notes.

R4.0 is architecture-only and simulation-only. These constants describe
proposal/simulation semantics and never authorize OS, device, host, hardware,
service, kernel, power-management or system-control operations.
"""

from collections.abc import Iterable

EXECUTION_ARCHITECTURE_SCOPE = "r4_0_controlled_execution_architecture_only"
REAL_EXECUTION_AVAILABLE = False
SIMULATION_ONLY = True
EXECUTION_REQUEST_ID_PREFIX = "execution_request_"
EXECUTION_PLAN_ID_PREFIX = "execution_plan_"
EXECUTION_RESULT_ID_PREFIX = "execution_result_"
EXECUTION_REPORT_ID_PREFIX = "execution_report_"
EXECUTION_EVENT_ID_PREFIX = "execution_event_"
EXECUTION_ROLLBACK_ID_PREFIX = "execution_rollback_"
ROLLBACK_STEP_ID_PREFIX = "execution_rollback_step_"
RECOVERY_ID_PREFIX = "execution_recovery_"
SIMULATED_OUTCOME_ID_PREFIX = "execution_simulated_outcome_"

EXECUTION_LIMITATION_NOTE = (
    "R4.0 is an offline, architecture-only controlled-execution design and "
    "simulation. It validates proposals, approvals, preconditions, state "
    "transitions and synthetic outcomes only. It never executes real host, "
    "filesystem, USB/device/hardware, OS, service, kernel, firmware, bootloader, "
    "power-management or system-control actions. A simulated outcome never "
    "means real execution occurred, and real_execution_available remains false."
)
EXECUTION_BOUNDARY_NOTE = (
    "The real execution backend is unavailable, disabled and non-operational. "
    "No configuration switch, approval, readiness result or simulation outcome "
    "can enable it in R4.0. Any future live-execution phase requires separate "
    "architecture, security, rollback and authorization review."
)

EXECUTION_REQUEST_KIND = "batteryos_execution_request"
EXECUTION_PLAN_KIND = "batteryos_execution_plan"
EXECUTION_AUTHORIZATION_KIND = "batteryos_execution_authorization"
EXECUTION_PRECONDITION_KIND = "batteryos_execution_precondition_result"
EXECUTION_TRANSITION_KIND = "batteryos_execution_state_transition"
EXECUTION_AUDIT_EVENT_KIND = "batteryos_execution_audit_event"
SIMULATED_OUTCOME_KIND = "batteryos_simulated_action_outcome"
EXECUTION_RESULT_KIND = "batteryos_execution_result"
EXECUTION_REPORT_KIND = "batteryos_execution_report"
EXECUTION_VALIDATION_KIND = "batteryos_execution_validation_result"
ROLLBACK_PLAN_KIND = "batteryos_execution_rollback_plan"
ROLLBACK_STEP_KIND = "batteryos_execution_rollback_step"
RECOVERY_PROPOSAL_KIND = "batteryos_execution_recovery_proposal"
DISABLED_EXECUTION_KIND = "batteryos_disabled_execution_attempt_result"
EXECUTION_SCHEMA_VERSION = 1

STATE_PROPOSED = "proposed"
STATE_AWAITING_APPROVAL = "awaiting_approval"
STATE_APPROVED = "approved"
STATE_PRECONDITION_FAILED = "precondition_failed"
STATE_READY_FOR_SIMULATION = "ready_for_simulation"
STATE_SIMULATING = "simulating"
STATE_SIMULATED = "simulated"
STATE_CANCELLED = "cancelled"
STATE_EXPIRED = "expired"
STATE_TIMED_OUT = "timed_out"
STATE_FAILED = "failed"
STATE_COMPLETED = "completed"
EXECUTION_STATES = (
    STATE_PROPOSED,
    STATE_AWAITING_APPROVAL,
    STATE_APPROVED,
    STATE_PRECONDITION_FAILED,
    STATE_READY_FOR_SIMULATION,
    STATE_SIMULATING,
    STATE_SIMULATED,
    STATE_CANCELLED,
    STATE_EXPIRED,
    STATE_TIMED_OUT,
    STATE_FAILED,
    STATE_COMPLETED,
)
TERMINAL_STATES = (
    STATE_PRECONDITION_FAILED,
    STATE_SIMULATED,
    STATE_CANCELLED,
    STATE_EXPIRED,
    STATE_TIMED_OUT,
    STATE_FAILED,
    STATE_COMPLETED,
)
SIMULATED_TERMINAL_STATES = (
    STATE_PRECONDITION_FAILED,
    STATE_SIMULATED,
    STATE_CANCELLED,
    STATE_EXPIRED,
    STATE_TIMED_OUT,
    STATE_FAILED,
)

EXECUTION_MODE_SIMULATED = "simulated"
EXECUTION_MODES = (EXECUTION_MODE_SIMULATED,)

SCENARIO_SUCCESS = "success"
SCENARIO_FAILURE = "failure"
SCENARIO_TIMEOUT = "timeout"
SCENARIO_CANCELLED = "cancelled"
SIMULATION_SCENARIOS = (
    SCENARIO_SUCCESS,
    SCENARIO_FAILURE,
    SCENARIO_TIMEOUT,
    SCENARIO_CANCELLED,
)

SIMULATED_OUTCOME_SUCCESS = "simulated_success"
SIMULATED_OUTCOME_FAILURE = "simulated_failure"
SIMULATED_OUTCOME_TIMEOUT = "simulated_timeout"
SIMULATED_OUTCOME_CANCELLED = "simulated_cancelled"
SIMULATED_OUTCOME_STATUSES = (
    SIMULATED_OUTCOME_SUCCESS,
    SIMULATED_OUTCOME_FAILURE,
    SIMULATED_OUTCOME_TIMEOUT,
    SIMULATED_OUTCOME_CANCELLED,
)

REVERSIBILITY_FULLY_REVERSIBLE = "fully_reversible"
REVERSIBILITY_PARTIALLY_REVERSIBLE = "partially_reversible"
REVERSIBILITY_IRREVERSIBLE = "irreversible"
REVERSIBILITY_UNKNOWN = "unknown"
REVERSIBILITY_CLASSIFICATIONS = (
    REVERSIBILITY_FULLY_REVERSIBLE,
    REVERSIBILITY_PARTIALLY_REVERSIBLE,
    REVERSIBILITY_IRREVERSIBLE,
    REVERSIBILITY_UNKNOWN,
)
ROLLBACK_ALLOWED_REVERSIBILITY = (
    REVERSIBILITY_FULLY_REVERSIBLE,
    REVERSIBILITY_PARTIALLY_REVERSIBLE,
)

RISK_LOW = "low"
RISK_MEDIUM = "medium"
RISK_HIGH = "high"
RISK_CRITICAL = "critical"
RISK_CLASSIFICATIONS = (RISK_LOW, RISK_MEDIUM, RISK_HIGH, RISK_CRITICAL)

APPROVAL_NOT_REQUESTED = "not_requested"
APPROVAL_PENDING = "pending"
APPROVAL_APPROVED = "approved"
APPROVAL_DENIED = "denied"
APPROVAL_EXPIRED = "expired"
APPROVAL_REVOKED = "revoked"
APPROVAL_STATUSES = (
    APPROVAL_NOT_REQUESTED,
    APPROVAL_PENDING,
    APPROVAL_APPROVED,
    APPROVAL_DENIED,
    APPROVAL_EXPIRED,
    APPROVAL_REVOKED,
)
AUTHORIZATION_CLOCK_ASSUMPTION_SIGNED_TRUSTED_TIME = "signed_trusted_time_required"
AUTHORIZATION_CLOCK_ASSUMPTIONS = (
    AUTHORIZATION_CLOCK_ASSUMPTION_SIGNED_TRUSTED_TIME,
)

RECOVERY_NOT_REQUIRED = "not_required"
RECOVERY_PROPOSED = "proposed"
RECOVERY_COMPLETE = "complete"
RECOVERY_INCOMPLETE = "incomplete"
RECOVERY_FAILED = "failed"
RECOVERY_STATUSES = (
    RECOVERY_NOT_REQUIRED,
    RECOVERY_PROPOSED,
    RECOVERY_COMPLETE,
    RECOVERY_INCOMPLETE,
    RECOVERY_FAILED,
)

REPORT_STATUS_VALID = "valid"
REPORT_STATUS_INVALID = "invalid"
REPORT_STATUSES = (REPORT_STATUS_VALID, REPORT_STATUS_INVALID)

OUTCOME_SIMULATED_SUCCESS = "simulated_success"
OUTCOME_SIMULATED_FAILURE = "simulated_failure"
OUTCOME_SIMULATED_TIMEOUT = "simulated_timeout"
OUTCOME_SIMULATED_CANCELLED = "simulated_cancelled"
OUTCOME_AWAITING_APPROVAL = "awaiting_approval"
OUTCOME_PRECONDITION_FAILED = "precondition_failed"
OUTCOME_EXPIRED = "expired"
OUTCOME_INVALID_INPUT = "invalid_input"
OUTCOME_CLASSIFICATIONS = (
    OUTCOME_SIMULATED_SUCCESS,
    OUTCOME_SIMULATED_FAILURE,
    OUTCOME_SIMULATED_TIMEOUT,
    OUTCOME_SIMULATED_CANCELLED,
    OUTCOME_AWAITING_APPROVAL,
    OUTCOME_PRECONDITION_FAILED,
    OUTCOME_EXPIRED,
    OUTCOME_INVALID_INPUT,
)

PRECONDITION_READINESS_VALID = "precondition.readiness_valid"
PRECONDITION_READINESS_READY = "precondition.readiness_ready"
PRECONDITION_REPORT_INTEGRITY = "precondition.report_integrity"
PRECONDITION_EVIDENCE_INTEGRITY = "precondition.evidence_integrity"
PRECONDITION_POLICY_ALLOWED = "precondition.policy_allowed"
PRECONDITION_IDENTITY_AGREEMENT = "precondition.identity_agreement"
PRECONDITION_REQUEST_PLAN_MATCH = "precondition.request_plan_match"
PRECONDITION_ACTION_ALLOWED = "precondition.action_allowed"
PRECONDITION_APPROVAL_STATE = "precondition.approval_state"
PRECONDITION_APPROVAL_BINDING = "precondition.approval_binding"
PRECONDITION_APPROVAL_EXPIRY = "precondition.approval_expiry"
PRECONDITION_RESOURCE_LIMITS = "precondition.resource_limits"
PRECONDITION_TIMEOUT = "precondition.timeout"
PRECONDITION_ROLLBACK_PLAN = "precondition.rollback_plan"
PRECONDITION_SAFETY_INVARIANTS = "precondition.safety_invariants"
PRECONDITION_REAL_EXECUTION_BOUNDARY = "precondition.real_execution_boundary"
PRECONDITION_TRUSTED_TIME = "precondition.trusted_time"
PRECONDITION_PROVENANCE = "precondition.provenance"
PRECONDITION_READINESS_RECOMPUTATION = "precondition.readiness_recomputation"
PRECONDITION_IDS = (
    PRECONDITION_READINESS_VALID,
    PRECONDITION_READINESS_READY,
    PRECONDITION_REPORT_INTEGRITY,
    PRECONDITION_EVIDENCE_INTEGRITY,
    PRECONDITION_POLICY_ALLOWED,
    PRECONDITION_TRUSTED_TIME,
    PRECONDITION_PROVENANCE,
    PRECONDITION_READINESS_RECOMPUTATION,
    PRECONDITION_IDENTITY_AGREEMENT,
    PRECONDITION_REQUEST_PLAN_MATCH,
    PRECONDITION_ACTION_ALLOWED,
    PRECONDITION_APPROVAL_STATE,
    PRECONDITION_APPROVAL_BINDING,
    PRECONDITION_APPROVAL_EXPIRY,
    PRECONDITION_RESOURCE_LIMITS,
    PRECONDITION_TIMEOUT,
    PRECONDITION_ROLLBACK_PLAN,
    PRECONDITION_SAFETY_INVARIANTS,
    PRECONDITION_REAL_EXECUTION_BOUNDARY,
)

FAILURE_INPUT_INVALID = "execution.input_invalid"
FAILURE_UNKNOWN_FIELD = "execution.unknown_field"
FAILURE_RESOURCE_LIMIT = "execution.resource_limit_exceeded"
FAILURE_COMPONENT_ERROR = "execution.component_error"
FAILURE_IDENTITY_MISMATCH = "execution.identity_mismatch"
FAILURE_REQUEST_PLAN_MISMATCH = "execution.request_plan_mismatch"
FAILURE_ACTION_UNKNOWN = "execution.action_unknown"
FAILURE_ACTION_FORBIDDEN = "execution.action_forbidden"
FAILURE_APPROVAL_MISSING = "execution.approval_missing"
FAILURE_APPROVAL_PENDING = "execution.approval_pending"
FAILURE_APPROVAL_DENIED = "execution.approval_denied"
FAILURE_APPROVAL_EXPIRED = "execution.approval_expired"
FAILURE_APPROVAL_REVOKED = "execution.approval_revoked"
FAILURE_APPROVAL_MISMATCH = "execution.approval_mismatch"
FAILURE_READINESS_NOT_READY = "execution.readiness_not_ready"
FAILURE_REPORT_INVALID = "execution.report_invalid"
FAILURE_EVIDENCE_INVALID = "execution.evidence_invalid"
FAILURE_POLICY_DENIED = "execution.policy_denied"
FAILURE_PRECONDITION_FAILED = "execution.precondition_failed"
FAILURE_SIMULATION_FAILED = "execution.simulation_failed"
FAILURE_SIMULATION_TIMEOUT = "execution.simulation_timeout"
FAILURE_SIMULATION_CANCELLED = "execution.simulation_cancelled"
FAILURE_ROLLBACK_REQUIRED = "execution.rollback_required"
FAILURE_ROLLBACK_IRREVERSIBLE = "execution.rollback_irreversible"
FAILURE_ROLLBACK_UNVERIFIED = "execution.rollback_unverified"
FAILURE_RECOVERY_INCOMPLETE = "execution.recovery_incomplete"
FAILURE_REAL_EXECUTION_DISABLED = "execution.real_execution_disabled"
FAILURE_SAFETY_FLAG_MODIFIED = "execution.safety_flag_modified"
FAILURE_TRUST_CLAIM_FORBIDDEN = "execution.trust_claim_forbidden"
FAILURE_STATE_ILLEGAL_TRANSITION = "execution.state_invalid_transition"
FAILURE_TAMPERED = "execution.tampered"
FAILURE_DIGEST_MISMATCH = "execution.digest_mismatch"

FAILURE_CLASSIFICATIONS = (
    FAILURE_INPUT_INVALID,
    FAILURE_UNKNOWN_FIELD,
    FAILURE_RESOURCE_LIMIT,
    FAILURE_COMPONENT_ERROR,
    FAILURE_IDENTITY_MISMATCH,
    FAILURE_REQUEST_PLAN_MISMATCH,
    FAILURE_ACTION_UNKNOWN,
    FAILURE_ACTION_FORBIDDEN,
    FAILURE_APPROVAL_MISSING,
    FAILURE_APPROVAL_PENDING,
    FAILURE_APPROVAL_DENIED,
    FAILURE_APPROVAL_EXPIRED,
    FAILURE_APPROVAL_REVOKED,
    FAILURE_APPROVAL_MISMATCH,
    FAILURE_READINESS_NOT_READY,
    FAILURE_REPORT_INVALID,
    FAILURE_EVIDENCE_INVALID,
    FAILURE_POLICY_DENIED,
    FAILURE_PRECONDITION_FAILED,
    FAILURE_SIMULATION_FAILED,
    FAILURE_SIMULATION_TIMEOUT,
    FAILURE_SIMULATION_CANCELLED,
    FAILURE_ROLLBACK_REQUIRED,
    FAILURE_ROLLBACK_IRREVERSIBLE,
    FAILURE_ROLLBACK_UNVERIFIED,
    FAILURE_RECOVERY_INCOMPLETE,
    FAILURE_REAL_EXECUTION_DISABLED,
    FAILURE_SAFETY_FLAG_MODIFIED,
    FAILURE_TRUST_CLAIM_FORBIDDEN,
    FAILURE_STATE_ILLEGAL_TRANSITION,
    FAILURE_TAMPERED,
    FAILURE_DIGEST_MISMATCH,
)

INVALID_INPUT_FAILURE_CLASSIFICATIONS = frozenset(
    {
        FAILURE_INPUT_INVALID,
        FAILURE_UNKNOWN_FIELD,
        FAILURE_RESOURCE_LIMIT,
        FAILURE_COMPONENT_ERROR,
        FAILURE_IDENTITY_MISMATCH,
        FAILURE_REQUEST_PLAN_MISMATCH,
        FAILURE_ACTION_UNKNOWN,
        FAILURE_ACTION_FORBIDDEN,
        FAILURE_APPROVAL_MISMATCH,
        FAILURE_SAFETY_FLAG_MODIFIED,
        FAILURE_TRUST_CLAIM_FORBIDDEN,
        FAILURE_STATE_ILLEGAL_TRANSITION,
        FAILURE_TAMPERED,
        FAILURE_DIGEST_MISMATCH,
    }
)

REASON_REAL_EXECUTION_DISABLED = "execution.real_execution_disabled"
REASON_REAL_COMPLETION_DISABLED = "state.real_execution_completion_disabled"
REASON_ILLEGAL_TRANSITION = "state.illegal_transition"
REASON_SIMULATION_COMPLETED = "simulation.completed"
REASON_SIMULATION_INJECTED_FAILURE = "simulation.injected_failure"
REASON_SIMULATION_TIMEOUT = "simulation.timeout"
REASON_SIMULATION_CANCELLED = "simulation.cancelled"
REASON_SIMULATION_INVALID_SCENARIO = "simulation.scenario_invalid"
REASON_RECOVERY_NOT_REQUIRED = "recovery.not_required_simulation_only"
REASON_RECOVERY_PROPOSED = "recovery.proposed"
REASON_RECOVERY_INCOMPLETE = "recovery.incomplete_verification_required"


def execution_outcome_for_state(state: str) -> str:
    return {
        STATE_AWAITING_APPROVAL: OUTCOME_AWAITING_APPROVAL,
        STATE_EXPIRED: OUTCOME_EXPIRED,
        STATE_TIMED_OUT: OUTCOME_SIMULATED_TIMEOUT,
        STATE_PRECONDITION_FAILED: OUTCOME_PRECONDITION_FAILED,
        STATE_SIMULATED: OUTCOME_SIMULATED_SUCCESS,
        STATE_FAILED: OUTCOME_SIMULATED_FAILURE,
        STATE_CANCELLED: OUTCOME_SIMULATED_CANCELLED,
    }.get(state, OUTCOME_INVALID_INPUT)


def any_failure_in_invalid_set(failures: Iterable[str]) -> bool:
    return bool(set(failures) & INVALID_INPUT_FAILURE_CLASSIFICATIONS)
