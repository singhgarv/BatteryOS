"""Offline deterministic simulation backend for R4.0 execution proposals."""

from typing import Any

from batteryos.execution import reasons as r
from batteryos.execution.canonical import _digest
from batteryos.execution.models import (
    ExecutionPlan,
    ExecutionRequest,
    SimulatedActionOutcome,
)


class SimulationBackend:
    """Pure in-memory simulator; never executes or accesses a real host."""

    real_execution_available = False
    simulation_only = True

    def simulate(
        self,
        request: ExecutionRequest,
        plan: ExecutionPlan,
        *,
        scenario: str = r.SCENARIO_SUCCESS,
        cancellation_requested: bool = False,
        timestamp: str | None = None,
    ) -> SimulatedActionOutcome:
        if not isinstance(request, ExecutionRequest) or not isinstance(plan, ExecutionPlan):
            return self._outcome(
                request=None,
                plan=None,
                status=r.SIMULATED_OUTCOME_FAILURE,
                success=False,
                reasons=("simulation.invalid_input",),
                details={"simulated": True},
                timestamp=timestamp,
            )
        if scenario not in r.SIMULATION_SCENARIOS:
            return self._outcome(
                request=request,
                plan=plan,
                status=r.SIMULATED_OUTCOME_FAILURE,
                success=False,
                reasons=(r.REASON_SIMULATION_INVALID_SCENARIO,),
                details={
                    "simulated": True,
                    "scenario": str(scenario)[:64],
                    "action_count": 1,
                },
                timestamp=timestamp,
            )
        details: dict[str, Any] = {
            "simulated": True,
            "scenario": scenario,
            "action_count": 1,
            "timeout_seconds": plan.timeout_seconds,
            "parameters": dict(plan.parameters),
            "cancellation_requested": bool(cancellation_requested),
        }
        if cancellation_requested or scenario == r.SCENARIO_CANCELLED:
            return self._outcome(
                request=request,
                plan=plan,
                status=r.SIMULATED_OUTCOME_CANCELLED,
                success=False,
                reasons=(r.REASON_SIMULATION_CANCELLED,),
                details=details,
                timestamp=timestamp,
            )
        if scenario == r.SCENARIO_TIMEOUT:
            return self._outcome(
                request=request,
                plan=plan,
                status=r.SIMULATED_OUTCOME_TIMEOUT,
                success=False,
                reasons=(r.REASON_SIMULATION_TIMEOUT,),
                details=details,
                timestamp=timestamp,
            )
        if scenario == r.SCENARIO_FAILURE:
            return self._outcome(
                request=request,
                plan=plan,
                status=r.SIMULATED_OUTCOME_FAILURE,
                success=False,
                reasons=(r.REASON_SIMULATION_INJECTED_FAILURE,),
                details=details,
                timestamp=timestamp,
            )
        return self._outcome(
            request=request,
            plan=plan,
            status=r.SIMULATED_OUTCOME_SUCCESS,
            success=True,
            reasons=(r.REASON_SIMULATION_COMPLETED,),
            details=details,
            timestamp=timestamp,
        )

    def _outcome(
        self,
        *,
        request: ExecutionRequest | None,
        plan: ExecutionPlan | None,
        status: str,
        success: bool,
        reasons: tuple[str, ...],
        details: dict[str, Any],
        timestamp: str | None,
    ) -> SimulatedActionOutcome:
        action_id = plan.action_id if plan is not None else ""
        request_id = request.request_id if request is not None else ""
        plan_id = plan.plan_id if plan is not None else ""
        target_kind = plan.target_kind if plan is not None else ""
        target_id = plan.target_id if plan is not None else ""
        identity_payload = {
            "outcome_status": status,
            "success": success,
            "action_id": action_id,
            "request_id": request_id,
            "plan_id": plan_id,
            "target_kind": target_kind,
            "target_id": target_id,
            "reason_codes": list(reasons),
            "details": details,
            "timestamp": timestamp,
        }
        try:
            outcome_id = r.SIMULATED_OUTCOME_ID_PREFIX + _digest(identity_payload)[:24]
        except (TypeError, ValueError):
            outcome_id = r.SIMULATED_OUTCOME_ID_PREFIX + "invalid"
        return SimulatedActionOutcome(
            outcome_id=outcome_id,
            outcome_status=status,
            success=success,
            action_id=action_id,
            request_id=request_id,
            plan_id=plan_id,
            target_kind=target_kind,
            target_id=target_id,
            reason_codes=reasons,
            details=details,
            timestamp=timestamp,
            metadata={"simulated": True, "real_execution_performed": False},
        )


DEFAULT_SIMULATION_BACKEND = SimulationBackend()
