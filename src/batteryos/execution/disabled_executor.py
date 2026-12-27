"""Non-operational real execution backend that rejects every attempt."""

from typing import Any, Protocol

from batteryos.execution import reasons as r
from batteryos.execution.models import DisabledExecutionResult
from batteryos.telemetry.linux_validation.model import TelemetryIssue


class ExecutionBackendProtocol(Protocol):
    real_execution_available: bool
    simulation_only: bool

    def execute(self, *args: Any, **kwargs: Any) -> DisabledExecutionResult: ...


class DisabledRealExecutionBackend:
    """Architecture-only backend: no real execution path exists in R4.0."""

    real_execution_available = r.REAL_EXECUTION_AVAILABLE
    simulation_only = True
    backend_enabled = False

    def __init__(self) -> None:
        # Intentionally no configuration parameters or enable switch.
        pass

    def execute(self, *args: Any, **kwargs: Any) -> DisabledExecutionResult:
        """Reject every real-execution attempt without touching its inputs."""
        issue = TelemetryIssue(
            r.REASON_REAL_EXECUTION_DISABLED,
            "error",
            "execution_backend",
            "real execution is unavailable and disabled in R4.0 architecture-only mode",
        )
        return DisabledExecutionResult(
            reason_codes=(r.REASON_REAL_EXECUTION_DISABLED,),
            issues=(issue,),
            metadata={
                "backend": "disabled_real_executor",
                "simulation_only": True,
                "configuration_enable_supported": False,
            },
        )


DEFAULT_DISABLED_EXECUTOR = DisabledRealExecutionBackend()
