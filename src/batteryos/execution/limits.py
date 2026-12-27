"""Resource bounds for R4.0 execution architecture evaluation and reports."""

from dataclasses import dataclass
from typing import Any

from batteryos.telemetry.linux_validation.model import TelemetryIssue

DEFAULT_MAX_LIMIT = 1_000_000


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


@dataclass(frozen=True)
class ExecutionLimits:
    """Bounded structural/resource limits enforced before deep processing."""

    max_actions_per_request: int = 4
    max_parameters: int = 16
    max_parameter_string: int = 256
    max_metadata_size: int = 4096
    max_audit_events: int = 64
    max_transitions: int = 16
    max_rollback_steps: int = 8
    max_issues: int = 128
    min_timeout_seconds: float = 0.1
    max_timeout_seconds: float = 300.0
    max_report_bytes: int = 65536
    max_input_bytes: int = 131072

    def to_dict(self) -> dict[str, int | float]:
        return {
            "max_actions_per_request": self.max_actions_per_request,
            "max_parameters": self.max_parameters,
            "max_parameter_string": self.max_parameter_string,
            "max_metadata_size": self.max_metadata_size,
            "max_audit_events": self.max_audit_events,
            "max_transitions": self.max_transitions,
            "max_rollback_steps": self.max_rollback_steps,
            "max_issues": self.max_issues,
            "min_timeout_seconds": self.min_timeout_seconds,
            "max_timeout_seconds": self.max_timeout_seconds,
            "max_report_bytes": self.max_report_bytes,
            "max_input_bytes": self.max_input_bytes,
        }


LIMIT_KEYS = frozenset(ExecutionLimits().to_dict())


def validate_execution_limits(
    value: Any,
) -> tuple[bool, tuple[TelemetryIssue, ...]]:
    if not isinstance(value, ExecutionLimits):
        return False, (
            _issue(
                "execution.limits_invalid",
                "limits",
                "limits must be an ExecutionLimits instance",
            ),
        )
    issues: list[TelemetryIssue] = []
    for name, limit in value.to_dict().items():
        if isinstance(limit, bool) or not isinstance(limit, (int, float)):
            issues.append(
                _issue(
                    "execution.limits_invalid",
                    f"limits.{name}",
                    f"{name} must be a finite number",
                )
            )
            continue
        if limit < 0 or limit > DEFAULT_MAX_LIMIT:
            issues.append(
                _issue(
                    "execution.limits_invalid",
                    f"limits.{name}",
                    f"{name} must be between 0 and {DEFAULT_MAX_LIMIT}",
                )
            )
    if value.min_timeout_seconds <= 0:
        issues.append(
            _issue(
                "execution.limits_invalid",
                "limits.min_timeout_seconds",
                "min_timeout_seconds must be greater than zero",
            )
        )
    if value.max_timeout_seconds < value.min_timeout_seconds:
        issues.append(
            _issue(
                "execution.limits_invalid",
                "limits.max_timeout_seconds",
                "max_timeout_seconds must be >= min_timeout_seconds",
            )
        )
    return not issues, tuple(issues)
