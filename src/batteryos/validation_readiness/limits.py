"""Resource bounds for R3.7 readiness assessment and strict serialization."""

from dataclasses import dataclass
from typing import Any

from batteryos.telemetry.linux_validation.model import TelemetryIssue

DEFAULT_MAX_LIMIT = 1_000_000


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


@dataclass(frozen=True)
class ReadinessLimits:
    """Bounded structural and resource limits enforced before deep processing."""

    max_session_outcomes: int = 256
    max_session_measurements: int = 256
    max_session_devices: int = 64
    max_session_sources: int = 64
    max_evidence_records: int = 256
    max_evidence_claims: int = 256
    max_report_measurements: int = 256
    max_report_outcomes: int = 256
    max_report_claims: int = 256
    max_requirement_issues: int = 64
    max_metadata_size: int = 4096
    max_assessment_bytes: int = 65536
    max_input_bytes: int = 131072

    def to_dict(self) -> dict[str, int]:
        return {
            "max_session_outcomes": self.max_session_outcomes,
            "max_session_measurements": self.max_session_measurements,
            "max_session_devices": self.max_session_devices,
            "max_session_sources": self.max_session_sources,
            "max_evidence_records": self.max_evidence_records,
            "max_evidence_claims": self.max_evidence_claims,
            "max_report_measurements": self.max_report_measurements,
            "max_report_outcomes": self.max_report_outcomes,
            "max_report_claims": self.max_report_claims,
            "max_requirement_issues": self.max_requirement_issues,
            "max_metadata_size": self.max_metadata_size,
            "max_assessment_bytes": self.max_assessment_bytes,
            "max_input_bytes": self.max_input_bytes,
        }


LIMIT_KEYS = frozenset(ReadinessLimits().to_dict())


def validate_readiness_limits(value: Any) -> tuple[bool, tuple[TelemetryIssue, ...]]:
    """Return whether limits are a valid immutable integer-bounded configuration."""
    if not isinstance(value, ReadinessLimits):
        return False, (
            _issue(
                "readiness.limits_invalid",
                "limits",
                "limits must be a ReadinessLimits instance",
            ),
        )
    issues: list[TelemetryIssue] = []
    for name, limit in value.to_dict().items():
        if isinstance(limit, bool) or not isinstance(limit, int):
            issues.append(
                _issue(
                    "readiness.limits_invalid",
                    f"limits.{name}",
                    f"{name} must be an integer",
                )
            )
        elif limit < 0 or limit > DEFAULT_MAX_LIMIT:
            issues.append(
                _issue(
                    "readiness.limits_invalid",
                    f"limits.{name}",
                    f"{name} must be between 0 and {DEFAULT_MAX_LIMIT}",
                )
            )
    return not issues, tuple(issues)
