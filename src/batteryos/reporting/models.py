"""Value models and status vocabulary for the consolidated reporting layer (R1).

The reporting layer composes existing Phase 1-6 APIs. It is read-only and
advisory-only: every report explicitly states that no execution was performed.
"""

from collections.abc import Mapping
import copy
from dataclasses import dataclass, field
from typing import Any

from batteryos.immutability import freeze_value

REPORT_SCHEMA_VERSION = 1
REPORT_SCOPE = "batteryos_consolidated_advisory_report"

PIPELINE_SUCCESSFUL = "successful_analysis"
PIPELINE_PARTIAL = "partial_analysis"
PIPELINE_DEFERRED = "deferred_evaluation"
PIPELINE_INVALID_INPUT = "invalid_input"
PIPELINE_UNAVAILABLE_EVIDENCE = "unavailable_evidence"
PIPELINE_STATUSES = (
    PIPELINE_SUCCESSFUL,
    PIPELINE_PARTIAL,
    PIPELINE_DEFERRED,
    PIPELINE_INVALID_INPUT,
    PIPELINE_UNAVAILABLE_EVIDENCE,
)

SECTION_UNAVAILABLE = "unavailable"
SECTION_EVALUATED = "evaluated"
SECTION_DEFERRED = "deferred"
SECTION_INVALID = "invalid"


def _json_value(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    try:
        return copy.deepcopy(value)
    except Exception:
        return value


@dataclass(frozen=True)
class BatteryOSReport:
    """Deterministic, JSON-serializable consolidated BatteryOS report."""

    schema_version: int
    scope: str
    input_metadata: dict[str, Any]
    validation_results: dict[str, Any]
    sampling_quality: dict[str, Any]
    baseline_analysis: dict[str, Any]
    battery_intelligence: dict[str, Any]
    policy_evaluation: dict[str, Any]
    evidence_provenance: dict[str, Any]
    warnings_and_limitations: tuple[str, ...]
    overall_status: str
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        for name in (
            "input_metadata",
            "validation_results",
            "sampling_quality",
            "baseline_analysis",
            "battery_intelligence",
            "policy_evaluation",
            "evidence_provenance",
            "warnings_and_limitations",
        ):
            object.__setattr__(self, name, freeze_value(getattr(self, name)))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "scope": self.scope,
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "hardware_validated": self.hardware_validated,
            "hardware_observed": self.hardware_observed,
            "host_access_performed": self.host_access_performed,
            "trusted_host_observation": self.trusted_host_observation,
            "input_metadata": _json_value(self.input_metadata),
            "validation_results": _json_value(self.validation_results),
            "sampling_quality": _json_value(self.sampling_quality),
            "baseline_analysis": _json_value(self.baseline_analysis),
            "battery_intelligence": _json_value(self.battery_intelligence),
            "policy_evaluation": _json_value(self.policy_evaluation),
            "evidence_provenance": _json_value(self.evidence_provenance),
            "warnings_and_limitations": _json_value(self.warnings_and_limitations),
            "overall_status": self.overall_status,
        }
