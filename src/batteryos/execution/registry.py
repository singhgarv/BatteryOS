"""Finite conceptual action registry for R4.0 architecture-only proposals."""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from batteryos.execution import reasons as r


@dataclass(frozen=True)
class ActionParameterChoice:
    name: str
    allowed_values: tuple[Any, ...]
    required: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "allowed_values": list(self.allowed_values),
            "required": self.required,
        }


@dataclass(frozen=True)
class ActionRollbackTemplate:
    step_suffix: str
    description: str
    target_kind: str
    verification_required: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_suffix": self.step_suffix,
            "description": self.description,
            "target_kind": self.target_kind,
            "verification_required": list(self.verification_required),
        }


@dataclass(frozen=True)
class ActionDefinition:
    """Conceptual proposal action; never an executable command."""

    action_id: str
    display_name: str
    description: str
    allowed_target_kinds: tuple[str, ...]
    allowed_scopes: tuple[str, ...]
    parameters: tuple[ActionParameterChoice, ...]
    risk_classification: str
    reversibility: str
    prerequisites: tuple[str, ...]
    max_actions: int = 1
    default_timeout_seconds: float = 30.0
    rollback_steps: tuple[ActionRollbackTemplate, ...] = ()
    verification_requirements: tuple[str, ...] = ()
    real_execution_allowed: bool = False
    simulation_only: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "action_id": self.action_id,
            "display_name": self.display_name,
            "description": self.description,
            "allowed_target_kinds": list(self.allowed_target_kinds),
            "allowed_scopes": list(self.allowed_scopes),
            "parameters": [item.to_dict() for item in self.parameters],
            "risk_classification": self.risk_classification,
            "reversibility": self.reversibility,
            "prerequisites": list(self.prerequisites),
            "max_actions": self.max_actions,
            "default_timeout_seconds": self.default_timeout_seconds,
            "rollback_steps": [item.to_dict() for item in self.rollback_steps],
            "verification_requirements": list(self.verification_requirements),
            "real_execution_allowed": self.real_execution_allowed,
            "simulation_only": self.simulation_only,
        }


@dataclass(frozen=True)
class ActionRegistryValidation:
    valid: bool
    reason_codes: tuple[str, ...] = ()
    invalid_parameters: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(dict.fromkeys(self.reason_codes)))
        object.__setattr__(self, "invalid_parameters", tuple(self.invalid_parameters))


ACTION_PROPOSE_POWER_PROFILE = "propose_power_profile"
ACTION_PROPOSE_BRIGHTNESS_CHANGE = "propose_brightness_change"
ACTION_PROPOSE_THERMAL_PROFILE = "propose_thermal_profile"
ACTION_PROPOSE_SAMPLING_ADJUSTMENT = "propose_sampling_adjustment"

_COMMON_PREREQUISITES = (
    r.PRECONDITION_READINESS_VALID,
    r.PRECONDITION_READINESS_READY,
    r.PRECONDITION_REPORT_INTEGRITY,
    r.PRECONDITION_EVIDENCE_INTEGRITY,
    r.PRECONDITION_POLICY_ALLOWED,
    r.PRECONDITION_APPROVAL_STATE,
    r.PRECONDITION_APPROVAL_BINDING,
    r.PRECONDITION_ROLLBACK_PLAN,
    r.PRECONDITION_SAFETY_INVARIANTS,
    r.PRECONDITION_REAL_EXECUTION_BOUNDARY,
)

ACTION_REGISTRY = {
    ACTION_PROPOSE_POWER_PROFILE: ActionDefinition(
        action_id=ACTION_PROPOSE_POWER_PROFILE,
        display_name="Propose power profile",
        description="Conceptual proposal to select a bounded synthetic power profile; no OS profile command exists.",
        allowed_target_kinds=("power_profile",),
        allowed_scopes=("system_profile", "simulated_device"),
        parameters=(
            ActionParameterChoice("profile", ("balanced", "power_saver")),
        ),
        risk_classification=r.RISK_LOW,
        reversibility=r.REVERSIBILITY_FULLY_REVERSIBLE,
        prerequisites=_COMMON_PREREQUISITES,
        rollback_steps=(
            ActionRollbackTemplate(
                "restore_previous_profile",
                "Conceptual rollback: preserve and restore the previous synthetic power-profile proposal state.",
                "power_profile",
                ("previous_profile_preserved",),
            ),
        ),
        verification_requirements=(
            "rollback_plan_present",
            "previous_profile_preserved",
        ),
    ),
    ACTION_PROPOSE_BRIGHTNESS_CHANGE: ActionDefinition(
        action_id=ACTION_PROPOSE_BRIGHTNESS_CHANGE,
        display_name="Propose brightness change",
        description="Conceptual proposal for a bounded synthetic display brightness step; no real brightness control exists.",
        allowed_target_kinds=("display",),
        allowed_scopes=("display",),
        parameters=(
            ActionParameterChoice(
                "brightness_percent", (30, 40, 50, 60, 70, 80)
            ),
        ),
        risk_classification=r.RISK_LOW,
        reversibility=r.REVERSIBILITY_FULLY_REVERSIBLE,
        prerequisites=_COMMON_PREREQUISITES,
        rollback_steps=(
            ActionRollbackTemplate(
                "restore_previous_brightness",
                "Conceptual rollback: preserve and restore the previous synthetic brightness proposal state.",
                "display",
                ("previous_brightness_preserved",),
            ),
        ),
        verification_requirements=(
            "rollback_plan_present",
            "previous_brightness_preserved",
        ),
    ),
    ACTION_PROPOSE_THERMAL_PROFILE: ActionDefinition(
        action_id=ACTION_PROPOSE_THERMAL_PROFILE,
        display_name="Propose thermal profile",
        description="Conceptual proposal for a bounded synthetic thermal policy; no thermal/fan control exists.",
        allowed_target_kinds=("thermal_policy",),
        allowed_scopes=("system_thermal",),
        parameters=(ActionParameterChoice("mode", ("cool", "balanced")),),
        risk_classification=r.RISK_MEDIUM,
        reversibility=r.REVERSIBILITY_PARTIALLY_REVERSIBLE,
        prerequisites=_COMMON_PREREQUISITES,
        rollback_steps=(
            ActionRollbackTemplate(
                "restore_previous_thermal_profile",
                "Conceptual rollback: restore the previous synthetic thermal-policy proposal state.",
                "thermal_policy",
                ("previous_thermal_profile_preserved",),
            ),
            ActionRollbackTemplate(
                "manual_verification",
                "Conceptual verification: require operator review of thermal behavior; no real action is performed.",
                "thermal_policy",
                ("operator_verification_required",),
            ),
        ),
        verification_requirements=(
            "rollback_plan_present",
            "manual_verification_required",
        ),
    ),
    ACTION_PROPOSE_SAMPLING_ADJUSTMENT: ActionDefinition(
        action_id=ACTION_PROPOSE_SAMPLING_ADJUSTMENT,
        display_name="Propose sampling adjustment",
        description="Conceptual proposal for a bounded synthetic telemetry sampling interval; no collector is reconfigured.",
        allowed_target_kinds=("telemetry_sampling",),
        allowed_scopes=("session",),
        parameters=(
            ActionParameterChoice("interval_seconds", (5, 10, 30, 60)),
        ),
        risk_classification=r.RISK_LOW,
        reversibility=r.REVERSIBILITY_FULLY_REVERSIBLE,
        prerequisites=_COMMON_PREREQUISITES,
        rollback_steps=(
            ActionRollbackTemplate(
                "restore_previous_sampling_interval",
                "Conceptual rollback: preserve and restore the previous synthetic sampling proposal state.",
                "telemetry_sampling",
                ("previous_sampling_interval_preserved",),
            ),
        ),
        verification_requirements=(
            "rollback_plan_present",
            "previous_sampling_interval_preserved",
        ),
    ),
}
ACTION_IDS = tuple(ACTION_REGISTRY)


def get_action_definition(action_id: str) -> ActionDefinition | None:
    return ACTION_REGISTRY.get(action_id)


def _value_allowed(value: Any, allowed_values: tuple[Any, ...]) -> bool:
    if isinstance(value, bool):
        return any(
            isinstance(candidate, bool) and value is candidate
            for candidate in allowed_values
        )
    return any(
        type(value) is type(candidate) and value == candidate
        for candidate in allowed_values
    )


def validate_request_against_registry(
    action_id: Any,
    target_kind: Any,
    target_id: Any,
    scope: Any,
    parameters: Any,
    *,
    max_actions: Any = 1,
    requested_mode: Any = r.EXECUTION_MODE_SIMULATED,
    timeout_seconds: Any = None,
) -> ActionRegistryValidation:
    """Validate a request against the finite conceptual action allowlist."""
    reasons: list[str] = []
    invalid_parameters: list[str] = []
    if requested_mode != r.EXECUTION_MODE_SIMULATED:
        reasons.append("execution.real_execution_forbidden")
    definition = ACTION_REGISTRY.get(action_id) if isinstance(action_id, str) else None
    if definition is None:
        reasons.append("execution.action_unknown")
        return ActionRegistryValidation(False, tuple(reasons), ())
    if definition.real_execution_allowed is not False or definition.simulation_only is not True:
        reasons.append("execution.real_execution_forbidden")
    if target_kind not in definition.allowed_target_kinds:
        reasons.append("execution.action_target_forbidden")
    if scope not in definition.allowed_scopes:
        reasons.append("execution.action_scope_forbidden")
    if not isinstance(target_id, str) or not target_id.strip():
        reasons.append("execution.action_target_invalid")
    if not isinstance(parameters, Mapping):
        reasons.append("execution.action_parameters_invalid")
        return ActionRegistryValidation(False, tuple(reasons), ("all",))
    expected = {parameter.name: parameter for parameter in definition.parameters}
    for name in sorted(set(parameters) - set(expected)):
        invalid_parameters.append(name)
    for name, parameter in expected.items():
        if name not in parameters:
            if parameter.required:
                invalid_parameters.append(name)
            continue
        value = parameters[name]
        if not _value_allowed(value, parameter.allowed_values):
            invalid_parameters.append(name)
    if invalid_parameters:
        reasons.append("execution.action_parameter_forbidden")
    if isinstance(max_actions, bool) or not isinstance(max_actions, int):
        reasons.append("execution.action_limit_invalid")
    elif max_actions < 1 or max_actions > definition.max_actions:
        reasons.append("execution.action_limit_exceeded")
    if timeout_seconds is not None:
        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or timeout_seconds <= 0
        ):
            reasons.append("execution.action_timeout_invalid")
    return ActionRegistryValidation(
        not reasons,
        tuple(reasons),
        tuple(sorted(set(invalid_parameters))),
    )


def action_registry_to_dicts() -> tuple[dict[str, Any], ...]:
    return tuple(
        ACTION_REGISTRY[action_id].to_dict() for action_id in ACTION_IDS
    )
