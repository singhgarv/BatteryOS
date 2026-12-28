"""V0.5 fail-closed deployment-mode and configuration boundary contracts.

No environment variable, configuration file or command-line option can enable
real acquisition, real execution, legacy controls, untrusted anchors,
unverified authorization or production trust. Production mode is recognized
for planning but remains unavailable and fail-closed.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.trust.models import (
    TRUST_REASON_CONFIGURATION_BYPASS_FORBIDDEN,
    TRUST_REASON_CONFIGURATION_INVALID,
    TRUST_REASON_CONFIGURATION_MISSING,
    TRUST_REASON_CONFIGURATION_MODE_INVALID,
    TRUST_REASON_PRODUCTION_OPERATIONS_FORBIDDEN,
    TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE,
)

DEPLOYMENT_MODE_DEVELOPMENT = "development"
DEPLOYMENT_MODE_SYNTHETIC_TESTING = "synthetic_testing"
DEPLOYMENT_MODE_SOFTWARE_VALIDATION = "software_validation"
DEPLOYMENT_MODE_PRODUCTION = "production"
DEPLOYMENT_MODES = (
    DEPLOYMENT_MODE_DEVELOPMENT,
    DEPLOYMENT_MODE_SYNTHETIC_TESTING,
    DEPLOYMENT_MODE_SOFTWARE_VALIDATION,
    DEPLOYMENT_MODE_PRODUCTION,
)
CONFIGURATION_ALLOWED_KEYS = frozenset({"mode"})
CLI_MODE_PREFIX = "--mode="
ENVIRONMENT_PREFIX = "BATTERYOS_"

PRODUCTION_PROVISIONING_REQUIREMENTS = (
    "Reviewed production asymmetric signature provider and algorithm policy with a maintained, licensed, supply-chain-audited dependency.",
    "Separate offline custody for production signing keys; no private keys in the repository, artifacts, CI or runtime configuration.",
    "Independently provisioned, signed, monotonic trust-store updates with rollback protection and audited key lifecycle.",
    "Reviewed independent trusted-time authority with signed assertions, freshness, replay resistance and clock-anomaly handling.",
    "Reviewed read-only Linux adapter implementing descriptor-relative no-follow acquisition with OS-level tests and privilege separation.",
    "Explicit deployment approval, image/package manifest review, operator identity and rollback/recovery plan.",
    "Separate authorization for any live host access or real execution; this software milestone grants neither.",
)


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


@dataclass(frozen=True)
class DeploymentPolicy:
    """Fixed safety posture for one deployment mode."""

    mode: str
    real_acquisition_enabled: bool = field(default=False, init=False)
    real_execution_enabled: bool = field(default=False, init=False)
    legacy_controls_enabled: bool = field(default=False, init=False)
    untrusted_anchor_override_allowed: bool = field(default=False, init=False)
    unverified_authorization_allowed: bool = field(default=False, init=False)
    production_mode_activation_allowed: bool = field(default=False, init=False)
    offline_only: bool = field(default=True, init=False)

    @property
    def synthetic_trust_allowed(self) -> bool:
        return self.mode != DEPLOYMENT_MODE_PRODUCTION

    @property
    def production_trust_required(self) -> bool:
        return self.mode == DEPLOYMENT_MODE_PRODUCTION

    @property
    def trusted_time_required(self) -> bool:
        return self.mode in (
            DEPLOYMENT_MODE_SOFTWARE_VALIDATION,
            DEPLOYMENT_MODE_PRODUCTION,
        )

    @property
    def real_acquisition_available(self) -> bool:
        return False

    @property
    def real_execution_available(self) -> bool:
        return False

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "real_acquisition_enabled": self.real_acquisition_enabled,
            "real_acquisition_available": self.real_acquisition_available,
            "real_execution_enabled": self.real_execution_enabled,
            "real_execution_available": self.real_execution_available,
            "legacy_controls_enabled": self.legacy_controls_enabled,
            "untrusted_anchor_override_allowed": self.untrusted_anchor_override_allowed,
            "unverified_authorization_allowed": self.unverified_authorization_allowed,
            "production_mode_activation_allowed": self.production_mode_activation_allowed,
            "synthetic_trust_allowed": self.synthetic_trust_allowed,
            "production_trust_required": self.production_trust_required,
            "trusted_time_required": self.trusted_time_required,
            "offline_only": self.offline_only,
        }


@dataclass(frozen=True)
class DeploymentConfigurationResult:
    valid: bool
    fail_closed: bool
    operational: bool
    policy: DeploymentPolicy | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))
        object.__setattr__(self, "metadata", dict(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "fail_closed": self.fail_closed,
            "operational": self.operational,
            "policy": self.policy.to_dict() if self.policy else None,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "metadata": dict(self.metadata),
        }


def evaluate_deployment_configuration(
    configuration: Any = None,
    *,
    environment: Mapping[str, str] | None = None,
    command_line: Sequence[str] | None = None,
) -> DeploymentConfigurationResult:
    """Resolve a mode while rejecting every attempt to enable unsafe operations."""
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    metadata: dict[str, Any] = {
        "production_provisioning_requirements": list(
            PRODUCTION_PROVISIONING_REQUIREMENTS
        ),
        "environment_overrides_ignored": [],
    }

    def bypass(path: str, message: str) -> None:
        reasons.append(TRUST_REASON_CONFIGURATION_BYPASS_FORBIDDEN)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_BYPASS_FORBIDDEN, path, message))

    mode_candidates: list[tuple[str, str]] = []
    if configuration is None:
        reasons.append(TRUST_REASON_CONFIGURATION_MISSING)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_MISSING, "configuration", "explicit deployment configuration is required"))
    elif not isinstance(configuration, Mapping):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "configuration", "configuration must be a mapping"))
    else:
        for key in sorted(configuration, key=str):
            if key not in CONFIGURATION_ALLOWED_KEYS:
                bypass(f"configuration.{key}", "unknown configuration key could bypass safety restrictions")
        if "mode" in configuration:
            value = configuration.get("mode")
            if isinstance(value, str) and value.strip():
                mode_candidates.append(("configuration", value.strip()))
            else:
                reasons.append(TRUST_REASON_CONFIGURATION_MODE_INVALID)
                issues.append(_issue(TRUST_REASON_CONFIGURATION_MODE_INVALID, "configuration.mode", "mode must be a non-empty string"))
        else:
            reasons.append(TRUST_REASON_CONFIGURATION_MISSING)
            issues.append(_issue(TRUST_REASON_CONFIGURATION_MISSING, "configuration.mode", "mode is required"))

    if environment is not None:
        if not isinstance(environment, Mapping):
            reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
            issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "environment", "environment overrides must be a mapping"))
        else:
            for key in sorted(environment, key=str):
                normalized = str(key).strip().upper()
                if normalized.startswith(ENVIRONMENT_PREFIX):
                    bypass(f"environment.{key}", "environment variables cannot configure or bypass BatteryOS safety boundaries")
                else:
                    metadata["environment_overrides_ignored"].append(str(key))

    if command_line is not None:
        if isinstance(command_line, (str, bytes)) or not isinstance(command_line, Sequence):
            reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
            issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "command_line", "command_line must be a sequence of arguments"))
        else:
            for index, value in enumerate(command_line):
                if not isinstance(value, str):
                    reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
                    issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, f"command_line[{index}]", "command-line arguments must be strings"))
                    continue
                if value.startswith(CLI_MODE_PREFIX):
                    mode_value = value[len(CLI_MODE_PREFIX):].strip()
                    if mode_value:
                        mode_candidates.append((f"command_line[{index}]", mode_value))
                    else:
                        reasons.append(TRUST_REASON_CONFIGURATION_MODE_INVALID)
                        issues.append(_issue(TRUST_REASON_CONFIGURATION_MODE_INVALID, f"command_line[{index}]", "--mode requires a value"))
                else:
                    bypass(f"command_line[{index}]", "command-line options cannot enable or bypass safety restrictions")

    unique_modes = tuple(dict.fromkeys(value for _source, value in mode_candidates))
    if len(unique_modes) > 1:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "mode", "conflicting deployment modes were supplied"))
    mode = unique_modes[0] if len(unique_modes) == 1 else None
    if mode is not None and mode not in DEPLOYMENT_MODES:
        reasons.append(TRUST_REASON_CONFIGURATION_MODE_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_MODE_INVALID, "mode", "unsupported deployment mode"))
        mode = None
    elif mode is None and not reasons:
        reasons.append(TRUST_REASON_CONFIGURATION_MISSING)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_MISSING, "mode", "an explicit deployment mode is required"))

    policy = DeploymentPolicy(mode=mode) if mode in DEPLOYMENT_MODES else None
    if mode == DEPLOYMENT_MODE_PRODUCTION:
        reasons.append(TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE)
        issues.append(_issue(TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE, "mode", "production trust is unavailable and fail-closed"))
        reasons.append(TRUST_REASON_PRODUCTION_OPERATIONS_FORBIDDEN)
        issues.append(_issue(TRUST_REASON_PRODUCTION_OPERATIONS_FORBIDDEN, "mode", "production mode cannot activate real acquisition or execution"))
    clean_reasons = tuple(dict.fromkeys(reasons))
    valid = not clean_reasons
    fail_closed = bool(clean_reasons) or mode == DEPLOYMENT_MODE_PRODUCTION
    metadata["mode_sources"] = [source for source, _value in mode_candidates]
    metadata["recognized_mode"] = mode
    metadata["production_blocked"] = mode == DEPLOYMENT_MODE_PRODUCTION
    return DeploymentConfigurationResult(
        valid=valid,
        fail_closed=fail_closed,
        operational=False,
        policy=policy,
        reason_codes=clean_reasons,
        issues=tuple(issues),
        metadata=metadata,
    )


def production_provisioning_requirements() -> tuple[str, ...]:
    """Return future production provisioning requirements without enabling them."""
    return PRODUCTION_PROVISIONING_REQUIREMENTS
