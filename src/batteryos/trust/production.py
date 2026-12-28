"""V0.6 production provider/custody read-only assessment contracts.

Production signing remains unavailable. These models document and expose the
approval gates without generating keys, selecting a dependency or enabling a
production path.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.trust.canonical import bounded_text
from batteryos.trust.models import (
    TRUST_REASON_PRODUCTION_CUSTODY_UNAVAILABLE,
    TRUST_REASON_PRODUCTION_POLICY_UNAVAILABLE,
    TRUST_REASON_PRODUCTION_PROVIDER_UNAVAILABLE,
)
from batteryos.trust.provider import (
    ALGORITHM_ECDSA_P256_SHA256,
    ALGORITHM_ED25519,
    algorithm_descriptor,
)

PRODUCTION_ALGORITHM_OPTIONS = (ALGORITHM_ED25519, ALGORITHM_ECDSA_P256_SHA256)
PRODUCTION_CUSTODY_REQUIREMENTS = (
    "Production private keys must remain outside repository, artifacts, CI and runtime configuration.",
    "Signing must occur behind an isolated least-privilege service or hardware-backed custody boundary with audited access.",
    "Public verification anchors must be distributed through an independently authenticated provisioning process.",
    "Dependency selection requires license, maintenance, advisory monitoring, reproducible build and supply-chain review.",
    "Rotation, revocation, compromise recovery, audit checkpoints and decommissioning require documented operator procedures.",
    "Production activation requires separate deployment review and explicit authorization; no software flag enables it.",
)


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


@dataclass(frozen=True)
class ProductionProviderAssessment:
    requested_algorithm: str
    provider_available: bool = field(default=False, init=False)
    custody_available: bool = field(default=False, init=False)
    dependency_approved: bool = field(default=False, init=False)
    production_signing_available: bool = field(default=False, init=False)
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))
        object.__setattr__(self, "metadata", dict(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "requested_algorithm": self.requested_algorithm,
            "provider_available": self.provider_available,
            "custody_available": self.custody_available,
            "dependency_approved": self.dependency_approved,
            "production_signing_available": self.production_signing_available,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "metadata": dict(self.metadata),
        }


def assess_production_provider_readiness(
    *,
    algorithm: str = ALGORITHM_ED25519,
    metadata: Mapping[str, Any] | None = None,
) -> ProductionProviderAssessment:
    """Return the fail-closed production readiness assessment."""
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if not bounded_text(algorithm, maximum=128):
        algorithm = "invalid"
    descriptor = algorithm_descriptor(algorithm)
    if (
        descriptor is None
        or not descriptor.production_allowed
        or descriptor.family != "asymmetric_signature"
    ):
        reasons.append(TRUST_REASON_PRODUCTION_POLICY_UNAVAILABLE)
        issues.append(_issue(TRUST_REASON_PRODUCTION_POLICY_UNAVAILABLE, "algorithm", "requested algorithm is not a planned production asymmetric algorithm"))
    else:
        if not descriptor.production_available:
            reasons.append(TRUST_REASON_PRODUCTION_PROVIDER_UNAVAILABLE)
            issues.append(_issue(TRUST_REASON_PRODUCTION_PROVIDER_UNAVAILABLE, "provider", "no reviewed asymmetric provider/dependency is implemented"))
    reasons.append(TRUST_REASON_PRODUCTION_CUSTODY_UNAVAILABLE)
    issues.append(_issue(TRUST_REASON_PRODUCTION_CUSTODY_UNAVAILABLE, "custody", "production private-key custody is not provisioned"))
    metadata_out = dict(metadata or {})
    metadata_out.update(
        {
            "algorithm_descriptor": descriptor.to_dict() if descriptor else None,
            "custody_requirements": list(PRODUCTION_CUSTODY_REQUIREMENTS),
            "production_activation_allowed": False,
        }
    )
    return ProductionProviderAssessment(
        requested_algorithm=algorithm,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        metadata=metadata_out,
    )
