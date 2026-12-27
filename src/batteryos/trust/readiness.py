"""Independent V0.3 readiness recomputation using real R3.7 validation logic."""

from dataclasses import dataclass, field
from typing import Any

from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.trust.models import (
    TRUST_REASON_READINESS_ARTIFACTS_MISSING,
    TRUST_REASON_READINESS_DIGEST_MISMATCH,
    TRUST_REASON_READINESS_EVIDENCE_MISMATCH,
    TRUST_REASON_READINESS_IDENTIFIER_MISMATCH,
    TRUST_REASON_READINESS_NOT_READY,
    TRUST_REASON_READINESS_RECOMPUTED_INVALID,
    TRUST_REASON_READINESS_RECOMPUTED_MISMATCH,
    TRUST_REASON_READINESS_REPORT_MISMATCH,
    TRUST_REASON_READINESS_SAFETY_FLAG_MISMATCH,
    TRUST_REASON_READINESS_TRACEABILITY_MISMATCH,
)
from batteryos.validation_readiness import (
    ValidationReadinessInput,
    assess_validation_readiness,
    validate_validation_readiness_assessment,
)
from batteryos.validation_readiness.models import ValidationReadinessAssessment

_SAFETY_FLAGS = (
    ("simulated", True),
    ("offline_only", True),
    ("real_filesystem_access_performed", False),
    ("hardware_observed", False),
    ("hardware_validated", False),
    ("host_access_performed", False),
    ("trusted_host_observation", False),
    ("read_only", True),
    ("advisory_only", True),
    ("execution_performed", False),
    ("authenticity_verified", False),
    ("hardware_attestation_available", False),
    ("grants_hardware_access", False),
)


@dataclass(frozen=True)
class ReadinessRecomputationResult:
    passed: bool
    recomputed: ValidationReadinessAssessment | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))
        object.__setattr__(self, "metadata", dict(self.metadata))


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def recompute_validation_readiness(
    *,
    supplied_assessment: Any,
    acquisition_session: Any,
    policy: Any,
    allowlist: Any,
    approval: Any,
    session_result: Any,
    evidence_bundle: Any,
    evidence_validation: Any,
    report: Any,
) -> ReadinessRecomputationResult:
    """Recompute readiness from actual upstream artifacts and compare identities."""
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    artifacts = {
        "acquisition_session": acquisition_session,
        "policy": policy,
        "allowlist": allowlist,
        "approval": approval,
        "session_result": session_result,
        "evidence_bundle": evidence_bundle,
        "evidence_validation": evidence_validation,
        "report": report,
    }
    missing = tuple(name for name, value in artifacts.items() if value is None)
    if missing:
        reasons.append(TRUST_REASON_READINESS_ARTIFACTS_MISSING)
        for name in missing:
            issues.append(
                _issue(
                    TRUST_REASON_READINESS_ARTIFACTS_MISSING,
                    f"readiness_input.{name}",
                    f"upstream artifact {name} is required for readiness recomputation",
                )
            )

    created_at = getattr(supplied_assessment, "created_at", None)
    readiness_input = ValidationReadinessInput(
        acquisition_session=acquisition_session,
        policy=policy,
        allowlist=allowlist,
        approval=approval,
        session_result=session_result,
        evidence_bundle=evidence_bundle,
        evidence_validation=evidence_validation,
        report=report,
        created_at=created_at,
    )
    recomputed = assess_validation_readiness(readiness_input)
    recomputed_validation = validate_validation_readiness_assessment(recomputed)
    if not recomputed_validation.valid:
        reasons.append(TRUST_REASON_READINESS_RECOMPUTED_INVALID)
        issues.extend(recomputed_validation.issues)
    if not recomputed.ready:
        reasons.append(TRUST_REASON_READINESS_NOT_READY)

    supplied_model = (
        supplied_assessment
        if isinstance(supplied_assessment, ValidationReadinessAssessment)
        else None
    )
    if supplied_model is None:
        reasons.append(TRUST_REASON_READINESS_RECOMPUTED_MISMATCH)
        issues.append(
            _issue(
                TRUST_REASON_READINESS_RECOMPUTED_MISMATCH,
                "readiness_assessment",
                "a validated R3.7 assessment is required for comparison",
            )
        )
        return ReadinessRecomputationResult(
            passed=False,
            recomputed=recomputed,
            reason_codes=tuple(dict.fromkeys(reasons)),
            issues=tuple(issues),
            metadata={
                "recomputed_digest": recomputed.assessment_digest,
                "supplied_digest": None,
                "missing_artifacts": missing,
            },
        )

    if recomputed.outcome != supplied_model.outcome or recomputed.ready != supplied_model.ready:
        reasons.append(TRUST_REASON_READINESS_RECOMPUTED_MISMATCH)
        issues.append(
            _issue(
                TRUST_REASON_READINESS_RECOMPUTED_MISMATCH,
                "readiness_assessment.outcome",
                "recomputed readiness outcome or ready flag differs from supplied assessment",
            )
        )
    if recomputed.assessment_digest != supplied_model.assessment_digest:
        reasons.append(TRUST_REASON_READINESS_DIGEST_MISMATCH)
        issues.append(
            _issue(
                TRUST_REASON_READINESS_DIGEST_MISMATCH,
                "readiness_assessment.assessment_digest",
                "recomputed readiness digest differs from supplied assessment",
            )
        )
    for name, expected in _SAFETY_FLAGS:
        if (
            getattr(recomputed, name, None) is not expected
            or getattr(supplied_model, name, None) is not expected
        ):
            reasons.append(TRUST_REASON_READINESS_SAFETY_FLAG_MISMATCH)
            issues.append(
                _issue(
                    TRUST_REASON_READINESS_SAFETY_FLAG_MISMATCH,
                    f"readiness_assessment.{name}",
                    f"readiness safety flag {name} must remain {expected!r}",
                )
            )

    recomputed_ids = dict(recomputed.traceability.artifact_identifiers)
    supplied_ids = dict(supplied_model.traceability.artifact_identifiers)
    if recomputed_ids != supplied_ids:
        report_mismatch = any(
            recomputed_ids.get(key) != supplied_ids.get(key)
            for key in ("report_id", "report_digest")
        )
        evidence_mismatch = any(
            recomputed_ids.get(key) != supplied_ids.get(key)
            for key in ("bundle_id", "evidence_digest")
        )
        if report_mismatch:
            reasons.append(TRUST_REASON_READINESS_REPORT_MISMATCH)
            issues.append(
                _issue(
                    TRUST_REASON_READINESS_REPORT_MISMATCH,
                    "readiness_assessment.traceability",
                    "recomputed readiness report identity differs from supplied assessment",
                )
            )
        if evidence_mismatch:
            reasons.append(TRUST_REASON_READINESS_EVIDENCE_MISMATCH)
            issues.append(
                _issue(
                    TRUST_REASON_READINESS_EVIDENCE_MISMATCH,
                    "readiness_assessment.traceability",
                    "recomputed readiness evidence identity differs from supplied assessment",
                )
            )
        if not report_mismatch and not evidence_mismatch:
            reasons.append(TRUST_REASON_READINESS_IDENTIFIER_MISMATCH)
            issues.append(
                _issue(
                    TRUST_REASON_READINESS_IDENTIFIER_MISMATCH,
                    "readiness_assessment.traceability",
                    "recomputed readiness artifact identifiers differ from supplied assessment",
                )
            )
        reasons.append(TRUST_REASON_READINESS_TRACEABILITY_MISMATCH)
        issues.append(
            _issue(
                TRUST_REASON_READINESS_TRACEABILITY_MISMATCH,
                "readiness_assessment.traceability",
                "recomputed readiness traceability differs from supplied assessment",
            )
        )

    if recomputed.to_dict() != supplied_model.to_dict():
        reasons.append(TRUST_REASON_READINESS_RECOMPUTED_MISMATCH)
        issues.append(
            _issue(
                TRUST_REASON_READINESS_RECOMPUTED_MISMATCH,
                "readiness_assessment",
                "full recomputed readiness content differs from supplied assessment",
            )
        )

    passed = (
        not reasons
        and recomputed.ready
        and supplied_model.ready
        and recomputed.assessment_digest == supplied_model.assessment_digest
    )
    return ReadinessRecomputationResult(
        passed=passed,
        recomputed=recomputed,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        metadata={
            "recomputed_digest": recomputed.assessment_digest,
            "supplied_digest": supplied_model.assessment_digest,
            "recomputed_outcome": recomputed.outcome,
            "supplied_outcome": supplied_model.outcome,
            "missing_artifacts": missing,
        },
    )
