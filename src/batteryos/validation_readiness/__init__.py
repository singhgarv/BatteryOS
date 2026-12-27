"""R3.7 offline validation readiness and safety gates.

This package deterministically assesses supplied synthetic R3.1--R3.6 artifacts
for structural validity, policy/session/evidence/report consistency, safety
invariant preservation, traceability and unsupported trust claims. It never
accesses a real host, filesystem, USB/device/hardware interface, network,
subprocess, service or power control. A ready result is software-readiness only
and does not authorize or imply hardware validation, host trust, hardware
access, authenticity or execution permission.
"""

from batteryos.validation_readiness import reasons
from batteryos.validation_readiness.canonical import (
    canonical_readiness_text,
    compute_readiness_digest,
    readiness_id_for_digest,
    seal_readiness_assessment,
)
from batteryos.validation_readiness.evaluator import (
    assess_validation_readiness,
    evaluate_validation_readiness,
)
from batteryos.validation_readiness.limits import (
    LIMIT_KEYS,
    ReadinessLimits,
    validate_readiness_limits,
)
from batteryos.validation_readiness.models import (
    ASSESSMENT_KIND,
    ASSESSMENT_SCHEMA_VERSION,
    DEFAULT_LIMITATIONS,
    READINESS_VALIDATION_CLASSIFICATIONS,
    READINESS_VALIDATION_FORGED_CLAIM,
    READINESS_VALIDATION_INVALID,
    READINESS_VALIDATION_KIND,
    READINESS_VALIDATION_RESOURCE_LIMIT,
    READINESS_VALIDATION_SCHEMA_VERSION,
    READINESS_VALIDATION_TAMPERED,
    READINESS_VALIDATION_VALID,
    ReadinessRequirementResult,
    ReadinessSummary,
    ReadinessTraceability,
    ValidationReadinessAssessment,
    ValidationReadinessInput,
    ValidationReadinessValidationResult,
)
from batteryos.validation_readiness.reasons import (
    FAILURE_CLASSIFICATIONS,
    INVALID_INPUT_FAILURE_CLASSIFICATIONS,
    OUTCOME_BLOCKED,
    OUTCOME_INVALID_INPUT,
    OUTCOME_NOT_READY,
    OUTCOME_READY,
    READINESS_ID_PREFIX,
    READINESS_LIMITATION_NOTE,
    READINESS_OUTCOMES,
    READINESS_SCOPE_NOTE,
    REQUIREMENT_STATUSES,
    STATUS_FAILED,
    STATUS_INCOMPLETE,
    STATUS_INVALID,
    STATUS_MISSING,
    STATUS_NOT_EVALUATED,
    STATUS_SATISFIED,
    STATUS_UNAVAILABLE,
    VALIDATION_READINESS_SCOPE,
    determine_outcome,
)
from batteryos.validation_readiness.requirements import (
    COMPONENT_EVIDENCE,
    COMPONENT_ORDER,
    COMPONENT_POLICY,
    COMPONENT_PREREQUISITES,
    COMPONENT_READER,
    COMPONENT_REPORT,
    COMPONENT_RESOURCES,
    COMPONENT_SAFETY,
    COMPONENT_SESSION,
    COMPONENT_TRUST,
    PREREQUISITE_BY_INPUT,
    READINESS_PREREQUISITES,
    READINESS_REQUIREMENTS,
    REQUIRED_PREREQUISITE_NAMES,
    REQUIREMENT_BY_ID,
    REQUIREMENT_CONTRACT,
    REQUIREMENT_EVIDENCE,
    REQUIREMENT_IDS,
    REQUIREMENT_POLICY,
    REQUIREMENT_PREREQUISITES,
    REQUIREMENT_READER,
    REQUIREMENT_REPORT,
    REQUIREMENT_RESOURCES,
    REQUIREMENT_SAFETY,
    REQUIREMENT_SESSION,
    REQUIREMENT_TRUST,
    ReadinessPrerequisite,
    ReadinessRequirement,
    get_readiness_requirement,
    prerequisite_definitions_to_dicts,
    requirement_definitions_to_dicts,
)
from batteryos.validation_readiness.serialization import (
    readiness_assessment_to_json,
    readiness_validation_result_to_json,
    validate_readiness_assessment_json,
    validation_readiness_from_json,
    validation_readiness_to_json,
)
from batteryos.validation_readiness.traceability import build_traceability
from batteryos.validation_readiness.validation import (
    validate_validation_readiness_assessment,
)

_REASON_CONSTANTS = tuple(
    name for name in dir(reasons) if name.isupper() and not name.startswith("_")
)
globals().update({name: getattr(reasons, name) for name in _REASON_CONSTANTS})

__all__ = sorted(
    {
        "reasons",
        "ASSESSMENT_KIND",
        "ASSESSMENT_SCHEMA_VERSION",
        "DEFAULT_LIMITATIONS",
        "LIMIT_KEYS",
        "READINESS_VALIDATION_CLASSIFICATIONS",
        "READINESS_VALIDATION_FORGED_CLAIM",
        "READINESS_VALIDATION_INVALID",
        "READINESS_VALIDATION_KIND",
        "READINESS_VALIDATION_RESOURCE_LIMIT",
        "READINESS_VALIDATION_SCHEMA_VERSION",
        "READINESS_VALIDATION_TAMPERED",
        "READINESS_VALIDATION_VALID",
        "ReadinessLimits",
        "ReadinessPrerequisite",
        "ReadinessRequirement",
        "ReadinessRequirementResult",
        "ReadinessSummary",
        "ReadinessTraceability",
        "ValidationReadinessAssessment",
        "ValidationReadinessInput",
        "ValidationReadinessValidationResult",
        "assess_validation_readiness",
        "build_traceability",
        "canonical_readiness_text",
        "compute_readiness_digest",
        "evaluate_validation_readiness",
        "get_readiness_requirement",
        "prerequisite_definitions_to_dicts",
        "readiness_assessment_to_json",
        "readiness_id_for_digest",
        "readiness_validation_result_to_json",
        "requirement_definitions_to_dicts",
        "seal_readiness_assessment",
        "validate_readiness_assessment_json",
        "validate_readiness_limits",
        "validate_validation_readiness_assessment",
        "validation_readiness_from_json",
        "validation_readiness_to_json",
        *_REASON_CONSTANTS,
    }
)
