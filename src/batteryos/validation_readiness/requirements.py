"""R3.7 readiness requirement and prerequisite definitions.

Every definition is immutable, deterministic and offline-only. Requirements
describe what must be checked; they never grant permissions or authorize a
future validation phase.
"""

from dataclasses import dataclass

from batteryos.validation_readiness.reasons import READINESS_SCOPE_NOTE

COMPONENT_PREREQUISITES = "prerequisites"
COMPONENT_CONTRACT = "r3.1"
COMPONENT_POLICY = "r3.2"
COMPONENT_READER = "r3.3"
COMPONENT_SESSION = "r3.4"
COMPONENT_EVIDENCE = "r3.5"
COMPONENT_REPORT = "r3.6"
COMPONENT_SAFETY = "safety"
COMPONENT_TRUST = "trust"
COMPONENT_RESOURCES = "resources"

REQUIREMENT_PREREQUISITES = "readiness.prerequisites"
REQUIREMENT_CONTRACT = "r3_1.contract_integrity"
REQUIREMENT_POLICY = "r3_2.policy_consistency"
REQUIREMENT_READER = "r3_3.reader_consistency"
REQUIREMENT_SESSION = "r3_4.session_consistency"
REQUIREMENT_EVIDENCE = "r3_5.evidence_integrity"
REQUIREMENT_REPORT = "r3_6.report_traceability"
REQUIREMENT_SAFETY = "safety.invariants_preserved"
REQUIREMENT_TRUST = "trust.no_unsupported_claims"
REQUIREMENT_RESOURCES = "limits.structural_validation"


@dataclass(frozen=True)
class ReadinessPrerequisite:
    """One required input artifact and the component it supplies."""

    input_name: str
    component: str
    artifact_type: str
    description: str
    required: bool = True

    def to_dict(self) -> dict[str, object]:
        return {
            "input_name": self.input_name,
            "component": self.component,
            "artifact_type": self.artifact_type,
            "description": self.description,
            "required": self.required,
        }


@dataclass(frozen=True)
class ReadinessRequirement:
    """One deterministic readiness assessment area."""

    requirement_id: str
    component: str
    title: str
    description: str
    prerequisite_inputs: tuple[str, ...] = ()
    required: bool = True
    safety_note: str = READINESS_SCOPE_NOTE

    def to_dict(self) -> dict[str, object]:
        return {
            "requirement_id": self.requirement_id,
            "component": self.component,
            "title": self.title,
            "description": self.description,
            "prerequisite_inputs": list(self.prerequisite_inputs),
            "required": self.required,
            "safety_note": self.safety_note,
        }


READINESS_PREREQUISITES = (
    ReadinessPrerequisite(
        "acquisition_session",
        COMPONENT_CONTRACT,
        "AcquisitionSession",
        "Validated R3.1 synthetic acquisition-session contract.",
    ),
    ReadinessPrerequisite(
        "policy",
        COMPONENT_POLICY,
        "AcquisitionPolicy",
        "Validated R3.2 offline policy contract.",
    ),
    ReadinessPrerequisite(
        "allowlist",
        COMPONENT_POLICY,
        "AcquisitionAllowlist",
        "Validated R3.2 explicit allowlist/deny contract.",
    ),
    ReadinessPrerequisite(
        "approval",
        COMPONENT_POLICY,
        "AcquisitionApproval",
        "Validated R3.2 scoped approval representation; explicit approval is required for readiness.",
    ),
    ReadinessPrerequisite(
        "session_result",
        COMPONENT_SESSION,
        "SimulatedSessionResult",
        "R3.4 deterministic simulated session result including R3.3 read results.",
    ),
    ReadinessPrerequisite(
        "evidence_bundle",
        COMPONENT_EVIDENCE,
        "EvidenceBundle",
        "R3.5 sealed synthetic evidence bundle with integrity digest.",
    ),
    ReadinessPrerequisite(
        "evidence_validation",
        COMPONENT_EVIDENCE,
        "EvidenceValidationResult",
        "R3.5 integrity-only evidence-validation result.",
    ),
    ReadinessPrerequisite(
        "report",
        COMPONENT_REPORT,
        "R3AcquisitionReport",
        "Sealed R3.6 report with deterministic ID, digest and claim traceability.",
    ),
)

REQUIRED_PREREQUISITE_NAMES = tuple(
    prerequisite.input_name
    for prerequisite in READINESS_PREREQUISITES
    if prerequisite.required
)
PREREQUISITE_BY_INPUT = {
    prerequisite.input_name: prerequisite for prerequisite in READINESS_PREREQUISITES
}

READINESS_REQUIREMENTS = (
    ReadinessRequirement(
        REQUIREMENT_PREREQUISITES,
        COMPONENT_PREREQUISITES,
        "Required prerequisites",
        "All required R3.1--R3.6 synthetic artifacts must be supplied; missing artifacts block readiness.",
        REQUIRED_PREREQUISITE_NAMES,
    ),
    ReadinessRequirement(
        REQUIREMENT_CONTRACT,
        COMPONENT_CONTRACT,
        "R3.1 contract integrity",
        "The acquisition-session contract must be structurally valid, synthetic, complete and internally consistent.",
        ("acquisition_session",),
    ),
    ReadinessRequirement(
        REQUIREMENT_POLICY,
        COMPONENT_POLICY,
        "R3.2 acquisition-policy consistency",
        "Policy, allowlist and approval must be valid, mutually consistent, explicitly approved for the evaluated time and consistent with recorded decisions.",
        ("policy", "allowlist", "approval", "session_result"),
    ),
    ReadinessRequirement(
        REQUIREMENT_READER,
        COMPONENT_READER,
        "R3.3 simulated-reader consistency",
        "Present simulated read results must preserve safety flags and match outcome status, identity, measurement and policy-decision state.",
        ("session_result",),
    ),
    ReadinessRequirement(
        REQUIREMENT_SESSION,
        COMPONENT_SESSION,
        "R3.4 session-orchestration consistency",
        "The simulated session result must be structurally valid, internally consistent, synthetic and complete.",
        ("session_result", "acquisition_session"),
    ),
    ReadinessRequirement(
        REQUIREMENT_EVIDENCE,
        COMPONENT_EVIDENCE,
        "R3.5 evidence integrity and classification",
        "The evidence bundle and supplied validation must match, verify integrity, remain synthetic and trace recorded measurements without promotion.",
        ("evidence_bundle", "evidence_validation", "session_result", "acquisition_session"),
    ),
    ReadinessRequirement(
        REQUIREMENT_REPORT,
        COMPONENT_REPORT,
        "R3.6 report integrity and traceability",
        "The sealed report must validate, match the supplied session/policy/evidence identity and preserve complete claim-to-evidence traceability.",
        ("report", "session_result", "policy", "allowlist", "approval", "evidence_bundle", "evidence_validation", "acquisition_session"),
    ),
    ReadinessRequirement(
        REQUIREMENT_SAFETY,
        COMPONENT_SAFETY,
        "Safety invariant preservation",
        "All mandatory offline/read-only/no-hardware/no-execution safety invariants must remain fixed across every supplied artifact and nested structure.",
        REQUIRED_PREREQUISITE_NAMES,
    ),
    ReadinessRequirement(
        REQUIREMENT_TRUST,
        COMPONENT_TRUST,
        "Unsupported trust and authenticity claims",
        "Supplied artifacts must not claim observed hardware, trusted host origin, verified authenticity, hardware attestation, access or execution permission.",
        REQUIRED_PREREQUISITE_NAMES,
    ),
    ReadinessRequirement(
        REQUIREMENT_RESOURCES,
        COMPONENT_RESOURCES,
        "Resource and structural validation",
        "Limits, top-level structure and metadata must be valid and bounded before expensive processing; resource-limit violations fail closed.",
        REQUIRED_PREREQUISITE_NAMES,
    ),
)

REQUIREMENT_BY_ID = {
    requirement.requirement_id: requirement
    for requirement in READINESS_REQUIREMENTS
}
REQUIREMENT_IDS = tuple(
    requirement.requirement_id for requirement in READINESS_REQUIREMENTS
)
COMPONENT_ORDER = (
    COMPONENT_PREREQUISITES,
    COMPONENT_CONTRACT,
    COMPONENT_POLICY,
    COMPONENT_READER,
    COMPONENT_SESSION,
    COMPONENT_EVIDENCE,
    COMPONENT_REPORT,
    COMPONENT_SAFETY,
    COMPONENT_TRUST,
    COMPONENT_RESOURCES,
)


def get_readiness_requirement(requirement_id: str) -> ReadinessRequirement:
    """Return one requirement definition or raise KeyError for an unknown ID."""
    return REQUIREMENT_BY_ID[requirement_id]


def requirement_definitions_to_dicts() -> tuple[dict[str, object], ...]:
    """Return deterministic serializable copies of all requirement definitions."""
    return tuple(requirement.to_dict() for requirement in READINESS_REQUIREMENTS)


def prerequisite_definitions_to_dicts() -> tuple[dict[str, object], ...]:
    """Return deterministic serializable copies of all prerequisite definitions."""
    return tuple(prerequisite.to_dict() for prerequisite in READINESS_PREREQUISITES)
