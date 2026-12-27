"""Readiness artifact/requirement traceability helpers for R3.7."""

from collections.abc import Mapping
from typing import Any

from batteryos.validation_readiness.models import (
    ReadinessRequirementResult,
    ReadinessTraceability,
    ValidationReadinessInput,
)
from batteryos.validation_readiness.requirements import REQUIRED_PREREQUISITE_NAMES
from batteryos.validation_readiness.reasons import READINESS_SCOPE_NOTE


def _field(value: Any, name: str) -> Any:
    if value is None:
        return None
    if isinstance(value, Mapping):
        return value.get(name)
    return getattr(value, name, None)


def _identifier(value: Any) -> str | None:
    if isinstance(value, str) and value.strip() and len(value) <= 256:
        return value
    return None


def _int_or_none(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


def build_traceability(
    input_value: ValidationReadinessInput,
    requirement_results: tuple[ReadinessRequirementResult, ...],
) -> ReadinessTraceability:
    """Build deterministic artifact/requirement links without external access."""
    present_inputs = tuple(
        name
        for name in REQUIRED_PREREQUISITE_NAMES
        if input_value.artifact(name) is not None
    )
    session = input_value.artifact("session_result")
    contract = input_value.artifact("acquisition_session")
    policy = input_value.artifact("policy")
    allowlist = input_value.artifact("allowlist")
    approval = input_value.artifact("approval")
    bundle = input_value.artifact("evidence_bundle")
    evidence_validation = input_value.artifact("evidence_validation")
    report = input_value.artifact("report")
    session_id = _identifier(_field(session, "session_id")) or _identifier(
        _field(contract, "session_id")
    )
    identifiers = {
        "session_id": session_id,
        "contract_session_id": _identifier(_field(contract, "session_id")),
        "contract_session_status": _identifier(_field(contract, "status")),
        "contract_capture_origin": _identifier(_field(contract, "capture_origin")),
        "policy_id": _identifier(_field(policy, "policy_id")),
        "policy_version": _int_or_none(_field(policy, "policy_version")),
        "allowlist_id": _identifier(_field(allowlist, "allowlist_id")),
        "approval_id": _identifier(_field(approval, "approval_id")),
        "approval_status": _identifier(_field(approval, "status")),
        "session_status": _identifier(_field(session, "status")),
        "session_success": _field(session, "success")
        if isinstance(_field(session, "success"), bool)
        else None,
        "bundle_id": _identifier(_field(bundle, "bundle_id")),
        "evidence_digest": _identifier(_field(bundle, "digest")),
        "evidence_classification": _identifier(
            _field(evidence_validation, "classification")
        ),
        "evidence_validation_bundle_id": _identifier(
            _field(evidence_validation, "bundle_id")
        ),
        "report_id": _identifier(_field(report, "report_id")),
        "report_digest": _identifier(_field(report, "report_digest")),
        "report_status": _identifier(_field(report, "report_status")),
        "report_outcome_classification": _identifier(
            _field(report, "outcome_classification")
        ),
    }
    requirement_ids = tuple(result.requirement_id for result in requirement_results)
    components = tuple(
        dict.fromkeys(result.component for result in requirement_results)
    )
    return ReadinessTraceability(
        input_names=present_inputs,
        requirement_ids=requirement_ids,
        linked_components=components,
        artifact_identifiers=identifiers,
        metadata={
            "simulated": True,
            "offline_only": True,
            "scope": READINESS_SCOPE_NOTE,
        },
    )
