"""Deterministic strict JSON serialization for R3.5 evidence artifacts."""

import json
from typing import Any

from batteryos.attestation.models import (
    EVIDENCE_INVALID_MALFORMED,
    EvidenceBundle,
    EvidenceLimits,
    EvidenceValidationResult,
)
from batteryos.attestation.validation import (
    _issue,
    _validation_result,
    validate_evidence_bundle,
)


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant {value!r}")


def _to_json(value: Any, *, indent: int = 2) -> str:
    payload = value.to_dict() if hasattr(value, "to_dict") else value
    return (
        json.dumps(
            payload,
            ensure_ascii=True,
            indent=indent,
            sort_keys=True,
            allow_nan=False,
        )
        + "\n"
    )


def evidence_bundle_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def evidence_record_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def evidence_claim_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def evidence_attestation_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def evidence_validation_result_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def evidence_bundle_from_json(
    text: Any,
    *,
    expected_digest: str | None = None,
    limits: EvidenceLimits | None = None,
    require_authenticity: bool = False,
) -> EvidenceValidationResult:
    if not isinstance(text, str) or not text.strip():
        return _validation_result(
            EVIDENCE_INVALID_MALFORMED,
            [_issue("json.invalid_input", "json", "JSON input must be a non-empty string")],
        )
    try:
        parsed = json.loads(text, parse_constant=_reject_constant)
    except json.JSONDecodeError as error:
        return _validation_result(
            EVIDENCE_INVALID_MALFORMED,
            [
                _issue(
                    "json.invalid",
                    "json",
                    f"invalid JSON: {error.msg} (line {error.lineno}, column {error.colno})",
                )
            ],
        )
    except RecursionError:
        return _validation_result(
            EVIDENCE_INVALID_MALFORMED,
            [_issue("json.too_deep", "json", "JSON nesting is too deep")],
        )
    except ValueError as error:
        code = "json.non_finite" if "non-finite JSON constant" in str(error) else "json.invalid"
        return _validation_result(
            EVIDENCE_INVALID_MALFORMED,
            [_issue(code, "json", str(error))],
        )
    return validate_evidence_bundle(
        parsed,
        expected_digest=expected_digest,
        limits=limits,
        require_authenticity=require_authenticity,
    )


validate_evidence_bundle_json = evidence_bundle_from_json
