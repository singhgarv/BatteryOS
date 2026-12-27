"""Deterministic strict JSON serialization for R3.7 readiness results."""

import json
from typing import Any

from batteryos.validation_readiness.limits import (
    ReadinessLimits,
    validate_readiness_limits,
)
from batteryos.validation_readiness.models import (
    READINESS_VALIDATION_INVALID,
    READINESS_VALIDATION_RESOURCE_LIMIT,
    ValidationReadinessValidationResult,
)
from batteryos.validation_readiness.validation import (
    _issue,
    _result,
    validate_validation_readiness_assessment,
)


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant {value!r}")


def validation_readiness_to_json(value: Any, *, indent: int = 2) -> str:
    """Emit deterministic sorted-key ASCII strict JSON with trailing newline."""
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


readiness_assessment_to_json = validation_readiness_to_json
readiness_validation_result_to_json = validation_readiness_to_json


def validation_readiness_from_json(
    text: Any,
    *,
    limits: ReadinessLimits | None = None,
) -> ValidationReadinessValidationResult:
    """Strictly parse JSON with size/constant/depth checks and validate result."""
    effective_limits = limits if limits is not None else ReadinessLimits()
    valid_limits, limit_issues = validate_readiness_limits(effective_limits)
    if not valid_limits:
        return _result(READINESS_VALIDATION_INVALID, list(limit_issues))
    if not isinstance(text, str) or not text.strip():
        return _result(
            READINESS_VALIDATION_INVALID,
            [_issue("json.invalid_input", "json", "JSON input must be a non-empty string")],
        )
    try:
        encoded_size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        return _result(
            READINESS_VALIDATION_INVALID,
            [_issue("json.invalid_input", "json", "JSON input must be valid UTF-8 text")],
        )
    if encoded_size > effective_limits.max_input_bytes:
        return _result(
            READINESS_VALIDATION_RESOURCE_LIMIT,
            [
                _issue(
                    "json.input_limit_exceeded",
                    "json",
                    "JSON input exceeds configured input byte limit",
                )
            ],
        )
    try:
        parsed = json.loads(text, parse_constant=_reject_constant)
    except json.JSONDecodeError as error:
        return _result(
            READINESS_VALIDATION_INVALID,
            [
                _issue(
                    "json.invalid",
                    "json",
                    f"invalid JSON: {error.msg} (line {error.lineno}, column {error.colno})",
                )
            ],
        )
    except RecursionError:
        return _result(
            READINESS_VALIDATION_INVALID,
            [_issue("json.too_deep", "json", "JSON nesting is too deep")],
        )
    except ValueError as error:
        code = (
            "json.non_finite"
            if "non-finite JSON constant" in str(error)
            else "json.invalid"
        )
        return _result(
            READINESS_VALIDATION_INVALID,
            [_issue(code, "json", str(error))],
        )
    return validate_validation_readiness_assessment(parsed, limits=effective_limits)


validate_readiness_assessment_json = validation_readiness_from_json
