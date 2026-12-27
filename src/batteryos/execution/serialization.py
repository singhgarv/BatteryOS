"""Deterministic strict JSON serialization for R4.0 execution artifacts."""

import json
from typing import Any

from batteryos.execution.limits import (
    ExecutionLimits,
    validate_execution_limits,
)
from batteryos.execution.models import (
    EXECUTION_VALIDATION_INVALID,
    EXECUTION_VALIDATION_RESOURCE_LIMIT,
    ExecutionValidationResult,
)
from batteryos.execution.validation import (
    ArtifactValidation,
    validate_execution_authorization,
    validate_execution_plan,
    validate_execution_report,
    validate_execution_request,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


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


def execution_report_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def execution_request_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def execution_plan_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def execution_authorization_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def execution_result_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def execution_validation_result_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def _load_json_payload(
    text: Any, limits: ExecutionLimits
) -> tuple[Any, TelemetryIssue | None, str | None]:
    if not isinstance(text, str) or not text.strip():
        return None, _issue("json.invalid_input", "json", "JSON input must be a non-empty string"), "invalid"
    try:
        encoded_size = len(text.encode("utf-8"))
    except UnicodeEncodeError:
        return None, _issue("json.invalid_input", "json", "JSON input must be valid UTF-8 text"), "invalid"
    if encoded_size > limits.max_input_bytes:
        return None, _issue("json.input_limit_exceeded", "json", "JSON input exceeds configured input byte limit"), "resource"
    try:
        parsed = json.loads(text, parse_constant=_reject_constant)
    except json.JSONDecodeError as error:
        return None, _issue("json.invalid", "json", f"invalid JSON: {error.msg} (line {error.lineno}, column {error.colno})"), "invalid"
    except RecursionError:
        return None, _issue("json.too_deep", "json", "JSON nesting is too deep"), "invalid"
    except ValueError as error:
        code = "json.non_finite" if "non-finite JSON constant" in str(error) else "json.invalid"
        return None, _issue(code, "json", str(error)), "invalid"
    return parsed, None, None


def _invalid_artifact(issue: TelemetryIssue, kind: str) -> ArtifactValidation:
    return ArtifactValidation(
        valid=False,
        classification=(
            EXECUTION_VALIDATION_RESOURCE_LIMIT
            if kind == "resource"
            else EXECUTION_VALIDATION_INVALID
        ),
        artifact=None,
        issues=(issue,),
        reason_codes=(f"execution.validation_{kind}", issue.code),
        metadata={},
    )


def _invalid_report(issue: TelemetryIssue, kind: str) -> ExecutionValidationResult:
    return ExecutionValidationResult(
        valid=False,
        report=None,
        classification=(
            EXECUTION_VALIDATION_RESOURCE_LIMIT
            if kind == "resource"
            else EXECUTION_VALIDATION_INVALID
        ),
        issues=(issue,),
        reason_codes=(f"execution.validation_{kind}", issue.code),
        metadata={},
    )


def _artifact_from_json(
    text: Any,
    validator: Any,
    *,
    limits: ExecutionLimits | None = None,
) -> ArtifactValidation:
    effective_limits = limits if limits is not None else ExecutionLimits()
    valid_limits, limit_issues = validate_execution_limits(effective_limits)
    if not valid_limits:
        return _invalid_artifact(limit_issues[0], "resource")
    parsed, error, kind = _load_json_payload(text, effective_limits)
    if error is not None:
        return _invalid_artifact(error, kind or "invalid")
    return validator(parsed, limits=effective_limits)


def execution_request_from_json(
    text: Any,
    *,
    limits: ExecutionLimits | None = None,
) -> ArtifactValidation:
    return _artifact_from_json(
        text, validate_execution_request, limits=limits
    )


def execution_plan_from_json(
    text: Any,
    *,
    limits: ExecutionLimits | None = None,
) -> ArtifactValidation:
    return _artifact_from_json(text, validate_execution_plan, limits=limits)


def execution_authorization_from_json(
    text: Any,
    *,
    limits: ExecutionLimits | None = None,
) -> ArtifactValidation:
    return _artifact_from_json(
        text, validate_execution_authorization, limits=limits
    )


def execution_report_from_json(
    text: Any,
    *,
    limits: ExecutionLimits | None = None,
) -> ExecutionValidationResult:
    effective_limits = limits if limits is not None else ExecutionLimits()
    valid_limits, limit_issues = validate_execution_limits(effective_limits)
    if not valid_limits:
        return _invalid_report(limit_issues[0], "resource")
    parsed, error, kind = _load_json_payload(text, effective_limits)
    if error is not None:
        return _invalid_report(error, kind or "invalid")
    return validate_execution_report(parsed, limits=effective_limits)


validate_execution_report_json = execution_report_from_json
validate_execution_request_json = execution_request_from_json
validate_execution_plan_json = execution_plan_from_json
validate_execution_authorization_json = execution_authorization_from_json
