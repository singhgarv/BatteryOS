"""Deterministic strict JSON serialization/deserialization for R3.2 contracts."""

import json
from typing import Any

from batteryos.acquisition_policy.models import (
    AcquisitionAllowlistValidationResult,
    AcquisitionApprovalValidationResult,
    AcquisitionPolicyValidationResult,
    AcquisitionRequestValidationResult,
)
from batteryos.acquisition_policy.validation import (
    validate_acquisition_allowlist,
    validate_acquisition_approval,
    validate_acquisition_policy,
    validate_acquisition_request,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant {value!r}")


def _load_json(text: Any) -> tuple[Any, TelemetryIssue | None]:
    if not isinstance(text, str) or not text.strip():
        return None, _issue(
            "json.invalid_input", "json", "JSON input must be a non-empty string"
        )
    try:
        return json.loads(text, parse_constant=_reject_constant), None
    except json.JSONDecodeError as error:
        return None, _issue(
            "json.invalid",
            "json",
            f"invalid JSON: {error.msg} (line {error.lineno}, column {error.colno})",
        )
    except RecursionError:
        return None, _issue("json.too_deep", "json", "JSON nesting is too deep")
    except ValueError as error:
        if "non-finite JSON constant" in str(error):
            return None, _issue("json.non_finite", "json", str(error))
        return None, _issue("json.invalid", "json", f"invalid JSON: {error}")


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


def acquisition_policy_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def acquisition_policy_from_json(
    text: Any, *, path: str = "policy"
) -> AcquisitionPolicyValidationResult:
    parsed, error = _load_json(text)
    if error is not None:
        return AcquisitionPolicyValidationResult(False, None, (error,))
    return validate_acquisition_policy(parsed, path=path)


def acquisition_allowlist_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def acquisition_allowlist_from_json(
    text: Any, *, path: str = "allowlist"
) -> AcquisitionAllowlistValidationResult:
    parsed, error = _load_json(text)
    if error is not None:
        return AcquisitionAllowlistValidationResult(False, None, (error,))
    return validate_acquisition_allowlist(parsed, path=path)


def acquisition_approval_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def acquisition_approval_from_json(
    text: Any, *, path: str = "approval"
) -> AcquisitionApprovalValidationResult:
    parsed, error = _load_json(text)
    if error is not None:
        return AcquisitionApprovalValidationResult(False, None, (error,))
    return validate_acquisition_approval(parsed, path=path)


def acquisition_request_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def acquisition_request_from_json(
    text: Any, *, path: str = "request"
) -> AcquisitionRequestValidationResult:
    parsed, error = _load_json(text)
    if error is not None:
        return AcquisitionRequestValidationResult(False, None, (error,))
    return validate_acquisition_request(parsed, path=path)


def acquisition_policy_decision_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


validate_acquisition_policy_json = acquisition_policy_from_json
validate_acquisition_allowlist_json = acquisition_allowlist_from_json
validate_acquisition_approval_json = acquisition_approval_from_json
validate_acquisition_request_json = acquisition_request_from_json
