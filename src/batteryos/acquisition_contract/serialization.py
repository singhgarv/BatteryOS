"""Deterministic strict JSON serialization/deserialization for R3.1 contracts."""

import json
from typing import Any

from batteryos.acquisition_contract.models import (
    AcquisitionContractValidationResult,
)
from batteryos.acquisition_contract.validation import validate_acquisition_session
from batteryos.telemetry.linux_validation.model import TelemetryIssue


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _invalid_json(message: str, *, code: str = "json.invalid") -> AcquisitionContractValidationResult:
    return AcquisitionContractValidationResult(
        False, None, (_issue(code, "json", message),)
    )


def acquisition_session_to_json(value: Any, *, indent: int = 2) -> str:
    """Serialize a session/result/mapping to deterministic strict JSON."""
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


def acquisition_contract_to_json(value: Any, *, indent: int = 2) -> str:
    return acquisition_session_to_json(value, indent=indent)


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant {value!r}")


def acquisition_session_from_json(
    text: Any, *, path: str = "session"
) -> AcquisitionContractValidationResult:
    """Parse strict JSON and validate an acquisition session without raising."""
    if not isinstance(text, str) or not text.strip():
        return _invalid_json("JSON input must be a non-empty string", code="json.invalid_input")
    try:
        parsed = json.loads(text, parse_constant=_reject_constant)
    except json.JSONDecodeError as error:
        return _invalid_json(
            f"invalid JSON: {error.msg} (line {error.lineno}, column {error.colno})"
        )
    except RecursionError:
        return _invalid_json("JSON nesting is too deep", code="json.too_deep")
    except ValueError as error:
        if "non-finite JSON constant" in str(error):
            return _invalid_json(str(error), code="json.non_finite")
        return _invalid_json(f"invalid JSON: {error}")
    return validate_acquisition_session(parsed, path=path)


def acquisition_contract_from_json(
    text: Any, *, path: str = "session"
) -> AcquisitionContractValidationResult:
    return acquisition_session_from_json(text, path=path)


def validate_acquisition_session_json(
    text: Any, *, path: str = "session"
) -> AcquisitionContractValidationResult:
    return acquisition_session_from_json(text, path=path)
