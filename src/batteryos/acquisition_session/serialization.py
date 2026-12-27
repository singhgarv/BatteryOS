"""Deterministic strict JSON serialization for R3.4 session artifacts."""

import json
from typing import Any

from batteryos.acquisition_session.models import (
    SimulatedSessionConfigValidationResult,
    SimulatedSessionRequestValidationResult,
)
from batteryos.acquisition_session.validation import (
    validate_simulated_session_config,
    validate_simulated_session_request,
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


def simulated_session_request_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def simulated_session_config_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def simulated_session_result_to_json(value: Any, *, indent: int = 2) -> str:
    return _to_json(value, indent=indent)


def simulated_session_request_from_json(
    text: Any, *, path: str = "session_request"
) -> SimulatedSessionRequestValidationResult:
    parsed, error = _load_json(text)
    if error is not None:
        return SimulatedSessionRequestValidationResult(False, None, (error,))
    return validate_simulated_session_request(parsed, path=path)


def simulated_session_config_from_json(
    text: Any, *, path: str = "session_config"
) -> SimulatedSessionConfigValidationResult:
    parsed, error = _load_json(text)
    if error is not None:
        return SimulatedSessionConfigValidationResult(False, None, (error,))
    return validate_simulated_session_config(parsed, path=path)


validate_simulated_session_request_json = simulated_session_request_from_json
validate_simulated_session_config_json = simulated_session_config_from_json
