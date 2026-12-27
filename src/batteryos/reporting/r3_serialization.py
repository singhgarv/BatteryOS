"""Deterministic strict JSON serialization for R3.6 reports."""

import json
from typing import Any

from batteryos.reporting.r3_models import (
    R3_VALIDATION_INVALID,
    R3ReportLimits,
    R3ReportValidationResult,
)
from batteryos.reporting.r3_validation import (
    _issue,
    _result,
    validate_r3_acquisition_report,
)


def _reject_constant(value: str) -> Any:
    raise ValueError(f"non-finite JSON constant {value!r}")


def r3_acquisition_report_to_json(value: Any, *, indent: int = 2) -> str:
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


def r3_report_validation_result_to_json(value: Any, *, indent: int = 2) -> str:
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


def r3_acquisition_report_from_json(
    text: Any,
    *,
    limits: R3ReportLimits | None = None,
) -> R3ReportValidationResult:
    if not isinstance(text, str) or not text.strip():
        return _result(
            R3_VALIDATION_INVALID,
            [_issue("json.invalid_input", "json", "JSON input must be a non-empty string")],
        )
    try:
        parsed = json.loads(text, parse_constant=_reject_constant)
    except json.JSONDecodeError as error:
        return _result(
            R3_VALIDATION_INVALID,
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
            R3_VALIDATION_INVALID,
            [_issue("json.too_deep", "json", "JSON nesting is too deep")],
        )
    except ValueError as error:
        code = (
            "json.non_finite"
            if "non-finite JSON constant" in str(error)
            else "json.invalid"
        )
        return _result(
            R3_VALIDATION_INVALID,
            [_issue(code, "json", str(error))],
        )
    return validate_r3_acquisition_report(parsed, limits=limits)


validate_r3_acquisition_report_json = r3_acquisition_report_from_json
