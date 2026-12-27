"""Standalone fixture-first reporting CLI.

This entry point reads only explicitly supplied JSON files. It performs no live
telemetry collection, hardware access, or system-control action. Existing
legacy shell/runtime commands are untouched.
"""

import argparse
import copy
import json
from pathlib import Path
import sys
from typing import Any

from batteryos.cli._path_guard import is_protected_host_path
from batteryos.reporting import (
    PIPELINE_INVALID_INPUT,
    PIPELINE_UNAVAILABLE_EVIDENCE,
    ReportInputError,
    build_report_from_request,
    report_to_json,
)


class _JsonArgumentParser(argparse.ArgumentParser):
    """Argument parser that reports usage errors through the reporting error path."""

    def error(self, message: str) -> None:
        raise ReportInputError(f"arguments: {message}")


def _error_output(message: str) -> None:
    print(
        json.dumps({"error": message}, ensure_ascii=True, indent=2, sort_keys=True),
        file=sys.stderr,
    )


def _load_json_file(path_text: str) -> Any:
    if not isinstance(path_text, str) or not path_text.strip():
        raise ReportInputError("input path must be non-empty")
    if is_protected_host_path(path_text):
        raise ReportInputError(
            "input path is a live host interface path; explicit fixture JSON files only"
        )
    path = Path(path_text)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        raise ReportInputError(f"cannot read input file {path}: {error}") from error
    try:
        return json.loads(text)
    except json.JSONDecodeError as error:
        raise ReportInputError(
            f"invalid JSON in {path}: {error.msg} (line {error.lineno}, column {error.colno})"
        ) from error
    except RecursionError as error:
        raise ReportInputError(f"invalid JSON in {path}: nesting is too deep") from error


def _request_document(payload: Any, baseline_payloads: list[Any]) -> dict[str, Any]:
    if isinstance(payload, dict) and "candidate" in payload:
        request = copy.deepcopy(payload)
        if baseline_payloads:
            existing = request.get("baseline_runs")
            if existing is None:
                existing = []
            if not isinstance(existing, list):
                raise ReportInputError(
                    "--baseline-run cannot be combined with a non-list baseline_runs field"
                )
            request["baseline_runs"] = list(existing) + list(baseline_payloads)
        return request
    return {
        "schema_version": 1,
        "candidate": payload,
        "baseline_runs": list(baseline_payloads),
    }


def main() -> int:
    parser = _JsonArgumentParser(
        prog="battery-report",
        description=(
            "Build a deterministic advisory BatteryOS report from explicitly "
            "supplied JSON evidence. Performs no live collection or execution."
        ),
    )
    parser.add_argument(
        "--input",
        required=True,
        metavar="PATH",
        help=(
            "JSON report request, benchmark manifest, or linux_telemetry_fixture "
            "wrapper"
        ),
    )
    parser.add_argument(
        "--baseline-run",
        action="append",
        default=[],
        metavar="PATH",
        help=(
            "Optional baseline benchmark manifest or fixture wrapper JSON; may be "
            "repeated and is appended in order"
        ),
    )
    try:
        arguments = parser.parse_args()
        payload = _load_json_file(arguments.input)
        baseline_payloads = [
            _load_json_file(path) for path in arguments.baseline_run
        ]
        request = _request_document(payload, baseline_payloads)
        report = build_report_from_request(request)
        output = report_to_json(report)
    except ReportInputError as error:
        _error_output(str(error))
        return 2
    except Exception as error:
        _error_output(f"report processing failed: {type(error).__name__}: {error}")
        return 1

    print(output, end="")
    if report.overall_status in {
        PIPELINE_INVALID_INPUT,
        PIPELINE_UNAVAILABLE_EVIDENCE,
    }:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
