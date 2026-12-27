"""Standalone fixture-only capture bundle CLI (R2.1).

Reads one explicitly supplied JSON capture bundle file and bridges it to the
existing fixture reporting pipeline. It never reads live Linux paths, performs
collection, enumerates devices, executes commands, or controls the host.
"""

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from batteryos.integration import (
    bridge_capture_to_report,
    capture_to_json,
)
from batteryos.reporting import (
    PIPELINE_DEFERRED,
    PIPELINE_INVALID_INPUT,
    PIPELINE_PARTIAL,
    PIPELINE_SUCCESSFUL,
    PIPELINE_UNAVAILABLE_EVIDENCE,
)

PROTECTED_HOST_PREFIXES = ("/sys", "/proc", "/dev", "/run", "/var/run")
MAX_INPUT_BYTES = 5_000_000


class CaptureCliError(ValueError):
    """A structured CLI input/argument error."""


class _JsonArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise CaptureCliError(f"arguments: {message}")


def _error_output(message: str) -> None:
    print(
        json.dumps({"error": message}, ensure_ascii=True, indent=2, sort_keys=True),
        file=sys.stderr,
    )


def _normalized_path_for_guard(path_text: str) -> str:
    return path_text.strip().replace("\\", "/")


def _is_protected_host_path(path_text: str) -> bool:
    normalized = _normalized_path_for_guard(path_text)
    for prefix in PROTECTED_HOST_PREFIXES:
        if normalized == prefix or normalized.startswith(prefix + "/"):
            return True
    return False


def _load_json_file(path_text: str) -> Any:
    if not isinstance(path_text, str) or not path_text.strip():
        raise CaptureCliError("input path must be non-empty")
    if _is_protected_host_path(path_text):
        raise CaptureCliError(
            "input path is a live host interface path; explicit fixture JSON files only"
        )
    path = Path(path_text)
    try:
        size = path.stat().st_size
        if size > MAX_INPUT_BYTES:
            raise CaptureCliError(
                f"capture input exceeds the {MAX_INPUT_BYTES} byte fixture-size limit"
            )
        text = path.read_text(encoding="utf-8")
    except CaptureCliError:
        raise
    except (OSError, UnicodeDecodeError) as error:
        raise CaptureCliError(f"cannot read input file {path}: {error}") from error
    try:
        return json.loads(text)
    except json.JSONDecodeError as error:
        raise CaptureCliError(
            f"invalid JSON in {path}: {error.msg} (line {error.lineno}, column {error.colno})"
        ) from error
    except (ValueError, RecursionError) as error:
        raise CaptureCliError(f"invalid JSON in {path}: {error}") from error


def main(argv: list[str] | None = None) -> int:
    parser = _JsonArgumentParser(
        prog="battery-capture",
        description=(
            "Bridge an explicit fixture-only Linux capture bundle JSON to an "
            "advisory BatteryOS report. No live collection or execution."
        ),
    )
    parser.add_argument(
        "--input",
        required=True,
        metavar="PATH",
        help="Explicit fixture capture bundle JSON file (never a live /sys, /proc, /dev, or /run path)",
    )
    try:
        arguments = parser.parse_args(argv)
        payload = _load_json_file(arguments.input)
        result = bridge_capture_to_report(payload)
        output = capture_to_json(result)
    except CaptureCliError as error:
        _error_output(str(error))
        return 2
    except Exception as error:
        _error_output(f"capture processing failed: {type(error).__name__}: {error}")
        return 1
    print(output, end="")
    if result.status in {PIPELINE_INVALID_INPUT, PIPELINE_UNAVAILABLE_EVIDENCE}:
        return 2
    if result.status in {
        PIPELINE_SUCCESSFUL,
        PIPELINE_PARTIAL,
        PIPELINE_DEFERRED,
    }:
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
