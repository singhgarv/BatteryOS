"""Deterministic JSON serialization for consolidated reports."""

import json
from typing import Any


def report_to_json(report: Any, *, indent: int = 2) -> str:
    """Serialize a report to deterministic, strict JSON with a trailing newline."""
    payload = report.to_dict() if hasattr(report, "to_dict") else report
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
