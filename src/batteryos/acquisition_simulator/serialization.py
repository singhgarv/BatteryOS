"""Deterministic strict JSON output for R3.3 simulated read results."""

import json
from typing import Any


def simulated_result_to_json(value: Any, *, indent: int = 2) -> str:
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
