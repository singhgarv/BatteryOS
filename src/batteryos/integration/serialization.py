"""Deterministic strict JSON serialization for integration capture results."""

import json
from typing import Any

from batteryos.integration.models import json_native


def capture_to_json(value: Any, *, indent: int = 2) -> str:
    """Serialize a capture model/result to deterministic strict JSON."""
    payload = json_native(value.to_dict() if hasattr(value, "to_dict") else value)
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


def capture_bundle_to_json(bundle: Any, *, indent: int = 2) -> str:
    """Serialize a validated capture bundle deterministically."""
    return capture_to_json(bundle, indent=indent)
