"""Value objects for the fixture-only Linux telemetry validation layer.

Nothing in this module reads devices, files, or host state. Every structure is a
plain value object so synthetic fixtures can be parsed, validated, and
normalized deterministically.
"""

import copy
from dataclasses import dataclass
from typing import Any

VALID = "valid"
UNAVAILABLE = "unavailable"
INVALID = "invalid"

FIXTURE_SCOPE = "linux_telemetry_fixture_validation_only"


def preserve_value(value: Any) -> Any:
    """Return a defensive deep copy, falling back to the original when needed."""
    try:
        return copy.deepcopy(value)
    except Exception:
        return value


def descriptor_value(value: Any) -> Any:
    """Return a JSON-friendly scalar for descriptive metadata, else ``None``."""
    if value is None or isinstance(value, (str, bool, int, float)):
        return value
    return None


@dataclass(frozen=True)
class TelemetryIssue:
    """One deterministic validation or parsing issue."""

    code: str
    severity: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "message": self.message,
        }


@dataclass(frozen=True)
class DeviceIdentity:
    """Descriptive device metadata; it never proves hardware compatibility."""

    device_id: Any
    transport: Any
    device_kind: Any
    vendor_id: Any = None
    product_id: Any = None
    model: Any = None


@dataclass(frozen=True)
class RawTelemetryRecord:
    """One raw fixture record. Supplied values are preserved without coercion."""

    device: Any
    timestamp: Any
    measurements: Any
    source: Any = "synthetic_fixture"

    def to_dict(self) -> dict[str, Any]:
        return {
            "device": preserve_value(self.device),
            "timestamp": preserve_value(self.timestamp),
            "measurements": preserve_value(self.measurements),
            "source": preserve_value(self.source),
        }
