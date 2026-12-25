"""Read-only telemetry acquisition interface for the Linux fixture layer.

The interface is read-only by construction: the only permitted public method is
``acquire()``. No writer, configuration, enumeration, mount, power, or control
method is declared, and verification rejects objects exposing other public
methods. Only the in-memory fixture implementation is provided; no code here
touches USB devices, sysfs, /dev, files, or the host.
"""

from collections.abc import Mapping
import copy
from typing import Any, Protocol, runtime_checkable

from batteryos.telemetry.linux_validation.model import RawTelemetryRecord, TelemetryIssue

ALLOWED_PUBLIC_METHODS = frozenset({"acquire"})
FORBIDDEN_METHOD_PREFIXES = (
    "write",
    "set_",
    "configure",
    "enumerate",
    "scan",
    "mount",
    "unmount",
    "format",
    "erase",
    "flash",
    "reset",
    "control",
    "enable",
    "disable",
    "suspend",
    "resume",
    "apply",
    "power_",
    "reboot",
    "shutdown",
)


@runtime_checkable
class TelemetryAcquisition(Protocol):
    """Read-only acquisition surface: acquire raw records, never change state."""

    def acquire(self) -> Any:
        """Return raw telemetry records without changing the device or host."""
        ...


class StaticFixtureAcquisition:
    """In-memory fixture acquisition used by tests; performs no I/O of any kind."""

    def __init__(self, records: list[Any]) -> None:
        self._records = copy.deepcopy(records)

    def acquire(self) -> list[Any]:
        return copy.deepcopy(self._records)


def public_method_names(acquisition: Any) -> tuple[str, ...]:
    """Return the public callable surface of an acquisition object."""
    names: list[str] = []
    for name in dir(acquisition):
        if name.startswith("_"):
            continue
        try:
            attribute = getattr(acquisition, name)
        except Exception:
            continue
        if callable(attribute):
            names.append(name)
    return tuple(sorted(names))


def verify_read_only_acquisition(acquisition: Any) -> tuple[TelemetryIssue, ...]:
    """Confirm an acquisition object exposes only the read-only ``acquire()``."""
    issues: list[TelemetryIssue] = []
    if not callable(getattr(acquisition, "acquire", None)):
        issues.append(
            TelemetryIssue(
                "acquisition.invalid_interface",
                "error",
                "acquisition",
                "acquisition object must provide a callable acquire() method",
            )
        )
        return tuple(issues)
    extra_methods = [
        name for name in public_method_names(acquisition) if name not in ALLOWED_PUBLIC_METHODS
    ]
    if extra_methods:
        issues.append(
            TelemetryIssue(
                "acquisition.unsafe_interface",
                "error",
                "acquisition",
                f"read-only acquisition exposes unsupported public methods: {', '.join(extra_methods)}",
            )
        )
    forbidden = [name for name in extra_methods if name.startswith(FORBIDDEN_METHOD_PREFIXES)]
    if forbidden:
        issues.append(
            TelemetryIssue(
                "acquisition.forbidden_operation",
                "error",
                "acquisition",
                f"read-only acquisition exposes state-changing methods: {', '.join(forbidden)}",
            )
        )
    return tuple(issues)


def acquire_records(acquisition: Any) -> tuple[list[Any] | None, tuple[TelemetryIssue, ...]]:
    """Acquire raw fixture records after confirming the interface is read-only."""
    issues = verify_read_only_acquisition(acquisition)
    if issues:
        return None, issues
    try:
        result = acquisition.acquire()
    except Exception as error:
        return None, (
            TelemetryIssue(
                "acquisition.failed",
                "error",
                "acquisition",
                f"acquire() raised {type(error).__name__}: {error}",
            ),
        )
    if isinstance(result, (list, tuple)):
        return list(result), ()
    if isinstance(result, Mapping) or isinstance(result, RawTelemetryRecord):
        return [result], ()
    return None, (
        TelemetryIssue(
            "acquisition.invalid_result",
            "error",
            "acquisition",
            "acquire() must return a record mapping, a raw record, or a list of records",
        ),
    )
