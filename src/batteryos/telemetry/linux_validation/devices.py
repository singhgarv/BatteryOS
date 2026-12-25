"""USB-only device eligibility rules for the Linux telemetry fixture layer.

Eligibility is a software rule over supplied metadata. It never enumerates USB
devices, never opens a device, and never proves that hardware is a supported
battery. Identification metadata alone never establishes compatibility.
"""

from dataclasses import dataclass
import re
from typing import Any

from batteryos.telemetry.linux_validation.model import DeviceIdentity, TelemetryIssue

USB_TRANSPORT = "usb"
SUPPORTED_DEVICE_KINDS = frozenset({"battery"})
ELIGIBILITY_RULE = "usb_transport_and_supported_device_kind"
_DEVICE_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,63}$")
_HEX_ID_PATTERN = re.compile(r"^[0-9A-Fa-f]{4}$")


@dataclass(frozen=True)
class EligibilityResult:
    """Outcome of the USB-only eligibility rule for one device identity."""

    eligible: bool
    device_id: Any
    transport: Any
    device_kind: Any
    issues: tuple[TelemetryIssue, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "eligible": self.eligible,
            "device_id": self.device_id,
            "transport": self.transport,
            "device_kind": self.device_kind,
            "eligibility_rule": ELIGIBILITY_RULE,
            "compatibility_verified": False,
            "reasons": [f"{issue.code}: {issue.message}" for issue in self.issues],
            "issues": [issue.to_dict() for issue in self.issues],
        }


def check_device_eligibility(identity: Any, *, path: str = "device") -> EligibilityResult:
    """Apply the USB-only rule without touching any real device."""
    issues: list[TelemetryIssue] = []
    if not isinstance(identity, DeviceIdentity):
        issues.append(
            TelemetryIssue(
                "device.identity_invalid",
                "error",
                path,
                "device identity must be a DeviceIdentity record",
            )
        )
        return EligibilityResult(False, None, None, None, tuple(issues))

    device_id = identity.device_id
    if (
        not isinstance(device_id, str)
        or not device_id
        or ".." in device_id
        or _DEVICE_ID_PATTERN.match(device_id) is None
    ):
        issues.append(
            TelemetryIssue(
                "device.identity_incomplete",
                "error",
                f"{path}.device_id",
                "device_id must be a non-empty identifier without path separators",
            )
        )

    transport = identity.transport
    if not isinstance(transport, str) or not transport.strip():
        issues.append(
            TelemetryIssue(
                "device.transport_missing",
                "error",
                f"{path}.transport",
                "transport is required to evaluate USB-only eligibility",
            )
        )
    elif transport.strip().casefold() != USB_TRANSPORT:
        issues.append(
            TelemetryIssue(
                "device.transport_not_usb",
                "error",
                f"{path}.transport",
                f"transport {transport!r} is rejected; only USB devices are eligible",
            )
        )

    device_kind = identity.device_kind
    if not isinstance(device_kind, str) or not device_kind.strip():
        issues.append(
            TelemetryIssue(
                "device.kind_missing",
                "error",
                f"{path}.device_kind",
                "device_kind is required to evaluate supported device types",
            )
        )
    elif device_kind.strip().casefold() not in SUPPORTED_DEVICE_KINDS:
        issues.append(
            TelemetryIssue(
                "device.kind_unsupported",
                "error",
                f"{path}.device_kind",
                f"device_kind {device_kind!r} is not a supported battery device kind",
            )
        )

    for field_name in ("vendor_id", "product_id"):
        value = getattr(identity, field_name)
        if value is None:
            continue
        if not isinstance(value, str) or _HEX_ID_PATTERN.match(value) is None:
            issues.append(
                TelemetryIssue(
                    "device.metadata_invalid",
                    "warning",
                    f"{path}.{field_name}",
                    f"{field_name} must be a four-digit hexadecimal identifier",
                )
            )
    if identity.vendor_id is None or identity.product_id is None:
        issues.append(
            TelemetryIssue(
                "device.metadata_incomplete",
                "warning",
                path,
                "vendor_id/product_id metadata is incomplete; identification never proves compatibility",
            )
        )
    if identity.model is not None and not isinstance(identity.model, str):
        issues.append(
            TelemetryIssue(
                "device.metadata_invalid",
                "warning",
                f"{path}.model",
                "model must be a string when provided",
            )
        )

    error_count = sum(issue.severity == "error" for issue in issues)
    return EligibilityResult(
        eligible=error_count == 0,
        device_id=device_id if isinstance(device_id, str) else None,
        transport=transport if isinstance(transport, str) else None,
        device_kind=device_kind if isinstance(device_kind, str) else None,
        issues=tuple(issues),
    )
