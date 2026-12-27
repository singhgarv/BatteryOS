"""Fail-closed quarantine for legacy BatteryOS state-changing controls.

V0.2 does not provide an enable switch, environment override, configuration
flag, or alternate execution path.  Legacy control methods retain their public
names for compatibility but always reject state-changing requests with an
explicit reason code before touching a command runner or host interface.
"""

from typing import NoReturn

LEGACY_QUARANTINE_VERSION = "0.2"
REASON_SLEEP_DISABLED = "legacy.control.sleep.disabled"
REASON_SHUTDOWN_DISABLED = "legacy.control.shutdown.disabled"
REASON_POWER_PROFILE_DISABLED = "legacy.control.power_profile.disabled"
REASON_BACKLIGHT_DISABLED = "legacy.control.backlight.disabled"
REASON_IDLE_AUTO_SUSPEND_DISABLED = "legacy.control.idle_auto_suspend.disabled"
REASON_CODES = frozenset(
    {
        REASON_SLEEP_DISABLED,
        REASON_SHUTDOWN_DISABLED,
        REASON_POWER_PROFILE_DISABLED,
        REASON_BACKLIGHT_DISABLED,
        REASON_IDLE_AUTO_SUSPEND_DISABLED,
    }
)


class LegacyControlDisabledError(RuntimeError):
    """Raised when a quarantined legacy state-changing operation is requested."""

    def __init__(self, reason_code: str, control: str) -> None:
        self.reason_code = reason_code
        self.control = control
        super().__init__(
            f"Legacy control disabled [{reason_code}]: {control} is quarantined "
            f"in BatteryOS V{LEGACY_QUARANTINE_VERSION} and cannot execute."
        )


def raise_legacy_control_disabled(reason_code: str, control: str) -> NoReturn:
    """Reject a legacy control request with an explicit stable reason code."""

    raise LegacyControlDisabledError(reason_code, control)
