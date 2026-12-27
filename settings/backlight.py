from sensors.backlight import BacklightSensor
from legacy_quarantine import REASON_BACKLIGHT_DISABLED, raise_legacy_control_disabled


class BacklightController(BacklightSensor):
    """Legacy backlight control quarantined to read-only behavior in V0.2."""

    def set_percent(self, percent: int) -> str:
        raise_legacy_control_disabled(REASON_BACKLIGHT_DISABLED, "backlight brightness write")
