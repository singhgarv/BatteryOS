from legacy_quarantine import REASON_BACKLIGHT_DISABLED, raise_legacy_control_disabled
from power.profile_manager import POWER_PROFILE_MANAGER
from sensors.backlight import BacklightSensor

BACKLIGHT_SENSOR = BacklightSensor()


def show_display_settings() -> str:
    mode = POWER_PROFILE_MANAGER.get_current_mode()
    brightness = BACKLIGHT_SENSOR.read_percent()
    brightness_text = f"{brightness}%" if brightness is not None else "unavailable"
    return (
        f"Display brightness target: {mode.brightness}%\n"
        f"Source: {mode.name} power profile\n"
        f"Current hardware brightness: {brightness_text}\n"
        "Brightness changes are disabled in V0.2 "
        f"({REASON_BACKLIGHT_DISABLED}).\n"
        "Read-only status commands: settings display"
    )


def update_display_settings(arguments: str) -> str:
    action, _, value = arguments.strip().partition(" ")
    action = action.casefold()
    value = value.strip()

    if action == "apply" and not value:
        raise_legacy_control_disabled(REASON_BACKLIGHT_DISABLED, "backlight profile apply")
    if action == "set" and value:
        raise_legacy_control_disabled(REASON_BACKLIGHT_DISABLED, "backlight brightness set")

    return "Usage: settings display"