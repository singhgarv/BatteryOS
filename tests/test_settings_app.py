import unittest
from unittest.mock import patch

from commands.registry import execute_command
from legacy_quarantine import REASON_BACKLIGHT_DISABLED, LegacyControlDisabledError
from power.profile_manager import POWER_PROFILE_MANAGER
from settings.app import handle_settings, settings_home
from settings.display import update_display_settings


class SettingsAppTests(unittest.TestCase):
    def setUp(self) -> None:
        self.original_mode = POWER_PROFILE_MANAGER.get_current_mode().name
        self.addCleanup(POWER_PROFILE_MANAGER.set_mode, self.original_mode)

    def test_settings_command_opens_sections_menu(self) -> None:
        self.assertEqual(execute_command("settings"), settings_home())

    def test_open_settings_launches_settings_home(self) -> None:
        self.assertEqual(execute_command("open settings"), settings_home())

    def test_power_settings_selects_shared_profile(self) -> None:
        result = handle_settings("power set performance")

        self.assertEqual(result, "Power mode switched to performance")
        self.assertIn("Power profile: performance", handle_settings("power"))

    def test_sections_use_existing_idle_battery_and_display_data(self) -> None:
        self.assertIn("Automatic idle sleep:", handle_settings("idle status"))
        self.assertIn("Battery level:", handle_settings("battery"))
        self.assertIn("Display brightness target: 35%", handle_settings("display"))
        self.assertIn("Current hardware brightness:", handle_settings("display"))

    def test_network_section_reports_missing_backend(self) -> None:
        self.assertIn("Wi-Fi:", handle_settings("network"))
        self.assertIn("no control backend", handle_settings("network"))

    def test_display_commands_are_quarantined_without_writes(self) -> None:
        with patch("pathlib.Path.write_text") as writer:
            set_result = handle_settings("display set 55")
            apply_result = handle_settings("display apply")

        self.assertIn(REASON_BACKLIGHT_DISABLED, set_result)
        self.assertIn(REASON_BACKLIGHT_DISABLED, apply_result)
        writer.assert_not_called()

    def test_display_update_api_raises_explicit_disabled_error(self) -> None:
        for arguments in ("set 55", "apply"):
            with self.subTest(arguments=arguments):
                with self.assertRaises(LegacyControlDisabledError) as context:
                    update_display_settings(arguments)
                self.assertEqual(
                    context.exception.reason_code, REASON_BACKLIGHT_DISABLED
                )


if __name__ == "__main__":
    unittest.main()