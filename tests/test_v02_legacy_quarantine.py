"""V0.2 legacy-control quarantine and read-only telemetry separation tests."""

import ast
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from commands.registry import execute_command
from legacy_quarantine import (
    REASON_BACKLIGHT_DISABLED,
    REASON_CODES,
    REASON_IDLE_AUTO_SUSPEND_DISABLED,
    REASON_POWER_PROFILE_DISABLED,
    REASON_SHUTDOWN_DISABLED,
    REASON_SLEEP_DISABLED,
    LegacyControlDisabledError,
)
from shell.help import get_help_text
from shell import commands as shell_commands
from settings import display as settings_display


LEGACY_CONTROL_FILES = (
    "boot/sleep.py",
    "boot/shutdown.py",
    "thermal/manager.py",
    "power/automatic.py",
    "settings/backlight.py",
    "settings/display.py",
    "settings/app.py",
    "shell/commands.py",
    "shell/main.py",
)
FORBIDDEN_LEGACY_IMPORTS = {"subprocess", "shutil", "ctypes", "pty", "multiprocessing"}


def _imported_modules(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    return modules


def _call_violations(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    violations: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        if isinstance(function, ast.Name) and function.id in {
            "open",
            "eval",
            "exec",
            "compile",
            "__import__",
        }:
            violations.append(f"{path}:{node.lineno}: call to {function.id}")
        elif isinstance(function, ast.Attribute):
            if function.attr in {
                "write_text",
                "write_bytes",
                "writelines",
            }:
                violations.append(f"{path}:{node.lineno}: call to .{function.attr}")
            elif (
                isinstance(function.value, ast.Name)
                and function.value.id in {"os", "subprocess"}
                and function.attr
                in {
                    "system",
                    "popen",
                    "open",
                    "Popen",
                    "run",
                    "call",
                    "check_output",
                    "check_call",
                    "spawn",
                }
            ):
                violations.append(
                    f"{path}:{node.lineno}: call to {function.value.id}.{function.attr}"
                )
    return violations


class QuarantineContractTests(unittest.TestCase):
    def test_reason_codes_are_explicit_and_stable(self) -> None:
        self.assertEqual(
            REASON_CODES,
            frozenset(
                {
                    REASON_SLEEP_DISABLED,
                    REASON_SHUTDOWN_DISABLED,
                    REASON_POWER_PROFILE_DISABLED,
                    REASON_BACKLIGHT_DISABLED,
                    REASON_IDLE_AUTO_SUSPEND_DISABLED,
                }
            ),
        )
        error = LegacyControlDisabledError(REASON_SLEEP_DISABLED, "system suspend")
        self.assertEqual(error.reason_code, REASON_SLEEP_DISABLED)
        self.assertEqual(error.control, "system suspend")
        self.assertIn(REASON_SLEEP_DISABLED, str(error))
        self.assertIn("quarantined", str(error))


class ShellQuarantineTests(unittest.TestCase):
    def test_sleep_and_shutdown_commands_reject_without_runner_invocation(self) -> None:
        sleep_runner = Mock()
        shutdown_runner = Mock()
        with patch.object(shell_commands.SLEEP_CONTROLLER, "runner", sleep_runner), patch.object(
            shell_commands.SHUTDOWN_CONTROLLER, "runner", shutdown_runner
        ):
            sleep_result = execute_command("sleep")
            shutdown_result = execute_command("shutdown")

        self.assertIn(REASON_SLEEP_DISABLED, sleep_result)
        self.assertIn(REASON_SHUTDOWN_DISABLED, shutdown_result)
        sleep_runner.assert_not_called()
        shutdown_runner.assert_not_called()

    def test_power_and_thermal_commands_reject_without_backend_or_sensor_calls(self) -> None:
        power_backend = Mock()
        thermal_backend = Mock()
        thermal_monitor = Mock()
        with patch.object(shell_commands.LAPTOP_POWER_POLICY, "backend", power_backend), patch.object(
            shell_commands.THERMAL_MANAGER, "backend", thermal_backend
        ), patch.object(shell_commands.THERMAL_MANAGER, "monitor", thermal_monitor):
            power_result = execute_command("power auto apply")
            thermal_result = execute_command("thermal tune")

        self.assertIn(REASON_POWER_PROFILE_DISABLED, power_result)
        self.assertIn(REASON_POWER_PROFILE_DISABLED, thermal_result)
        power_backend.apply.assert_not_called()
        thermal_backend.apply.assert_not_called()
        thermal_monitor.read_temperatures.assert_not_called()

    def test_display_commands_reject_without_reading_or_writing(self) -> None:
        with patch.object(settings_display.BACKLIGHT_SENSOR, "read_percent") as reader, patch(
            "pathlib.Path.write_text"
        ) as writer:
            set_result = execute_command("settings display set 55")
            apply_result = execute_command("settings display apply")

        self.assertIn(REASON_BACKLIGHT_DISABLED, set_result)
        self.assertIn(REASON_BACKLIGHT_DISABLED, apply_result)
        reader.assert_not_called()
        writer.assert_not_called()

    def test_help_identifies_quarantined_state_changing_commands(self) -> None:
        help_text = get_help_text()
        for command in (
            "power auto apply (disabled in V0.2)",
            "settings display set <1-100> (disabled in V0.2)",
            "settings display apply (disabled in V0.2)",
            "sleep (disabled in V0.2)",
            "shutdown (disabled in V0.2)",
            "thermal tune (disabled in V0.2)",
        ):
            self.assertIn(command, help_text)


class ReadOnlyTelemetrySeparationTests(unittest.TestCase):
    def test_read_only_entry_points_do_not_import_legacy_backlight_control(self) -> None:
        root = Path(__file__).resolve().parents[1]
        for relative_path in (
            "src/batteryos/telemetry/collector.py",
            "scripts/validate_linux_hardware.py",
            "settings/display.py",
        ):
            with self.subTest(path=relative_path):
                imports = _imported_modules(root / relative_path)
                self.assertNotIn("settings.backlight", imports)
                self.assertIn("sensors.backlight", imports)

    def test_telemetry_collector_default_backlight_has_no_write_surface(self) -> None:
        from batteryos.telemetry.collector import TelemetryCollector
        from sensors.backlight import BacklightSensor

        collector = TelemetryCollector()

        self.assertIsInstance(collector.backlight, BacklightSensor)
        self.assertFalse(hasattr(collector.backlight, "set_percent"))
        self.assertFalse(hasattr(collector.backlight, "write"))

    def test_read_only_backlight_sensor_reads_fixture_without_writing(self) -> None:
        from sensors.backlight import BacklightSensor

        with tempfile.TemporaryDirectory() as temporary_directory:
            device = Path(temporary_directory) / "intel_backlight"
            device.mkdir()
            (device / "max_brightness").write_text("1000", encoding="utf-8")
            brightness = device / "brightness"
            brightness.write_text("500", encoding="utf-8")

            sensor = BacklightSensor(temporary_directory)

            self.assertEqual(sensor.read_percent(), 50)
            self.assertEqual(brightness.read_text(encoding="utf-8"), "500")
            self.assertFalse(hasattr(sensor, "set_percent"))


class StaticLegacyControlAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(__file__).resolve().parents[1]

    def test_legacy_control_modules_do_not_import_command_execution_modules(self) -> None:
        violations: list[str] = []
        for relative_path in LEGACY_CONTROL_FILES:
            path = self.root / relative_path
            forbidden = _imported_modules(path) & FORBIDDEN_LEGACY_IMPORTS
            for module in sorted(forbidden):
                violations.append(f"{relative_path} imports {module}")
        self.assertEqual(violations, [], "\n".join(violations))

    def test_legacy_control_modules_do_not_call_write_or_command_interfaces(self) -> None:
        violations: list[str] = []
        for relative_path in LEGACY_CONTROL_FILES:
            violations.extend(_call_violations(self.root / relative_path))
        self.assertEqual(violations, [], "\n".join(violations))

    def test_subprocess_imports_remain_limited_to_readonly_probe_and_build_script(self) -> None:
        allowed = {
            "src/batteryos/hardware/profile.py",
            "scripts/build_ubuntu_live_image.py",
        }
        found: set[str] = set()
        for path in self.root.rglob("*.py"):
            relative = path.relative_to(self.root)
            if any(part in {"tests", "__pycache__", ".git", "build"} for part in relative.parts):
                continue
            if "subprocess" in _imported_modules(path):
                found.add(relative.as_posix())
        self.assertEqual(found, allowed)

    def test_state_changing_command_constants_are_absent_outside_readonly_probe(self) -> None:
        systemctl_constants: list[str] = []
        powerprofilesctl_files: set[str] = set()
        for path in self.root.rglob("*.py"):
            relative = path.relative_to(self.root)
            if any(part in {"tests", "__pycache__", ".git", "build"} for part in relative.parts):
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if node.value == "systemctl":
                        systemctl_constants.append(f"{relative.as_posix()}:{node.lineno}")
                    if "powerprofilesctl" in node.value:
                        powerprofilesctl_files.add(relative.as_posix())

        self.assertEqual(systemctl_constants, [])
        self.assertEqual(powerprofilesctl_files, {"src/batteryos/hardware/profile.py"})


if __name__ == "__main__":
    unittest.main()
