import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from legacy_quarantine import REASON_POWER_PROFILE_DISABLED, LegacyControlDisabledError
from power.profile_manager import PowerProfileManager
from thermal.limits import ThermalLimits
from thermal.manager import LinuxPowerProfileBackend, ThermalManager
from thermal.monitor import ThermalMonitor, TemperatureReading


class ThermalMonitorTests(unittest.TestCase):
    def test_reads_cpu_zone_temperature_in_millidegrees(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            zone = root / "thermal_zone0"
            zone.mkdir()
            (zone / "type").write_text("x86_pkg_temp", encoding="utf-8")
            (zone / "temp").write_text("73400", encoding="utf-8")

            readings = ThermalMonitor(thermal_root=root, hwmon_root=root / "missing").read_temperatures()

        self.assertEqual(len(readings), 1)
        self.assertEqual(readings[0].name, "x86_pkg_temp")
        self.assertEqual(readings[0].celsius, 73.4)

    def test_includes_non_cpu_thermal_zones(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            zone = root / "thermal_zone0"
            zone.mkdir()
            (zone / "type").write_text("acpitz", encoding="utf-8")
            (zone / "temp").write_text("55000", encoding="utf-8")

            readings = ThermalMonitor(thermal_root=root, hwmon_root=root / "missing").read_temperatures()

        self.assertEqual(len(readings), 1)
        self.assertEqual(readings[0].name, "acpitz")
        self.assertEqual(readings[0].celsius, 55.0)

    def test_reads_coretemp_hwmon_sensor(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            device = root / "hwmon0"
            device.mkdir()
            (device / "name").write_text("coretemp", encoding="utf-8")
            (device / "temp1_label").write_text("Package id 0", encoding="utf-8")
            (device / "temp1_input").write_text("92000", encoding="utf-8")

            readings = ThermalMonitor(
                thermal_root=root / "missing", hwmon_root=root
            ).read_temperatures()

        self.assertEqual(len(readings), 1)
        self.assertEqual(readings[0].celsius, 92.0)

    def test_enumerates_multiple_generic_thermal_zones(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            for index, zone_type, temperature in (
                (0, "cpu-thermal", "68000"),
                (1, "soc-thermal", "72000"),
            ):
                zone = root / f"thermal_zone{index}"
                zone.mkdir()
                (zone / "type").write_text(zone_type, encoding="utf-8")
                (zone / "temp").write_text(temperature, encoding="utf-8")

            readings = ThermalMonitor(
                thermal_root=root, hwmon_root=root / "missing"
            ).read_temperatures()

        self.assertEqual([reading.name for reading in readings], ["cpu-thermal", "soc-thermal"])


class ThermalLimitTests(unittest.TestCase):
    def test_classifies_thresholds_and_recommends_cooler_profiles(self) -> None:
        limits = ThermalLimits()

        self.assertEqual(limits.classify(69.9), "normal")
        self.assertEqual(limits.classify(70), "warm")
        self.assertEqual(limits.classify(85), "hot")
        self.assertEqual(limits.classify(95), "critical")
        self.assertEqual(limits.recommended_profile("warm", "performance"), "balanced")
        self.assertEqual(limits.recommended_profile("hot", "balanced"), "battery saver")

    def test_rejects_invalid_limit_order(self) -> None:
        with self.assertRaises(ValueError):
            ThermalLimits(warm_c=90, hot_c=80, critical_c=95)


class LinuxPowerProfileBackendTests(unittest.TestCase):
    def test_supported_profile_is_quarantined_before_command_runner(self) -> None:
        runner = Mock()
        backend = LinuxPowerProfileBackend(
            system_name="Linux", command_path="powerprofilesctl", runner=runner
        )

        with self.assertRaises(LegacyControlDisabledError) as context:
            backend.apply("battery saver")

        self.assertEqual(context.exception.reason_code, REASON_POWER_PROFILE_DISABLED)
        self.assertIn(REASON_POWER_PROFILE_DISABLED, str(context.exception))
        runner.assert_not_called()

    def test_missing_linux_backend_is_still_explicitly_rejected_without_runner(self) -> None:
        runner = Mock()
        backend = LinuxPowerProfileBackend(
            system_name="Linux", command_path=None, runner=runner
        )

        with self.assertRaises(LegacyControlDisabledError) as context:
            backend.apply("battery saver")

        self.assertEqual(context.exception.reason_code, REASON_POWER_PROFILE_DISABLED)
        runner.assert_not_called()


class ThermalManagerTests(unittest.TestCase):
    def test_status_recommends_battery_saver_for_hot_cpu(self) -> None:
        monitor = Mock()
        monitor.read_temperatures.return_value = [
            TemperatureReading(name="CPU Package", celsius=88.0, source="test")
        ]
        profiles = PowerProfileManager("performance")
        manager = ThermalManager(
            monitor=monitor,
            profile_manager=profiles,
            backend=Mock(),
        )

        status = manager.get_status()

        self.assertEqual(status["state"], "hot")
        self.assertEqual(status["recommended_profile"], "battery saver")
        self.assertIn("88.0 C", manager.format_status())

    def test_apply_recommended_profile_is_quarantined_before_sensor_or_backend(self) -> None:
        monitor = Mock()
        profiles = PowerProfileManager("performance")
        backend = Mock()
        manager = ThermalManager(monitor=monitor, profile_manager=profiles, backend=backend)

        with self.assertRaises(LegacyControlDisabledError) as context:
            manager.apply_recommended_profile()

        self.assertEqual(context.exception.reason_code, REASON_POWER_PROFILE_DISABLED)
        monitor.read_temperatures.assert_not_called()
        backend.apply.assert_not_called()
        self.assertEqual(profiles.get_current_mode().name, "performance")

    def test_recommendation_status_remains_read_only(self) -> None:
        monitor = Mock()
        monitor.read_temperatures.return_value = []
        profiles = PowerProfileManager("performance")
        backend = Mock()
        manager = ThermalManager(monitor=monitor, profile_manager=profiles, backend=backend)

        status = manager.get_status()

        self.assertEqual(status["state"], "unknown")
        self.assertEqual(profiles.get_current_mode().name, "performance")
        backend.apply.assert_not_called()


if __name__ == "__main__":
    unittest.main()