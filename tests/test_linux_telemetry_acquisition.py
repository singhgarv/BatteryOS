import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from batteryos.baseline import (
    BaselineRequirements,
    build_baseline_dataset,
    build_baseline_report,
)
from batteryos.benchmark.analysis import analyze_run, assess_run_quality
from batteryos.benchmark.validation import validate_run
from batteryos.telemetry.linux_acquisition import (
    AcquisitionPolicy,
    FieldMapping,
    LinuxSourceConfig,
    LinuxUsbAcquisition,
    ReadOnlyAttributeReader,
    capture_once,
    is_host_system_path,
    parse_numeric_text,
    validate_relative_path,
)
from batteryos.telemetry.linux_validation import (
    RawTelemetryRecord,
    evaluate_fixture_acquisition,
    evaluate_fixture_telemetry,
)
from batteryos.telemetry.linux_validation.acquisition import (
    TelemetryAcquisition,
    acquire_records,
    public_method_names,
    verify_read_only_acquisition,
)

FIXED_TIMESTAMP = "2026-10-22T12:00:00Z"
RUN_ID_1 = "11111111-1111-4111-8111-111111111111"
RUN_ID_2 = "22222222-2222-4222-8222-222222222222"
RUN_ID_3 = "33333333-3333-4333-8333-333333333333"

FULL_ATTRIBUTES = {
    "capacity": "battery/capacity",
    "energy_now": "battery/energy_now",
    "energy_full": "battery/energy_full",
    "energy_design": "battery/energy_design",
    "voltage_now": "battery/voltage_now",
    "current_now": "battery/current_now",
    "power_now": "battery/power_now",
    "temp": "battery/temp",
    "status": "battery/status",
    "ac_online": "AC/online",
    "charge_now": "battery/charge_now",
    "charge_full": "battery/charge_full",
    "charge_design": "battery/charge_design",
}

FULL_VALUES = {
    "battery/capacity": "80\n",
    "battery/energy_now": "20000000\n",
    "battery/energy_full": "24000000\n",
    "battery/energy_design": "37800000\n",
    "battery/voltage_now": "12000000\n",
    "battery/current_now": "-1000000\n",
    "battery/power_now": "12000000\n",
    "battery/temp": "400\n",
    "battery/status": "Discharging\n",
    "AC/online": "0\n",
    "battery/charge_now": "1600000\n",
    "battery/charge_full": "2000000\n",
    "battery/charge_design": "3200000\n",
}


def write_attribute(root, relative_path, content):
    target = os.path.join(root, *relative_path.split("/"))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8", newline="") as handle:
        handle.write(content)
    return target


def write_bytes(root, relative_path, data):
    target = os.path.join(root, *relative_path.split("/"))
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "wb") as handle:
        handle.write(data)
    return target


def issue_codes(container):
    issues = container.issues if hasattr(container, "issues") else container["issues"]
    codes = []
    for issue in issues:
        codes.append(issue.code if hasattr(issue, "code") else issue["code"])
    return codes


def sequential_timestamps(samples=3, interval_seconds=10):
    base = datetime(2026, 10, 22, 12, 0, 0, tzinfo=timezone.utc)
    values = [
        (base + timedelta(seconds=interval_seconds * index))
        .isoformat()
        .replace("+00:00", "Z")
        for index in range(samples)
    ]
    iterator = iter(values)
    return lambda: next(iterator)


class AcquisitionTestCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = os.path.abspath(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def populate_full(self):
        for relative_path, content in FULL_VALUES.items():
            write_attribute(self.root, relative_path, content)

    def config(self, **overrides):
        settings = {
            "device_id": "usb-battery-01",
            "transport": "usb",
            "device_kind": "battery",
            "source_root": self.root,
            "attributes": dict(FULL_ATTRIBUTES),
            "vendor_id": "1234",
            "product_id": "5678",
            "model": "Fixture USB Battery",
            "source_provenance": "synthetic_fixture",
        }
        settings.update(overrides)
        return LinuxSourceConfig(**settings)

    def capture(self, **config_overrides):
        return capture_once(
            self.config(**config_overrides),
            timestamp_provider=lambda: FIXED_TIMESTAMP,
        )


class ConfigAndGateTests(AcquisitionTestCase):
    def test_default_policy_denies_host_access(self) -> None:
        self.assertFalse(AcquisitionPolicy().host_access_approved())

    def test_host_system_paths_are_blocked_by_default_without_reading(self) -> None:
        cases = (
            "/sys/class/power_supply/BAT0",
            "/sys/class/power_supply/BAT0/",
            "/proc/acpi/battery/BAT0",
            "/dev/bus/usb/001/002",
            "/run/udev/data",
            "/sys/../sys/class/power_supply/BAT0",
            "\\sys\\class\\power_supply\\BAT0",
        )
        for source_root in cases:
            with self.subTest(source_root=source_root):
                self.assertTrue(is_host_system_path(source_root))
                capture = capture_once(
                    self.config(source_root=source_root),
                    timestamp_provider=lambda: FIXED_TIMESTAMP,
                )
                self.assertFalse(capture.valid)
                self.assertIn("acquisition.host_access_blocked", issue_codes(capture))
                self.assertEqual(capture.raw_records, ())
                self.assertEqual(capture.attributes, {})
                self.assertEqual(capture.observations, {})

    def test_host_access_requires_both_flag_and_approval_reference(self) -> None:
        for policy in (
            AcquisitionPolicy(allow_host_device_access=True),
            AcquisitionPolicy(allow_host_device_access=True, approval_reference="   "),
            AcquisitionPolicy(allow_host_device_access=False, approval_reference="ref-1"),
            AcquisitionPolicy(allow_host_device_access="yes", approval_reference="ref-1"),
        ):
            with self.subTest(policy=policy):
                self.assertFalse(policy.host_access_approved())
                capture = capture_once(
                    self.config(source_root="/sys/class/power_supply/BAT0"),
                    policy=policy,
                    timestamp_provider=lambda: FIXED_TIMESTAMP,
                )
                self.assertIn("acquisition.host_access_blocked", issue_codes(capture))
                self.assertEqual(capture.raw_records, ())

    def test_source_root_must_be_absolute_existing_directory(self) -> None:
        relative = capture_once(
            self.config(source_root="relative/fixture"),
            timestamp_provider=lambda: FIXED_TIMESTAMP,
        )
        missing = capture_once(
            self.config(source_root=os.path.join(self.root, "does-not-exist")),
            timestamp_provider=lambda: FIXED_TIMESTAMP,
        )
        file_as_root = write_attribute(self.root, "battery/capacity", "80\n")
        file_capture = capture_once(
            self.config(source_root=file_as_root),
            timestamp_provider=lambda: FIXED_TIMESTAMP,
        )
        for capture in (relative, missing, file_capture):
            self.assertIn("acquisition.source_root_invalid", issue_codes(capture))
            self.assertEqual(capture.raw_records, ())

    def test_config_copies_mutable_attributes(self) -> None:
        attributes = {"capacity": "battery/capacity"}
        config = self.config(attributes=attributes)
        attributes["capacity"] = "../escape"

        self.assertEqual(config.attributes, {"capacity": "battery/capacity"})

    def test_invalid_config_policy_and_attributes_are_reported(self) -> None:
        not_config = capture_once("not-a-config")
        bad_policy = capture_once(self.config(), policy="bad-policy")
        bad_attributes = capture_once(
            self.config(attributes=["battery/capacity"]),
            timestamp_provider=lambda: FIXED_TIMESTAMP,
        )

        self.assertIn("configuration.invalid_structure", issue_codes(not_config))
        self.assertIn("configuration.invalid_policy", issue_codes(bad_policy))
        self.assertIn("configuration.invalid_attributes", issue_codes(bad_attributes))
        for capture in (not_config, bad_policy, bad_attributes):
            self.assertEqual(capture.raw_records, ())


class PathSafetyTests(AcquisitionTestCase):
    def test_validate_relative_path_accepts_safe_names_and_rejects_escapes(self) -> None:
        for value in ("battery/voltage_now", "AC/online", "capacity", "battery/a-b_c.d"):
            with self.subTest(valid=value):
                accepted, _ = validate_relative_path(value)
                self.assertTrue(accepted)
        rejected = (
            "",
            "../outside",
            "battery/../../outside",
            "/etc/passwd",
            "C:/Windows/System32",
            "battery\\voltage_now",
            "battery//capacity",
            "battery/./capacity",
            "battery/..",
            "a/b/c/d/e",
            "bad name",
            "bad$name",
            "battery/capa\x00city",
            None,
            123,
        )
        for value in rejected:
            with self.subTest(rejected=value):
                accepted, _ = validate_relative_path(value)
                self.assertFalse(accepted)

    def test_reader_reads_valid_regular_attribute_file(self) -> None:
        write_attribute(self.root, "battery/voltage_now", "12000000\n")
        reader = ReadOnlyAttributeReader(self.root)

        result = reader.read("voltage_now", "battery/voltage_now")

        self.assertEqual(result.state, "valid")
        self.assertEqual(result.text, "12000000\n")
        self.assertIsNone(result.issue)

    def test_reader_reports_missing_empty_directory_and_oversized(self) -> None:
        reader = ReadOnlyAttributeReader(self.root)
        write_attribute(self.root, "battery/empty", "   \n")
        os.makedirs(os.path.join(self.root, "battery", "folder"), exist_ok=True)
        write_attribute(self.root, "battery/huge", "1" * 5000)

        missing = reader.read("voltage_now", "battery/voltage_now")
        empty = reader.read("temp", "battery/empty")
        folder = reader.read("status", "battery/folder")
        huge = reader.read("capacity", "battery/huge")

        self.assertEqual(missing.state, "unavailable")
        self.assertEqual(missing.issue.code, "attribute.missing")
        self.assertEqual(missing.issue.severity, "warning")
        self.assertEqual(empty.state, "unavailable")
        self.assertEqual(empty.issue.code, "attribute.empty")
        self.assertEqual(folder.state, "invalid")
        self.assertEqual(folder.issue.code, "attribute.path_rejected")
        self.assertEqual(huge.state, "invalid")
        self.assertEqual(huge.issue.code, "attribute.oversized")

    def test_reader_reports_invalid_encoding(self) -> None:
        write_bytes(self.root, "battery/voltage_now", b"\xff\xfe\x00")
        result = ReadOnlyAttributeReader(self.root).read(
            "voltage_now", "battery/voltage_now"
        )

        self.assertEqual(result.state, "invalid")
        self.assertEqual(result.issue.code, "attribute.invalid_encoding")
        self.assertIsNone(result.text)

    def test_reader_reports_permission_errors(self) -> None:
        write_attribute(self.root, "battery/voltage_now", "12000000\n")
        reader = ReadOnlyAttributeReader(self.root)
        with mock.patch("builtins.open", side_effect=PermissionError("denied")):
            result = reader.read("voltage_now", "battery/voltage_now")

        self.assertEqual(result.state, "unavailable")
        self.assertEqual(result.issue.code, "attribute.unreadable")
        self.assertEqual(result.issue.severity, "error")
        self.assertIsNone(result.text)

    def test_reader_rejects_traversal_without_touching_outside_file(self) -> None:
        with tempfile.TemporaryDirectory() as outside_directory:
            outside_root = os.path.abspath(outside_directory)
            write_attribute(outside_root, "secret", "top-secret")
            relative_escape = os.path.join(
                "..", os.path.basename(outside_root), "secret"
            ).replace("\\", "/")
            reader = ReadOnlyAttributeReader(self.root)

            traversal = reader.read("voltage_now", relative_escape)
            absolute = reader.read("temp", os.path.join(outside_root, "secret"))

        for result in (traversal, absolute):
            self.assertEqual(result.state, "invalid")
            self.assertEqual(result.issue.code, "attribute.path_rejected")
            self.assertIsNone(result.text)

    def test_reader_rejects_symlink_escape_from_root(self) -> None:
        with tempfile.TemporaryDirectory() as outside_directory:
            outside_root = os.path.abspath(outside_directory)
            outside_file = write_attribute(outside_root, "secret", "top-secret")
            inside_link = os.path.join(self.root, "battery", "escape")
            os.makedirs(os.path.dirname(inside_link), exist_ok=True)
            try:
                os.symlink(outside_file, inside_link)
            except (OSError, NotImplementedError):
                self.skipTest("symlink creation not permitted on this platform")
            result = ReadOnlyAttributeReader(self.root).read(
                "voltage_now", "battery/escape"
            )

        self.assertEqual(result.state, "invalid")
        self.assertEqual(result.issue.code, "attribute.path_rejected")
        self.assertIn("escapes", result.issue.message)
        self.assertIsNone(result.text)

    def test_reader_rejects_escape_even_without_symlink_privileges(self) -> None:
        write_attribute(self.root, "battery/voltage_now", "12000000\n")
        reader = ReadOnlyAttributeReader(self.root)
        escaped_target = os.path.join(os.path.dirname(self.root), "escaped-secret")
        with mock.patch(
            "batteryos.telemetry.linux_acquisition.attributes.os.path.realpath",
            return_value=escaped_target,
        ):
            result = reader.read("voltage_now", "battery/voltage_now")

        self.assertEqual(result.state, "invalid")
        self.assertEqual(result.issue.code, "attribute.path_rejected")
        self.assertIn("escapes", result.issue.message)
        self.assertIsNone(result.text)


class EligibilityAndGatingTests(AcquisitionTestCase):
    def test_non_usb_and_unsupported_devices_are_rejected_without_reads(self) -> None:
        self.populate_full()
        internal = self.capture(transport="internal")
        hid = self.capture(device_kind="hid")
        storage = self.capture(device_kind="storage")
        missing_id = self.capture(device_id="")

        for capture, code in (
            (internal, "device.transport_not_usb"),
            (hid, "device.kind_unsupported"),
            (storage, "device.kind_unsupported"),
            (missing_id, "device.identity_incomplete"),
        ):
            self.assertFalse(capture.eligible)
            self.assertFalse(capture.valid)
            self.assertIn(code, issue_codes(capture))
            self.assertEqual(capture.raw_records, ())
            self.assertEqual(capture.attributes, {})
            self.assertEqual(capture.observations, {})

    def test_missing_optional_device_descriptor_warns_but_reads(self) -> None:
        self.populate_full()
        capture = self.capture(vendor_id=None, product_id=None, model=None)

        self.assertTrue(capture.eligible)
        self.assertTrue(capture.valid)
        self.assertIn("device.metadata_incomplete", issue_codes(capture))
        self.assertEqual(len(capture.raw_records), 1)

    def test_kernel_reported_provenance_requires_host_approval_and_does_not_read(
        self,
    ) -> None:
        self.populate_full()
        unapproved = self.capture(source_provenance="kernel_reported")
        partial_approval = capture_once(
            self.config(source_provenance="kernel_reported"),
            policy=AcquisitionPolicy(allow_host_device_access=True),
            timestamp_provider=lambda: FIXED_TIMESTAMP,
        )
        invalid_class = self.capture(source_provenance="trusted_device")

        for capture, code in (
            (unapproved, "provenance.kernel_reported_not_approved"),
            (partial_approval, "provenance.kernel_reported_not_approved"),
            (invalid_class, "provenance.invalid_class"),
        ):
            self.assertIn(code, issue_codes(capture))
            self.assertEqual(capture.raw_records, ())
            self.assertEqual(capture.attributes, {})

    def test_acquire_exposes_only_the_read_only_protocol_surface(self) -> None:
        self.populate_full()
        acquisition = LinuxUsbAcquisition(
            self.config(), timestamp_provider=lambda: FIXED_TIMESTAMP
        )

        records = acquisition.acquire()

        self.assertEqual(public_method_names(acquisition), ("acquire",))
        self.assertEqual(verify_read_only_acquisition(acquisition), ())
        self.assertIsInstance(acquisition, TelemetryAcquisition)
        self.assertEqual(len(records), 1)
        self.assertIsInstance(records[0], RawTelemetryRecord)
        self.assertIsNotNone(acquisition.last_capture)
        self.assertEqual(acquisition.last_capture.record_count, 1)
        acquired, issues = acquire_records(acquisition)
        self.assertEqual(issues, ())
        self.assertEqual(len(acquired), 1)


class MappingTests(AcquisitionTestCase):
    def test_default_mapping_conversions_and_units(self) -> None:
        self.populate_full()

        capture = self.capture()
        measurements = capture.measurements

        self.assertEqual(measurements["battery_percent"], 80.0)
        self.assertEqual(measurements["energy_now_wh"], 20.0)
        self.assertEqual(measurements["energy_full_wh"], 24.0)
        self.assertEqual(measurements["energy_design_wh"], 37.8)
        self.assertEqual(measurements["voltage_v"], 12.0)
        self.assertEqual(measurements["current_a"], 1.0)
        self.assertEqual(measurements["power_w"], 12.0)
        self.assertEqual(measurements["temperature_c"], 40.0)
        self.assertIs(measurements["charging"], False)
        self.assertIs(measurements["ac_connected"], False)
        voltage = capture.observations["voltage_v"]["conversion"]
        current = capture.observations["current_a"]["conversion"]
        temperature = capture.observations["temperature_c"]["conversion"]
        self.assertEqual(voltage["raw_text"], "12000000\n")
        self.assertEqual(voltage["raw_value"], 12000000.0)
        self.assertEqual(voltage["divisor"], 1_000_000.0)
        self.assertEqual(voltage["source_unit"], "microvolt")
        self.assertEqual(voltage["target_unit"], "V")
        self.assertEqual(voltage["conversion"], "divide_by")
        self.assertEqual(current["raw_value"], -1_000_000.0)
        self.assertEqual(current["converted_value"], 1.0)
        self.assertIs(current["absolute"], True)
        self.assertEqual(current["conversion"], "absolute_divide_by")
        self.assertEqual(temperature["raw_value"], 400.0)
        self.assertEqual(temperature["divisor"], 10.0)
        self.assertEqual(temperature["conversion"], "divide_by")

    def test_custom_divisor_supports_temperature_in_celsius(self) -> None:
        self.populate_full()
        write_attribute(self.root, "battery/temp", "41\n")
        override = {
            "temperature_c": FieldMapping(
                "temperature_c",
                "temp",
                source_unit="degree_celsius",
                target_unit="C",
                divisor=1.0,
            )
        }

        capture = self.capture(field_mapping=override)

        self.assertTrue(capture.valid)
        self.assertEqual(capture.measurements["temperature_c"], 41.0)
        metadata = capture.observations["temperature_c"]["conversion"]
        self.assertEqual(metadata["divisor"], 1.0)
        self.assertEqual(metadata["conversion"], "identity")

    def test_wrong_unit_divisor_is_rejected_before_any_read(self) -> None:
        self.populate_full()
        wrong = {
            "voltage_v": FieldMapping(
                "voltage_v",
                "voltage_now",
                source_unit="microvolt",
                target_unit="V",
                divisor=1000.0,
            )
        }

        capture = self.capture(field_mapping=wrong)

        self.assertFalse(capture.valid)
        self.assertIn("mapping.invalid_conversion", issue_codes(capture))
        self.assertEqual(capture.raw_records, ())
        self.assertEqual(capture.attributes, {})
        self.assertEqual(capture.observations, {})

    def test_unknown_unit_pair_is_warned_but_explicit_divisor_used(self) -> None:
        self.populate_full()
        write_attribute(self.root, "battery/voltage_now", "500\n")
        custom = {
            "voltage_v": FieldMapping(
                "voltage_v",
                "voltage_now",
                source_unit="vendor_voltage_unit",
                target_unit="V",
                divisor=500.0,
            )
        }

        capture = self.capture(field_mapping=custom)

        self.assertTrue(capture.valid)
        self.assertIn("mapping.conversion_unverified", issue_codes(capture))
        self.assertEqual(capture.measurements["voltage_v"], 1.0)

    def test_invalid_mapping_target_kind_value_map_and_structure(self) -> None:
        self.populate_full()
        bad_target = self.capture(
            field_mapping={
                "not_a_phase2_field": FieldMapping("not_a_phase2_field", "capacity")
            }
        )
        bad_kind = self.capture(
            field_mapping={
                "voltage_v": FieldMapping(
                    "voltage_v", "voltage_now", kind="status", value_map={"x": True}
                )
            }
        )
        bad_value_map = self.capture(
            field_mapping={
                "ac_connected": FieldMapping("ac_connected", "ac_online", kind="flag")
            }
        )
        bad_key = self.capture(
            field_mapping={"wrong_key": FieldMapping("battery_percent", "capacity")}
        )
        bad_structure = self.capture(field_mapping="not-a-mapping")

        self.assertIn("mapping.invalid_target", issue_codes(bad_target))
        self.assertIn("mapping.invalid_kind", issue_codes(bad_kind))
        self.assertIn("mapping.invalid_value_map", issue_codes(bad_value_map))
        self.assertIn("mapping.invalid_key", issue_codes(bad_key))
        self.assertIn("mapping.invalid_structure", issue_codes(bad_structure))
        for capture in (bad_target, bad_kind, bad_value_map, bad_key, bad_structure):
            self.assertEqual(capture.raw_records, ())
            self.assertEqual(capture.attributes, {})

    def test_status_and_flag_value_mapping(self) -> None:
        self.populate_full()
        for status_text, expected in (
            ("Charging\n", True),
            ("Discharging\n", False),
            ("Full\n", False),
            ("Not charging\n", False),
        ):
            with self.subTest(status=status_text):
                write_attribute(self.root, "battery/status", status_text)
                capture = self.capture()
                self.assertIs(capture.measurements["charging"], expected)
        write_attribute(self.root, "battery/status", "Discharging\n")
        write_attribute(self.root, "AC/online", "1\n")
        charging_ac = self.capture()
        self.assertIs(charging_ac.measurements["ac_connected"], True)

    def test_status_unknown_is_unavailable_and_bogus_is_invalid(self) -> None:
        self.populate_full()
        write_attribute(self.root, "battery/status", "Unknown\n")
        unknown = self.capture()
        write_attribute(self.root, "battery/status", "Bogus\n")
        bogus = self.capture()

        self.assertTrue(unknown.valid)
        self.assertEqual(unknown.observations["charging"]["state"], "unavailable")
        self.assertEqual(
            unknown.observations["charging"]["code"], "attribute.unavailable_value"
        )
        self.assertIn("attribute.unavailable_value", issue_codes(unknown))
        self.assertNotIn("charging", unknown.measurements)
        self.assertFalse(bogus.valid)
        self.assertEqual(bogus.observations["charging"]["state"], "invalid")
        self.assertEqual(bogus.observations["charging"]["code"], "attribute.unmapped_value")
        self.assertEqual(bogus.measurements["charging"], "Bogus\n")
        self.assertIn("attribute.unmapped_value", issue_codes(bogus))

    def test_ac_flag_accepts_only_zero_and_one(self) -> None:
        self.populate_full()
        write_attribute(self.root, "AC/online", "2\n")

        capture = self.capture()

        self.assertFalse(capture.valid)
        self.assertEqual(capture.observations["ac_connected"]["state"], "invalid")
        self.assertIn("attribute.unmapped_value", issue_codes(capture))

    def test_numeric_text_parsing_rules(self) -> None:
        self.assertEqual(parse_numeric_text(" 42 ")[0], "valid")
        self.assertEqual(parse_numeric_text("-3.5")[1], -3.5)
        self.assertEqual(parse_numeric_text("")[0], "unavailable")
        for text in ("nan", "inf", "1e999", "12V", "0x10", "abc", "9" * 400, "12.5x"):
            with self.subTest(text=text[:12]):
                state, value, _ = parse_numeric_text(text)
                self.assertEqual(state, "invalid")
                self.assertIsNone(value)


class ConversionAndErrorTests(AcquisitionTestCase):
    def test_malformed_numeric_attribute_is_invalid_and_raw_text_preserved(self) -> None:
        self.populate_full()
        write_attribute(self.root, "battery/voltage_now", "12.5abc\n")

        capture = self.capture()

        self.assertFalse(capture.valid)
        self.assertEqual(capture.observations["voltage_v"]["state"], "invalid")
        self.assertEqual(capture.observations["voltage_v"]["code"], "attribute.invalid_value")
        self.assertEqual(capture.measurements["voltage_v"], "12.5abc\n")
        self.assertIn("attribute.invalid_value", issue_codes(capture))

    def test_non_finite_numeric_attribute_is_invalid(self) -> None:
        for text in ("nan\n", "inf\n", "9" * 400):
            with self.subTest(text=text[:10]):
                self.populate_full()
                write_attribute(self.root, "battery/temp", text)
                capture = self.capture()
                self.assertEqual(capture.observations["temperature_c"]["state"], "invalid")
                self.assertEqual(
                    capture.observations["temperature_c"]["code"], "attribute.invalid_value"
                )

    def test_missing_and_empty_attributes_are_unavailable_not_zero(self) -> None:
        self.populate_full()
        os.remove(os.path.join(self.root, "battery", "voltage_now"))
        write_attribute(self.root, "battery/temp", "   \n")

        capture = self.capture()

        self.assertTrue(capture.valid)
        self.assertEqual(capture.observations["voltage_v"]["state"], "unavailable")
        self.assertEqual(capture.observations["voltage_v"]["code"], "attribute.missing")
        self.assertEqual(capture.observations["temperature_c"]["state"], "unavailable")
        self.assertEqual(capture.observations["temperature_c"]["code"], "attribute.empty")
        self.assertNotIn("voltage_v", capture.measurements)
        self.assertNotIn("temperature_c", capture.measurements)
        self.assertIn("attribute.missing", issue_codes(capture))
        self.assertIn("attribute.empty", issue_codes(capture))

    def test_permission_error_during_capture_is_reported(self) -> None:
        self.populate_full()
        with mock.patch("builtins.open", side_effect=PermissionError("denied")):
            capture = self.capture()

        self.assertFalse(capture.valid)
        self.assertIn("attribute.unreadable", issue_codes(capture))
        self.assertEqual(capture.observations["voltage_v"]["state"], "unavailable")
        self.assertEqual(capture.observations["voltage_v"]["code"], "attribute.unreadable")
        self.assertEqual(capture.measurements, {})
        self.assertEqual(len(capture.raw_records), 1)

    def test_invalid_encoding_is_an_error_and_field_unavailable(self) -> None:
        self.populate_full()
        write_bytes(self.root, "battery/voltage_now", b"\xff\xfe\x00")

        capture = self.capture()

        self.assertFalse(capture.valid)
        self.assertEqual(capture.observations["voltage_v"]["state"], "invalid")
        self.assertEqual(
            capture.observations["voltage_v"]["code"], "attribute.invalid_encoding"
        )
        self.assertNotIn("voltage_v", capture.measurements)
        self.assertIn("attribute.invalid_encoding", issue_codes(capture))

    def test_traversal_attribute_paths_are_rejected_without_reads(self) -> None:
        self.populate_full()
        attributes = dict(FULL_ATTRIBUTES)
        attributes["voltage_now"] = "../outside/secret"
        attributes["temp"] = "/etc/passwd"

        capture = self.capture(attributes=attributes)

        self.assertFalse(capture.valid)
        self.assertEqual(capture.observations["voltage_v"]["state"], "invalid")
        self.assertEqual(capture.observations["voltage_v"]["code"], "attribute.path_rejected")
        self.assertIsNone(capture.observations["voltage_v"]["raw_text"])
        self.assertEqual(
            capture.observations["temperature_c"]["code"], "attribute.path_rejected"
        )
        self.assertNotIn("voltage_v", capture.measurements)
        self.assertNotIn("temperature_c", capture.measurements)
        self.assertEqual(issue_codes(capture).count("attribute.path_rejected"), 2)

    def test_partial_telemetry_still_produces_a_record(self) -> None:
        self.populate_full()
        partial = {"capacity": "battery/capacity", "status": "battery/status"}

        capture = self.capture(attributes=partial)

        self.assertTrue(capture.valid)
        self.assertEqual(capture.measurements["battery_percent"], 80.0)
        self.assertIs(capture.measurements["charging"], False)
        self.assertEqual(len(capture.raw_records), 1)
        self.assertIn("attribute.not_configured", issue_codes(capture))
        self.assertEqual(capture.observations["voltage_v"]["state"], "unavailable")
        self.assertEqual(
            capture.observations["voltage_v"]["code"], "attribute.not_configured"
        )

    def test_missing_power_can_be_derived_only_when_explicitly_enabled(self) -> None:
        self.populate_full()
        attributes = dict(FULL_ATTRIBUTES)
        attributes.pop("power_now")

        not_derived = self.capture(attributes=dict(attributes))
        derived = self.capture(
            attributes=dict(attributes), derive_missing_power=True
        )

        self.assertNotIn("power_w", not_derived.measurements)
        self.assertEqual(derived.measurements["power_w"], 12.0)
        self.assertEqual(derived.observations["power_w"]["converted_value"], 12.0)
        self.assertIs(derived.observations["power_w"]["derived"], True)
        self.assertEqual(
            derived.observations["power_w"]["conversion"]["method"],
            "voltage_times_current_magnitude",
        )
        self.assertIn("observation.power_estimated", issue_codes(derived))
        self.assertTrue(derived.valid)
        self.assertEqual(
            derived.raw_records[0].source["measurement_provenance"]["power_w"],
            "calculated_estimate",
        )

    def test_direct_power_is_not_replaced_by_estimate(self) -> None:
        self.populate_full()
        write_attribute(self.root, "battery/power_now", "6000000\n")

        capture = self.capture(derive_missing_power=True)

        self.assertEqual(capture.measurements["power_w"], 6.0)
        self.assertEqual(
            capture.raw_records[0].source["measurement_provenance"]["power_w"],
            "synthetic_fixture",
        )
        self.assertNotIn("observation.power_estimated", issue_codes(capture))

    def test_inconsistent_power_state_is_reported_as_warning(self) -> None:
        self.populate_full()
        write_attribute(self.root, "battery/status", "Charging\n")
        write_attribute(self.root, "AC/online", "0\n")

        capture = self.capture()

        self.assertIn("observation.inconsistent_power_state", issue_codes(capture))
        self.assertTrue(capture.valid)
        self.assertIs(capture.measurements["charging"], True)
        self.assertIs(capture.measurements["ac_connected"], False)


class ProvenanceAndTimestampTests(AcquisitionTestCase):
    def test_record_carries_source_conversion_and_supplementary_metadata(self) -> None:
        self.populate_full()

        capture = self.capture()
        record = capture.raw_records[0]
        source = record.source

        self.assertEqual(source["record_source"], "synthetic_fixture")
        self.assertEqual(
            set(source["measurement_provenance"]),
            {
                "battery_percent",
                "energy_now_wh",
                "energy_full_wh",
                "energy_design_wh",
                "voltage_v",
                "current_a",
                "power_w",
                "temperature_c",
                "charging",
                "ac_connected",
            },
        )
        self.assertTrue(
            all(value == "synthetic_fixture" for value in source["measurement_provenance"].values())
        )
        acquisition = source["acquisition"]
        self.assertEqual(acquisition["backend"], "batteryos.telemetry.linux_acquisition")
        self.assertIs(acquisition["read_only"], True)
        self.assertIs(acquisition["hardware_observed"], False)
        self.assertEqual(acquisition["source_provenance"], "synthetic_fixture")
        self.assertEqual(acquisition["conversions"]["voltage_v"]["raw_value"], 12000000.0)
        self.assertEqual(acquisition["conversions"]["current_a"]["absolute"], True)
        self.assertEqual(acquisition["supplementary"]["charge_now_uah"]["value"], 1600000.0)
        self.assertEqual(acquisition["supplementary"]["charge_full_uah"]["value"], 2000000.0)
        self.assertEqual(acquisition["supplementary"]["charge_design_uah"]["value"], 3200000.0)
        self.assertEqual(acquisition["supplementary"]["status_text"]["value"], "Discharging")
        self.assertEqual(acquisition["attribute_states"]["voltage_now"], "valid")
        self.assertNotIn(self.root, json.dumps(record.to_dict(), default=str))
        self.assertFalse(capture.hardware_observed)

    def test_invalid_supplementary_value_is_warning_only(self) -> None:
        self.populate_full()
        write_attribute(self.root, "battery/charge_now", "not-a-number\n")

        capture = self.capture()

        self.assertTrue(capture.valid)
        self.assertIn("supplementary.invalid_value", issue_codes(capture))
        self.assertNotIn("charge_now_uah", capture.supplementary)
        self.assertEqual(capture.measurements["battery_percent"], 80.0)

    def test_timestamps_are_normalized_and_invalid_timestamps_abort(self) -> None:
        self.populate_full()
        offset = capture_once(
            self.config(), timestamp_provider=lambda: "2026-10-22T14:00:00+02:00"
        )
        from_datetime = capture_once(
            self.config(),
            timestamp_provider=lambda: datetime(2026, 10, 22, 12, 0, 0),
        )
        invalid = capture_once(
            self.config(), timestamp_provider=lambda: "not-a-timestamp"
        )

        def failing_provider():
            raise RuntimeError("clock unavailable")

        failed = capture_once(self.config(), timestamp_provider=failing_provider)

        self.assertEqual(offset.timestamp, "2026-10-22T12:00:00Z")
        self.assertEqual(offset.raw_records[0].timestamp, "2026-10-22T12:00:00Z")
        self.assertEqual(from_datetime.timestamp, "2026-10-22T12:00:00Z")
        self.assertIn("timestamp.invalid", issue_codes(invalid))
        self.assertEqual(invalid.raw_records, ())
        self.assertIn("timestamp.provider_failed", issue_codes(failed))
        self.assertIn("RuntimeError", failed.issues[0].message)
        self.assertEqual(failed.raw_records, ())

    def test_default_timestamp_provider_is_utc_iso(self) -> None:
        self.populate_full()

        capture = capture_once(self.config())

        self.assertTrue(capture.valid)
        self.assertTrue(capture.timestamp.endswith("Z"))
        parsed = datetime.fromisoformat(capture.timestamp.replace("Z", "+00:00"))
        self.assertEqual(parsed.utcoffset(), timedelta(0))

    def test_capture_and_records_are_deterministic(self) -> None:
        self.populate_full()
        first = capture_once(
            self.config(), timestamp_provider=lambda: FIXED_TIMESTAMP
        )
        second = capture_once(
            self.config(), timestamp_provider=lambda: FIXED_TIMESTAMP
        )

        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.raw_records[0].to_dict(), second.raw_records[0].to_dict())
        json.dumps(first.to_dict(), default=str)


class Phase2CompatibilityTests(AcquisitionTestCase):
    def test_acquire_feeds_phase2_evaluation_and_normalization(self) -> None:
        self.populate_full()
        acquisition = LinuxUsbAcquisition(
            self.config(), timestamp_provider=lambda: FIXED_TIMESTAMP
        )

        report = evaluate_fixture_acquisition(
            acquisition, expected_interval_seconds=10.0
        )
        validation = report["validation"]
        sample = report["normalized_samples"][0]
        battery = sample["battery"]

        self.assertTrue(validation["valid"])
        self.assertEqual(validation["summary"]["error_count"], 0)
        self.assertEqual(report["record_count"], 1)
        self.assertEqual(sample["timestamp"], FIXED_TIMESTAMP)
        self.assertEqual(battery["battery_level"], 80.0)
        self.assertIsNone(battery["battery_health"])
        self.assertEqual(battery["energy_now_wh"], 20.0)
        self.assertEqual(battery["energy_full_wh"], 24.0)
        self.assertEqual(battery["energy_design_wh"], 37.8)
        self.assertEqual(battery["voltage_v"], 12.0)
        self.assertEqual(battery["current_a"], 1.0)
        self.assertEqual(battery["power_w"], 12.0)
        self.assertIs(battery["charging"], False)
        self.assertIs(battery["ac_connected"], False)
        self.assertEqual(sample["thermal"]["hottest_temperature_c"], 40.0)
        self.assertEqual(sample["measurement_states"]["battery_percent"], "valid")
        self.assertEqual(
            sample["measurement_states"]["battery_health_percent"], "unavailable"
        )
        self.assertEqual(
            battery["measurement_provenance"]["battery_level"], "synthetic_fixture"
        )
        self.assertEqual(
            battery["measurement_provenance"]["power_w"], "synthetic_fixture"
        )
        source = sample["source"]
        self.assertEqual(source["record_source"], "synthetic_fixture")
        self.assertEqual(source["device_id"], "usb-battery-01")
        self.assertEqual(source["transport"], "usb")
        self.assertEqual(source["device_kind"], "battery")
        acquisition_meta = source["acquisition"]
        self.assertEqual(
            acquisition_meta["backend"], "batteryos.telemetry.linux_acquisition"
        )
        self.assertEqual(
            acquisition_meta["conversions"]["voltage_v"]["raw_value"], 12000000.0
        )
        self.assertEqual(
            acquisition_meta["supplementary"]["charge_now_uah"]["value"], 1600000.0
        )
        self.assertIs(acquisition_meta["hardware_observed"], False)

    def test_invalid_attribute_values_propagate_to_phase2_validation(self) -> None:
        self.populate_full()
        write_attribute(self.root, "battery/voltage_now", "abc\n")
        write_attribute(self.root, "battery/status", "Bogus\n")
        acquisition = LinuxUsbAcquisition(
            self.config(), timestamp_provider=lambda: FIXED_TIMESTAMP
        )

        records = acquisition.acquire()
        result = evaluate_fixture_telemetry(records, expected_interval_seconds=10.0)
        validation = result["validation"]
        codes = [issue["code"] for issue in validation["issues"]]

        self.assertFalse(acquisition.last_capture.valid)
        self.assertFalse(validation["valid"])
        self.assertIn("measurement.invalid_number", codes)
        self.assertIn("measurement.invalid_type", codes)
        counts = validation["summary"]["field_state_counts"]
        self.assertEqual(counts["voltage_v"]["invalid"], 1)
        self.assertEqual(counts["charging"]["invalid"], 1)
        sample = result["normalized_samples"][0]
        self.assertIsNone(sample["battery"]["voltage_v"])
        self.assertIsNone(sample["battery"]["charging"])

    def test_missing_measurements_are_phase2_unavailable_not_invalid(self) -> None:
        self.populate_full()
        os.remove(os.path.join(self.root, "battery", "voltage_now"))
        write_attribute(self.root, "battery/temp", "")
        acquisition = LinuxUsbAcquisition(
            self.config(), timestamp_provider=lambda: FIXED_TIMESTAMP
        )

        report = evaluate_fixture_acquisition(
            acquisition, expected_interval_seconds=10.0
        )
        validation = report["validation"]
        counts = validation["summary"]["field_state_counts"]
        sample = report["normalized_samples"][0]

        self.assertTrue(validation["valid"])
        self.assertEqual(counts["voltage_v"]["unavailable"], 1)
        self.assertEqual(counts["voltage_v"]["invalid"], 0)
        self.assertEqual(counts["temperature_c"]["unavailable"], 1)
        self.assertIsNone(sample["battery"]["voltage_v"])
        self.assertIsNone(sample["thermal"]["hottest_temperature_c"])

    def test_repeated_snapshots_produce_sufficient_phase2_sampling(self) -> None:
        self.populate_full()
        acquisition = LinuxUsbAcquisition(
            self.config(), timestamp_provider=sequential_timestamps(3, 10)
        )

        records = []
        for _ in range(3):
            records.extend(acquisition.acquire())
        report = evaluate_fixture_telemetry(records, expected_interval_seconds=10.0)
        validation = report["validation"]

        self.assertEqual(len(records), 3)
        self.assertTrue(validation["valid"])
        self.assertTrue(validation["sampling"]["sufficient_for_meaningful_analysis"])
        self.assertEqual(validation["summary"]["record_count"], 3)
        self.assertEqual(validation["summary"]["usable_record_count"], 3)


def make_manifest(run_id, samples, interval_seconds=10.0):
    start = samples[0]["timestamp"]
    end = samples[-1]["timestamp"]
    return {
        "schema_version": 1,
        "run_id": run_id,
        "state": "completed",
        "start_timestamp": start,
        "end_timestamp": end,
        "test_name": "linux-acquisition-fixture",
        "description": "fixture acquisition pipeline",
        "workload": {
            "name": "idle",
            "description": "fixture workload",
            "execution": "observe_only",
            "start_timestamp": start,
            "end_timestamp": end,
        },
        "initial_battery_state": samples[0]["battery"],
        "final_battery_state": samples[-1]["battery"],
        "telemetry_samples": samples,
        "configuration": {
            "telemetry_schema_version": 1,
            "telemetry_interval_seconds": interval_seconds,
        },
        "environment": {
            "os_name": "Linux",
            "os_release": "fixture",
            "kernel_version": "fixture",
            "architecture": "x86_64",
            "cpu_model": "Fixture CPU",
            "memory_total_bytes": 1024,
            "battery_design_energy_wh_at_start": 37.8,
            "battery_full_energy_wh_at_start": 24.0,
            "screen_brightness_percent_at_start": 40,
            "ac_connected_at_start": False,
            "network_state_at_start": True,
            "batteryos_version": "0.1.0",
            "ambient_temperature_c": 25.0,
        },
        "data_errors": [],
    }


class PipelineIntegrationTests(AcquisitionTestCase):
    def test_full_pipeline_from_fixture_attributes_to_baseline_report(self) -> None:
        self.populate_full()
        manifests = []
        for run_id in (RUN_ID_1, RUN_ID_2, RUN_ID_3):
            acquisition = LinuxUsbAcquisition(
                self.config(), timestamp_provider=sequential_timestamps(3, 10)
            )
            records = []
            for _ in range(3):
                records.extend(acquisition.acquire())
            self.assertTrue(acquisition.last_capture.valid)
            evaluation = evaluate_fixture_telemetry(records, expected_interval_seconds=10.0)
            self.assertTrue(evaluation["validation"]["valid"])
            manifests.append(make_manifest(run_id, evaluation["normalized_samples"]))

        for manifest in manifests:
            self.assertTrue(validate_run(manifest)["valid"])
            self.assertEqual(assess_run_quality(manifest)["overall"], "acceptable")

        analysis = analyze_run(manifests[0])
        self.assertEqual(analysis["average_power"]["value_w"], 12.0)
        self.assertEqual(analysis["average_power"]["value_class"], "synthetic_fixture")
        self.assertEqual(analysis["duration_seconds"], 20.0)
        self.assertEqual(analysis["energy_remaining_change_wh"], 0.0)

        dataset = build_baseline_dataset(
            manifests,
            requirements=BaselineRequirements(maximum_missing_data_percentage=50.0),
            created_at="2026-10-22T13:00:00Z",
        )

        self.assertEqual(dataset.run_count, 3)
        self.assertEqual(dataset.excluded_count, 0)
        self.assertEqual(dataset.eligibility.status, "eligible_with_warnings")
        self.assertIn("provenance.synthetic_fixture", dataset.eligibility.warning_codes)
        self.assertEqual(dataset.measurement_class, "synthetic_fixture")
        self.assertFalse(dataset.hardware_observed)
        self.assertEqual(dataset.conditions.workload_name, "idle")
        self.assertEqual(dataset.conditions.measurement_class, "synthetic_fixture")
        self.assertEqual(dataset.conditions.device_kind, "battery")
        self.assertEqual(dataset.conditions.device_id, "usb-battery-01")
        self.assertEqual(dataset.conditions.record_source, "synthetic_fixture")
        power = dataset.statistics.metrics["average_power_w"]
        self.assertEqual(power["run_count"], 3)
        self.assertEqual(power["mean"], 12.0)
        self.assertEqual(dataset.statistics.total_sample_observations, 9)

        payload = build_baseline_report(dataset).to_dict()
        repeat = build_baseline_report(dataset).to_dict()

        self.assertEqual(payload, repeat)
        json.dumps(payload)
        self.assertEqual(payload["eligibility"]["status"], "eligible_with_warnings")
        self.assertFalse(payload["provenance"]["hardware_observed"])
        self.assertEqual(payload["provenance"]["measurement_class"], "synthetic_fixture")
        self.assertIn(
            "no real hardware was measured", " ".join(payload["known_limitations"])
        )
        sample = payload["included_runs"][0]["raw_manifest"]["telemetry_samples"][0]
        self.assertEqual(sample["timestamp"], "2026-10-22T12:00:00Z")
        self.assertEqual(sample["source"]["record_source"], "synthetic_fixture")
        acquisition_meta = sample["source"]["acquisition"]
        self.assertEqual(
            acquisition_meta["conversions"]["voltage_v"]["raw_value"], 12000000.0
        )
        self.assertEqual(
            acquisition_meta["supplementary"]["charge_now_uah"]["value"], 1600000.0
        )
        self.assertIs(acquisition_meta["hardware_observed"], False)
        provenance_values = [
            value
            for run in payload["included_runs"]
            for telemetry_sample in run["raw_manifest"]["telemetry_samples"]
            for value in telemetry_sample["battery"]["measurement_provenance"].values()
            if value is not None
        ]
        self.assertEqual(set(provenance_values), {"synthetic_fixture"})


if __name__ == "__main__":
    unittest.main()
