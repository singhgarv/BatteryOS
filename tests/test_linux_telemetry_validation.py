import copy
import math
import unittest

from batteryos.benchmark.analysis import analyze_run, analyze_sampling, assess_run_quality
from batteryos.benchmark.validation import validate_run
from batteryos.telemetry.linux_validation import (
    FIELD_SPECS,
    FIXTURE_SCOPE,
    INVALID,
    UNAVAILABLE,
    VALID,
    DeviceIdentity,
    RawTelemetryRecord,
    StaticFixtureAcquisition,
    acquire_records,
    check_device_eligibility,
    evaluate_fixture_acquisition,
    evaluate_fixture_telemetry,
    public_method_names,
    validate_telemetry,
    verify_read_only_acquisition,
)
from batteryos.telemetry.linux_validation.parser import parse_raw_record


def make_identity(**overrides: object) -> DeviceIdentity:
    identity = {
        "device_id": "usb-battery-01",
        "transport": "usb",
        "device_kind": "battery",
        "vendor_id": "1234",
        "product_id": "5678",
        "model": "Fixture USB Battery",
    }
    identity.update(overrides)
    return DeviceIdentity(**identity)


def make_measurements(**overrides: object) -> dict:
    measurements = {
        "battery_percent": 80,
        "battery_health_percent": 90,
        "energy_now_wh": 20.0,
        "energy_full_wh": 24.0,
        "energy_design_wh": 37.8,
        "voltage_v": 12.0,
        "current_a": 1.0,
        "power_w": 12.0,
        "temperature_c": 40.0,
        "cpu_utilization_percent": 10.0,
        "backlight_percent": 50,
        "charging": False,
        "ac_connected": False,
        "wifi_connected": True,
    }
    measurements.update(overrides)
    return measurements


def make_record(
    timestamp: object = "2026-09-28T12:00:00Z",
    *,
    identity: DeviceIdentity | None = None,
    measurements: dict | None = None,
    source: object = "synthetic_fixture",
) -> RawTelemetryRecord:
    return RawTelemetryRecord(
        device=identity if identity is not None else make_identity(),
        timestamp=timestamp,
        measurements=measurements if measurements is not None else make_measurements(),
        source=source,
    )


def make_sequence(timestamps: list[str]) -> list[RawTelemetryRecord]:
    return [
        make_record(
            timestamp,
            measurements=make_measurements(
                battery_percent=80 - index,
                energy_now_wh=round(20.0 - index * 0.1, 3),
            ),
        )
        for index, timestamp in enumerate(timestamps)
    ]


def default_timestamps() -> list[str]:
    return [
        "2026-09-28T12:00:00Z",
        "2026-09-28T12:00:10Z",
        "2026-09-28T12:00:20Z",
    ]


def issue_codes(result: dict) -> list[str]:
    return [issue["code"] for issue in result["issues"]]


def issue_paths(result: dict, code: str) -> list[str]:
    return [issue["path"] for issue in result["issues"] if issue["code"] == code]


def make_manifest(samples: list[dict], *, interval: object = 10.0) -> dict:
    start = samples[0].get("timestamp") if samples else None
    end = samples[-1].get("timestamp") if samples else None
    return {
        "schema_version": 1,
        "run_id": "11111111-1111-4111-8111-111111111111",
        "state": "completed",
        "start_timestamp": start,
        "end_timestamp": end,
        "test_name": "linux-telemetry-fixture",
        "description": "fixture normalization compatibility",
        "workload": {
            "name": "idle",
            "description": "fixture workload",
            "execution": "observe_only",
            "start_timestamp": start,
            "end_timestamp": end,
        },
        "initial_battery_state": samples[0].get("battery") if samples else None,
        "final_battery_state": samples[-1].get("battery") if samples else None,
        "telemetry_samples": samples,
        "configuration": {"telemetry_schema_version": 1, "telemetry_interval_seconds": interval},
        "environment": {
            "os_name": "Linux",
            "os_release": "fixture",
            "kernel_version": "fixture",
            "architecture": "x86_64",
            "cpu_model": "Fixture CPU",
            "memory_total_bytes": 1024,
            "battery_design_energy_wh_at_start": 37.8,
            "battery_full_energy_wh_at_start": 24.0,
            "screen_brightness_percent_at_start": 50,
            "ac_connected_at_start": False,
            "network_state_at_start": True,
            "batteryos_version": "0.1.0",
        },
        "data_errors": [],
    }


class DeviceEligibilityTests(unittest.TestCase):
    @staticmethod
    def codes(result) -> list[str]:
        return [issue.code for issue in result.issues]

    def test_usb_battery_identity_is_eligible_without_compatibility_claim(self) -> None:
        result = check_device_eligibility(make_identity())

        self.assertTrue(result.eligible)
        self.assertEqual(result.issues, ())
        payload = result.to_dict()
        self.assertFalse(payload["compatibility_verified"])
        self.assertEqual(payload["eligibility_rule"], "usb_transport_and_supported_device_kind")
        self.assertEqual(payload["reasons"], [])

    def test_usb_non_battery_kinds_are_rejected(self) -> None:
        for kind in ("hid", "storage", "serial", "hub", "network", "unknown", "battery-charger"):
            with self.subTest(device_kind=kind):
                result = check_device_eligibility(make_identity(device_kind=kind))
                self.assertFalse(result.eligible)
                self.assertIn("device.kind_unsupported", self.codes(result))

    def test_non_usb_transports_are_rejected_even_for_batteries(self) -> None:
        for transport in ("internal", "pci", "platform", "i2c", "bluetooth"):
            with self.subTest(transport=transport):
                result = check_device_eligibility(make_identity(transport=transport))
                self.assertFalse(result.eligible)
                self.assertIn("device.transport_not_usb", self.codes(result))

    def test_transport_is_compared_case_insensitively(self) -> None:
        self.assertTrue(check_device_eligibility(make_identity(transport=" USB ")).eligible)

    def test_incomplete_required_metadata_is_rejected(self) -> None:
        cases = (
            ("missing transport", make_identity(transport=None), "device.transport_missing"),
            ("blank transport", make_identity(transport="  "), "device.transport_missing"),
            ("missing kind", make_identity(device_kind=None), "device.kind_missing"),
            ("blank kind", make_identity(device_kind=""), "device.kind_missing"),
            ("missing id", make_identity(device_id=None), "device.identity_incomplete"),
            ("empty id", make_identity(device_id=""), "device.identity_incomplete"),
        )
        for label, identity, code in cases:
            with self.subTest(state=label):
                result = check_device_eligibility(identity)
                self.assertFalse(result.eligible)
                self.assertIn(code, self.codes(result))

    def test_device_id_with_path_characters_is_rejected(self) -> None:
        for device_id in (
            "../../etc/passwd",
            "/dev/bus/usb/001/002",
            "usb battery",
            "a" * 65,
        ):
            with self.subTest(device_id=device_id):
                result = check_device_eligibility(make_identity(device_id=device_id))
                self.assertFalse(result.eligible)
                self.assertIn("device.identity_incomplete", self.codes(result))

    def test_non_identity_objects_are_rejected(self) -> None:
        for identity in ({"transport": "usb", "device_kind": "battery"}, None, "usb-battery-01"):
            with self.subTest(identity=identity):
                result = check_device_eligibility(identity)
                self.assertFalse(result.eligible)
                self.assertIn("device.identity_invalid", self.codes(result))

    def test_missing_optional_descriptor_is_warning_only(self) -> None:
        result = check_device_eligibility(make_identity(vendor_id=None, product_id=None))

        self.assertTrue(result.eligible)
        self.assertIn("device.metadata_incomplete", self.codes(result))

    def test_invalid_descriptor_format_is_warning_only(self) -> None:
        result = check_device_eligibility(make_identity(vendor_id="xyz", product_id="12345"))

        self.assertTrue(result.eligible)
        self.assertEqual(self.codes(result).count("device.metadata_invalid"), 2)


class ReadOnlyAcquisitionTests(unittest.TestCase):
    def test_static_fixture_acquisition_exposes_only_acquire(self) -> None:
        acquisition = StaticFixtureAcquisition([make_record()])

        self.assertEqual(public_method_names(acquisition), ("acquire",))
        self.assertEqual(verify_read_only_acquisition(acquisition), ())

    def test_unsafe_acquisition_methods_are_rejected(self) -> None:
        class UnsafeAcquisition:
            def acquire(self) -> list:
                return [make_record()]

            def write_configuration(self) -> None:
                return None

            def enumerate_devices(self) -> list:
                return []

        acquisition = UnsafeAcquisition()
        issues = verify_read_only_acquisition(acquisition)
        codes = [issue.code for issue in issues]
        records, acquired_issues = acquire_records(acquisition)

        self.assertIn("acquisition.unsafe_interface", codes)
        self.assertIn("acquisition.forbidden_operation", codes)
        self.assertIsNone(records)
        self.assertEqual(len(acquired_issues), 2)

    def test_missing_acquire_is_rejected(self) -> None:
        issues = verify_read_only_acquisition(object())

        self.assertEqual([issue.code for issue in issues], ["acquisition.invalid_interface"])

    def test_acquisition_failure_is_reported(self) -> None:
        class FailingAcquisition:
            def acquire(self) -> list:
                raise OSError("fixture device unavailable")

        records, issues = acquire_records(FailingAcquisition())

        self.assertIsNone(records)
        self.assertEqual([issue.code for issue in issues], ["acquisition.failed"])
        self.assertIn("OSError", issues[0].message)

    def test_invalid_acquisition_result_is_reported(self) -> None:
        class ScalarAcquisition:
            def acquire(self) -> int:
                return 42

        records, issues = acquire_records(ScalarAcquisition())

        self.assertIsNone(records)
        self.assertEqual([issue.code for issue in issues], ["acquisition.invalid_result"])

    def test_static_fixture_acquisition_returns_defensive_copies(self) -> None:
        records = [make_record()]
        acquisition = StaticFixtureAcquisition(records)

        first = acquisition.acquire()
        first[0].measurements["battery_percent"] = 1
        records.append(make_record("2026-09-28T12:00:10Z"))
        second = acquisition.acquire()

        self.assertEqual(len(second), 1)
        self.assertEqual(second[0].measurements["battery_percent"], 80)

    def test_evaluate_fixture_acquisition_reports_unsafe_interface(self) -> None:
        class UnsafeAcquisition:
            def acquire(self) -> list:
                return [make_record()]

            def reboot_host(self) -> None:
                return None

        report = evaluate_fixture_acquisition(UnsafeAcquisition())

        self.assertFalse(report["validation"]["valid"])
        self.assertEqual(report["record_count"], 0)
        self.assertEqual(report["normalized_samples"], [])
        codes = issue_codes(report["validation"])
        self.assertIn("acquisition.unsafe_interface", codes)
        self.assertIn("acquisition.forbidden_operation", codes)


class ParsingTests(unittest.TestCase):
    def test_valid_record_parses_every_field_as_valid(self) -> None:
        parsed = parse_raw_record(make_record())

        self.assertTrue(parsed.structural_ok)
        self.assertEqual(parsed.issues, ())
        self.assertEqual(set(parsed.measurements), set(FIELD_SPECS))
        for name, measurement in parsed.measurements.items():
            self.assertEqual(measurement.state, VALID, msg=name)
        self.assertEqual(parsed.measurements["battery_percent"].value, 80.0)
        self.assertEqual(parsed.measurements["temperature_c"].value, 40.0)
        self.assertEqual(parsed.measurements["temperature_c"].unit, "C")
        self.assertIs(parsed.measurements["charging"].value, False)
        self.assertIsNotNone(parsed.timestamp)

    def test_missing_measurements_are_unavailable_not_zero(self) -> None:
        measurements = make_measurements()
        measurements.pop("power_w")
        measurements["energy_now_wh"] = None

        parsed = parse_raw_record(make_record(measurements=measurements))

        self.assertEqual(parsed.issues, ())
        self.assertEqual(parsed.measurements["power_w"].state, UNAVAILABLE)
        self.assertIsNone(parsed.measurements["power_w"].value)
        self.assertEqual(parsed.measurements["energy_now_wh"].state, UNAVAILABLE)
        self.assertIsNone(parsed.measurements["energy_now_wh"].value)
        self.assertEqual(parsed.measurements["battery_percent"].state, VALID)

    def test_non_numeric_and_boolean_numeric_values_are_invalid(self) -> None:
        cases = (
            ("boolean", True),
            ("numeric string", "12"),
            ("list", [1]),
            ("mapping", {"value": 1}),
        )
        for label, raw_value in cases:
            with self.subTest(case=label):
                parsed = parse_raw_record(make_record(measurements=make_measurements(power_w=raw_value)))
                measurement = parsed.measurements["power_w"]
                self.assertEqual(measurement.state, INVALID)
                self.assertIsNone(measurement.value)
                self.assertEqual(measurement.raw, raw_value)
                self.assertEqual([issue.code for issue in parsed.issues], ["measurement.invalid_number"])

    def test_nan_infinity_and_huge_numbers_are_invalid(self) -> None:
        for raw_value in (float("nan"), float("inf"), -float("inf"), 10 ** 1000):
            with self.subTest(value=repr(raw_value)):
                parsed = parse_raw_record(
                    make_record(measurements=make_measurements(energy_now_wh=raw_value))
                )
                measurement = parsed.measurements["energy_now_wh"]
                self.assertEqual(measurement.state, INVALID)
                self.assertIsNone(measurement.value)
                self.assertIs(measurement.raw, raw_value)
                self.assertEqual([issue.code for issue in parsed.issues], ["measurement.invalid_number"])

    def test_invalid_boolean_fields_are_reported(self) -> None:
        parsed = parse_raw_record(
            make_record(measurements=make_measurements(charging="yes", ac_connected=1, wifi_connected="true"))
        )

        self.assertEqual([issue.code for issue in parsed.issues], ["measurement.invalid_type"] * 3)
        self.assertEqual(
            [issue.path for issue in parsed.issues],
            ["measurements.charging", "measurements.ac_connected", "measurements.wifi_connected"],
        )

    def test_unknown_fields_are_preserved_with_warning(self) -> None:
        record = make_record(measurements=make_measurements(mystery_field={"raw": 1}))

        parsed = parse_raw_record(record)

        self.assertEqual(
            [(issue.code, issue.severity, issue.path) for issue in parsed.issues],
            [("field.unknown", "warning", "measurements.mystery_field")],
        )
        self.assertEqual(parsed.measurements["battery_percent"].state, VALID)
        self.assertEqual(record.to_dict()["measurements"]["mystery_field"], {"raw": 1})

    def test_malformed_record_structure_is_reported(self) -> None:
        for raw_record in ("corrupt", {}, None, ["record"]):
            with self.subTest(raw_record=raw_record):
                parsed = parse_raw_record(raw_record)
                self.assertFalse(parsed.structural_ok)
                self.assertEqual(parsed.measurements, {})
                self.assertEqual([issue.code for issue in parsed.issues], ["record.invalid_structure"])

    def test_non_mapping_measurements_are_reported(self) -> None:
        parsed = parse_raw_record(
            RawTelemetryRecord(make_identity(), "2026-09-28T12:00:00Z", ["bad"])
        )

        self.assertFalse(parsed.structural_ok)
        self.assertEqual([issue.code for issue in parsed.issues], ["record.measurements_invalid"])
        self.assertEqual(parsed.timestamp_state, VALID)

    def test_timestamp_states(self) -> None:
        self.assertEqual(parse_raw_record(make_record(timestamp=None)).timestamp_state, UNAVAILABLE)
        for raw_timestamp in ("", "2026-09-28", "not-a-timestamp", 123, "9999-12-31T23:59:59-23:59"):
            with self.subTest(raw_timestamp=raw_timestamp):
                parsed = parse_raw_record(make_record(timestamp=raw_timestamp))
                self.assertEqual(parsed.timestamp_state, INVALID)
                self.assertIsNone(parsed.timestamp)

        naive = parse_raw_record(make_record(timestamp="2026-09-28T12:00:00"))
        self.assertEqual(naive.timestamp_state, VALID)
        self.assertTrue(naive.timestamp_naive)
        self.assertEqual(naive.timestamp.hour, 12)

        offset = parse_raw_record(make_record(timestamp="2026-09-28T14:00:00+02:00"))
        self.assertEqual(offset.timestamp_state, VALID)
        self.assertFalse(offset.timestamp_naive)
        self.assertEqual(offset.timestamp.hour, 12)


class ValidationRuleTests(unittest.TestCase):
    @staticmethod
    def validate(records: list, *, interval: object = 10.0) -> dict:
        parsed = [parse_raw_record(record) for record in records]
        return validate_telemetry(parsed, expected_interval_seconds=interval)

    def test_valid_sequence_is_valid_and_sampling_sufficient(self) -> None:
        result = self.validate(make_sequence(default_timestamps()))

        self.assertTrue(result["valid"])
        self.assertEqual(result["scope"], "linux_telemetry_fixture_validation")
        self.assertTrue(result["usb_only_eligibility_enforced"])
        self.assertFalse(result["hardware_validated"])
        self.assertEqual(result["summary"]["error_count"], 0)
        self.assertEqual(result["summary"]["warning_count"], 0)
        self.assertEqual(result["summary"]["record_count"], 3)
        self.assertEqual(result["summary"]["eligible_record_count"], 3)
        self.assertEqual(result["summary"]["rejected_record_count"], 0)
        self.assertEqual(result["summary"]["usable_record_count"], 3)
        counts = result["summary"]["field_state_counts"]
        self.assertEqual(set(counts), set(FIELD_SPECS))
        self.assertEqual(counts["battery_percent"], {VALID: 3, UNAVAILABLE: 0, INVALID: 0})
        self.assertTrue(result["sampling"]["sufficient_for_meaningful_analysis"])
        self.assertEqual(result["sampling"]["missing_sample_count"], 0)

    def test_range_violations_are_errors(self) -> None:
        measurements = make_measurements(
            battery_percent=101,
            battery_health_percent=-1,
            energy_now_wh=-1,
            energy_full_wh=-1,
            energy_design_wh=-1,
            voltage_v=-1,
            current_a=-1,
            power_w=-1,
            temperature_c=151,
            cpu_utilization_percent=100.01,
            backlight_percent=-1,
        )
        result = self.validate([make_record(measurements=measurements)])

        paths = issue_paths(result, "measurement.out_of_range")
        for name in (
            "battery_percent",
            "battery_health_percent",
            "energy_now_wh",
            "energy_full_wh",
            "energy_design_wh",
            "voltage_v",
            "current_a",
            "power_w",
            "temperature_c",
            "cpu_utilization_percent",
            "backlight_percent",
        ):
            self.assertIn(f"records[0].measurements.{name}", paths)
        self.assertEqual(len(paths), 11)
        self.assertFalse(result["valid"])

        for temperature in (-41, 150.01):
            with self.subTest(temperature=temperature):
                extreme = self.validate(
                    [make_record(measurements=make_measurements(temperature_c=temperature))]
                )
                self.assertIn(
                    "records[0].measurements.temperature_c",
                    issue_paths(extreme, "measurement.out_of_range"),
                )

    def test_invalid_numeric_values_fail_validation_and_are_counted(self) -> None:
        result = self.validate([make_record(measurements=make_measurements(power_w=float("nan")))])

        self.assertFalse(result["valid"])
        self.assertIn("records[0].measurements.power_w", issue_paths(result, "measurement.invalid_number"))
        self.assertEqual(
            result["summary"]["field_state_counts"]["power_w"],
            {VALID: 0, UNAVAILABLE: 0, INVALID: 1},
        )
        self.assertEqual(result["summary"]["usable_record_count"], 0)

    def test_charging_without_ac_is_inconsistent_warning(self) -> None:
        result = self.validate(
            [make_record(measurements=make_measurements(charging=True, ac_connected=False))]
        )

        self.assertTrue(result["valid"])
        self.assertIn("records[0].measurements.charging", issue_paths(result, "power_state.inconsistent"))
        for ac_connected in (True, None):
            with self.subTest(ac_connected=ac_connected):
                other = self.validate(
                    [make_record(measurements=make_measurements(charging=True, ac_connected=ac_connected))]
                )
                self.assertNotIn("power_state.inconsistent", issue_codes(other))

    def test_energy_above_full_is_consistency_warning(self) -> None:
        result = self.validate(
            [make_record(measurements=make_measurements(energy_now_wh=25, energy_full_wh=24))]
        )

        self.assertTrue(result["valid"])
        self.assertIn(
            "records[0].measurements.energy_now_wh", issue_paths(result, "energy.now_exceeds_full")
        )
        zero_full = self.validate(
            [make_record(measurements=make_measurements(energy_now_wh=25, energy_full_wh=0))]
        )
        self.assertNotIn("energy.now_exceeds_full", issue_codes(zero_full))

    def test_energy_increase_while_discharging_is_conservative(self) -> None:
        def run(states):
            first_states, second_states = states
            return self.validate(
                [
                    make_record(
                        "2026-09-28T12:00:00Z",
                        measurements=make_measurements(energy_now_wh=20.0, **first_states),
                    ),
                    make_record(
                        "2026-09-28T12:00:10Z",
                        measurements=make_measurements(energy_now_wh=21.0, **second_states),
                    ),
                ]
            )

        confirmed = run(
            (
                {"charging": False, "ac_connected": False},
                {"charging": False, "ac_connected": False},
            )
        )
        self.assertTrue(confirmed["valid"])
        self.assertIn("energy.increased_while_discharging", issue_codes(confirmed))

        cases = (
            ("ac connected", {"charging": False, "ac_connected": True}),
            ("charging", {"charging": True, "ac_connected": True}),
            ("unknown", {"charging": None, "ac_connected": None}),
        )
        for label, states in cases:
            with self.subTest(state=label):
                self.assertNotIn(
                    "energy.increased_while_discharging", issue_codes(run((states, states)))
                )
        with self.subTest(state="unknown to disconnected"):
            self.assertNotIn(
                "energy.increased_while_discharging",
                issue_codes(
                    run(
                        (
                            {"charging": None, "ac_connected": None},
                            {"charging": False, "ac_connected": False},
                        )
                    )
                ),
            )

    def test_duplicate_timestamps_are_errors(self) -> None:
        result = self.validate(
            make_sequence(["2026-09-28T12:00:00Z", "2026-09-28T12:00:00Z"])
        )

        self.assertFalse(result["valid"])
        self.assertIn("records[1].timestamp", issue_paths(result, "timestamp.duplicate"))
        self.assertEqual(result["sampling"]["duplicate_timestamp_count"], 1)

    def test_out_of_order_timestamps_are_errors(self) -> None:
        result = self.validate(
            make_sequence(["2026-09-28T12:00:10Z", "2026-09-28T12:00:00Z"])
        )

        self.assertFalse(result["valid"])
        self.assertIn("records[1].timestamp", issue_paths(result, "timestamp.non_monotonic"))
        self.assertEqual(result["sampling"]["out_of_order_timestamp_count"], 1)

    def test_invalid_and_missing_timestamps_are_errors(self) -> None:
        result = self.validate([make_record("not-a-timestamp"), make_record(None)])

        self.assertFalse(result["valid"])
        self.assertIn("records[0].timestamp", issue_paths(result, "timestamp.invalid"))
        self.assertIn("records[1].timestamp", issue_paths(result, "timestamp.unavailable"))
        self.assertEqual(result["summary"]["usable_record_count"], 0)
        self.assertEqual(result["sampling"]["invalid_timestamp_count"], 2)
        self.assertFalse(result["sampling"]["sufficient_for_meaningful_analysis"])

    def test_naive_timestamps_warn_without_errors(self) -> None:
        result = self.validate(
            make_sequence(
                ["2026-09-28T12:00:00", "2026-09-28T12:00:10", "2026-09-28T12:00:20"]
            )
        )

        self.assertTrue(result["valid"])
        self.assertEqual(issue_codes(result).count("timestamp.naive"), 3)
        self.assertEqual(result["summary"]["error_count"], 0)
        self.assertTrue(result["sampling"]["sufficient_for_meaningful_analysis"])

    def test_irregular_sampling_is_insufficient_not_a_structural_error(self) -> None:
        result = self.validate(
            make_sequence(
                ["2026-09-28T12:00:00Z", "2026-09-28T12:00:10Z", "2026-09-28T12:00:40Z"]
            ),
            interval=10.0,
        )

        self.assertTrue(result["valid"])
        self.assertEqual(result["summary"]["error_count"], 0)
        self.assertEqual(result["summary"]["warning_count"], 0)
        sampling = result["sampling"]
        self.assertEqual(sampling["missing_sample_count"], 2)
        self.assertEqual(sampling["significant_gap_count"], 1)
        self.assertFalse(sampling["sufficient_for_meaningful_analysis"])
        self.assertIn("significant sampling gaps", sampling["reason"])

    def test_unknown_expected_interval_is_not_invented(self) -> None:
        result = self.validate(make_sequence(default_timestamps()), interval=None)

        self.assertTrue(result["valid"])
        sampling = result["sampling"]
        self.assertIsNone(sampling["expected_interval_seconds"])
        self.assertEqual(
            sampling["actual_interval_seconds"], {"mean": 10.0, "minimum": 10.0, "maximum": 10.0}
        )
        self.assertEqual(sampling["jitter_seconds"], {"mean": None, "maximum": None})
        self.assertIsNone(sampling["missing_sample_count"])
        self.assertIsNone(sampling["significant_gap_count"])
        self.assertFalse(sampling["sufficient_for_meaningful_analysis"])
        self.assertIn("expected sampling interval is unknown", sampling["reason"])

    def test_invalid_expected_interval_is_an_error(self) -> None:
        for interval in (0, -5, float("nan"), float("inf"), True, "10"):
            with self.subTest(interval=interval):
                result = self.validate(make_sequence(default_timestamps()), interval=interval)
                self.assertFalse(result["valid"])
                self.assertIn("configuration.interval_invalid", issue_codes(result))

    def test_ineligible_device_records_make_validation_invalid(self) -> None:
        result = self.validate(
            [
                make_record(
                    "2026-09-28T12:00:00Z", identity=make_identity(transport="internal")
                ),
                make_record(
                    "2026-09-28T12:00:10Z", identity=make_identity(device_kind="storage")
                ),
            ]
        )

        self.assertFalse(result["valid"])
        codes = issue_codes(result)
        self.assertIn("device.transport_not_usb", codes)
        self.assertIn("device.kind_unsupported", codes)
        self.assertEqual(result["summary"]["eligible_record_count"], 0)
        self.assertEqual(result["summary"]["rejected_record_count"], 2)
        self.assertEqual(result["summary"]["usable_record_count"], 0)

    def test_malformed_records_are_counted_and_not_dropped(self) -> None:
        result = self.validate([make_record(), "corrupt", make_record("2026-09-28T12:00:10Z")])

        self.assertFalse(result["valid"])
        self.assertEqual(result["summary"]["record_count"], 3)
        self.assertEqual(result["summary"]["usable_record_count"], 2)
        self.assertEqual(result["summary"]["rejected_record_count"], 1)
        self.assertIn("records[1].record", issue_paths(result, "record.invalid_structure"))
        self.assertEqual(result["sampling"]["observed_sample_count"], 3)
        self.assertEqual(result["sampling"]["invalid_timestamp_count"], 1)

    def test_non_list_input_is_reported(self) -> None:
        result = validate_telemetry("not-a-list")

        self.assertFalse(result["valid"])
        self.assertEqual(result["summary"]["record_count"], 0)
        self.assertIn("telemetry.invalid_structure", issue_codes(result))

    def test_inputs_are_not_mutated_and_output_is_deterministic(self) -> None:
        records = make_sequence(default_timestamps())
        original = copy.deepcopy(records)

        first = evaluate_fixture_telemetry(records, expected_interval_seconds=10.0)
        second = evaluate_fixture_telemetry(records, expected_interval_seconds=10.0)

        self.assertEqual(records, original)
        self.assertEqual(first, second)


class NormalizationCompatibilityTests(unittest.TestCase):
    @staticmethod
    def evaluate(records: list, *, interval: object = 10.0) -> dict:
        return evaluate_fixture_telemetry(records, expected_interval_seconds=interval)

    def test_normalized_samples_are_acceptable_benchmark_input(self) -> None:
        report = self.evaluate(make_sequence(default_timestamps()))
        manifest = make_manifest(report["normalized_samples"])

        validation = validate_run(manifest)
        quality = assess_run_quality(manifest)
        analysis = analyze_run(manifest)

        self.assertTrue(validation["valid"])
        self.assertEqual(validation["summary"]["error_count"], 0)
        self.assertEqual(validation["summary"]["warning_count"], 0)
        self.assertEqual(quality["overall"], "acceptable")
        self.assertTrue(quality["suitable_for_comparison"])
        self.assertEqual(analysis["sample_count"], 3)
        self.assertEqual(analysis["energy_remaining_change_wh"], -0.2)
        self.assertEqual(analysis["energy_change_class"], "synthetic_fixture")
        self.assertEqual(analysis["average_temperature_c"], 40.0)
        self.assertTrue(analysis["timestamps_monotonic"])
        self.assertEqual(analysis["sampling_quality"], quality["sampling"])

    def test_sampling_analysis_matches_benchmark_results(self) -> None:
        report = self.evaluate(make_sequence(default_timestamps()))
        manifest = make_manifest(report["normalized_samples"])

        self.assertEqual(report["validation"]["sampling"], analyze_sampling(manifest))

    def test_unavailable_measurements_remain_none_and_are_counted(self) -> None:
        measurements = make_measurements()
        measurements.pop("energy_now_wh")
        measurements.pop("power_w")

        report = self.evaluate([make_record(measurements=measurements)])
        sample = report["normalized_samples"][0]

        self.assertIsNone(sample["battery"]["energy_now_wh"])
        self.assertIsNone(sample["battery"]["power_w"])
        self.assertEqual(sample["measurement_states"]["energy_now_wh"], UNAVAILABLE)
        self.assertIsNone(sample["battery"]["measurement_provenance"]["energy_now_wh"])
        self.assertTrue(report["validation"]["valid"])
        self.assertEqual(
            report["validation"]["summary"]["field_state_counts"]["power_w"],
            {VALID: 0, UNAVAILABLE: 1, INVALID: 0},
        )
        manifest = make_manifest(report["normalized_samples"])
        self.assertTrue(validate_run(manifest)["valid"])
        self.assertGreater(analyze_run(manifest)["missing_data_percentage"], 0)

    def test_invalid_values_never_become_zero(self) -> None:
        report = self.evaluate(
            [
                make_record(
                    measurements=make_measurements(power_w="bad", energy_now_wh=float("nan"))
                )
            ]
        )
        sample = report["normalized_samples"][0]

        self.assertIsNone(sample["battery"]["power_w"])
        self.assertIsNone(sample["battery"]["energy_now_wh"])
        self.assertEqual(sample["measurement_states"]["power_w"], INVALID)
        self.assertEqual(sample["measurement_states"]["energy_now_wh"], INVALID)
        self.assertFalse(report["validation"]["valid"])
        raw_measurements = report["raw_records"][0]["measurements"]
        self.assertEqual(raw_measurements["power_w"], "bad")
        self.assertTrue(math.isnan(raw_measurements["energy_now_wh"]))

    def test_malformed_entry_is_preserved_in_normalized_output(self) -> None:
        report = self.evaluate([make_record(), "corrupt"])

        self.assertEqual(len(report["normalized_samples"]), 2)
        malformed = report["normalized_samples"][1]
        self.assertIsNone(malformed["timestamp"])
        self.assertEqual(malformed["measurement_states"], {})
        self.assertIsNone(malformed["battery"]["battery_level"])
        self.assertIsNone(malformed["battery"]["energy_now_wh"])
        self.assertIsNone(malformed["source"]["device_id"])
        self.assertEqual(report["raw_records"][1], "corrupt")
        self.assertFalse(report["validation"]["valid"])
        self.assertEqual(report["validation"]["summary"]["record_count"], 2)
        self.assertIn("record.invalid_structure", issue_codes(report["validation"]))

    def test_pipeline_reports_fixture_scope_and_no_hardware_validation(self) -> None:
        report = self.evaluate(make_sequence(default_timestamps()))

        self.assertEqual(report["scope"], FIXTURE_SCOPE)
        self.assertTrue(report["read_only"])
        self.assertTrue(report["usb_only_eligibility_enforced"])
        self.assertFalse(report["hardware_validated"])
        self.assertEqual(report["raw_records"][0]["source"], "synthetic_fixture")
        sample = report["normalized_samples"][0]
        self.assertEqual(
            sample["battery"]["measurement_provenance"]["energy_now_wh"], "synthetic_fixture"
        )
        self.assertEqual(sample["source"]["device_id"], "usb-battery-01")
        self.assertEqual(sample["source"]["transport"], "usb")

    def test_fixture_acquisition_pipeline_validates_records(self) -> None:
        acquisition = StaticFixtureAcquisition(make_sequence(default_timestamps()))

        report = evaluate_fixture_acquisition(acquisition, expected_interval_seconds=10.0)

        self.assertEqual(report["record_count"], 3)
        self.assertTrue(report["validation"]["valid"])
        self.assertTrue(report["validation"]["sampling"]["sufficient_for_meaningful_analysis"])


if __name__ == "__main__":
    unittest.main()
