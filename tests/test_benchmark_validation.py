import copy
import unittest

from batteryos.benchmark.validation import validate_run


def make_sample(
    timestamp: str,
    *,
    battery_percent: object = 80,
    battery_health: object = 90,
    energy_wh: object = 20.0,
    cpu_percent: object = 20,
    temperature_c: object = 55.0,
    ac_connected: object = False,
    charging: object = False,
    errors: list | None = None,
) -> dict:
    return {
        "schema_version": 1,
        "timestamp": timestamp,
        "battery": {
            "battery_level": battery_percent,
            "battery_health": battery_health,
            "energy_now_wh": energy_wh,
            "ac_connected": ac_connected,
            "charging": charging,
        },
        "cpu": {"utilization_percent": cpu_percent},
        "thermal": {"zones": [{"name": "CPU Package", "temperature_c": temperature_c}]},
        "devices": {"wifi_connected": True, "backlight_percent": 50},
        "errors": errors or [],
    }


def make_run(samples: list[object] | None = None, **overrides: object) -> dict:
    if samples is None:
        selected_samples = [
            make_sample("2026-10-17T12:00:00Z"),
            make_sample("2026-10-17T12:01:00Z", battery_percent=79, energy_wh=19.9),
        ]
    else:
        selected_samples = samples
    initial_battery = (
        selected_samples[0].get("battery")
        if selected_samples and isinstance(selected_samples[0], dict)
        else None
    )
    final_battery = (
        selected_samples[-1].get("battery")
        if selected_samples and isinstance(selected_samples[-1], dict)
        else None
    )
    run = {
        "schema_version": 1,
        "run_id": "11111111-1111-4111-8111-111111111111",
        "state": "completed",
        "start_timestamp": "2026-10-17T12:00:00Z",
        "end_timestamp": "2026-10-17T12:01:00Z",
        "test_name": "validation-fixture",
        "description": "validator fixture",
        "workload": {
            "name": "idle",
            "description": "validator fixture workload",
            "execution": "observe_only",
            "start_timestamp": "2026-10-17T12:00:00Z",
            "end_timestamp": "2026-10-17T12:01:00Z",
        },
        "initial_battery_state": initial_battery,
        "final_battery_state": final_battery,
        "telemetry_samples": selected_samples,
        "configuration": {
            "telemetry_schema_version": 1,
            "telemetry_interval_seconds": 10.0,
        },
        "environment": {
            "os_name": "Linux",
            "os_release": "test",
            "kernel_version": "test",
            "architecture": "x86_64",
            "cpu_model": "Test CPU",
            "memory_total_bytes": 1024,
            "battery_design_energy_wh_at_start": 37.8,
            "battery_full_energy_wh_at_start": 24.1,
            "screen_brightness_percent_at_start": 50,
            "ac_connected_at_start": False,
            "network_state_at_start": True,
            "batteryos_version": "0.1.0",
        },
        "data_errors": [],
    }
    run.update(overrides)
    return run


def issue_codes(result: dict) -> list[str]:
    return [issue["code"] for issue in result["issues"]]


def issue_paths(result: dict, code: str) -> list[str]:
    return [issue["path"] for issue in result["issues"] if issue["code"] == code]


class BenchmarkValidationTests(unittest.TestCase):
    def test_valid_make_run_fixture_has_no_errors(self) -> None:
        result = validate_run(make_run())

        self.assertTrue(result["valid"])
        self.assertEqual(result["summary"]["sample_count"], 2)
        self.assertEqual(result["summary"]["error_count"], 0)

    def test_missing_optional_sensor_sections_are_not_fatal(self) -> None:
        sample = make_sample("2026-10-17T12:00:00Z")
        sample.pop("cpu")
        sample.pop("thermal")
        sample.pop("devices")

        result = validate_run(make_run([sample]))

        self.assertTrue(result["valid"])
        self.assertEqual(result["summary"]["error_count"], 0)

    def test_malformed_manifest_and_samples_are_counted(self) -> None:
        result = validate_run({"schema_version": 1, "telemetry_samples": ["corrupt", {}]})

        self.assertFalse(result["valid"])
        self.assertEqual(result["summary"]["malformed_sample_count"], 2)
        self.assertIn("manifest.missing_field", issue_codes(result))
        self.assertIn("sample.invalid_structure", issue_codes(result))
        self.assertIn("timestamp.invalid", issue_codes(result))

    def test_unsupported_schema_is_blocking(self) -> None:
        result = validate_run(make_run(schema_version=99))

        self.assertFalse(result["valid"])
        self.assertIn("manifest.schema_unsupported", issue_codes(result))

    def test_naive_mixed_duplicate_and_out_of_order_timestamps(self) -> None:
        samples = [
            make_sample("2026-10-17T12:02:00"),
            make_sample("2026-10-17T12:01:00Z"),
            make_sample("2026-10-17T12:01:00+00:00"),
        ]
        result = validate_run(make_run(samples))

        self.assertTrue(result["valid"] is False)
        self.assertIn("timestamp.naive", issue_codes(result))
        self.assertIn("timestamp.duplicate", issue_codes(result))
        self.assertIn("timestamp.non_monotonic", issue_codes(result))

    def test_percentage_bounds_and_booleans_are_errors(self) -> None:
        sample = make_sample("2026-10-17T12:00:00Z", battery_percent=True, cpu_percent=101)
        result = validate_run(make_run([sample]))

        self.assertFalse(result["valid"])
        self.assertIn("measurement.invalid_number", issue_codes(result))
        self.assertIn("measurement.out_of_range", issue_codes(result))

    def test_temperature_bounds_are_errors(self) -> None:
        result = validate_run(make_run([make_sample("2026-10-17T12:00:00Z", temperature_c=151)]))

        self.assertFalse(result["valid"])
        self.assertIn("temperature.out_of_range", issue_codes(result))

    def test_sample_telemetry_errors_are_warnings(self) -> None:
        result = validate_run(make_run([make_sample("2026-10-17T12:00:00Z", errors=[{"source": "cpu"}])]))

        self.assertTrue(result["valid"])
        matching = [issue for issue in result["issues"] if issue["code"] == "sample.telemetry_error"]
        self.assertEqual(len(matching), 1)
        self.assertEqual(matching[0]["severity"], "warning")

    def test_missing_environment_metadata_is_warning(self) -> None:
        run = make_run()
        run.pop("environment")

        result = validate_run(run)

        self.assertTrue(result["valid"])
        self.assertIn("environment.missing", issue_codes(result))

    def test_power_state_consistency_is_conservative(self) -> None:
        charging = make_sample("2026-10-17T12:00:00Z", energy_wh=20, ac_connected=True, charging=True)
        unknown = make_sample("2026-10-17T12:01:00Z", energy_wh=21, ac_connected=None, charging=None)
        result = validate_run(make_run([charging, unknown]))

        self.assertTrue(result["valid"])
        self.assertNotIn("energy.increased_while_discharging", issue_codes(result))

    def test_discharge_energy_increase_is_a_warning_only_when_states_confirm_discharge(self) -> None:
        first = make_sample("2026-10-17T12:00:00Z", energy_wh=20, ac_connected=False, charging=False)
        second = make_sample("2026-10-17T12:01:00Z", energy_wh=21, ac_connected=False, charging=False)
        result = validate_run(make_run([first, second]))

        self.assertTrue(result["valid"])
        self.assertIn("energy.increased_while_discharging", issue_codes(result))

    def test_input_is_not_mutated_and_output_is_deterministic(self) -> None:
        run = make_run()
        original = copy.deepcopy(run)

        first = validate_run(run)
        second = validate_run(run)

        self.assertEqual(run, original)
        self.assertEqual(first, second)
        self.assertEqual(first["issues"], [])

        warning_run = copy.deepcopy(run)
        warning_run.pop("environment")
        warning_result = validate_run(warning_run)
        self.assertEqual(
            set(warning_result["issues"][0]),
            {"code", "severity", "path", "message"},
        )

    def test_huge_numbers_nan_and_infinity_are_invalid_without_exceptions(self) -> None:
        huge = 10 ** 1000
        sample = make_sample(
            "2026-10-17T12:00:00Z",
            battery_percent=huge,
            energy_wh=-huge,
            cpu_percent=float("nan"),
            temperature_c=float("inf"),
        )
        result = validate_run(make_run([sample]))

        self.assertFalse(result["valid"])
        self.assertIn("measurement.invalid_number", issue_codes(result))
        self.assertIn("energy.invalid", issue_codes(result))
        self.assertIn("temperature.invalid_number", issue_codes(result))
        self.assertEqual(result["summary"]["malformed_sample_count"], 0)
        self.assertEqual(result["summary"]["usable_sample_count"], 1)

    def test_battery_health_boundaries_and_booleans(self) -> None:
        valid = validate_run(
            make_run(
                [
                    make_sample("2026-10-17T12:00:00Z", battery_health=0, energy_wh=20),
                    make_sample("2026-10-17T12:01:00Z", battery_health=100, energy_wh=19.9),
                ]
            )
        )
        boolean = validate_run(make_run([make_sample("2026-10-17T12:00:00Z", battery_health=True)]))
        out_of_range = validate_run(make_run([make_sample("2026-10-17T12:00:00Z", battery_health=101)]))

        self.assertTrue(valid["valid"])
        self.assertFalse(boolean["valid"])
        self.assertIn(
            "telemetry_samples[0].battery.battery_health",
            issue_paths(boolean, "measurement.invalid_number"),
        )
        self.assertFalse(out_of_range["valid"])
        self.assertIn(
            "telemetry_samples[0].battery.battery_health",
            issue_paths(out_of_range, "measurement.out_of_range"),
        )

    def test_nested_battery_entries_validate_established_fields(self) -> None:
        sample = make_sample("2026-10-17T12:00:00Z")
        sample["battery"]["batteries"] = [
            {
                "name": "BAT0",
                "status": "Discharging",
                "level": 101,
                "health": -1,
                "energy_now_wh": -1,
                "energy_now_uwh": True,
                "power_w": -2,
                "discharge_rate_w": float("inf"),
                "voltage_v": float("nan"),
                "current_a": "bad",
            }
        ]

        result = validate_run(make_run([sample]))

        self.assertFalse(result["valid"])
        self.assertEqual(result["summary"]["malformed_sample_count"], 0)
        self.assertEqual(result["summary"]["usable_sample_count"], 1)
        self.assertIn(
            "telemetry_samples[0].battery.batteries[0].level",
            issue_paths(result, "measurement.out_of_range"),
        )
        self.assertIn(
            "telemetry_samples[0].battery.batteries[0].health",
            issue_paths(result, "measurement.out_of_range"),
        )
        self.assertIn(
            "telemetry_samples[0].battery.batteries[0].energy_now_wh",
            issue_paths(result, "energy.invalid"),
        )
        self.assertIn(
            "telemetry_samples[0].battery.batteries[0].energy_now_uwh",
            issue_paths(result, "energy.invalid"),
        )
        self.assertIn(
            "telemetry_samples[0].battery.batteries[0].power_w",
            issue_paths(result, "power.invalid"),
        )
        self.assertIn(
            "telemetry_samples[0].battery.batteries[0].voltage_v",
            issue_paths(result, "measurement.invalid_number"),
        )

    def test_invalid_nested_battery_entry_counts_sample_as_malformed(self) -> None:
        sample = make_sample("2026-10-17T12:00:00Z")
        sample["battery"]["batteries"] = ["BAT0"]

        result = validate_run(make_run([sample]))

        self.assertFalse(result["valid"])
        self.assertEqual(result["summary"]["malformed_sample_count"], 1)
        self.assertEqual(result["summary"]["usable_sample_count"], 0)
        self.assertIn(
            "telemetry_samples[0].battery.batteries[0]",
            issue_paths(result, "battery.invalid_structure"),
        )

    def test_initial_and_final_battery_states_are_validated(self) -> None:
        result = validate_run(
            make_run(
                initial_battery_state={"battery_level": 101, "battery_health": True},
                final_battery_state={"energy_now_wh": -1},
            )
        )

        self.assertFalse(result["valid"])
        self.assertIn(
            "initial_battery_state.battery_level",
            issue_paths(result, "measurement.out_of_range"),
        )
        self.assertIn(
            "initial_battery_state.battery_health",
            issue_paths(result, "measurement.invalid_number"),
        )
        self.assertIn(
            "final_battery_state.energy_now_wh",
            issue_paths(result, "energy.invalid"),
        )
        self.assertTrue(validate_run(make_run(final_battery_state=None))["valid"])

    def test_malformed_battery_cpu_and_thermal_sections_count_as_malformed(self) -> None:
        battery_bad = make_sample("2026-10-17T12:00:00Z")
        battery_bad["battery"] = []
        cpu_bad = make_sample("2026-10-17T12:01:00Z")
        cpu_bad["cpu"] = "bad"
        thermal_bad = make_sample("2026-10-17T12:02:00Z")
        thermal_bad["thermal"] = {"zones": "bad"}

        result = validate_run(make_run([battery_bad, cpu_bad, thermal_bad]))

        self.assertFalse(result["valid"])
        self.assertEqual(result["summary"]["sample_count"], 3)
        self.assertEqual(result["summary"]["usable_sample_count"], 0)
        self.assertEqual(result["summary"]["malformed_sample_count"], 3)
        self.assertIn("battery.invalid_structure", issue_codes(result))
        self.assertIn("cpu.invalid_structure", issue_codes(result))
        self.assertIn("thermal.invalid_structure", issue_codes(result))

    def test_malformed_sample_does_not_stop_validation_of_later_sample(self) -> None:
        later = make_sample("2026-10-17T12:01:00Z", battery_percent=101)

        result = validate_run(make_run(["corrupt", later]))

        self.assertFalse(result["valid"])
        self.assertEqual(result["summary"]["sample_count"], 2)
        self.assertEqual(result["summary"]["malformed_sample_count"], 1)
        self.assertEqual(result["summary"]["usable_sample_count"], 1)
        self.assertIn("sample.invalid_structure", issue_codes(result))
        self.assertIn(
            "telemetry_samples[1].battery.battery_level",
            issue_paths(result, "measurement.out_of_range"),
        )

    def test_empty_telemetry_list_and_none_have_distinct_results(self) -> None:
        empty_result = validate_run(make_run([]))
        none_result = validate_run(make_run(telemetry_samples=None))

        self.assertTrue(empty_result["valid"])
        self.assertEqual(empty_result["summary"]["sample_count"], 0)
        self.assertEqual(empty_result["summary"]["usable_sample_count"], 0)
        self.assertEqual(empty_result["summary"]["malformed_sample_count"], 0)
        self.assertFalse(none_result["valid"])
        self.assertIn("manifest.samples_invalid", issue_codes(none_result))
        self.assertEqual(none_result["summary"]["sample_count"], 0)

    def test_invalid_uuid_and_manifest_section_structures_are_reported(self) -> None:
        uuid_result = validate_run(make_run(run_id="not-a-uuid"))
        workload_result = validate_run(make_run(workload="idle"))
        configuration_result = validate_run(make_run(configuration=[]))
        data_errors_result = validate_run(make_run(data_errors="none"))

        self.assertFalse(uuid_result["valid"])
        self.assertIn("manifest.run_id_invalid", issue_codes(uuid_result))
        self.assertFalse(workload_result["valid"])
        self.assertIn("workload.invalid_structure", issue_codes(workload_result))
        self.assertFalse(configuration_result["valid"])
        self.assertIn("configuration.invalid_structure", issue_codes(configuration_result))
        self.assertFalse(data_errors_result["valid"])
        self.assertIn("data_errors.invalid_structure", issue_codes(data_errors_result))

    def test_manifest_section_field_values_are_validated(self) -> None:
        workload = copy.deepcopy(make_run()["workload"])
        workload.pop("execution")
        result = validate_run(
            make_run(
                workload=workload,
                configuration={
                    "telemetry_schema_version": 2,
                    "telemetry_interval_seconds": 0,
                },
                data_errors=["bad"],
            )
        )

        self.assertFalse(result["valid"])
        self.assertIn("workload.field_invalid", issue_codes(result))
        self.assertIn("configuration.schema_unsupported", issue_codes(result))
        self.assertIn("configuration.interval_invalid", issue_codes(result))
        self.assertIn("data_errors.invalid_entry", issue_codes(result))

    def test_environment_metadata_types_and_ranges_are_validated(self) -> None:
        environment = copy.deepcopy(make_run()["environment"])
        environment.update(
            {
                "os_name": 123,
                "memory_total_bytes": True,
                "screen_brightness_percent_at_start": 101,
                "ac_connected_at_start": "yes",
            }
        )

        result = validate_run(make_run(environment=environment))
        invalid_paths = issue_paths(result, "environment.field_invalid")

        self.assertFalse(result["valid"])
        self.assertIn("environment.os_name", invalid_paths)
        self.assertIn("environment.memory_total_bytes", invalid_paths)
        self.assertIn("environment.ac_connected_at_start", invalid_paths)
        self.assertIn(
            "environment.screen_brightness_percent_at_start",
            issue_paths(result, "environment.out_of_range"),
        )
        structure_result = validate_run(make_run(environment=[]))
        self.assertFalse(structure_result["valid"])
        self.assertIn("environment.invalid_structure", issue_codes(structure_result))

    def test_missing_optional_environment_hardware_fields_are_warnings_only(self) -> None:
        environment = copy.deepcopy(make_run()["environment"])
        for field in (
            "cpu_model",
            "battery_design_energy_wh_at_start",
            "battery_full_energy_wh_at_start",
            "screen_brightness_percent_at_start",
            "ac_connected_at_start",
            "network_state_at_start",
        ):
            environment[field] = None

        result = validate_run(make_run(environment=environment))

        self.assertTrue(result["valid"])
        self.assertEqual(result["summary"]["error_count"], 0)
        self.assertGreater(result["summary"]["warning_count"], 0)
        self.assertIn("environment.missing_field", issue_codes(result))

    def test_invalid_manifest_timestamps_and_date_only_values_are_rejected(self) -> None:
        invalid_start = validate_run(make_run(start_timestamp="not-a-timestamp"))
        date_only_end = validate_run(make_run(end_timestamp="2026-10-17"))
        extreme_offset = validate_run(make_run(end_timestamp="9999-12-31T23:59:59-23:59"))
        date_only_sample = validate_run(make_run([make_sample("2026-10-17")]))

        self.assertFalse(invalid_start["valid"])
        self.assertIn("start_timestamp", issue_paths(invalid_start, "timestamp.invalid"))
        self.assertFalse(date_only_end["valid"])
        self.assertIn("end_timestamp", issue_paths(date_only_end, "timestamp.invalid"))
        self.assertFalse(extreme_offset["valid"])
        self.assertIn("end_timestamp", issue_paths(extreme_offset, "timestamp.invalid"))
        self.assertFalse(date_only_sample["valid"])
        self.assertIn(
            "telemetry_samples[0].timestamp",
            issue_paths(date_only_sample, "timestamp.invalid"),
        )
        self.assertEqual(date_only_sample["summary"]["malformed_sample_count"], 1)

    def test_end_timestamp_before_start_timestamp_is_reported(self) -> None:
        result = validate_run(make_run(end_timestamp="2026-10-17T11:59:59Z"))

        self.assertFalse(result["valid"])
        self.assertIn("end_timestamp", issue_paths(result, "timestamp.order_invalid"))

    def test_duplicate_timestamps_are_reported_individually(self) -> None:
        samples = [
            make_sample("2026-10-17T12:00:00Z"),
            make_sample("2026-10-17T12:00:00Z"),
        ]
        result = validate_run(make_run(samples))

        self.assertFalse(result["valid"])
        self.assertIn("timestamp.duplicate", issue_codes(result))
        self.assertNotIn("timestamp.naive", issue_codes(result))
        self.assertNotIn("timestamp.non_monotonic", issue_codes(result))
        self.assertEqual(result["summary"]["malformed_sample_count"], 0)
        self.assertEqual(result["summary"]["usable_sample_count"], 2)

    def test_naive_timestamps_warn_without_errors_when_otherwise_valid(self) -> None:
        samples = [
            make_sample("2026-10-17T12:00:00"),
            make_sample("2026-10-17T12:01:00"),
        ]
        result = validate_run(make_run(samples))

        self.assertTrue(result["valid"])
        self.assertEqual(issue_codes(result).count("timestamp.naive"), 2)
        self.assertNotIn("timestamp.duplicate", issue_codes(result))
        self.assertNotIn("timestamp.non_monotonic", issue_codes(result))
        self.assertEqual(result["summary"]["error_count"], 0)

    def test_power_states_do_not_infer_discharge(self) -> None:
        cases = (
            ("ac true and charging false", True, False),
            ("ac false and charging true", False, True),
            ("both unknown", None, None),
            ("charging false with unknown ac", None, False),
        )
        for label, ac_connected, charging in cases:
            with self.subTest(state=label):
                first = make_sample(
                    "2026-10-17T12:00:00Z",
                    energy_wh=20,
                    ac_connected=ac_connected,
                    charging=charging,
                )
                second = make_sample(
                    "2026-10-17T12:01:00Z",
                    energy_wh=21,
                    ac_connected=ac_connected,
                    charging=charging,
                )
                result = validate_run(make_run([first, second]))
                self.assertTrue(result["valid"])
                self.assertNotIn("energy.increased_while_discharging", issue_codes(result))

    def test_unknown_to_disconnected_transition_does_not_warn(self) -> None:
        unknown = make_sample(
            "2026-10-17T12:00:00Z",
            energy_wh=20,
            ac_connected=None,
            charging=None,
        )
        disconnected = make_sample(
            "2026-10-17T12:01:00Z",
            energy_wh=21,
            ac_connected=False,
            charging=False,
        )

        result = validate_run(make_run([unknown, disconnected]))

        self.assertTrue(result["valid"])
        self.assertNotIn("energy.increased_while_discharging", issue_codes(result))

    def test_energy_consistency_does_not_compare_across_missing_energy_gap(self) -> None:
        first = make_sample("2026-10-17T12:00:00Z", energy_wh=20)
        gap = make_sample("2026-10-17T12:01:00Z")
        gap["battery"]["energy_now_wh"] = None
        third = make_sample("2026-10-17T12:02:00Z", energy_wh=21)

        result = validate_run(make_run([first, gap, third]))

        self.assertTrue(result["valid"])
        self.assertNotIn("energy.increased_while_discharging", issue_codes(result))


if __name__ == "__main__":
    unittest.main()