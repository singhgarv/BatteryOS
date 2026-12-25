import copy
import dataclasses
import math
import unittest

from batteryos.baseline import (
    ELIGIBLE,
    ELIGIBLE_WITH_WARNINGS,
    INSUFFICIENT,
    INVALID,
    RUN_METRICS,
    BaselineDatasetBuilder,
    BaselineRequirements,
    build_baseline_dataset,
    build_baseline_report,
    compare_conditions,
    compare_dataset_to_baseline,
    compare_run_to_baseline,
    extract_conditions,
    finite_number,
    summarize_values,
)
from batteryos.baseline.conditions import classify_measurement
from batteryos.baseline.model import ConditionPolicy, MeasurementConditions

RUN_ID_1 = "11111111-1111-4111-8111-111111111111"
RUN_ID_2 = "22222222-2222-4222-8222-222222222222"
RUN_ID_3 = "33333333-3333-4333-8333-333333333333"
RUN_ID_4 = "44444444-4444-4444-8444-444444444444"


def make_sample(
    timestamp,
    *,
    battery_percent=80,
    energy_wh=20.0,
    power_w=12.0,
    cpu_percent=10.0,
    temperature_c=40.0,
    ac_connected=False,
    charging=False,
    provenance="synthetic_fixture",
    device_kind="battery",
    device_id="usb-battery-01",
    record_source=None,
    include_cpu=True,
    include_thermal=True,
    include_devices=True,
):
    if record_source is None and provenance == "synthetic_fixture":
        record_source = "synthetic_fixture"
    battery = {
        "battery_level": battery_percent,
        "battery_health": 90,
        "charging": charging,
        "ac_connected": ac_connected,
        "energy_now_wh": energy_wh,
        "energy_full_wh": 24.0,
        "energy_design_wh": 37.8,
        "voltage_v": 12.0,
        "current_a": power_w / 12.0 if power_w is not None else None,
        "power_w": power_w,
        "measurement_provenance": {
            "battery_level": provenance if battery_percent is not None else None,
            "energy_now_wh": provenance if energy_wh is not None else None,
            "power_w": provenance if power_w is not None else None,
        },
    }
    sample = {
        "schema_version": 1,
        "timestamp": timestamp,
        "battery": battery,
        "errors": [],
        "source": {
            "device_id": device_id,
            "transport": "usb",
            "device_kind": device_kind,
            "record_source": record_source,
        },
    }
    if include_cpu:
        sample["cpu"] = {
            "utilization_percent": cpu_percent,
            "frequency": {"current_khz": 1_600_000},
            "load_average": {"1m": 0.5, "5m": 0.4, "15m": 0.3},
        }
    if include_thermal:
        sample["thermal"] = {
            "zones": [{"name": "synthetic", "temperature_c": temperature_c}]
        }
    if include_devices:
        sample["devices"] = {"wifi_connected": True, "backlight_percent": 40}
    return sample


def make_run(
    run_id=RUN_ID_1,
    *,
    power_w=12.0,
    power_values=None,
    energy_start=20.0,
    energy_drop=0.2,
    battery_percent=80,
    battery_percent_step=1,
    temperature_c=40.0,
    cpu_percent=10.0,
    sample_count=3,
    interval=10.0,
    workload="idle",
    ac_connected=False,
    charging=False,
    ambient_temperature_c=25.0,
    brightness=40,
    network=True,
    provenance="synthetic_fixture",
    device_kind="battery",
    device_id="usb-battery-01",
    record_source=None,
    include_cpu=True,
    include_thermal=True,
    include_devices=True,
    naive_timestamps=False,
    environment_overrides=None,
):
    effective_interval = interval if isinstance(interval, (int, float)) else 10.0
    samples = []
    for index in range(sample_count):
        total_seconds = int(round(index * effective_interval))
        minutes, seconds = divmod(total_seconds, 60)
        timestamp = f"2026-10-20T12:{minutes:02d}:{seconds:02d}Z"
        if naive_timestamps:
            timestamp = timestamp[:-1]
        if power_values is not None:
            sample_power = power_values[index] if index < len(power_values) else power_values[-1]
        else:
            sample_power = power_w
        energy = round(energy_start - index * (energy_drop / max(1, sample_count - 1)), 3)
        samples.append(
            make_sample(
                timestamp,
                battery_percent=battery_percent - index * battery_percent_step,
                energy_wh=energy,
                power_w=sample_power,
                cpu_percent=cpu_percent,
                temperature_c=temperature_c,
                ac_connected=ac_connected,
                charging=charging,
                provenance=provenance,
                device_kind=device_kind,
                device_id=device_id,
                record_source=record_source,
                include_cpu=include_cpu,
                include_thermal=include_thermal,
                include_devices=include_devices,
            )
        )
    environment = {
        "os_name": "Linux",
        "os_release": "fixture",
        "kernel_version": "fixture",
        "architecture": "x86_64",
        "cpu_model": "Fixture CPU",
        "memory_total_bytes": 1024,
        "battery_design_energy_wh_at_start": 37.8,
        "battery_full_energy_wh_at_start": 24.0,
        "screen_brightness_percent_at_start": brightness,
        "ac_connected_at_start": ac_connected,
        "network_state_at_start": network,
        "batteryos_version": "0.1.0",
        "ambient_temperature_c": ambient_temperature_c,
    }
    if environment_overrides:
        environment.update(environment_overrides)
    configuration = {"telemetry_schema_version": 1}
    if interval is not None:
        configuration["telemetry_interval_seconds"] = interval
    return {
        "schema_version": 1,
        "run_id": run_id,
        "state": "completed",
        "start_timestamp": samples[0]["timestamp"],
        "end_timestamp": samples[-1]["timestamp"],
        "test_name": "baseline-fixture",
        "description": "synthetic baseline fixture",
        "workload": {
            "name": workload,
            "description": "fixture workload",
            "execution": "observe_only",
            "start_timestamp": samples[0]["timestamp"],
            "end_timestamp": samples[-1]["timestamp"],
        },
        "initial_battery_state": samples[0]["battery"],
        "final_battery_state": samples[-1]["battery"],
        "telemetry_samples": samples,
        "configuration": configuration,
        "environment": environment,
        "data_errors": [],
    }


def make_kernel_run(run_id=RUN_ID_1, **overrides):
    overrides.setdefault("provenance", "kernel_reported")
    overrides.setdefault("record_source", "kernel_reported")
    return make_run(run_id, **overrides)


def make_synthetic_run(run_id=RUN_ID_1, **overrides):
    return make_run(run_id, **overrides)


def kernel_runs(**overrides):
    return [
        make_kernel_run(RUN_ID_1, **overrides),
        make_kernel_run(RUN_ID_2, **overrides),
        make_kernel_run(RUN_ID_3, **overrides),
    ]


class DatasetBuilderTests(unittest.TestCase):
    def test_three_compatible_kernel_runs_produce_eligible_baseline(self) -> None:
        dataset = build_baseline_dataset(kernel_runs(), created_at="2026-10-21T09:00:00Z")

        self.assertEqual(dataset.eligibility.status, ELIGIBLE)
        self.assertEqual(dataset.eligibility.error_codes, ())
        self.assertEqual(dataset.eligibility.warning_codes, ())
        self.assertEqual(dataset.run_count, 3)
        self.assertEqual(dataset.excluded_count, 0)
        self.assertEqual(dataset.input_run_count, 3)
        self.assertEqual(dataset.measurement_class, "kernel_reported")
        self.assertTrue(dataset.hardware_observed)
        self.assertEqual(dataset.created_at, "2026-10-21T09:00:00Z")
        self.assertTrue(dataset.baseline_id.startswith("baseline-"))
        self.assertEqual(
            dataset.units, {name: spec["unit"] for name, spec in RUN_METRICS.items()}
        )
        self.assertEqual(dataset.conditions.workload_name, "idle")
        self.assertIs(dataset.conditions.ac_connected_at_start, False)
        self.assertIs(dataset.conditions.charging_at_start, False)
        self.assertEqual(dataset.conditions.sampling_interval_seconds, 10.0)
        self.assertEqual(dataset.conditions.duration_seconds, 20.0)
        self.assertEqual(dataset.conditions.measurement_class, "kernel_reported")
        self.assertEqual(dataset.conditions.device_kind, "battery")
        self.assertEqual(dataset.conditions.ambient_temperature_c, 25.0)
        self.assertEqual(dataset.statistics.independent_run_count, 3)
        self.assertEqual(dataset.statistics.total_sample_observations, 9)
        power = dataset.statistics.metrics["average_power_w"]
        self.assertEqual(power["mean"], 12.0)
        self.assertEqual(power["unit"], "W")
        self.assertEqual(power["run_count"], 3)
        self.assertEqual(
            power["between_run_variability"]["basis"], "independent_run_summaries"
        )

    def test_synthetic_provenance_is_preserved_and_capped_at_warnings(self) -> None:
        runs = [
            make_synthetic_run(RUN_ID_1),
            make_synthetic_run(RUN_ID_2),
            make_synthetic_run(RUN_ID_3),
        ]

        dataset = build_baseline_dataset(runs)
        report = build_baseline_report(dataset)

        self.assertEqual(dataset.eligibility.status, ELIGIBLE_WITH_WARNINGS)
        self.assertIn("provenance.synthetic_fixture", dataset.eligibility.warning_codes)
        self.assertFalse(dataset.hardware_observed)
        self.assertEqual(dataset.measurement_class, "synthetic_fixture")
        self.assertEqual(dataset.conditions.measurement_class, "synthetic_fixture")
        self.assertEqual(dataset.included_runs[0].quality["overall"], "acceptable")
        self.assertFalse(report.provenance["hardware_observed"])
        self.assertIn("not hardware-observed", " ".join(report.known_limitations))

    def test_invalid_runs_are_excluded_with_reasons_and_valid_runs_kept(self) -> None:
        invalid = make_kernel_run(RUN_ID_4)
        invalid["telemetry_samples"][0]["battery"]["battery_level"] = 101

        dataset = build_baseline_dataset(kernel_runs() + [invalid])

        self.assertEqual(dataset.run_count, 3)
        self.assertEqual(dataset.excluded_count, 1)
        self.assertEqual(dataset.eligibility.status, ELIGIBLE)
        excluded = dataset.excluded_runs[0]
        self.assertEqual(excluded.run_id, RUN_ID_4)
        self.assertEqual(excluded.index, 3)
        self.assertIn("run.invalid", excluded.codes)
        self.assertIn("measurement.out_of_range", excluded.validation_issue_codes)
        self.assertTrue(
            any("measurement.out_of_range" in reason for reason in excluded.reasons)
        )

    def test_malformed_missing_and_empty_manifests_are_excluded(self) -> None:
        dataset = build_baseline_dataset(
            kernel_runs() + [None, "corrupt", {"schema_version": 1}]
        )

        self.assertEqual(dataset.run_count, 3)
        self.assertEqual(dataset.excluded_count, 3)
        codes = [code for run in dataset.excluded_runs for code in run.codes]
        self.assertIn("run.invalid_structure", codes)
        self.assertIn("run.invalid", codes)
        self.assertEqual(dataset.input_run_count, 6)

    def test_duplicate_run_identifiers_are_excluded(self) -> None:
        dataset = build_baseline_dataset(
            kernel_runs() + [make_kernel_run(RUN_ID_1, power_w=15.0)]
        )

        self.assertEqual(dataset.run_count, 3)
        excluded = dataset.excluded_runs[0]
        self.assertIn("run.duplicate_identifier", excluded.codes)
        self.assertIn(RUN_ID_1, excluded.reasons[0])

    def test_condition_mismatch_is_excluded_unless_explicitly_justified(self) -> None:
        runs = kernel_runs() + [make_kernel_run(RUN_ID_4, ac_connected=True)]

        dataset = build_baseline_dataset(runs)
        justified = build_baseline_dataset(
            runs,
            justifications={"ac_connected_at_start": "documented AC-connected comparison"},
        )

        self.assertEqual(dataset.run_count, 3)
        excluded = dataset.excluded_runs[0]
        self.assertIn("conditions.mismatch", excluded.codes)
        self.assertTrue(
            any("ac_connected_at_start" in reason for reason in excluded.reasons)
        )
        self.assertEqual(justified.run_count, 4)
        self.assertEqual(justified.excluded_count, 0)
        self.assertEqual(len(justified.condition_waivers), 1)
        self.assertEqual(justified.condition_waivers[0].field, "ac_connected_at_start")
        self.assertEqual(justified.eligibility.status, ELIGIBLE_WITH_WARNINGS)
        self.assertIn(
            "conditions.justified_deviation", justified.eligibility.warning_codes
        )

    def test_blank_justification_does_not_waive_a_mismatch(self) -> None:
        runs = kernel_runs() + [make_kernel_run(RUN_ID_4, ac_connected=True)]

        dataset = build_baseline_dataset(
            runs, justifications={"ac_connected_at_start": "   "}
        )

        self.assertEqual(dataset.run_count, 3)
        self.assertEqual(dataset.excluded_count, 1)
        self.assertIn("conditions.mismatch", dataset.excluded_runs[0].codes)

    def test_synthetic_hardware_mix_is_never_combined(self) -> None:
        runs = kernel_runs() + [make_synthetic_run(RUN_ID_4)]

        dataset = build_baseline_dataset(runs)

        self.assertEqual(dataset.run_count, 3)
        self.assertEqual(dataset.measurement_class, "kernel_reported")
        excluded = dataset.excluded_runs[0]
        self.assertIn("conditions.mismatch", excluded.codes)
        self.assertTrue(any("measurement_class" in reason for reason in excluded.reasons))

    def test_unknown_required_condition_is_excluded_unless_justified(self) -> None:
        undetermined = make_kernel_run(RUN_ID_1, charging=None)

        dataset = build_baseline_dataset([undetermined])
        justified = build_baseline_dataset(
            [make_kernel_run(RUN_ID_1, charging=None)],
            justifications={"charging_at_start": "charging state not observable in fixture"},
        )

        self.assertEqual(dataset.run_count, 0)
        self.assertIn("conditions.unknown_required", dataset.excluded_runs[0].codes)
        self.assertEqual(dataset.eligibility.status, INSUFFICIENT)
        self.assertIn("dataset.no_included_runs", dataset.eligibility.error_codes)
        self.assertEqual(justified.run_count, 1)
        self.assertEqual(justified.eligibility.status, INSUFFICIENT)
        self.assertIn("runs.insufficient_count", justified.eligibility.error_codes)
        self.assertIn(
            "conditions.justified_deviation", justified.eligibility.warning_codes
        )

    def test_missing_sampling_interval_is_excluded_by_quality(self) -> None:
        dataset = build_baseline_dataset([make_kernel_run(RUN_ID_1, interval=None)])

        self.assertEqual(dataset.run_count, 0)
        excluded = dataset.excluded_runs[0]
        self.assertIn("run.quality_not_acceptable", excluded.codes)
        self.assertTrue(any("sampling" in reason for reason in excluded.reasons))
        self.assertEqual(dataset.eligibility.status, INSUFFICIENT)

    def test_irregular_sampling_is_excluded_by_quality(self) -> None:
        run = make_kernel_run(RUN_ID_1)
        run["telemetry_samples"][2]["timestamp"] = "2026-10-20T12:00:40Z"
        run["end_timestamp"] = "2026-10-20T12:00:40Z"
        run["workload"]["end_timestamp"] = "2026-10-20T12:00:40Z"

        dataset = build_baseline_dataset([run])

        self.assertEqual(dataset.run_count, 0)
        excluded = dataset.excluded_runs[0]
        self.assertIn("run.quality_not_acceptable", excluded.codes)
        self.assertTrue(any("sampling" in reason for reason in excluded.reasons))
        self.assertEqual(dataset.eligibility.status, INSUFFICIENT)

    def test_missing_data_threshold_excludes_and_is_configurable(self) -> None:
        def sparse_run():
            return make_kernel_run(
                RUN_ID_4, include_cpu=False, include_thermal=False, include_devices=False
            )

        default_dataset = build_baseline_dataset(kernel_runs() + [sparse_run()])
        relaxed = build_baseline_dataset(
            kernel_runs() + [sparse_run()],
            requirements=BaselineRequirements(maximum_missing_data_percentage=50.0),
        )

        self.assertEqual(default_dataset.run_count, 3)
        self.assertIn(
            "run.missing_data_exceeded", default_dataset.excluded_runs[0].codes
        )
        self.assertEqual(relaxed.run_count, 4)
        self.assertEqual(relaxed.eligibility.status, ELIGIBLE)

    def test_minimum_duration_requirement_is_configurable(self) -> None:
        dataset = build_baseline_dataset(
            kernel_runs(),
            requirements=BaselineRequirements(minimum_duration_seconds=30.0),
        )

        self.assertEqual(dataset.run_count, 0)
        self.assertTrue(
            all("run.duration_insufficient" in run.codes for run in dataset.excluded_runs)
        )
        self.assertEqual(dataset.eligibility.status, INSUFFICIENT)

    def test_unknown_optional_conditions_cap_eligibility_at_warnings(self) -> None:
        dataset = build_baseline_dataset(kernel_runs(ambient_temperature_c=None))
        partially_unknown = kernel_runs()
        partially_unknown[2] = make_kernel_run(RUN_ID_3, ambient_temperature_c=None)
        mixed = build_baseline_dataset(partially_unknown)

        self.assertEqual(dataset.eligibility.status, ELIGIBLE_WITH_WARNINGS)
        self.assertIn("conditions.unknown_optional", dataset.eligibility.warning_codes)
        self.assertIn("ambient_temperature_c", dataset.unknown_condition_fields)
        self.assertEqual(mixed.run_count, 3)
        self.assertIn("ambient_temperature_c", mixed.unknown_condition_fields)
        self.assertEqual(mixed.eligibility.status, ELIGIBLE_WITH_WARNINGS)

    def test_provenance_and_raw_manifest_are_preserved_and_isolated(self) -> None:
        runs = kernel_runs()
        snapshot = copy.deepcopy(runs[0])

        dataset = build_baseline_dataset(runs, created_at="not-a-timestamp")

        self.assertEqual(dataset.included_runs[0].manifest, snapshot)
        self.assertIsNone(dataset.created_at)
        self.assertIn("dataset.created_at_invalid", dataset.eligibility.warning_codes)
        self.assertEqual(dataset.eligibility.status, ELIGIBLE_WITH_WARNINGS)
        runs[0]["telemetry_samples"][0]["battery"]["battery_level"] = 1
        self.assertEqual(
            dataset.included_runs[0].manifest["telemetry_samples"][0]["battery"][
                "battery_level"
            ],
            80,
        )

    def test_identifier_validation_and_fallback(self) -> None:
        explicit = build_baseline_dataset(kernel_runs(), baseline_id="baseline:idle-2026")
        fallback = build_baseline_dataset(kernel_runs(), baseline_id="bad identifier")

        self.assertEqual(explicit.baseline_id, "baseline:idle-2026")
        self.assertTrue(fallback.baseline_id.startswith("baseline-"))
        self.assertIn("dataset.identifier_invalid", fallback.eligibility.warning_codes)

    def test_inputs_untouched_and_outputs_are_deterministic(self) -> None:
        runs = kernel_runs()
        original = copy.deepcopy(runs)

        first = build_baseline_dataset(runs)
        second = build_baseline_dataset(runs)

        self.assertEqual(runs, original)
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.baseline_id, second.baseline_id)

    def test_non_list_input_produces_invalid_dataset(self) -> None:
        dataset = build_baseline_dataset("not-a-list")

        self.assertEqual(dataset.eligibility.status, INVALID)
        self.assertIn("dataset.invalid_structure", dataset.eligibility.error_codes)
        self.assertEqual(dataset.input_run_count, 0)

    def test_builder_instance_honours_configured_requirements(self) -> None:
        builder = BaselineDatasetBuilder(
            requirements=BaselineRequirements(minimum_independent_runs=2)
        )

        dataset = builder.build(kernel_runs()[:2])

        self.assertEqual(dataset.run_count, 2)
        self.assertEqual(dataset.eligibility.status, ELIGIBLE)

    def test_quality_warning_runs_can_be_allowed_by_configuration(self) -> None:
        naive = make_kernel_run(RUN_ID_1, naive_timestamps=True)
        default_dataset = build_baseline_dataset([copy.deepcopy(naive)])
        relaxed = BaselineRequirements(
            minimum_independent_runs=1,
            allowed_run_quality=("acceptable", "acceptable_with_warnings"),
            require_suitable_for_comparison=False,
        )

        relaxed_dataset = build_baseline_dataset([naive], requirements=relaxed)

        self.assertEqual(default_dataset.run_count, 0)
        self.assertIn(
            "run.quality_not_acceptable", default_dataset.excluded_runs[0].codes
        )
        self.assertEqual(relaxed_dataset.run_count, 1)
        self.assertEqual(relaxed_dataset.eligibility.status, ELIGIBLE_WITH_WARNINGS)
        self.assertIn("run.quality_warnings", relaxed_dataset.eligibility.warning_codes)


class BaselineEligibilityTests(unittest.TestCase):
    def test_insufficient_independent_runs(self) -> None:
        dataset = build_baseline_dataset(kernel_runs()[:2])

        self.assertEqual(dataset.eligibility.status, INSUFFICIENT)
        self.assertIn("runs.insufficient_count", dataset.eligibility.error_codes)
        self.assertFalse(dataset.eligibility.rule_results["minimum_independent_runs"])
        self.assertEqual(dataset.eligibility.independent_run_count, 2)
        self.assertEqual(dataset.statistics.independent_run_count, 2)
        self.assertTrue(
            any("below the required minimum 3" in error for error in dataset.eligibility.errors)
        )

    def test_empty_dataset_is_invalid(self) -> None:
        dataset = build_baseline_dataset([])

        self.assertEqual(dataset.eligibility.status, INVALID)
        self.assertIn("dataset.empty", dataset.eligibility.error_codes)
        self.assertEqual(dataset.eligibility.input_run_count, 0)
        self.assertIsNone(dataset.conditions)
        self.assertEqual(dataset.statistics.independent_run_count, 0)

    def test_only_invalid_runs_is_invalid(self) -> None:
        invalid = make_kernel_run(RUN_ID_1)
        invalid["telemetry_samples"][0]["battery"]["battery_level"] = 101

        dataset = build_baseline_dataset([invalid])

        self.assertEqual(dataset.eligibility.status, INVALID)
        self.assertIn("dataset.no_valid_runs", dataset.eligibility.error_codes)
        self.assertIn("run.invalid", dataset.excluded_runs[0].codes)

    def test_unknown_provenance_is_insufficient(self) -> None:
        runs = [
            make_run(RUN_ID_1, provenance=None, record_source=None),
            make_run(RUN_ID_2, provenance=None, record_source=None),
            make_run(RUN_ID_3, provenance=None, record_source=None),
        ]

        dataset = build_baseline_dataset(runs)

        self.assertEqual(dataset.measurement_class, "unknown")
        self.assertFalse(dataset.hardware_observed)
        self.assertIn("provenance.unknown", dataset.eligibility.error_codes)
        self.assertEqual(dataset.eligibility.status, INSUFFICIENT)

    def test_hardware_observation_can_be_required(self) -> None:
        synthetic = build_baseline_dataset(
            [
                make_synthetic_run(RUN_ID_1),
                make_synthetic_run(RUN_ID_2),
                make_synthetic_run(RUN_ID_3),
            ],
            requirements=BaselineRequirements(require_hardware_observation=True),
        )
        kernel = build_baseline_dataset(
            kernel_runs(),
            requirements=BaselineRequirements(require_hardware_observation=True),
        )

        self.assertIn("provenance.hardware_required", synthetic.eligibility.error_codes)
        self.assertEqual(synthetic.eligibility.status, INSUFFICIENT)
        self.assertFalse(synthetic.eligibility.rule_results["hardware_observation_required"])
        self.assertEqual(kernel.eligibility.status, ELIGIBLE)
        self.assertTrue(kernel.eligibility.rule_results["hardware_observation_required"])

    def test_high_between_run_variability_is_insufficient(self) -> None:
        runs = [
            make_kernel_run(RUN_ID_1, power_w=10.0),
            make_kernel_run(RUN_ID_2, power_w=12.0),
            make_kernel_run(RUN_ID_3, power_w=20.0),
        ]

        dataset = build_baseline_dataset(runs)
        variability = dataset.statistics.metrics["average_power_w"][
            "between_run_variability"
        ]

        self.assertGreater(variability["coefficient_of_variation_percent"], 20.0)
        self.assertIn(
            "variability.exceeds_threshold:average_power_w",
            dataset.eligibility.error_codes,
        )
        self.assertEqual(dataset.eligibility.status, INSUFFICIENT)
        self.assertFalse(dataset.eligibility.rule_results["variability_within_limit"])

    def test_variability_threshold_is_configurable(self) -> None:
        runs = [
            make_kernel_run(RUN_ID_1, power_w=10.0),
            make_kernel_run(RUN_ID_2, power_w=12.0),
            make_kernel_run(RUN_ID_3, power_w=20.0),
        ]

        dataset = build_baseline_dataset(
            runs, requirements=BaselineRequirements(maximum_variability_cv_percent=50.0)
        )

        self.assertEqual(dataset.eligibility.status, ELIGIBLE)

    def test_low_variability_is_eligible(self) -> None:
        runs = [
            make_kernel_run(RUN_ID_1, power_w=10.0),
            make_kernel_run(RUN_ID_2, power_w=10.5),
            make_kernel_run(RUN_ID_3, power_w=11.0),
        ]

        dataset = build_baseline_dataset(runs)
        cv = dataset.statistics.metrics["average_power_w"]["between_run_variability"][
            "coefficient_of_variation_percent"
        ]

        self.assertLess(cv, 20.0)
        self.assertEqual(dataset.eligibility.status, ELIGIBLE)

    def test_unmeasurable_variability_is_an_explicit_warning(self) -> None:
        zero_runs = [
            make_kernel_run(RUN_ID_1, power_w=0.0, energy_drop=0.0, battery_percent_step=0),
            make_kernel_run(RUN_ID_2, power_w=0.0, energy_drop=0.0, battery_percent_step=0),
            make_kernel_run(RUN_ID_3, power_w=0.0, energy_drop=0.0, battery_percent_step=0),
        ]

        dataset = build_baseline_dataset(zero_runs)
        variability = dataset.statistics.metrics["average_power_w"][
            "between_run_variability"
        ]

        self.assertEqual(dataset.statistics.metrics["average_power_w"]["mean"], 0.0)
        self.assertIsNone(variability["coefficient_of_variation_percent"])
        self.assertIn(
            "variability.unavailable:average_power_w", dataset.eligibility.warning_codes
        )
        self.assertEqual(dataset.eligibility.status, ELIGIBLE_WITH_WARNINGS)
        self.assertFalse(dataset.eligibility.rule_results["variability_within_limit"])

    def test_requirements_are_snapshotted_in_eligibility(self) -> None:
        requirements = BaselineRequirements(
            minimum_independent_runs=2, maximum_missing_data_percentage=7.5
        )

        dataset = build_baseline_dataset(kernel_runs()[:2], requirements=requirements)
        snapshot = dataset.eligibility.requirements

        self.assertEqual(snapshot["minimum_independent_runs"], 2)
        self.assertEqual(snapshot["maximum_missing_data_percentage"], 7.5)
        self.assertIn("condition_policy", snapshot)
        self.assertEqual(snapshot["condition_policy"]["duration_relative_tolerance"], 0.10)
        self.assertEqual(dataset.eligibility.status, ELIGIBLE)

    def test_error_and_warning_outcomes_are_distinct(self) -> None:
        ok = build_baseline_dataset(kernel_runs())
        warned = build_baseline_dataset(
            [
                make_synthetic_run(RUN_ID_1),
                make_synthetic_run(RUN_ID_2),
                make_synthetic_run(RUN_ID_3),
            ]
        )
        bad = build_baseline_dataset(kernel_runs()[:2])

        self.assertEqual(ok.eligibility.status, ELIGIBLE)
        self.assertEqual(ok.eligibility.error_codes, ())
        self.assertEqual(ok.eligibility.warning_codes, ())
        self.assertEqual(warned.eligibility.error_codes, ())
        self.assertEqual(warned.eligibility.status, ELIGIBLE_WITH_WARNINGS)
        self.assertEqual(bad.eligibility.warning_codes, ())
        self.assertEqual(bad.eligibility.status, INSUFFICIENT)


class BaselineStatisticsTests(unittest.TestCase):
    def test_summarize_values_basic_definitions(self) -> None:
        summary = summarize_values([10, 20, 30])

        self.assertEqual(summary["count"], 3)
        self.assertEqual(summary["mean"], 20.0)
        self.assertEqual(summary["median"], 20.0)
        self.assertEqual(summary["sample_standard_deviation"], 10.0)
        self.assertEqual(summary["population_standard_deviation"], 8.164966)
        self.assertEqual(summary["minimum"], 10.0)
        self.assertEqual(summary["maximum"], 30.0)
        self.assertEqual(summary["range"], 20.0)
        self.assertEqual(summary["standard_error"], 5.773503)

    def test_summarize_values_skips_unavailable_observations(self) -> None:
        summary = summarize_values(
            [10, None, True, "x", float("nan"), float("inf"), 10 ** 1000, 20]
        )

        self.assertEqual(summary["count"], 2)
        self.assertEqual(summary["mean"], 15.0)
        self.assertEqual(summary["median"], 15.0)
        self.assertEqual(summary["sample_standard_deviation"], 7.071068)
        self.assertEqual(summary["minimum"], 10.0)
        self.assertEqual(summary["maximum"], 20.0)
        self.assertEqual(summary["range"], 10.0)
        self.assertEqual(summary["standard_error"], 5.0)

    def test_summarize_values_insufficient_observations(self) -> None:
        single = summarize_values([5])
        empty = summarize_values([])

        self.assertEqual(single["count"], 1)
        self.assertEqual(single["mean"], 5.0)
        self.assertIsNone(single["sample_standard_deviation"])
        self.assertIsNone(single["standard_error"])
        self.assertEqual(single["population_standard_deviation"], 0.0)
        self.assertEqual(empty["count"], 0)
        self.assertIsNone(empty["mean"])
        self.assertIsNone(empty["median"])
        self.assertIsNone(empty["minimum"])
        self.assertIsNone(empty["maximum"])

    def test_summarize_values_handles_extreme_values_without_fabrication(self) -> None:
        same = summarize_values([1e308, 1e308])
        opposite = summarize_values([1e308, -1e308])

        for summary in (same, opposite):
            self.assertEqual(summary["count"], 2)
            for key, value in summary.items():
                if key == "count":
                    continue
                if value is not None:
                    self.assertTrue(math.isfinite(value), msg=key)
        self.assertIsNone(opposite["range"])

    def test_finite_number_rejects_non_numeric_values(self) -> None:
        self.assertEqual(finite_number(12), 12.0)
        self.assertIsNone(finite_number(True))
        self.assertIsNone(finite_number("12"))
        self.assertIsNone(finite_number(float("nan")))
        self.assertIsNone(finite_number(float("inf")))
        self.assertIsNone(finite_number(10 ** 1000))
        self.assertIsNone(finite_number(None))

    def test_dataset_statistics_separate_within_and_between_variation(self) -> None:
        runs = [
            make_kernel_run(RUN_ID_1, power_values=[8.0, 10.0, 12.0]),
            make_kernel_run(RUN_ID_2, power_w=12.0),
            make_kernel_run(RUN_ID_3, power_w=11.0),
        ]

        dataset = build_baseline_dataset(runs)
        power = dataset.statistics.metrics["average_power_w"]
        variability = power["between_run_variability"]
        within = dataset.statistics.within_run_variability["power_w"]

        self.assertEqual(dataset.statistics.independent_run_count, 3)
        self.assertEqual(dataset.statistics.total_sample_observations, 9)
        self.assertEqual(power["run_count"], 3)
        self.assertEqual(power["mean"], 11.0)
        self.assertEqual(power["median"], 11.0)
        self.assertEqual(power["sample_standard_deviation"], 1.0)
        self.assertEqual(power["population_standard_deviation"], 0.816497)
        self.assertEqual(power["minimum"], 10.0)
        self.assertEqual(power["maximum"], 12.0)
        self.assertEqual(power["range"], 2.0)
        self.assertEqual(power["standard_error"], 0.57735)
        self.assertEqual(variability["basis"], "independent_run_summaries")
        self.assertEqual(variability["standard_deviation"], 1.0)
        self.assertEqual(variability["coefficient_of_variation_percent"], 9.091)
        self.assertEqual(variability["run_count"], 3)
        self.assertEqual(within["run_count_with_samples"], 3)
        self.assertEqual(within["sample_standard_deviation_run_count"], 3)
        self.assertEqual(within["mean_sample_standard_deviation"], 0.666667)
        self.assertEqual(within["maximum_sample_standard_deviation"], 2.0)
        self.assertIn("not independent", within["basis"])
        self.assertEqual(
            dataset.included_runs[0].within_run["metrics"]["power_w"]["count"], 3
        )

    def test_single_run_metric_statistics_are_explicit(self) -> None:
        dataset = build_baseline_dataset(
            [make_kernel_run(RUN_ID_1)],
            requirements=BaselineRequirements(minimum_independent_runs=1),
        )
        power = dataset.statistics.metrics["average_power_w"]
        variability = power["between_run_variability"]

        self.assertEqual(power["run_count"], 1)
        self.assertEqual(power["mean"], 12.0)
        self.assertIsNone(power["sample_standard_deviation"])
        self.assertEqual(power["population_standard_deviation"], 0.0)
        self.assertIsNone(power["standard_error"])
        self.assertIsNone(variability["coefficient_of_variation_percent"])
        self.assertTrue(
            any("at least two independent runs" in note for note in power["limitations"])
        )
        self.assertIn(
            "variability.unavailable:average_power_w", dataset.eligibility.warning_codes
        )
        self.assertEqual(dataset.eligibility.status, ELIGIBLE_WITH_WARNINGS)
        self.assertEqual(
            dataset.statistics.within_run_variability["power_w"]["run_count_with_samples"], 1
        )

    def test_missing_metric_observations_are_not_zero_filled(self) -> None:
        run = make_kernel_run(
            RUN_ID_1,
            power_values=[None, None, None],
            energy_drop=0.0,
            battery_percent_step=0,
        )

        dataset = build_baseline_dataset(
            [run],
            requirements=BaselineRequirements(
                minimum_independent_runs=1, maximum_missing_data_percentage=100.0
            ),
        )
        power = dataset.statistics.metrics["average_power_w"]

        self.assertEqual(dataset.run_count, 1)
        self.assertEqual(power["run_count"], 0)
        self.assertEqual(power["missing_run_count"], 1)
        self.assertIsNone(power["mean"])
        self.assertIsNone(power["minimum"])
        self.assertTrue(
            any("no independent run provided" in note for note in power["limitations"])
        )
        self.assertEqual(
            dataset.statistics.within_run_variability["power_w"]["run_count_with_samples"], 0
        )
        self.assertIsNone(
            dataset.included_runs[0].metric_values["average_power_w"]["value"]
        )

    def test_statistics_are_deterministic(self) -> None:
        first = build_baseline_dataset(kernel_runs()).statistics.to_dict()
        second = build_baseline_dataset(kernel_runs()).statistics.to_dict()

        self.assertEqual(first, second)
        self.assertIn("assumptions", first)
        self.assertIn("limitations", first)
        self.assertTrue(
            any("never treated as independent" in line for line in first["assumptions"])
        )


class ConditionTests(unittest.TestCase):
    def test_condition_extraction_and_source_classification(self) -> None:
        run = make_kernel_run(RUN_ID_1)

        conditions = extract_conditions(run, {"duration_seconds": 20.0})

        self.assertEqual(conditions.workload_name, "idle")
        self.assertEqual(conditions.measurement_class, "kernel_reported")
        self.assertIs(conditions.ac_connected_at_start, False)
        self.assertIs(conditions.charging_at_start, False)
        self.assertEqual(conditions.sampling_interval_seconds, 10.0)
        self.assertEqual(conditions.duration_seconds, 20.0)
        self.assertEqual(conditions.screen_brightness_percent_at_start, 40.0)
        self.assertIs(conditions.network_state_at_start, True)
        self.assertEqual(conditions.ambient_temperature_c, 25.0)
        self.assertEqual(conditions.device_kind, "battery")
        self.assertEqual(conditions.device_id, "usb-battery-01")
        self.assertEqual(conditions.record_source, "kernel_reported")

        self.assertEqual(classify_measurement([], []), "unknown")
        self.assertEqual(classify_measurement(["unknown"], []), "unknown")
        self.assertEqual(classify_measurement(["kernel_reported"], []), "kernel_reported")
        self.assertEqual(
            classify_measurement(["calculated_estimate"], []), "calculated_estimate"
        )
        self.assertEqual(
            classify_measurement(["kernel_reported", "calculated_estimate"], []), "mixed"
        )
        self.assertEqual(
            classify_measurement(["kernel_reported"], ["synthetic_fixture"]),
            "synthetic_fixture",
        )

    def test_condition_comparison_tolerances_and_unknown_kinds(self) -> None:
        policy = ConditionPolicy()
        required = (
            "workload_name",
            "measurement_class",
            "ac_connected_at_start",
            "charging_at_start",
            "sampling_interval_seconds",
            "duration_seconds",
        )
        reference = MeasurementConditions(
            workload_name="idle",
            measurement_class="kernel_reported",
            ac_connected_at_start=False,
            charging_at_start=False,
            sampling_interval_seconds=10.0,
            duration_seconds=20.0,
            screen_brightness_percent_at_start=40.0,
            network_state_at_start=True,
            ambient_temperature_c=25.0,
            device_kind="battery",
            device_id="usb-battery-01",
            record_source="kernel_reported",
        )

        within = compare_conditions(
            reference,
            dataclasses.replace(
                reference,
                duration_seconds=21.0,
                screen_brightness_percent_at_start=44.0,
                sampling_interval_seconds=10.4,
            ),
            policy=policy,
            required_fields=required,
        )
        beyond = compare_conditions(
            reference,
            dataclasses.replace(
                reference,
                duration_seconds=23.0,
                screen_brightness_percent_at_start=46.0,
                sampling_interval_seconds=11.0,
            ),
            policy=policy,
            required_fields=required,
        )
        unknown_optional = compare_conditions(
            reference,
            dataclasses.replace(reference, ambient_temperature_c=None),
            policy=policy,
            required_fields=required,
        )
        unknown_required = compare_conditions(
            reference,
            dataclasses.replace(reference, charging_at_start=None),
            policy=policy,
            required_fields=required,
        )
        both_unknown = compare_conditions(
            dataclasses.replace(reference, ambient_temperature_c=None),
            dataclasses.replace(reference, ambient_temperature_c=None),
            policy=policy,
            required_fields=required,
        )

        self.assertEqual(within["differences"], [])
        beyond_fields = {entry["field"] for entry in beyond["differences"]}
        self.assertEqual(
            beyond_fields,
            {
                "duration_seconds",
                "screen_brightness_percent_at_start",
                "sampling_interval_seconds",
            },
        )
        self.assertTrue(
            all(entry["kind"] == "known_mismatch" for entry in beyond["differences"])
        )
        self.assertEqual(
            [
                (entry["field"], entry["kind"], entry["severity"])
                for entry in unknown_optional["differences"]
            ],
            [("ambient_temperature_c", "unknown_optional", "warning")],
        )
        self.assertEqual(
            [
                (entry["field"], entry["kind"], entry["severity"])
                for entry in unknown_required["differences"]
            ],
            [("charging_at_start", "unknown_required", "error")],
        )
        self.assertEqual(
            [
                (entry["field"], entry["kind"], entry["severity"])
                for entry in both_unknown["differences"]
            ],
            [("ambient_temperature_c", "both_unknown", "note")],
        )


class BaselineComparisonTests(unittest.TestCase):
    @staticmethod
    def baseline(**overrides):
        return build_baseline_dataset(kernel_runs(**overrides))

    def test_identical_run_is_identical_with_zero_difference(self) -> None:
        baseline = self.baseline()
        candidate = make_kernel_run(RUN_ID_4)

        comparison = compare_run_to_baseline(candidate, baseline)

        self.assertEqual(comparison.status, "identical")
        self.assertTrue(comparison.compatible)
        self.assertEqual(comparison.candidate_kind, "run")
        self.assertEqual(comparison.candidate_id, RUN_ID_4)
        self.assertEqual(comparison.compatibility_codes, ())
        power = comparison.metric_comparisons["average_power_w"]
        self.assertEqual(power["baseline_value"], 12.0)
        self.assertEqual(power["candidate_value"], 12.0)
        self.assertEqual(power["absolute_difference"], 0.0)
        self.assertEqual(power["percentage_difference"], 0.0)
        self.assertEqual(power["direction"], "same")
        self.assertTrue(power["comparable"])
        self.assertEqual(comparison.baseline_measurements["independent_run_count"], 3)
        self.assertEqual(comparison.candidate_measurements["run_id"], RUN_ID_4)

    def test_higher_and_lower_readings_never_claim_quality(self) -> None:
        baseline = self.baseline()

        higher = compare_run_to_baseline(make_kernel_run(RUN_ID_4, power_w=15.0), baseline)
        lower = compare_run_to_baseline(make_kernel_run(RUN_ID_4, power_w=9.0), baseline)
        higher_power = higher.metric_comparisons["average_power_w"]
        lower_power = lower.metric_comparisons["average_power_w"]

        self.assertEqual(higher.status, "compatible")
        self.assertEqual(higher_power["absolute_difference"], 3.0)
        self.assertEqual(higher_power["percentage_difference"], 25.0)
        self.assertEqual(higher_power["direction"], "higher")
        self.assertEqual(lower.status, "compatible")
        self.assertEqual(lower_power["absolute_difference"], -3.0)
        self.assertEqual(lower_power["percentage_difference"], -25.0)
        self.assertEqual(lower_power["direction"], "lower")
        for comparison in (higher, lower):
            self.assertTrue(
                any(
                    "not evidence of battery-life improvement" in note
                    for note in comparison.notes
                )
            )
            self.assertFalse(
                any(
                    "better" in note.lower() or "worse" in note.lower()
                    for note in comparison.notes
                )
            )

    def test_zero_reference_value_has_no_percentage_claim(self) -> None:
        baseline = self.baseline(power_w=0.0, energy_drop=0.0, battery_percent_step=0)
        candidate = make_kernel_run(
            RUN_ID_4, power_w=5.0, energy_drop=0.0, battery_percent_step=0
        )

        comparison = compare_run_to_baseline(candidate, baseline)
        power = comparison.metric_comparisons["average_power_w"]

        self.assertEqual(baseline.eligibility.status, ELIGIBLE_WITH_WARNINGS)
        self.assertEqual(comparison.status, "compatible")
        self.assertEqual(power["baseline_value"], 0.0)
        self.assertEqual(power["absolute_difference"], 5.0)
        self.assertIsNone(power["percentage_difference"])
        self.assertIn("zero reference", power["percentage_note"])
        self.assertEqual(power["direction"], "higher")
        self.assertIsNone(
            comparison.metric_comparisons["energy_remaining_change_wh"][
                "percentage_difference"
            ]
        )

    def test_negative_baseline_percentage_uses_baseline_magnitude(self) -> None:
        baseline = self.baseline()
        candidate = make_kernel_run(RUN_ID_4, energy_drop=0.1)

        comparison = compare_run_to_baseline(candidate, baseline)
        energy = comparison.metric_comparisons["energy_remaining_change_wh"]

        self.assertEqual(
            baseline.statistics.metrics["energy_remaining_change_wh"]["mean"], -0.2
        )
        self.assertEqual(energy["baseline_value"], -0.2)
        self.assertEqual(energy["candidate_value"], -0.1)
        self.assertEqual(energy["absolute_difference"], 0.1)
        self.assertEqual(energy["percentage_difference"], 50.0)
        self.assertEqual(energy["direction"], "higher")
        self.assertEqual(comparison.status, "compatible")

    def test_incompatible_units_are_reported_not_combined(self) -> None:
        baseline = self.baseline()
        candidate = make_kernel_run(RUN_ID_4, power_w=15.0)
        tampered_baseline = dataclasses.replace(
            baseline, units={**baseline.units, "average_power_w": "kW"}
        )
        candidate_dataset = build_baseline_dataset(kernel_runs(power_w=15.0))
        tampered_candidate = dataclasses.replace(
            candidate_dataset, units={**candidate_dataset.units, "average_power_w": "kW"}
        )

        run_comparison = compare_run_to_baseline(candidate, tampered_baseline)
        mismatch = compare_dataset_to_baseline(tampered_candidate, baseline)

        self.assertEqual(run_comparison.status, "incompatible")
        self.assertIn(
            "comparison.baseline_unit_incompatible", run_comparison.compatibility_codes
        )
        self.assertEqual(mismatch.status, "incompatible")
        self.assertEqual(mismatch.candidate_kind, "dataset")
        self.assertIn("comparison.unit_mismatch", mismatch.compatibility_codes)

    def test_workload_and_power_state_mismatches_are_incompatible(self) -> None:
        baseline = self.baseline()

        workload = compare_run_to_baseline(
            make_kernel_run(RUN_ID_4, workload="manual"), baseline
        )
        power_state = compare_run_to_baseline(
            make_kernel_run(
                RUN_ID_4,
                ac_connected=True,
                charging=True,
                energy_drop=0.0,
                battery_percent_step=0,
            ),
            baseline,
        )

        self.assertEqual(workload.status, "incompatible")
        self.assertFalse(workload.compatible)
        self.assertIn("conditions.known_mismatch", workload.compatibility_codes)
        self.assertIn(
            "workload_name",
            [entry["field"] for entry in workload.conditions["differences"]],
        )
        self.assertEqual(power_state.status, "incompatible")
        power_fields = [
            entry["field"] for entry in power_state.conditions["differences"]
        ]
        self.assertIn("ac_connected_at_start", power_fields)
        self.assertIn("charging_at_start", power_fields)

    def test_missing_conditions_make_comparison_inconclusive(self) -> None:
        baseline = self.baseline()

        required_unknown = compare_run_to_baseline(
            make_kernel_run(RUN_ID_4, charging=None), baseline
        )
        optional_unknown = compare_run_to_baseline(
            make_kernel_run(RUN_ID_4, ambient_temperature_c=None), baseline
        )

        self.assertEqual(required_unknown.status, "inconclusive")
        self.assertFalse(required_unknown.compatible)
        self.assertIn(
            "conditions.unknown_required", required_unknown.compatibility_codes
        )
        self.assertEqual(optional_unknown.status, "inconclusive")
        self.assertIn(
            "conditions.unknown_optional", optional_unknown.compatibility_codes
        )
        self.assertTrue(
            any("cannot be verified as matching" in note for note in required_unknown.notes)
        )

    def test_justified_condition_difference_is_compatible_not_identical(self) -> None:
        baseline = self.baseline()
        candidate = make_kernel_run(RUN_ID_4, brightness=60)

        rejected = compare_run_to_baseline(candidate, baseline)
        justified = compare_run_to_baseline(
            candidate,
            baseline,
            justifications={
                "screen_brightness_percent_at_start": "documented brighter display"
            },
        )

        self.assertEqual(rejected.status, "incompatible")
        self.assertIn("conditions.known_mismatch", rejected.compatibility_codes)
        self.assertEqual(justified.status, "compatible")
        waived = [
            entry
            for entry in justified.conditions["differences"]
            if entry.get("waived")
        ]
        self.assertEqual(len(waived), 1)
        self.assertEqual(waived[0]["field"], "screen_brightness_percent_at_start")
        self.assertEqual(waived[0]["justification"], "documented brighter display")
        self.assertTrue(any("explicitly justified" in note for note in justified.notes))

    def test_ineligible_baseline_cannot_be_compared(self) -> None:
        insufficient_baseline = build_baseline_dataset(kernel_runs()[:2])
        candidate = make_kernel_run(RUN_ID_4)

        comparison = compare_run_to_baseline(candidate, insufficient_baseline)
        malformed = compare_run_to_baseline(candidate, {"not": "a dataset"})

        self.assertEqual(comparison.status, "insufficient_data")
        self.assertFalse(comparison.compatible)
        self.assertIn(
            "comparison.baseline_not_eligible", comparison.compatibility_codes
        )
        self.assertEqual(comparison.metric_comparisons, {})
        self.assertIn(
            "comparison.baseline_invalid_structure", malformed.compatibility_codes
        )

    def test_invalid_candidate_run_is_insufficient_data(self) -> None:
        baseline = self.baseline()
        invalid = make_kernel_run(RUN_ID_4)
        invalid["telemetry_samples"][0]["battery"]["battery_level"] = 101

        comparison = compare_run_to_baseline(invalid, baseline)
        malformed = compare_run_to_baseline("not-a-run", baseline)

        self.assertEqual(comparison.status, "insufficient_data")
        self.assertFalse(comparison.compatible)
        self.assertIn("comparison.candidate_invalid", comparison.compatibility_codes)
        self.assertIn("measurement.out_of_range", comparison.compatibility_codes)
        self.assertEqual(comparison.candidate_id, RUN_ID_4)
        self.assertEqual(comparison.candidate_kind, "run")
        self.assertIn(
            "comparison.candidate_invalid_structure", malformed.compatibility_codes
        )

    def test_unsuitable_candidate_run_is_insufficient_data(self) -> None:
        baseline = self.baseline()
        irregular = make_kernel_run(RUN_ID_4)
        irregular["telemetry_samples"][2]["timestamp"] = "2026-10-20T12:00:40Z"
        irregular["end_timestamp"] = "2026-10-20T12:00:40Z"
        irregular["workload"]["end_timestamp"] = "2026-10-20T12:00:40Z"

        comparison = compare_run_to_baseline(irregular, baseline)

        self.assertEqual(comparison.status, "insufficient_data")
        self.assertIn("comparison.candidate_not_suitable", comparison.compatibility_codes)
        self.assertFalse(comparison.compatible)

    def test_missing_candidate_measurement_is_insufficient_data(self) -> None:
        baseline = self.baseline()
        candidate = make_kernel_run(
            RUN_ID_4,
            power_values=[None, None, None],
            energy_drop=0.0,
            battery_percent_step=0,
        )

        comparison = compare_run_to_baseline(candidate, baseline)
        power = comparison.metric_comparisons["average_power_w"]

        self.assertEqual(comparison.status, "insufficient_data")
        self.assertIn(
            "comparison.metric_insufficient:average_power_w",
            comparison.compatibility_codes,
        )
        self.assertFalse(power["comparable"])
        self.assertIsNone(power["absolute_difference"])
        self.assertEqual(power["direction"], "unavailable")

    def test_dataset_to_dataset_comparison(self) -> None:
        baseline = self.baseline()
        higher_candidate = build_baseline_dataset(kernel_runs(power_w=15.0))
        identical_candidate = build_baseline_dataset(kernel_runs())
        insufficient_candidate = build_baseline_dataset(kernel_runs()[:2])

        higher = compare_dataset_to_baseline(higher_candidate, baseline)
        identical = compare_dataset_to_baseline(identical_candidate, baseline)
        insufficient = compare_dataset_to_baseline(insufficient_candidate, baseline)

        self.assertEqual(higher.status, "compatible")
        self.assertEqual(higher.candidate_kind, "dataset")
        self.assertEqual(higher.candidate_id, higher_candidate.baseline_id)
        self.assertEqual(
            higher.metric_comparisons["average_power_w"]["absolute_difference"], 3.0
        )
        self.assertEqual(
            higher.metric_comparisons["average_power_w"]["percentage_difference"], 25.0
        )
        self.assertEqual(higher.metric_comparisons["average_power_w"]["direction"], "higher")
        self.assertEqual(identical.status, "identical")
        self.assertEqual(insufficient.status, "insufficient_data")
        self.assertIn(
            "comparison.candidate_dataset_not_eligible", insufficient.compatibility_codes
        )

    def test_synthetic_comparison_is_labelled_as_fixture_comparison(self) -> None:
        baseline = build_baseline_dataset(
            [
                make_synthetic_run(RUN_ID_1),
                make_synthetic_run(RUN_ID_2),
                make_synthetic_run(RUN_ID_3),
            ]
        )
        candidate = make_synthetic_run(RUN_ID_4)

        comparison = compare_run_to_baseline(candidate, baseline)

        self.assertEqual(baseline.eligibility.status, ELIGIBLE_WITH_WARNINGS)
        self.assertEqual(comparison.status, "identical")
        self.assertTrue(any("fixture comparison" in note for note in comparison.notes))
        self.assertFalse(comparison.baseline_measurements["hardware_observed"])
        self.assertEqual(
            comparison.metric_comparisons["average_power_w"]["value_classes"]["baseline"],
            ["synthetic_fixture"],
        )

    def test_unknown_candidate_provenance_is_not_comparable_to_kernel_baseline(self) -> None:
        baseline = self.baseline()
        candidate = make_run(RUN_ID_4, provenance=None, record_source=None)

        comparison = compare_run_to_baseline(candidate, baseline)

        self.assertEqual(comparison.status, "incompatible")
        self.assertIn("conditions.known_mismatch", comparison.compatibility_codes)
        self.assertIn(
            "measurement_class",
            [entry["field"] for entry in comparison.conditions["differences"]],
        )


class BaselineReportTests(unittest.TestCase):
    def test_report_contains_required_sections_and_is_deterministic(self) -> None:
        invalid = make_kernel_run(RUN_ID_4)
        invalid["telemetry_samples"][0]["battery"]["battery_level"] = 101
        dataset = build_baseline_dataset(
            kernel_runs() + [invalid],
            baseline_id="baseline-report-test",
            created_at="2026-10-21T09:00:00Z",
        )
        candidate = make_kernel_run("55555555-5555-4555-8555-555555555555", power_w=15.0)
        comparison = compare_run_to_baseline(candidate, dataset)

        report = build_baseline_report(dataset, comparisons=[comparison])
        repeat = build_baseline_report(dataset, comparisons=[comparison])
        baseline_only = build_baseline_report(dataset)
        payload = report.to_dict()

        self.assertEqual(payload, repeat.to_dict())
        self.assertEqual(payload["baseline_id"], "baseline-report-test")
        self.assertEqual(payload["created_at"], "2026-10-21T09:00:00Z")
        self.assertEqual(payload["eligibility"]["status"], "eligible")
        self.assertEqual(payload["conditions"]["workload_name"], "idle")
        self.assertEqual(payload["units"]["average_power_w"], "W")
        self.assertEqual(len(payload["included_runs"]), 3)
        self.assertEqual(len(payload["excluded_runs"]), 1)
        self.assertIn("run.invalid", payload["excluded_runs"][0]["codes"])
        self.assertEqual(payload["included_runs"][0]["raw_manifest"]["run_id"], RUN_ID_1)
        self.assertEqual(payload["included_runs"][0]["quality"]["overall"], "acceptable")
        self.assertIn("average_power_w", payload["statistics"]["metrics"])
        self.assertEqual(payload["statistics"]["independent_run_count"], 3)
        self.assertEqual(
            payload["condition_assessment"]["required_fields"][0], "workload_name"
        )
        self.assertEqual(payload["compatibility_assessment"]["status"], "evaluated")
        self.assertTrue(payload["compatibility_assessment"]["compatible"])
        self.assertEqual(payload["comparisons"][0]["status"], "compatible")
        self.assertEqual(baseline_only.compatibility_assessment["status"], "not_evaluated")
        self.assertEqual(baseline_only.comparisons, ())
        self.assertEqual(payload["warnings"], [])

    def test_report_warns_and_limits_fixture_data(self) -> None:
        dataset = build_baseline_dataset(
            [
                make_synthetic_run(RUN_ID_1),
                make_synthetic_run(RUN_ID_2),
                make_synthetic_run(RUN_ID_3),
            ]
        )

        payload = build_baseline_report(dataset).to_dict()

        self.assertEqual(payload["eligibility"]["status"], "eligible_with_warnings")
        self.assertTrue(
            any(
                "provenance.synthetic_fixture" in warning
                for warning in payload["warnings"]
            )
        )
        self.assertFalse(payload["provenance"]["hardware_observed"])
        self.assertEqual(payload["provenance"]["measurement_class"], "synthetic_fixture")
        joined = " ".join(payload["known_limitations"])
        self.assertIn("no real hardware was measured", joined)
        self.assertIn("not hardware-observed", joined)
        self.assertIn("observed absolute and percentage differences only", joined)
        self.assertIn("never counted as independent", joined)

    def test_report_aggregates_comparison_statuses(self) -> None:
        dataset = build_baseline_dataset(kernel_runs())
        compatible = compare_run_to_baseline(
            make_kernel_run(RUN_ID_4, power_w=15.0), dataset
        )
        incompatible = compare_run_to_baseline(
            make_kernel_run(RUN_ID_4, workload="manual"), dataset
        )

        report = build_baseline_report(
            dataset, comparisons=[compatible, incompatible]
        )
        assessment = report.compatibility_assessment

        self.assertEqual(assessment["status"], "evaluated")
        self.assertEqual(assessment["comparison_count"], 2)
        self.assertFalse(assessment["compatible"])
        self.assertEqual(assessment["statuses"], ["compatible", "incompatible"])

    def test_report_rejects_non_dataset_input(self) -> None:
        with self.assertRaises(ValueError):
            build_baseline_report("not a dataset")


if __name__ == "__main__":
    unittest.main()
