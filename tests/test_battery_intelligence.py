import copy
import dataclasses
import json
import unittest
from datetime import datetime, timedelta, timezone

from batteryos.baseline import BaselineRequirements, build_baseline_dataset
from batteryos.intelligence import (
    CATEGORIES,
    CONFIDENCE_LEVELS,
    CRITICAL,
    INFO,
    OVERALL_ATTENTION,
    OVERALL_INCONCLUSIVE,
    OVERALL_INVALID,
    OVERALL_NORMAL,
    RUNTIME_ESTIMATED,
    RUNTIME_IMPLAUSIBLE,
    RUNTIME_INSUFFICIENT,
    RUNTIME_NOT_APPLICABLE,
    SCHEMA_VERSION,
    SEVERITIES,
    THRESHOLD_RATIONALE,
    WARNING,
    IntelligenceThresholds,
    analyze_battery_run,
    assess_condition,
    assess_run,
    classify_evidence_quality,
    detect_anomalies,
    estimate_runtime,
)
from batteryos.telemetry.linux_validation import (
    DeviceIdentity,
    RawTelemetryRecord,
    evaluate_fixture_telemetry,
)

RUN_ID_1 = "11111111-1111-4111-8111-111111111111"
RUN_ID_2 = "22222222-2222-4222-8222-222222222222"
RUN_ID_3 = "33333333-3333-4333-8333-333333333333"
RUN_ID_4 = "44444444-4444-4444-8444-444444444444"

DEFAULT_HEALTH = 63.5
DEFAULT_FULL = 24.0
DEFAULT_DESIGN = 37.8


def _series(value, count):
    if isinstance(value, (list, tuple)):
        items = list(value)
        if not items:
            return [None] * count
        return items + [items[-1]] * max(0, count - len(items))
    return [value] * count


def make_sample(
    timestamp,
    *,
    level=80,
    health=DEFAULT_HEALTH,
    energy=20.0,
    full=DEFAULT_FULL,
    design=DEFAULT_DESIGN,
    voltage=12.0,
    current=1.0,
    power=12.0,
    temperature=40.0,
    charging=False,
    ac_connected=False,
    provenance="kernel_reported",
    record_source=None,
):
    if record_source is None:
        record_source = provenance
    battery = {
        "battery_level": level,
        "battery_health": health,
        "charging": charging,
        "ac_connected": ac_connected,
        "energy_now_wh": energy,
        "energy_full_wh": full,
        "energy_design_wh": design,
        "voltage_v": voltage,
        "current_a": current,
        "power_w": power,
        "measurement_provenance": {
            "battery_level": provenance if level is not None else None,
            "battery_health": provenance if health is not None else None,
            "energy_now_wh": provenance if energy is not None else None,
            "power_w": provenance if power is not None else None,
        },
    }
    return {
        "schema_version": 1,
        "timestamp": timestamp,
        "battery": battery,
        "cpu": {
            "utilization_percent": 10.0,
            "frequency": {"current_khz": 1_600_000},
            "load_average": {"1m": 0.5, "5m": 0.4, "15m": 0.3},
        },
        "thermal": {"zones": [{"name": "synthetic", "temperature_c": temperature}]},
        "devices": {"wifi_connected": True, "backlight_percent": 40},
        "errors": [],
        "source": {
            "device_id": "usb-battery-01",
            "transport": "usb",
            "device_kind": "battery",
            "record_source": record_source,
        },
    }


def make_run(
    run_id=RUN_ID_1,
    *,
    levels=(80, 79, 78),
    energies=(20.0, 19.9, 19.8),
    health=DEFAULT_HEALTH,
    full=DEFAULT_FULL,
    design=DEFAULT_DESIGN,
    voltage=12.0,
    current=1.0,
    power=12.0,
    temperature=40.0,
    charging=False,
    ac_connected=False,
    provenance="kernel_reported",
    record_source=None,
    workload="idle",
    interval=10.0,
):
    count = len(levels)
    levels = _series(levels, count)
    energies = _series(energies, count)
    healths = _series(health, count)
    fulls = _series(full, count)
    designs = _series(design, count)
    voltages = _series(voltage, count)
    currents = _series(current, count)
    powers = _series(power, count)
    temperatures = _series(temperature, count)
    chargings = _series(charging, count)
    access = _series(ac_connected, count)
    base = datetime(2026, 10, 22, 12, 0, 0, tzinfo=timezone.utc)
    samples = []
    for index in range(count):
        timestamp = (
            (base + timedelta(seconds=interval * index))
            .isoformat()
            .replace("+00:00", "Z")
        )
        samples.append(
            make_sample(
                timestamp,
                level=levels[index],
                health=healths[index],
                energy=energies[index],
                full=fulls[index],
                design=designs[index],
                voltage=voltages[index],
                current=currents[index],
                power=powers[index],
                temperature=temperatures[index],
                charging=chargings[index],
                ac_connected=access[index],
                provenance=provenance,
                record_source=record_source,
            )
        )
    start = samples[0]["timestamp"]
    end = samples[-1]["timestamp"]
    return {
        "schema_version": 1,
        "run_id": run_id,
        "state": "completed",
        "start_timestamp": start,
        "end_timestamp": end,
        "test_name": "intelligence-fixture",
        "description": "synthetic intelligence analysis fixture",
        "workload": {
            "name": workload,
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
            "telemetry_interval_seconds": interval,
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
            "ac_connected_at_start": ac_connected,
            "network_state_at_start": True,
            "batteryos_version": "0.1.0",
            "ambient_temperature_c": 25.0,
        },
        "data_errors": [],
    }


def synthetic_run(run_id=RUN_ID_1, **overrides):
    overrides.setdefault("provenance", "synthetic_fixture")
    return make_run(run_id, **overrides)


def insight_codes(report):
    return [insight.code for insight in report.insights]


def anomaly_codes(report):
    return [anomaly.code for anomaly in report.anomalies]


class PerformanceAssessmentTests(unittest.TestCase):
    def test_kernel_reported_run_is_high_confidence_measured_assessment(self) -> None:
        run = make_run()

        report = analyze_battery_run(run)
        assessment = report.assessment

        self.assertEqual(report.schema_version, SCHEMA_VERSION)
        self.assertTrue(report.read_only)
        self.assertFalse(report.hardware_validated)
        self.assertTrue(report.hardware_observed)
        self.assertEqual(report.measurement_class, "kernel_reported")
        self.assertEqual(report.overall_status, OVERALL_NORMAL)
        self.assertEqual(report.evidence_quality, "high")
        self.assertTrue(assessment.valid)
        self.assertEqual(assessment.average_power_w, 12.0)
        self.assertEqual(assessment.power_value_class, "kernel_reported")
        self.assertEqual(assessment.power_basis, "observed_samples")
        self.assertEqual(assessment.energy_change_wh, -0.2)
        self.assertEqual(assessment.energy_change_class, "kernel_reported")
        self.assertEqual(assessment.quality_overall, "acceptable")
        self.assertIs(assessment.sampling_sufficient, True)
        self.assertEqual(assessment.sample_count, 3.0)
        self.assertEqual(assessment.missing_data_percentage, 0.0)
        self.assertEqual(report.anomalies, ())
        self.assertEqual(
            insight_codes(report),
            ["performance.summary", "condition.summary", "runtime.estimate"],
        )
        self.assertEqual(report.runtime.status, RUNTIME_ESTIMATED)
        self.assertEqual(report.runtime.runtime_hours, 1.65)
        self.assertEqual(report.runtime.confidence, "high")
        self.assertEqual(report.primary_condition.full_to_design_ratio, 0.634921)
        self.assertEqual(report.primary_condition.confidence, "high")
        self.assertEqual(report.provenance["measurement_class"], "kernel_reported")
        self.assertTrue(report.provenance["hardware_observed"])

    def test_synthetic_fixture_is_low_confidence_and_clearly_labelled(self) -> None:
        report = analyze_battery_run(synthetic_run())

        self.assertEqual(report.measurement_class, "synthetic_fixture")
        self.assertFalse(report.hardware_observed)
        self.assertFalse(report.provenance["hardware_observed"])
        self.assertEqual(report.evidence_quality, "low")
        self.assertEqual(report.runtime.confidence, "low")
        self.assertIn("provenance.synthetic_fixture", insight_codes(report))
        synthetic_insight = next(
            item for item in report.insights if item.code == "provenance.synthetic_fixture"
        )
        self.assertIn("not hardware observations", synthetic_insight.explanation)
        self.assertTrue(
            any("synthetic fixture" in " ".join(item.limitations) for item in report.insights)
        )
        self.assertTrue(
            any("synthetic_fixture" in limitation for limitation in report.known_limitations)
        )
        self.assertIn(
            "not hardware-observed kernel telemetry",
            " ".join(report.runtime.assumptions),
        )
        self.assertEqual(report.overall_status, OVERALL_NORMAL)

    def test_calculated_estimate_power_is_distinguished_from_measured_power(self) -> None:
        run = make_run(power=None, current=None, provenance="kernel_reported")

        report = analyze_battery_run(run)
        assessment = report.assessment

        self.assertTrue(assessment.valid)
        self.assertIsNotNone(assessment.average_power_w)
        self.assertAlmostEqual(assessment.average_power_w, 36.0, places=3)
        self.assertEqual(assessment.power_value_class, "calculated_estimate")
        self.assertEqual(assessment.power_basis, "energy_time_estimate")
        self.assertIn("performance.estimated_power", insight_codes(report))
        estimated = next(
            item for item in report.insights if item.code == "performance.estimated_power"
        )
        self.assertIn("not a direct mean", estimated.explanation)
        self.assertEqual(report.runtime.status, RUNTIME_ESTIMATED)
        self.assertEqual(report.runtime.power_basis, "energy_time_estimate")
        self.assertEqual(report.runtime.confidence, "medium")
        self.assertTrue(
            any(
                "calculated estimate" in assumption
                for assumption in report.runtime.assumptions
            )
        )
        self.assertTrue(
            any(
                "calculated estimate" in limitation
                for limitation in report.known_limitations
            )
        )

    def test_invalid_telemetry_is_rejected_and_not_analyzed(self) -> None:
        run = make_run()
        run["telemetry_samples"][0]["battery"]["battery_level"] = 101

        report = analyze_battery_run(run)

        self.assertFalse(report.assessment.valid)
        self.assertIn("measurement.out_of_range", report.assessment.validation_error_codes)
        self.assertEqual(report.overall_status, OVERALL_INVALID)
        self.assertEqual(report.evidence_quality, "insufficient")
        self.assertEqual(report.conditions, ())
        self.assertIsNone(report.primary_condition)
        self.assertEqual(report.runtime.status, RUNTIME_INSUFFICIENT)
        self.assertIsNone(report.runtime.runtime_hours)
        self.assertEqual(anomaly_codes(report), ["telemetry.invalid"])
        self.assertEqual(insight_codes(report), ["telemetry.invalid"])
        insight = report.insights[0]
        self.assertEqual(insight.severity, CRITICAL)
        self.assertIsNotNone(insight.recommendation)
        self.assertTrue(
            any("rejected" in limitation for limitation in report.known_limitations)
        )

    def test_missing_measurements_remain_unavailable_not_zero(self) -> None:
        run = make_run(
            levels=(None, None, None),
            energies=(None, None, None),
            power=None,
            current=None,
            health=None,
        )

        report = analyze_battery_run(run)
        assessment = report.assessment

        self.assertTrue(assessment.valid)
        self.assertIsNone(assessment.average_power_w)
        self.assertEqual(assessment.power_basis, "unavailable")
        self.assertEqual(assessment.power_value_class, "unavailable")
        self.assertIsNone(assessment.energy_change_wh)
        self.assertEqual(assessment.energy_change_class, "unavailable")
        self.assertIn("performance.insufficient_data", insight_codes(report))
        self.assertIn("sampling.inadequate", anomaly_codes(report))
        self.assertEqual(report.runtime.status, RUNTIME_INSUFFICIENT)
        self.assertIsNone(report.runtime.energy_wh)
        self.assertIsNone(report.runtime.runtime_hours)
        self.assertIn("remaining energy is unavailable", report.runtime.reasons)
        self.assertNotIn("runtime.estimate", insight_codes(report))


class ConditionAssessmentTests(unittest.TestCase):
    def test_capacity_ratios_computed_from_valid_values(self) -> None:
        condition = assess_condition(
            {
                "battery_level": 80,
                "battery_health": 63.5,
                "energy_now_wh": 19.8,
                "energy_full_wh": 24.0,
                "energy_design_wh": 37.8,
            },
            measurement_class="kernel_reported",
            source="final_battery_state",
        )

        self.assertEqual(condition.source, "final_battery_state")
        self.assertEqual(condition.full_to_design_ratio, 0.634921)
        self.assertEqual(condition.remaining_to_full_ratio, 0.825)
        self.assertEqual(condition.remaining_to_design_ratio, 0.52381)
        self.assertEqual(condition.implied_health_percent, 63.492)
        self.assertEqual(condition.flags, ())
        self.assertFalse(condition.suspicious)
        self.assertEqual(condition.confidence, "high")
        self.assertIn("not a diagnosis", " ".join(condition.limitations))

    def test_missing_and_nonpositive_values_do_not_produce_ratios(self) -> None:
        missing = assess_condition(
            {"energy_now_wh": 10.0, "energy_full_wh": 24.0},
            measurement_class="kernel_reported",
        )
        nonpositive = assess_condition(
            {"energy_now_wh": -1.0, "energy_full_wh": 0.0, "energy_design_wh": 0.0},
            measurement_class="kernel_reported",
        )
        unavailable = assess_condition(None, measurement_class="kernel_reported")

        self.assertIsNone(missing.full_to_design_ratio)
        self.assertEqual(missing.remaining_to_full_ratio, 0.416667)
        self.assertIsNone(missing.remaining_to_design_ratio)
        self.assertIsNone(missing.implied_health_percent)
        self.assertEqual(missing.flags, ("missing_energy_design",))
        self.assertFalse(missing.suspicious)
        self.assertEqual(missing.confidence, "medium")
        self.assertIn(
            "Non-positive or negative energy attributes were rejected from ratio calculations.",
            " ".join(nonpositive.limitations),
        )
        self.assertIn("invalid_negative_energy_now", nonpositive.flags)
        self.assertIn("energy_full_nonpositive", nonpositive.flags)
        self.assertIn("energy_design_nonpositive", nonpositive.flags)
        self.assertTrue(nonpositive.suspicious)
        self.assertEqual(nonpositive.confidence, "insufficient")
        self.assertIsNone(nonpositive.full_to_design_ratio)
        self.assertEqual(unavailable.flags, ("state_unavailable",))
        self.assertEqual(unavailable.confidence, "insufficient")
        self.assertIsNone(unavailable.full_to_design_ratio)

    def test_implausible_and_inconsistent_flags(self) -> None:
        exceeds = assess_condition(
            {
                "battery_health": 30.0,
                "energy_now_wh": 20.0,
                "energy_full_wh": 30.0,
                "energy_design_wh": 20.0,
            },
            measurement_class="kernel_reported",
        )
        now_above_full = assess_condition(
            {
                "battery_health": 63.5,
                "energy_now_wh": 25.0,
                "energy_full_wh": 24.0,
                "energy_design_wh": 37.8,
            },
            measurement_class="kernel_reported",
        )
        low = assess_condition(
            {"energy_now_wh": 10.0, "energy_full_wh": 20.0, "energy_design_wh": 37.8},
            measurement_class="kernel_reported",
        )
        critical_low = assess_condition(
            {"energy_now_wh": 10.0, "energy_full_wh": 15.0, "energy_design_wh": 37.8},
            measurement_class="kernel_reported",
        )

        self.assertEqual(exceeds.full_to_design_ratio, 1.5)
        self.assertIn("energy_full_exceeds_design", exceeds.flags)
        self.assertIn("health_ratio_inconsistent", exceeds.flags)
        self.assertTrue(exceeds.suspicious)
        self.assertEqual(exceeds.confidence, "low")
        self.assertIn("energy_now_exceeds_full", now_above_full.flags)
        self.assertTrue(now_above_full.suspicious)
        self.assertEqual(now_above_full.confidence, "low")
        self.assertIn("capacity_ratio_low", low.flags)
        self.assertFalse(low.suspicious)
        self.assertEqual(low.confidence, "medium")
        self.assertIn("capacity_ratio_critical_low", critical_low.flags)
        self.assertEqual(critical_low.confidence, "medium")

    def test_synthetic_condition_confidence_capped_and_limitations(self) -> None:
        condition = assess_condition(
            {
                "battery_health": 63.5,
                "energy_now_wh": 19.8,
                "energy_full_wh": 24.0,
                "energy_design_wh": 37.8,
            },
            measurement_class="synthetic_fixture",
        )

        self.assertEqual(condition.confidence, "low")
        self.assertIn(
            "Measurement provenance is synthetic_fixture; ratios are not hardware-observed kernel telemetry.",
            condition.limitations,
        )
        self.assertIn("not a diagnosis", " ".join(condition.limitations))
        report = analyze_battery_run(synthetic_run())
        condition_insight = next(
            item for item in report.insights if item.code == "condition.summary"
        )
        self.assertEqual(condition_insight.confidence, "low")
        self.assertTrue(
            any("not a diagnosis" in limitation for limitation in condition_insight.limitations)
        )

    def test_low_capacity_ratio_run_produces_non_diagnostic_advisory(self) -> None:
        run = make_run(full=15.0, health=40.0, energies=(10.0, 9.9, 9.8))

        report = analyze_battery_run(run)
        anomaly = next(
            item for item in report.anomalies if item.code == "condition.low_capacity_ratio"
        )
        insight = next(
            item for item in report.insights if item.code == "condition.low_capacity_ratio"
        )

        self.assertEqual(anomaly.severity, CRITICAL)
        self.assertIn("not a diagnosis", anomaly.explanation)
        self.assertTrue(any("not a diagnosis" in text for text in anomaly.limitations))
        self.assertEqual(insight.source_anomaly, "condition.low_capacity_ratio")
        self.assertIsNotNone(insight.recommendation)
        self.assertIn("provisional", insight.recommendation)
        self.assertEqual(report.overall_status, OVERALL_ATTENTION)

    def test_condition_flags_produce_explainable_anomalies(self) -> None:
        exceeds_report = analyze_battery_run(make_run(full=46.0))

        self.assertIn(
            "condition.energy_full_exceeds_design", anomaly_codes(exceeds_report)
        )
        inconsistent = next(
            item
            for item in exceeds_report.anomalies
            if item.code == "condition.health_ratio_inconsistent"
        )
        self.assertIn("differs from the implied energy ratio", inconsistent.explanation)

        missing_design = analyze_battery_run(make_run(design=(37.8, None, None)))
        missing = next(
            item
            for item in missing_design.anomalies
            if item.code == "condition.measurements_unavailable"
        )
        self.assertEqual(missing.severity, INFO)
        self.assertIn("missing_energy_design", missing.details["missing_flags"])


class RuntimeEstimationTests(unittest.TestCase):
    def test_estimated_runtime_has_explicit_assumptions_and_high_confidence(self) -> None:
        report = analyze_battery_run(make_run())
        runtime = report.runtime

        self.assertEqual(runtime.status, RUNTIME_ESTIMATED)
        self.assertEqual(runtime.runtime_hours, 1.65)
        self.assertEqual(runtime.energy_wh, 19.8)
        self.assertEqual(runtime.power_w, 12.0)
        self.assertEqual(runtime.confidence, "high")
        self.assertEqual(runtime.energy_source, "final_battery_state.energy_now_wh")
        self.assertEqual(runtime.power_basis, "observed_samples")
        self.assertEqual(runtime.warnings, ())
        self.assertEqual(runtime.reasons, ())
        self.assertTrue(
            any("not a guaranteed battery life" in item for item in runtime.assumptions)
        )
        self.assertTrue(
            any("constant average power" in item for item in runtime.assumptions)
        )
        self.assertTrue(
            any("battery-powered operation" in item for item in runtime.assumptions)
        )
        self.assertTrue(
            any("guaranteed battery life" in item for item in runtime.limitations)
        )
        runtime_insight = next(
            item for item in report.insights if item.code == "runtime.estimate"
        )
        self.assertEqual(runtime_insight.confidence, "high")
        self.assertIn("Estimate only", runtime_insight.explanation)

    def test_synthetic_and_estimated_power_lower_runtime_confidence(self) -> None:
        synthetic_report = analyze_battery_run(synthetic_run())
        estimated_report = analyze_battery_run(make_run(power=None, current=None))

        self.assertEqual(synthetic_report.runtime.status, RUNTIME_ESTIMATED)
        self.assertEqual(synthetic_report.runtime.confidence, "low")
        self.assertTrue(
            any("synthetic_fixture" in item for item in synthetic_report.runtime.assumptions)
        )
        self.assertEqual(estimated_report.runtime.status, RUNTIME_ESTIMATED)
        self.assertEqual(estimated_report.runtime.confidence, "medium")
        self.assertEqual(estimated_report.runtime.power_basis, "energy_time_estimate")
        self.assertTrue(
            any(
                "not a direct mean of observed power samples" in warning
                for warning in estimated_report.runtime.warnings
            )
        )
        self.assertTrue(
            any("calculated estimate" in item for item in estimated_report.runtime.assumptions)
        )

    def test_zero_missing_and_negative_inputs_are_not_estimated(self) -> None:
        assessment = assess_run(make_run())
        state = {"energy_now_wh": 20.0, "energy_full_wh": 24.0, "charging": False, "ac_connected": False}
        cases = (
            (assessment, {"energy_now_wh": 0.0}, "remaining energy is non-positive"),
            (assessment, {"energy_now_wh": None}, "remaining energy is unavailable"),
            (dataclasses.replace(assessment, average_power_w=0.0), state, "average power is non-positive"),
            (dataclasses.replace(assessment, average_power_w=None), state, "average power is unavailable"),
            (dataclasses.replace(assessment, average_power_w=-5.0), state, "average power is non-positive"),
        )
        for current_assessment, current_state, reason in cases:
            with self.subTest(reason=reason, state=current_state, power=current_assessment.average_power_w):
                runtime = estimate_runtime(current_assessment, current_state)
                self.assertEqual(runtime.status, RUNTIME_INSUFFICIENT)
                self.assertIsNone(runtime.runtime_hours)
                self.assertEqual(runtime.confidence, "insufficient")
                self.assertIn(reason, runtime.reasons)

    def test_charging_or_ac_connected_is_not_applicable(self) -> None:
        assessment = assess_run(make_run())
        for charging, ac in ((True, False), (False, True), (True, True)):
            with self.subTest(charging=charging, ac=ac):
                runtime = estimate_runtime(
                    assessment,
                    {
                        "energy_now_wh": 20.0,
                        "energy_full_wh": 24.0,
                        "charging": charging,
                        "ac_connected": ac,
                    },
                )
                self.assertEqual(runtime.status, RUNTIME_NOT_APPLICABLE)
                self.assertIsNone(runtime.runtime_hours)
                self.assertEqual(runtime.confidence, "insufficient")
                self.assertIn(
                    "charging or AC-connected state makes discharge runtime not applicable",
                    runtime.reasons,
                )
        charging_report = analyze_battery_run(make_run(charging=True, ac_connected=True))
        self.assertIn("runtime.not_applicable", insight_codes(charging_report))
        self.assertNotIn("runtime.estimate", insight_codes(charging_report))

    def test_implausible_inputs_are_rejected(self) -> None:
        assessment = assess_run(make_run())
        cases = (
            (
                assessment,
                {"energy_now_wh": 30.0, "energy_full_wh": 24.0},
                "remaining energy exceeds full-charge energy",
            ),
            (
                dataclasses.replace(assessment, average_power_w=600.0),
                {"energy_now_wh": 20.0, "energy_full_wh": 24.0},
                "exceeds plausible limit",
            ),
            (
                dataclasses.replace(assessment, average_power_w=0.1),
                {"energy_now_wh": 20.0, "energy_full_wh": 24.0},
                "exceeds plausible limit 72.0 h",
            ),
            (
                dataclasses.replace(assessment, average_power_w=100.0),
                {"energy_now_wh": 0.01, "energy_full_wh": 24.0},
                "below plausible minimum",
            ),
        )
        for current_assessment, current_state, reason in cases:
            with self.subTest(reason=reason):
                runtime = estimate_runtime(current_assessment, current_state)
                self.assertEqual(runtime.status, RUNTIME_IMPLAUSIBLE)
                self.assertIsNone(runtime.runtime_hours)
                self.assertEqual(runtime.confidence, "insufficient")
                self.assertTrue(
                    any(reason in item for item in runtime.reasons), runtime.reasons
                )

    def test_unstable_power_lowers_confidence_and_warns(self) -> None:
        report = analyze_battery_run(make_run(power=(1.0, 12.0, 25.0)))

        self.assertEqual(report.runtime.status, RUNTIME_ESTIMATED)
        self.assertEqual(report.runtime.confidence, "medium")
        self.assertTrue(
            any("varied significantly" in warning for warning in report.runtime.warnings)
        )
        self.assertTrue(
            any(
                "despite observed within-run power variability" in item
                for item in report.runtime.assumptions
            )
        )
        variability = next(
            item for item in report.anomalies if item.code == "power.variability_high"
        )
        self.assertEqual(variability.severity, CRITICAL)
        self.assertEqual(report.overall_status, OVERALL_ATTENTION)

    def test_unknown_power_state_is_assumed_and_warned(self) -> None:
        report = analyze_battery_run(make_run(charging=None, ac_connected=None))

        self.assertEqual(report.runtime.status, RUNTIME_ESTIMATED)
        self.assertEqual(report.runtime.confidence, "medium")
        self.assertTrue(
            any(
                "charging/AC state is unavailable" in warning
                for warning in report.runtime.warnings
            )
        )
        self.assertTrue(
            any(
                "Charging/AC state is unknown" in item
                for item in report.runtime.assumptions
            )
        )

    def test_insufficient_sampling_is_inconclusive_and_runtime_insight_reports_it(
        self,
    ) -> None:
        report = analyze_battery_run(make_run(levels=(80,), energies=(20.0,)))

        self.assertEqual(report.evidence_quality, "insufficient")
        self.assertEqual(report.overall_status, OVERALL_INCONCLUSIVE)
        self.assertIn("sampling.inadequate", anomaly_codes(report))
        sampling_insight = next(
            item for item in report.insights if item.code == "sampling.inadequate"
        )
        self.assertEqual(sampling_insight.severity, WARNING)
        self.assertEqual(sampling_insight.confidence, "high")
        self.assertIsNotNone(sampling_insight.recommendation)
        self.assertIn("sampling", sampling_insight.explanation)

        missing_power_report = analyze_battery_run(
            make_run(power=None, current=None, energies=(20.0, 20.0, 20.0), levels=(80, 80, 80))
        )
        self.assertIn("runtime.insufficient_evidence", insight_codes(missing_power_report))
        insight = next(
            item
            for item in missing_power_report.insights
            if item.code == "runtime.insufficient_evidence"
        )
        self.assertEqual(insight.confidence, "insufficient")
        self.assertIsNotNone(insight.recommendation)


class AnomalyDetectionTests(unittest.TestCase):
    def test_sampling_and_missing_data_thresholds_are_configurable(self) -> None:
        sparse = make_run()
        for sample in sparse["telemetry_samples"]:
            sample.pop("cpu", None)
            sample.pop("thermal", None)
            sample.pop("devices", None)

        default_report = analyze_battery_run(sparse)
        sampling = next(
            item
            for item in default_report.anomalies
            if item.code == "sampling.inadequate"
        )

        self.assertEqual(sampling.severity, WARNING)
        self.assertEqual(sampling.confidence, "high")
        self.assertTrue(
            any("missing data" in reason for reason in sampling.details["reasons"])
        )
        relaxed = analyze_battery_run(
            sparse,
            thresholds=IntelligenceThresholds(max_missing_data_percentage=50.0),
        )
        self.assertNotIn("sampling.inadequate", anomaly_codes(relaxed))
        self.assertEqual(relaxed.anomalies, ())

        strict_samples = analyze_battery_run(
            make_run(),
            thresholds=IntelligenceThresholds(minimum_samples_for_assessment=4),
        )
        self.assertIn("sampling.inadequate", anomaly_codes(strict_samples))
        strict_anomaly = next(
            item
            for item in strict_samples.anomalies
            if item.code == "sampling.inadequate"
        )
        self.assertTrue(
            any("below minimum 4" in reason for reason in strict_anomaly.details["reasons"])
        )

    def test_power_variability_anomaly_thresholds(self) -> None:
        warning_report = analyze_battery_run(make_run(power=(5.0, 12.0, 25.0)))
        critical_report = analyze_battery_run(make_run(power=(1.0, 12.0, 25.0)))

        warning_anomaly = next(
            item
            for item in warning_report.anomalies
            if item.code == "power.variability_high"
        )
        critical_anomaly = next(
            item
            for item in critical_report.anomalies
            if item.code == "power.variability_high"
        )

        self.assertEqual(warning_anomaly.severity, WARNING)
        self.assertEqual(warning_anomaly.confidence, "medium")
        self.assertGreater(warning_anomaly.details["cv_percent"], 35.0)
        self.assertEqual(critical_anomaly.severity, CRITICAL)
        self.assertGreater(critical_anomaly.details["cv_percent"], 75.0)
        self.assertEqual(warning_anomaly.evidence[0].provenance, "calculated_estimate")
        relaxed = analyze_battery_run(
            make_run(power=(5.0, 12.0, 25.0)),
            thresholds=IntelligenceThresholds(
                power_variability_cv_warning_percent=80.0,
                power_variability_cv_critical_percent=200.0,
            ),
        )
        self.assertNotIn("power.variability_high", anomaly_codes(relaxed))

    def test_sudden_capacity_and_energy_steps_are_explained(self) -> None:
        capacity_report = analyze_battery_run(
            make_run(levels=(80, 95, 96), energies=(20.0, 19.9, 19.8))
        )
        capacity_anomaly = next(
            item
            for item in capacity_report.anomalies
            if item.code == "measurement.capacity_step"
        )
        self.assertEqual(capacity_anomaly.details["max_step_points"], 15.0)
        self.assertEqual(capacity_anomaly.severity, WARNING)

        energy_report = analyze_battery_run(
            make_run(levels=(80, 79, 78), energies=(20.0, 10.0, 9.9))
        )
        energy_anomaly = next(
            item
            for item in energy_report.anomalies
            if item.code == "measurement.energy_step"
        )
        self.assertEqual(energy_anomaly.details["max_relative_step"], 0.5)
        self.assertIn("50.0%", energy_anomaly.explanation)

        relaxed = analyze_battery_run(
            make_run(levels=(80, 95, 96), energies=(20.0, 19.9, 19.8)),
            thresholds=IntelligenceThresholds(sudden_capacity_step_points=20.0),
        )
        self.assertNotIn("measurement.capacity_step", anomaly_codes(relaxed))

    def test_existing_validation_warnings_surface_as_anomalies(self) -> None:
        inconsistent = analyze_battery_run(make_run(charging=True, ac_connected=False))
        increasing = analyze_battery_run(
            make_run(energies=(20.0, 20.1, 20.2), charging=False, ac_connected=False)
        )

        self.assertIn(
            "measurement.inconsistent_power_state", anomaly_codes(inconsistent)
        )
        inconsistent_anomaly = next(
            item
            for item in inconsistent.anomalies
            if item.code == "measurement.inconsistent_power_state"
        )
        self.assertEqual(inconsistent_anomaly.severity, WARNING)
        self.assertIn("internally inconsistent", inconsistent_anomaly.explanation)
        self.assertEqual(
            inconsistent_anomaly.details,
            {"charging_at_start": True, "ac_connected_at_start": False},
        )
        self.assertIn(
            "measurement.energy_increased_while_discharging",
            anomaly_codes(increasing),
        )
        increasing_anomaly = next(
            item
            for item in increasing.anomalies
            if item.code == "measurement.energy_increased_while_discharging"
        )
        self.assertEqual(
            increasing_anomaly.details["validation_warning_code"],
            "energy.increased_while_discharging",
        )
        increasing_insight = next(
            item
            for item in increasing.insights
            if item.code == "measurement.energy_increased_while_discharging"
        )
        self.assertIsNotNone(increasing_insight.recommendation)
        self.assertEqual(inconsistent.evidence_quality, "high")
        self.assertEqual(inconsistent.overall_status, OVERALL_ATTENTION)

    def test_invalid_condition_values_are_flagged_without_being_used(self) -> None:
        assessment = assess_run(make_run())
        bad_condition = assess_condition(
            {"energy_now_wh": -1.0, "energy_full_wh": 0.0, "energy_design_wh": 0.0},
            measurement_class="kernel_reported",
        )

        anomalies = detect_anomalies(
            assessment=assessment,
            primary_condition=bad_condition,
            comparison=None,
        )

        codes = [item.code for item in anomalies]
        self.assertIn("condition.invalid_measurement", codes)
        invalid = next(
            item for item in anomalies if item.code == "condition.invalid_measurement"
        )
        self.assertEqual(invalid.severity, WARNING)
        self.assertIn("invalid_negative_energy_now", invalid.details["invalid_flags"])
        self.assertFalse(any(code.startswith("baseline.") for code in codes))


class BaselineIntelligenceTests(unittest.TestCase):
    @staticmethod
    def kernel_baseline():
        runs = [
            make_run(RUN_ID_1),
            make_run(RUN_ID_2),
            make_run(RUN_ID_3),
        ]
        return build_baseline_dataset(runs)

    def test_baseline_power_regression_severity_thresholds_and_confidence(self) -> None:
        baseline = self.kernel_baseline()
        self.assertEqual(baseline.eligibility.status, "eligible")

        warning_report = analyze_battery_run(
            make_run(RUN_ID_4, power=15.0), baseline=baseline
        )
        critical_report = analyze_battery_run(
            make_run(RUN_ID_4, power=18.0), baseline=baseline
        )

        self.assertEqual(warning_report.comparison["status"], "compatible")
        warning_anomaly = next(
            item
            for item in warning_report.anomalies
            if item.code == "baseline.power_regression"
        )
        critical_anomaly = next(
            item
            for item in critical_report.anomalies
            if item.code == "baseline.power_regression"
        )

        self.assertEqual(warning_anomaly.severity, WARNING)
        self.assertEqual(warning_anomaly.details["percentage_difference"], 25.0)
        self.assertEqual(warning_anomaly.confidence, "medium")
        self.assertIn("observed difference only", warning_anomaly.explanation)
        self.assertEqual(critical_anomaly.severity, CRITICAL)
        self.assertEqual(critical_anomaly.details["percentage_difference"], 50.0)
        self.assertEqual(warning_report.overall_status, OVERALL_ATTENTION)
        insight = next(
            item
            for item in warning_report.insights
            if item.code == "baseline.power_regression"
        )
        self.assertIn("repeat against a matched baseline", insight.recommendation)
        self.assertEqual(insight.source_anomaly, "baseline.power_regression")

        relaxed = analyze_battery_run(
            make_run(RUN_ID_4, power=15.0),
            baseline=baseline,
            thresholds=IntelligenceThresholds(
                baseline_power_warning_percent=30.0,
                baseline_power_critical_percent=60.0,
            ),
        )
        self.assertNotIn("baseline.power_regression", anomaly_codes(relaxed))
        self.assertIn("baseline.comparison_summary", insight_codes(relaxed))

    def test_lower_power_is_reported_without_claiming_improvement(self) -> None:
        baseline = self.kernel_baseline()

        report = analyze_battery_run(make_run(RUN_ID_4, power=9.0), baseline=baseline)
        insight = next(
            item
            for item in report.insights
            if item.code == "baseline.power_lower_than_reference"
        )

        self.assertFalse(
            any(
                code.startswith("baseline.power_regression")
                for code in anomaly_codes(report)
            )
        )
        self.assertEqual(insight.severity, INFO)
        self.assertIn(
            "Lower power alone does not establish better battery performance",
            insight.explanation,
        )
        self.assertIsNotNone(insight.recommendation)
        self.assertEqual(report.overall_status, OVERALL_NORMAL)

    def test_baseline_energy_change_deviation_anomaly(self) -> None:
        baseline = self.kernel_baseline()

        report = analyze_battery_run(
            make_run(RUN_ID_4, energies=(20.0, 19.6, 19.2)), baseline=baseline
        )

        self.assertNotIn("baseline.power_regression", anomaly_codes(report))
        anomaly = next(
            item
            for item in report.anomalies
            if item.code == "baseline.energy_change_deviation"
        )
        self.assertEqual(anomaly.severity, WARNING)
        self.assertEqual(anomaly.details["percentage_difference"], -300.0)
        self.assertEqual(anomaly.confidence, "medium")
        self.assertIn("observed difference only", anomaly.explanation)

    def test_synthetic_and_estimated_comparisons_have_low_confidence(self) -> None:
        synthetic_baseline = build_baseline_dataset(
            [
                synthetic_run(RUN_ID_1),
                synthetic_run(RUN_ID_2),
                synthetic_run(RUN_ID_3),
            ]
        )
        self.assertEqual(
            synthetic_baseline.eligibility.status, "eligible_with_warnings"
        )
        synthetic_report = analyze_battery_run(
            synthetic_run(RUN_ID_4, power=15.0), baseline=synthetic_baseline
        )
        synthetic_anomaly = next(
            item
            for item in synthetic_report.anomalies
            if item.code == "baseline.power_regression"
        )
        self.assertEqual(synthetic_anomaly.confidence, "low")
        self.assertIn("provenance.synthetic_fixture", insight_codes(synthetic_report))

        kernel_baseline = self.kernel_baseline()
        estimated_report = analyze_battery_run(
            make_run(RUN_ID_4, power=None, current=None), baseline=kernel_baseline
        )
        estimated_anomaly = next(
            item
            for item in estimated_report.anomalies
            if item.code == "baseline.power_regression"
        )
        self.assertEqual(estimated_anomaly.details["percentage_difference"], 200.0)
        self.assertEqual(estimated_anomaly.confidence, "low")

    def test_unavailable_and_incompatible_baseline_comparisons_are_reported(self) -> None:
        ineligible_baseline = build_baseline_dataset(
            [make_run(RUN_ID_1), make_run(RUN_ID_2)]
        )
        self.assertEqual(ineligible_baseline.eligibility.status, "insufficient")
        unavailable = analyze_battery_run(
            make_run(RUN_ID_4), baseline=ineligible_baseline
        )
        unavailable_anomaly = next(
            item
            for item in unavailable.anomalies
            if item.code == "baseline.comparison_unavailable"
        )
        self.assertEqual(unavailable_anomaly.severity, INFO)
        self.assertIn(
            "comparison.baseline_not_eligible",
            unavailable_anomaly.details["compatibility_codes"],
        )
        self.assertEqual(unavailable.comparison["status"], "insufficient_data")
        unavailable_insight = next(
            item
            for item in unavailable.insights
            if item.code == "baseline.comparison_unavailable"
        )
        self.assertIsNotNone(unavailable_insight.recommendation)
        self.assertTrue(
            any("Baseline comparison was not compatible" in text for text in unavailable.known_limitations)
        )

        baseline = self.kernel_baseline()
        incompatible = analyze_battery_run(
            make_run(RUN_ID_4, workload="manual"), baseline=baseline
        )
        incompatible_anomaly = next(
            item
            for item in incompatible.anomalies
            if item.code == "baseline.comparison_unavailable"
        )
        self.assertIn(
            "conditions.known_mismatch",
            incompatible_anomaly.details["compatibility_codes"],
        )
        self.assertNotIn("baseline.power_regression", anomaly_codes(incompatible))
        self.assertEqual(incompatible.comparison["status"], "incompatible")


class InsightsAndReportTests(unittest.TestCase):
    def test_report_is_json_serializable_deterministic_and_traceable(self) -> None:
        baseline = BaselineIntelligenceTests.kernel_baseline()
        run = make_run(RUN_ID_4, power=15.0)
        snapshot = copy.deepcopy(run)

        first = analyze_battery_run(run, baseline=baseline)
        second = analyze_battery_run(run, baseline=baseline)
        payload = first.to_dict()

        self.assertEqual(payload, second.to_dict())
        json.dumps(payload)
        self.assertEqual(run, snapshot)
        self.assertEqual(first.comparison["baseline_id"], baseline.baseline_id)
        self.assertEqual(first.comparison["status"], "compatible")
        self.assertEqual(first.thresholds, IntelligenceThresholds().to_dict())
        self.assertTrue(first.known_limitations)
        self.assertTrue(first.provenance["hardware_observed"])
        for insight in first.insights:
            self.assertTrue(insight.code)
            self.assertIn(insight.category, CATEGORIES)
            self.assertIn(insight.severity, SEVERITIES)
            self.assertIn(insight.confidence, CONFIDENCE_LEVELS)
            self.assertTrue(insight.title)
            self.assertTrue(insight.explanation)
            self.assertTrue(insight.evidence)
            self.assertTrue(any(insight.limitations))
        for anomaly in first.anomalies:
            self.assertIn(anomaly.severity, SEVERITIES)
            self.assertIn(anomaly.confidence, CONFIDENCE_LEVELS)
            self.assertTrue(anomaly.evidence)
            matching = next(
                item for item in first.insights if item.code == anomaly.code
            )
            self.assertEqual(matching.source_anomaly, anomaly.code)
            self.assertIsNotNone(matching.recommendation)

    def test_precomputed_comparison_and_argument_validation(self) -> None:
        from batteryos.baseline import compare_run_to_baseline

        baseline = BaselineIntelligenceTests.kernel_baseline()
        candidate = make_run(RUN_ID_4, power=15.0)
        comparison = compare_run_to_baseline(candidate, baseline)

        report = analyze_battery_run(candidate, comparison=comparison)

        self.assertEqual(report.comparison, comparison.to_dict())
        self.assertIn("baseline.power_regression", anomaly_codes(report))
        with self.assertRaises(ValueError):
            analyze_battery_run(candidate, comparison="not-a-comparison")
        with self.assertRaises(ValueError):
            analyze_battery_run(candidate, thresholds="not-thresholds")

    def test_threshold_rationale_and_classification_vocabulary(self) -> None:
        fields = set(dataclasses.asdict(IntelligenceThresholds()))

        self.assertEqual(fields, set(THRESHOLD_RATIONALE))
        self.assertTrue(all(THRESHOLD_RATIONALE[field].strip() for field in fields))
        self.assertEqual(
            CONFIDENCE_LEVELS, ("insufficient", "low", "medium", "high")
        )
        self.assertEqual(SEVERITIES, ("info", "warning", "critical"))
        self.assertEqual(
            set(CATEGORIES),
            {
                "performance",
                "condition",
                "runtime",
                "data_quality",
                "baseline",
                "provenance",
            },
        )

    def test_evidence_quality_classification_rules(self) -> None:
        kernel = assess_run(make_run())
        synthetic = assess_run(synthetic_run())
        sparse_run = make_run()
        for sample in sparse_run["telemetry_samples"]:
            sample.pop("cpu", None)
            sample.pop("thermal", None)
            sample.pop("devices", None)
        sparse = assess_run(sparse_run)
        warning_run = make_run()
        for sample in warning_run["telemetry_samples"]:
            sample["timestamp"] = sample["timestamp"].rstrip("Z")
        for key in ("start_timestamp", "end_timestamp"):
            warning_run[key] = warning_run[key].rstrip("Z")
            warning_run["workload"][key] = warning_run["workload"][key].rstrip("Z")
        invalid_run = make_run()
        invalid_run["telemetry_samples"][0]["battery"]["battery_level"] = 101
        short_run = make_run(levels=(80,), energies=(20.0,))

        self.assertEqual(classify_evidence_quality(kernel), "high")
        self.assertEqual(classify_evidence_quality(synthetic), "low")
        self.assertEqual(classify_evidence_quality(sparse), "low")
        self.assertIn(
            "timestamp.naive", assess_run(warning_run).validation_warning_codes
        )
        self.assertEqual(classify_evidence_quality(assess_run(warning_run)), "medium")
        self.assertEqual(classify_evidence_quality(assess_run(invalid_run)), "insufficient")
        self.assertEqual(classify_evidence_quality(assess_run(short_run)), "insufficient")
        self.assertEqual(sparse.missing_data_percentage > 25.0, True)

    def test_phase2_normalized_samples_feed_intelligence_engine(self) -> None:
        identity = DeviceIdentity(
            "usb-battery-01", "usb", "battery", "1234", "5678", "Fixture"
        )
        base = datetime(2026, 10, 22, 12, 0, 0, tzinfo=timezone.utc)
        records = []
        for index in range(3):
            timestamp = (
                (base + timedelta(seconds=10 * index))
                .isoformat()
                .replace("+00:00", "Z")
            )
            measurements = {
                "battery_percent": 80 - index,
                "battery_health_percent": 63.5,
                "energy_now_wh": round(20.0 - 0.1 * index, 3),
                "energy_full_wh": 24.0,
                "energy_design_wh": 37.8,
                "voltage_v": 12.0,
                "current_a": 1.0,
                "power_w": 12.0,
                "temperature_c": 40.0,
                "charging": False,
                "ac_connected": False,
                "cpu_utilization_percent": 10.0,
                "backlight_percent": 40,
                "wifi_connected": True,
            }
            records.append(
                RawTelemetryRecord(
                    identity, timestamp, measurements, "synthetic_fixture"
                )
            )
        evaluation = evaluate_fixture_telemetry(
            records, expected_interval_seconds=10.0
        )
        self.assertTrue(evaluation["validation"]["valid"])
        samples = evaluation["normalized_samples"]
        self.assertEqual(samples[0]["source"]["record_source"], "synthetic_fixture")
        self.assertEqual(
            samples[0]["battery"]["measurement_provenance"]["power_w"],
            "synthetic_fixture",
        )
        manifest = make_manifest_from_samples(samples, RUN_ID_1)

        report = analyze_battery_run(manifest)

        self.assertTrue(report.assessment.valid)
        self.assertEqual(report.measurement_class, "synthetic_fixture")
        self.assertFalse(report.hardware_observed)
        self.assertEqual(report.evidence_quality, "low")
        self.assertIn("provenance.synthetic_fixture", insight_codes(report))
        self.assertIn("performance.summary", insight_codes(report))
        self.assertIn("condition.summary", insight_codes(report))
        self.assertIn("runtime.estimate", insight_codes(report))
        self.assertEqual(report.runtime.status, RUNTIME_ESTIMATED)
        self.assertEqual(report.runtime.confidence, "low")
        self.assertEqual(report.runtime.runtime_hours, 1.65)
        self.assertEqual(report.overall_status, OVERALL_NORMAL)
        self.assertTrue(report.anomalies == ())
        json.dumps(report.to_dict())

    def test_non_mapping_run_is_invalid_telemetry(self) -> None:
        report = analyze_battery_run("not-a-run")

        self.assertEqual(report.overall_status, OVERALL_INVALID)
        self.assertEqual(report.evidence_quality, "insufficient")
        self.assertFalse(report.assessment.valid)
        self.assertEqual(report.runtime.status, RUNTIME_INSUFFICIENT)
        self.assertEqual(anomaly_codes(report), ["telemetry.invalid"])
        self.assertEqual(insight_codes(report), ["telemetry.invalid"])


def make_manifest_from_samples(samples, run_id):
    start = samples[0]["timestamp"]
    end = samples[-1]["timestamp"]
    return {
        "schema_version": 1,
        "run_id": run_id,
        "state": "completed",
        "start_timestamp": start,
        "end_timestamp": end,
        "test_name": "phase2-normalized-fixture",
        "description": "Phase 2 normalized samples",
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
            "telemetry_interval_seconds": 10.0,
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


if __name__ == "__main__":
    unittest.main()
