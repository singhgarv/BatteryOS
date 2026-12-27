import contextlib
import copy
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from batteryos.baseline import BaselineRequirements
from batteryos.intelligence import IntelligenceThresholds
from batteryos.policy import (
    OperatingConstraints,
    PolicyState,
    PolicyThresholds,
    UserPreferences,
)
from batteryos.reporting import (
    GLOBAL_LIMITATIONS,
    PIPELINE_DEFERRED,
    PIPELINE_INVALID_INPUT,
    PIPELINE_PARTIAL,
    PIPELINE_STATUSES,
    PIPELINE_SUCCESSFUL,
    PIPELINE_UNAVAILABLE_EVIDENCE,
    REPORT_SCHEMA_VERSION,
    REPORT_SCOPE,
    analyze_report,
    build_report_from_request,
    report_to_json,
)

RUN_ID_CANDIDATE = "44444444-4444-4444-8444-444444444444"
RUN_ID_BASELINES = (
    "11111111-1111-4111-8111-111111111111",
    "22222222-2222-4222-8222-222222222222",
    "33333333-3333-4333-8333-333333333333",
)


def fixture_environment():
    return {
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
    }


def _timestamp(base, index, interval=10.0):
    return (
        (base + timedelta(seconds=interval * index))
        .isoformat()
        .replace("+00:00", "Z")
    )


def make_sample(
    timestamp,
    *,
    level=80,
    health=63.5,
    energy=20.0,
    full=24.0,
    design=37.8,
    voltage=12.0,
    current=1.0,
    power=12.0,
    temperature=40.0,
    charging=False,
    ac_connected=False,
    provenance="synthetic_fixture",
    include_energy_now=True,
    include_energy_full=True,
    include_design=True,
    include_power=True,
):
    energy_now = energy if include_energy_now else None
    energy_full = full if include_energy_full else None
    energy_design = design if include_design else None
    power_value = power if include_power else None
    battery = {
        "battery_level": level,
        "battery_health": health,
        "charging": charging,
        "ac_connected": ac_connected,
        "energy_now_wh": energy_now,
        "energy_full_wh": energy_full,
        "energy_design_wh": energy_design,
        "voltage_v": voltage,
        "current_a": current,
        "power_w": power_value,
        "measurement_provenance": {
            "battery_level": provenance if level is not None else None,
            "battery_health": provenance if health is not None else None,
            "energy_now_wh": provenance if energy_now is not None else None,
            "energy_full_wh": provenance if energy_full is not None else None,
            "energy_design_wh": provenance if energy_design is not None else None,
            "power_w": provenance if power_value is not None else None,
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
            "record_source": provenance,
        },
    }


def make_manifest(
    run_id=RUN_ID_CANDIDATE,
    *,
    base_minute=0,
    levels=(80, 79, 78),
    energies=(20.0, 19.9, 19.8),
    power=12.0,
    temperature=40.0,
    provenance="synthetic_fixture",
    interval=10.0,
    include_energy_now=True,
    include_energy_full=True,
    include_design=True,
    include_power=True,
    environment_overrides=None,
):
    base = datetime(2026, 10, 22, 12, base_minute, 0, tzinfo=timezone.utc)
    samples = []
    for index, level in enumerate(levels):
        energy = energies[index] if index < len(energies) else energies[-1]
        samples.append(
            make_sample(
                _timestamp(base, index, interval),
                level=level,
                energy=energy,
                power=power,
                temperature=temperature,
                provenance=provenance,
                include_energy_now=include_energy_now,
                include_energy_full=include_energy_full,
                include_design=include_design,
                include_power=include_power,
            )
        )
    start = samples[0]["timestamp"] if samples else None
    end = samples[-1]["timestamp"] if samples else None
    environment = fixture_environment()
    if environment_overrides:
        environment.update(environment_overrides)
    return {
        "schema_version": 1,
        "run_id": run_id,
        "state": "completed",
        "start_timestamp": start,
        "end_timestamp": end,
        "test_name": "reporting-fixture",
        "description": "synthetic consolidated reporting fixture",
        "workload": {
            "name": "idle",
            "description": "fixture workload",
            "execution": "observe_only",
            "start_timestamp": start,
            "end_timestamp": end,
        },
        "initial_battery_state": (
            copy.deepcopy(samples[0]["battery"]) if samples else None
        ),
        "final_battery_state": (
            copy.deepcopy(samples[-1]["battery"]) if samples else None
        ),
        "telemetry_samples": samples,
        "configuration": {
            "telemetry_schema_version": 1,
            "telemetry_interval_seconds": interval,
        },
        "environment": environment,
        "data_errors": [],
    }


def fixture_measurements(index, **overrides):
    measurements = {
        "battery_percent": 80 - index,
        "battery_health_percent": 63.5,
        "energy_now_wh": round(20.0 - index * 0.1, 3),
        "energy_full_wh": 24.0,
        "energy_design_wh": 37.8,
        "voltage_v": 12.0,
        "current_a": 1.0,
        "power_w": 12.0,
        "temperature_c": 40.0,
        "cpu_utilization_percent": 10.0,
        "backlight_percent": 40,
        "charging": False,
        "ac_connected": False,
        "wifi_connected": True,
    }
    measurements.update(overrides)
    return measurements


def make_fixture_wrapper(
    run_id=RUN_ID_CANDIDATE,
    *,
    base_minute=0,
    interval=10.0,
    record_count=3,
    record_overrides=None,
):
    base = datetime(2026, 10, 22, 12, base_minute, 0, tzinfo=timezone.utc)
    records = []
    for index in range(record_count):
        overrides = record_overrides(index) if record_overrides else {}
        records.append(
            {
                "device": {
                    "device_id": "usb-battery-01",
                    "transport": "usb",
                    "device_kind": "battery",
                    "vendor_id": "1234",
                    "product_id": "5678",
                    "model": "Fixture USB Battery",
                },
                "timestamp": _timestamp(base, index, interval),
                "measurements": fixture_measurements(index, **overrides),
            }
        )
    return {
        "kind": "linux_telemetry_fixture",
        "run_id": run_id,
        "test_name": "reporting-fixture",
        "description": "synthetic Phase 2 fixture wrapper",
        "workload": "idle",
        "interval_seconds": interval,
        "records": records,
        "environment": fixture_environment(),
    }


def raw_fixture_requirements():
    return BaselineRequirements(maximum_missing_data_percentage=50.0)


def baseline_fixture_wrappers():
    return [
        make_fixture_wrapper(run_id, base_minute=index)
        for index, run_id in enumerate(RUN_ID_BASELINES)
    ]


class CompletePipelineTests(unittest.TestCase):
    def test_complete_fixture_pipeline_is_successful_and_advisory_only(self):
        candidate = make_fixture_wrapper(RUN_ID_CANDIDATE, base_minute=3)
        report = analyze_report(
            candidate,
            baseline_runs=baseline_fixture_wrappers(),
            requirements=raw_fixture_requirements(),
            preferences=UserPreferences(profile="battery_saver"),
        )

        self.assertEqual(report.schema_version, REPORT_SCHEMA_VERSION)
        self.assertEqual(report.scope, REPORT_SCOPE)
        self.assertEqual(report.overall_status, PIPELINE_SUCCESSFUL)
        self.assertIn(report.overall_status, PIPELINE_STATUSES)
        self.assertTrue(report.read_only)
        self.assertTrue(report.advisory_only)
        self.assertFalse(report.execution_performed)
        self.assertFalse(report.hardware_validated)

        candidate_validation = report.validation_results["candidate"]
        self.assertEqual(candidate_validation["input_kind"], "linux_telemetry_fixture")
        self.assertTrue(candidate_validation["valid"])
        self.assertTrue(candidate_validation["phase2_telemetry"]["valid"])
        self.assertFalse(candidate_validation["phase2_telemetry"]["hardware_validated"])
        self.assertTrue(candidate_validation["benchmark_manifest"]["valid"])
        self.assertEqual(len(report.validation_results["baseline_runs"]), 3)
        self.assertTrue(
            all(entry["valid"] for entry in report.validation_results["baseline_runs"])
        )

        self.assertEqual(report.sampling_quality["candidate"]["overall"], "acceptable")
        self.assertTrue(
            report.sampling_quality["candidate"]["sampling"][
                "sufficient_for_meaningful_analysis"
            ]
        )
        self.assertEqual(report.baseline_analysis["status"], "evaluated")
        self.assertEqual(
            report.baseline_analysis["eligibility_status"], "eligible_with_warnings"
        )
        self.assertIn(
            report.baseline_analysis["comparison_status"], {"identical", "compatible"}
        )
        dataset_report = report.baseline_analysis["dataset_report"]
        self.assertEqual(
            dataset_report["provenance"]["measurement_class"], "synthetic_fixture"
        )
        self.assertFalse(dataset_report["provenance"]["hardware_observed"])

        self.assertEqual(report.battery_intelligence["status"], "evaluated")
        self.assertIn(
            report.battery_intelligence["overall_status"],
            {"no_concerns_detected", "attention_recommended"},
        )
        self.assertEqual(report.battery_intelligence["evidence_quality"], "low")
        self.assertEqual(report.policy_evaluation["status"], "evaluated")
        self.assertEqual(report.policy_evaluation["decision_status"], "recommendation")
        self.assertEqual(
            report.policy_evaluation["action_category"], "energy_saving_advisory"
        )
        self.assertEqual(
            report.policy_evaluation["decision_code"],
            "policy.saver.recommend_energy_saving",
        )
        self.assertFalse(report.policy_evaluation["execution_performed"])
        policy_payload = report.policy_evaluation["report"]
        self.assertFalse(policy_payload["execution_performed"])
        self.assertFalse(policy_payload["decision"]["execution_performed"])
        self.assertFalse(policy_payload["hardware_observed"])

        provenance = report.evidence_provenance
        self.assertEqual(provenance["status"], "evaluated")
        self.assertEqual(
            provenance["candidate"]["measurement_class"], "synthetic_fixture"
        )
        self.assertEqual(
            provenance["candidate"]["field_provenance_classes"],
            ["synthetic_fixture"],
        )
        self.assertFalse(provenance["candidate"]["hardware_observed"])
        self.assertTrue(provenance["overall"]["synthetic_fixture_present"])
        self.assertFalse(provenance["overall"]["hardware_observed"])
        self.assertFalse(provenance["overall"]["hardware_validated"])
        for statement in GLOBAL_LIMITATIONS:
            self.assertIn(statement, report.warnings_and_limitations)

        payload = report.to_dict()
        required_sections = {
            "input_metadata",
            "validation_results",
            "sampling_quality",
            "baseline_analysis",
            "battery_intelligence",
            "policy_evaluation",
            "evidence_provenance",
            "warnings_and_limitations",
            "overall_status",
        }
        self.assertTrue(required_sections <= set(payload))
        self.assertEqual(json.loads(report_to_json(report)), payload)
        self.assertFalse(payload["execution_performed"])


    def test_missing_telemetry_stays_unavailable_and_partial(self):
        candidate = make_manifest(include_power=False, include_energy_now=False)
        report = analyze_report(
            candidate,
            preferences=UserPreferences(profile="battery_saver"),
        )

        self.assertEqual(report.overall_status, PIPELINE_PARTIAL)
        self.assertTrue(report.validation_results["candidate"]["valid"])
        intelligence = report.battery_intelligence["report"]
        assessment = intelligence["assessment"]
        self.assertIsNone(assessment["average_power_w"])
        self.assertIsNone(assessment["energy_change_wh"])
        self.assertEqual(intelligence["runtime"]["status"], "insufficient_evidence")
        self.assertIsNone(intelligence["primary_condition"]["energy_now_wh"])
        self.assertIn("missing_energy_now", intelligence["primary_condition"]["flags"])
        self.assertEqual(report.baseline_analysis["status"], "unavailable")
        self.assertEqual(report.policy_evaluation["decision_status"], "recommendation")
        self.assertFalse(report.policy_evaluation["execution_performed"])

    def test_invalid_manifest_telemetry_is_reported_and_policy_defers(self):
        candidate = make_manifest(levels=(150, 79, 78))
        report = analyze_report(candidate)

        self.assertEqual(report.overall_status, PIPELINE_INVALID_INPUT)
        self.assertFalse(report.validation_results["candidate"]["valid"])
        issue_codes = {
            issue["code"]
            for issue in report.validation_results["candidate"]["benchmark_manifest"][
                "issues"
            ]
        }
        self.assertIn("measurement.out_of_range", issue_codes)
        intelligence = report.battery_intelligence["report"]
        self.assertEqual(intelligence["overall_status"], "invalid_telemetry")
        self.assertFalse(intelligence["assessment"]["valid"])
        self.assertEqual(report.policy_evaluation["decision_status"], "deferred")
        self.assertEqual(
            report.policy_evaluation["decision_code"],
            "policy.evidence.invalid_telemetry",
        )
        policy_report = report.policy_evaluation["report"]
        self.assertIn(
            "invalid_telemetry",
            [item["reason_code"] for item in policy_report["rejected_actions"]],
        )
        self.assertIn(
            "conflict.invalid_telemetry",
            [item["code"] for item in policy_report["conflicts"]],
        )
        self.assertFalse(report.execution_performed)

    def test_invalid_phase2_fixture_skips_downstream_evaluation(self):
        candidate = make_fixture_wrapper(RUN_ID_CANDIDATE)
        candidate["records"][0]["measurements"]["battery_percent"] = 150
        report = analyze_report(candidate)

        self.assertEqual(report.overall_status, PIPELINE_INVALID_INPUT)
        phase2 = report.validation_results["candidate"]["phase2_telemetry"]
        self.assertFalse(phase2["valid"])
        self.assertIn(
            "measurement.out_of_range",
            [issue["code"] for issue in phase2["issues"]],
        )
        self.assertFalse(report.validation_results["candidate"]["valid"])
        self.assertEqual(report.battery_intelligence["status"], "deferred")
        self.assertIsNone(report.battery_intelligence["report"])
        self.assertEqual(report.policy_evaluation["status"], "deferred")
        self.assertIsNone(report.policy_evaluation["report"])
        self.assertFalse(report.policy_evaluation["execution_performed"])


    def test_synthetic_provenance_is_preserved_without_promotion(self):
        report = analyze_report(
            make_fixture_wrapper(RUN_ID_CANDIDATE),
            preferences=UserPreferences(profile="battery_saver"),
        )

        self.assertEqual(report.overall_status, PIPELINE_PARTIAL)
        provenance = report.evidence_provenance
        candidate_provenance = provenance["candidate"]
        self.assertEqual(
            candidate_provenance["measurement_class"], "synthetic_fixture"
        )
        self.assertEqual(candidate_provenance["record_sources"], ["synthetic_fixture"])
        self.assertEqual(
            candidate_provenance["field_provenance_classes"], ["synthetic_fixture"]
        )
        self.assertFalse(candidate_provenance["hardware_observed"])
        self.assertFalse(candidate_provenance["phase2_hardware_validated"])
        self.assertFalse(report.battery_intelligence["report"]["hardware_observed"])
        self.assertFalse(report.policy_evaluation["report"]["hardware_observed"])
        self.assertFalse(provenance["overall"]["hardware_validated"])
        self.assertTrue(provenance["overall"]["synthetic_fixture_present"])
        self.assertIn("synthetic_fixture", " ".join(report.warnings_and_limitations))

    def test_missing_baseline_is_explicit_and_not_fabricated(self):
        report = analyze_report(
            make_manifest(),
            preferences=UserPreferences(profile="battery_saver"),
        )

        self.assertEqual(report.overall_status, PIPELINE_PARTIAL)
        baseline = report.baseline_analysis
        self.assertEqual(baseline["status"], "unavailable")
        self.assertIsNone(baseline["dataset_report"])
        self.assertIsNone(baseline["comparison"])
        self.assertIsNone(baseline["eligibility_status"])
        self.assertIn("fabricated", baseline["reason"])
        self.assertEqual(report.battery_intelligence["status"], "evaluated")
        self.assertEqual(report.policy_evaluation["decision_status"], "recommendation")
        self.assertIn(baseline["reason"], report.warnings_and_limitations)

    def test_partial_intelligence_results_preserve_missing_values(self):
        candidate = make_manifest(
            include_energy_now=False,
            include_energy_full=False,
            include_design=False,
        )
        report = analyze_report(
            candidate,
            preferences=UserPreferences(profile="battery_saver"),
        )

        self.assertEqual(report.overall_status, PIPELINE_PARTIAL)
        self.assertTrue(report.validation_results["candidate"]["valid"])
        intelligence = report.battery_intelligence["report"]
        self.assertTrue(intelligence["assessment"]["valid"])
        self.assertEqual(intelligence["runtime"]["status"], "insufficient_evidence")
        primary = intelligence["primary_condition"]
        self.assertIsNone(primary["energy_now_wh"])
        self.assertIsNone(primary["energy_full_wh"])
        self.assertIsNone(primary["energy_design_wh"])
        self.assertIn("missing_energy_now", primary["flags"])
        self.assertIn("missing_energy_full", primary["flags"])
        self.assertEqual(report.policy_evaluation["decision_status"], "recommendation")
        self.assertFalse(report.policy_evaluation["execution_performed"])

    def test_policy_deferral_for_insufficient_synthetic_evidence(self):
        report = analyze_report(make_manifest())

        self.assertEqual(report.overall_status, PIPELINE_DEFERRED)
        self.assertEqual(report.battery_intelligence["evidence_quality"], "low")
        policy_section = report.policy_evaluation
        self.assertEqual(policy_section["status"], "evaluated")
        self.assertEqual(policy_section["decision_status"], "deferred")
        self.assertEqual(
            policy_section["decision_code"],
            "policy.evidence.insufficient_for_profile",
        )
        policy_report = policy_section["report"]
        self.assertIn(
            "evidence_requirement_not_met",
            [item["reason_code"] for item in policy_report["rejected_actions"]],
        )
        self.assertIn(
            "conflict.evidence_requirement",
            [item["code"] for item in policy_report["conflicts"]],
        )
        self.assertFalse(policy_report["execution_performed"])
        self.assertFalse(policy_report["decision"]["execution_performed"])

    def test_unsupported_policy_action_is_rejected_and_deferred(self):
        report = analyze_report(
            make_manifest(),
            preferences=UserPreferences(profile="battery_saver"),
            constraints=OperatingConstraints(supported_actions=()),
        )

        self.assertEqual(report.overall_status, PIPELINE_DEFERRED)
        policy_section = report.policy_evaluation
        self.assertEqual(policy_section["decision_status"], "deferred")
        self.assertEqual(
            policy_section["decision_code"],
            "policy.constraints.action_not_supported",
        )
        policy_report = policy_section["report"]
        self.assertIn(
            "action_not_supported_by_constraints",
            [item["reason_code"] for item in policy_report["rejected_actions"]],
        )
        self.assertIn(
            "constraint.action_not_supported",
            [item["code"] for item in policy_report["conflicts"]],
        )
        self.assertFalse(report.execution_performed)


class ReportStatusAndInputTests(unittest.TestCase):
    def test_unavailable_evidence_for_insufficient_sampling(self):
        candidate = make_manifest(levels=(80,), energies=(20.0,))
        report = analyze_report(candidate)

        self.assertEqual(report.overall_status, PIPELINE_UNAVAILABLE_EVIDENCE)
        self.assertTrue(report.validation_results["candidate"]["valid"])
        self.assertEqual(report.sampling_quality["candidate"]["overall"], "insufficient")
        self.assertFalse(
            report.sampling_quality["candidate"]["sampling"][
                "sufficient_for_meaningful_analysis"
            ]
        )
        self.assertFalse(report.execution_performed)
        self.assertIn(report.overall_status, PIPELINE_STATUSES)

    def test_invalid_request_structure_returns_invalid_report(self):
        report = build_report_from_request(
            {"schema_version": 1, "preferences": {"profile": 123}}
        )

        self.assertEqual(report.overall_status, PIPELINE_INVALID_INPUT)
        self.assertFalse(report.input_metadata["request_valid"])
        errors = report.input_metadata["input_errors"]
        self.assertTrue(any("candidate" in error for error in errors))
        self.assertTrue(any("preferences" in error for error in errors))
        self.assertIsNone(report.validation_results["candidate"])
        self.assertIsNone(report.battery_intelligence["report"])
        self.assertIsNone(report.policy_evaluation["report"])
        self.assertFalse(report.execution_performed)
        self.assertFalse(report.to_dict()["policy_evaluation"]["execution_performed"])
        self.assertIn("invalid input", " ".join(report.warnings_and_limitations).lower())

    def test_invalid_request_schema_and_unknown_fields(self):
        for payload in (
            "not-an-object",
            {"candidate": make_manifest()},
            {"schema_version": 2, "candidate": make_manifest()},
            {"schema_version": 1, "candidate": make_manifest(), "unexpected": True},
        ):
            with self.subTest(payload_type=type(payload).__name__):
                report = build_report_from_request(payload)
                self.assertEqual(report.overall_status, PIPELINE_INVALID_INPUT)
                self.assertFalse(report.execution_performed)

    def test_deterministic_serialization_and_request_equivalence(self):
        candidate = make_fixture_wrapper(RUN_ID_CANDIDATE, base_minute=3)
        baselines = baseline_fixture_wrappers()
        request = {
            "schema_version": 1,
            "candidate": candidate,
            "baseline_runs": baselines,
            "preferences": {"profile": "battery_saver"},
            "baseline_requirements": {"maximum_missing_data_percentage": 50.0},
        }
        request_snapshot = copy.deepcopy(request)

        via_request = build_report_from_request(request)
        repeat = build_report_from_request(request)
        direct = analyze_report(
            candidate,
            baseline_runs=baselines,
            requirements=raw_fixture_requirements(),
            preferences=UserPreferences(profile="battery_saver"),
        )

        self.assertEqual(request, request_snapshot)
        self.assertEqual(via_request.to_dict(), repeat.to_dict())
        self.assertEqual(via_request.to_dict(), direct.to_dict())
        self.assertEqual(report_to_json(via_request), report_to_json(repeat))
        self.assertEqual(report_to_json(via_request), report_to_json(direct))
        self.assertTrue(report_to_json(via_request).endswith("\n"))
        json.loads(report_to_json(via_request))
        self.assertEqual(via_request.overall_status, PIPELINE_SUCCESSFUL)
        self.assertFalse(via_request.execution_performed)

    def test_all_statuses_and_explicit_no_execution_guarantees(self):
        reports = [
            analyze_report(
                make_fixture_wrapper(RUN_ID_CANDIDATE, base_minute=3),
                baseline_runs=baseline_fixture_wrappers(),
                requirements=raw_fixture_requirements(),
                preferences=UserPreferences(profile="battery_saver"),
            ),
            analyze_report(
                make_manifest(),
                preferences=UserPreferences(profile="battery_saver"),
            ),
            analyze_report(make_manifest()),
            analyze_report(make_manifest(levels=(150, 79, 78))),
            analyze_report(make_manifest(levels=(80,), energies=(20.0,))),
        ]
        self.assertEqual(
            {report.overall_status for report in reports},
            set(PIPELINE_STATUSES),
        )
        for report in reports:
            self.assertTrue(report.read_only)
            self.assertTrue(report.advisory_only)
            self.assertFalse(report.execution_performed)
            self.assertFalse(report.hardware_validated)
            payload = report.to_dict()
            self.assertFalse(payload["execution_performed"])
            policy_section = report.policy_evaluation
            self.assertFalse(policy_section.get("execution_performed", False))
            policy_payload = policy_section.get("report")
            if isinstance(policy_payload, dict):
                self.assertFalse(policy_payload["execution_performed"])
                if isinstance(policy_payload.get("decision"), dict):
                    self.assertFalse(policy_payload["decision"]["execution_performed"])


class ReportingHardeningTests(unittest.TestCase):
    def test_public_exports_and_pyproject_entrypoint_metadata(self):
        import batteryos.reporting as reporting_module
        from batteryos.cli.report_cli import main as report_main

        for name in reporting_module.__all__:
            self.assertTrue(hasattr(reporting_module, name), name)
        self.assertTrue(callable(report_main))

        pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
        text = pyproject.read_text(encoding="utf-8")
        self.assertIn('"batteryos.reporting"', text)
        self.assertIn('battery-report = "batteryos.cli.report_cli:main"', text)

    def test_wrong_input_types_and_missing_required_fields(self):
        cases = [
            ("non_mapping_candidate", lambda: analyze_report(["not", "mapping"])),
            (
                "baseline_runs_not_sequence",
                lambda: analyze_report(make_manifest(), baseline_runs="bad"),
            ),
            ("empty_candidate_mapping", lambda: analyze_report({})),
            (
                "request_candidate_list",
                lambda: build_report_from_request(
                    {"schema_version": 1, "candidate": []}
                ),
            ),
            (
                "unknown_explicit_kind",
                lambda: analyze_report({"kind": "unknown-kind"}),
            ),
        ]
        fixture = make_fixture_wrapper()
        for field in ("run_id", "test_name", "workload", "records"):
            cases.append(
                (
                    f"fixture_missing_{field}",
                    lambda fixture=fixture, field=field: analyze_report(
                        {key: value for key, value in fixture.items() if key != field}
                    ),
                )
            )
        bad_records = copy.deepcopy(fixture)
        bad_records["records"] = "not-a-list"
        cases.append(("fixture_records_wrong_type", lambda: analyze_report(bad_records)))

        for name, builder in cases:
            with self.subTest(case=name):
                report = builder()
                self.assertEqual(report.overall_status, PIPELINE_INVALID_INPUT)
                self.assertFalse(report.execution_performed)
                self.assertTrue(report.input_metadata["input_errors"])

    def test_schema_version_must_be_exact_integer(self):
        for schema_version in (1.0, True, "1", 2, None):
            with self.subTest(schema_version=schema_version):
                report = build_report_from_request(
                    {
                        "schema_version": schema_version,
                        "candidate": make_manifest(),
                    }
                )
                self.assertEqual(report.overall_status, PIPELINE_INVALID_INPUT)
                self.assertTrue(
                    any(
                        "schema_version" in error
                        for error in report.input_metadata["input_errors"]
                    )
                )


    def test_malformed_nested_configuration_returns_invalid_report(self):
        candidate = make_manifest()
        config_cases = [
            ("preferences_not_object", {"preferences": []}),
            (
                "preferences_unknown_field",
                {"preferences": {"profile": "balanced", "extra": 1}},
            ),
            (
                "preferences_bad_bool",
                {"preferences": {"battery_saver_requested": "yes"}},
            ),
            ("preferences_bad_profile", {"preferences": {"profile": 123}}),
            ("constraints_not_object", {"constraints": "bad"}),
            (
                "constraints_actions_string",
                {"constraints": {"supported_actions": "balanced_advisory"}},
            ),
            (
                "constraints_bad_item",
                {"constraints": {"supported_profiles": ["balanced", 1]}},
            ),
            ("requirements_unknown_field", {"baseline_requirements": {"unknown": 1}}),
            (
                "requirements_min_runs",
                {"baseline_requirements": {"minimum_independent_runs": 0}},
            ),
            (
                "requirements_missing_pct",
                {"baseline_requirements": {"maximum_missing_data_percentage": 101}},
            ),
            (
                "requirements_quality_value",
                {"baseline_requirements": {"allowed_run_quality": ["great"]}},
            ),
            (
                "requirements_quality_empty",
                {"baseline_requirements": {"allowed_run_quality": []}},
            ),
            (
                "requirements_condition_field",
                {"baseline_requirements": {"required_condition_fields": ["not_a_condition"]}},
            ),
            (
                "requirements_metric",
                {"baseline_requirements": {"variability_metrics": ["not_a_metric"]}},
            ),
            (
                "requirements_condition_policy_negative",
                {
                    "baseline_requirements": {
                        "condition_policy": {"duration_relative_tolerance": -0.1}
                    }
                },
            ),
            (
                "requirements_condition_policy_not_object",
                {"baseline_requirements": {"condition_policy": []}},
            ),
            ("intelligence_unknown_field", {"intelligence_thresholds": {"unknown": 1}}),
            (
                "intelligence_negative",
                {"intelligence_thresholds": {"baseline_power_warning_percent": -1}},
            ),
            (
                "intelligence_min_samples",
                {"intelligence_thresholds": {"minimum_samples_for_assessment": 0}},
            ),
            (
                "policy_percentage",
                {"policy_thresholds": {"low_battery_activate_percent": 150}},
            ),
            (
                "policy_persistence",
                {"policy_thresholds": {"minimum_persistence_evaluations": 0}},
            ),
            ("policy_unknown_field", {"policy_thresholds": {"unknown": 1}}),
        ]
        for name, extra in config_cases:
            with self.subTest(case=name):
                payload = {"schema_version": 1, "candidate": candidate}
                payload.update(extra)
                report = build_report_from_request(payload)
                self.assertEqual(report.overall_status, PIPELINE_INVALID_INPUT)
                self.assertTrue(report.input_metadata["input_errors"])
                self.assertFalse(report.execution_performed)
                json.loads(report_to_json(report))

    def test_non_string_mapping_keys_do_not_crash_input_validation(self):
        payload = {"schema_version": 1, "candidate": make_manifest(), 1: "extra"}
        report = build_report_from_request(payload)
        self.assertEqual(report.overall_status, PIPELINE_INVALID_INPUT)
        self.assertTrue(
            any("unknown field" in error for error in report.input_metadata["input_errors"])
        )

        config_payload = {
            "schema_version": 1,
            "candidate": make_manifest(),
            "preferences": {1: "bad"},
        }
        report = build_report_from_request(config_payload)
        self.assertEqual(report.overall_status, PIPELINE_INVALID_INPUT)
        json.loads(report_to_json(report))


    def test_non_finite_and_huge_numeric_configuration(self):
        candidate = make_manifest()
        numeric_fields = (
            ("baseline_requirements", "maximum_missing_data_percentage"),
            ("intelligence_thresholds", "baseline_power_warning_percent"),
            ("policy_thresholds", "high_temperature_activate_c"),
        )
        for raw in (float("nan"), float("inf"), float("-inf"), 10**1000):
            for section, field_name in numeric_fields:
                with self.subTest(raw=repr(raw)[:20], section=section):
                    report = build_report_from_request(
                        {
                            "schema_version": 1,
                            "candidate": candidate,
                            section: {field_name: raw},
                        }
                    )
                    self.assertEqual(report.overall_status, PIPELINE_INVALID_INPUT)
                    self.assertTrue(
                        any(
                            "finite number" in error
                            for error in report.input_metadata["input_errors"]
                        )
                    )
                    json.loads(report_to_json(report))

        candidate_with_nan = make_manifest()
        candidate_with_nan["environment"]["custom_nan"] = float("nan")
        fixture_with_nan = make_fixture_wrapper()
        fixture_with_nan["records"][0]["measurements"]["battery_percent"] = float("nan")
        baseline_with_inf = make_manifest(RUN_ID_BASELINES[0], base_minute=0)
        baseline_with_inf["custom_inf"] = float("inf")
        candidate_with_huge = make_manifest()
        candidate_with_huge["environment"]["huge"] = 10**1000

        evidence_cases = [
            (
                "candidate_environment_nan",
                lambda: analyze_report(candidate_with_nan),
                "non-finite number",
            ),
            (
                "fixture_measurement_nan",
                lambda: analyze_report(fixture_with_nan),
                "non-finite number",
            ),
            (
                "baseline_extra_inf",
                lambda: analyze_report(
                    make_manifest(RUN_ID_CANDIDATE, base_minute=3),
                    baseline_runs=[baseline_with_inf],
                    preferences=UserPreferences(profile="battery_saver"),
                ),
                "non-finite number",
            ),
            (
                "candidate_environment_huge",
                lambda: analyze_report(candidate_with_huge),
                "out-of-range integer",
            ),
        ]
        for name, builder, expected_error in evidence_cases:
            with self.subTest(case=name):
                report = builder()
                self.assertEqual(report.overall_status, PIPELINE_INVALID_INPUT)
                self.assertTrue(
                    any(
                        expected_error in error
                        for error in report.input_metadata["input_errors"]
                    )
                )
                json.loads(report_to_json(report))

    def test_direct_api_rejects_invalid_typed_configuration(self):
        candidate = make_manifest()
        cases = [
            (
                "requirements_nan",
                {
                    "requirements": BaselineRequirements(
                        maximum_missing_data_percentage=float("nan")
                    )
                },
            ),
            (
                "requirements_negative",
                {"requirements": BaselineRequirements(minimum_independent_runs=0)},
            ),
            (
                "intelligence_inf",
                {
                    "intelligence_thresholds": IntelligenceThresholds(
                        baseline_power_warning_percent=float("inf")
                    )
                },
            ),
            (
                "policy_nan",
                {
                    "policy_thresholds": PolicyThresholds(
                        high_temperature_activate_c=float("nan")
                    )
                },
            ),
            ("preferences_wrong_type", {"preferences": UserPreferences(profile=123)}),
            (
                "constraints_wrong_type",
                {"constraints": OperatingConstraints(supported_actions="balanced_advisory")},
            ),
            (
                "previous_state_negative",
                {"previous_state": PolicyState(consecutive_active=-1)},
            ),
            ("wrong_config_class", {"requirements": "not-a-config"}),
        ]
        for name, kwargs in cases:
            with self.subTest(case=name):
                with self.assertRaises(ValueError):
                    analyze_report(candidate, **kwargs)

    def test_serialization_rejects_non_finite_values_and_uncopyable_input_returns_invalid_report(self):
        for value in (float("nan"), float("inf"), float("-inf")):
            with self.subTest(value=repr(value)):
                with self.assertRaises(ValueError):
                    report_to_json({"value": value})

        class Uncopyable:
            def __deepcopy__(self, memo):
                raise TypeError("cannot copy")

        candidate = make_manifest()
        candidate["environment"]["custom"] = Uncopyable()
        report = analyze_report(candidate)
        self.assertEqual(report.overall_status, PIPELINE_INVALID_INPUT)
        self.assertTrue(
            any(
                "could not be copied safely" in error
                for error in report.input_metadata["input_errors"]
            )
        )
        self.assertFalse(report.execution_performed)


    def test_unknown_provenance_is_preserved_without_promotion(self):
        report = analyze_report(
            make_manifest(provenance="unknown"),
            preferences=UserPreferences(profile="battery_saver"),
        )

        self.assertEqual(report.overall_status, PIPELINE_PARTIAL)
        candidate_provenance = report.evidence_provenance["candidate"]
        self.assertEqual(candidate_provenance["measurement_class"], "unknown")
        self.assertEqual(candidate_provenance["record_sources"], ["unknown"])
        self.assertEqual(candidate_provenance["field_provenance_classes"], ["unknown"])
        self.assertFalse(candidate_provenance["hardware_observed"])
        self.assertFalse(report.evidence_provenance["overall"]["hardware_observed"])
        self.assertFalse(
            report.evidence_provenance["overall"]["synthetic_fixture_present"]
        )
        self.assertFalse(report.battery_intelligence["report"]["hardware_observed"])
        self.assertEqual(
            report.battery_intelligence["report"]["measurement_class"], "unknown"
        )
        self.assertFalse(report.policy_evaluation["report"]["hardware_observed"])
        self.assertEqual(
            report.policy_evaluation["report"]["measurement_class"], "unknown"
        )

    def test_input_immutability_for_manifest_and_nested_configuration(self):
        candidate = make_manifest()
        baselines = [
            make_manifest(run_id, base_minute=index)
            for index, run_id in enumerate(RUN_ID_BASELINES)
        ]
        request = {
            "schema_version": 1,
            "candidate": candidate,
            "baseline_runs": baselines,
            "preferences": {
                "profile": "battery_saver",
                "battery_saver_requested": True,
            },
            "constraints": {
                "supported_actions": [
                    "energy_saving_advisory",
                    "balanced_advisory",
                    "performance_advisory",
                    "conservative_caution",
                ],
                "supported_profiles": [
                    "battery_saver",
                    "balanced",
                    "performance",
                ],
                "require_kernel_reported_for_safety": False,
            },
            "baseline_requirements": {
                "minimum_independent_runs": 1,
                "maximum_missing_data_percentage": 50.0,
                "allowed_run_quality": ["acceptable"],
                "required_condition_fields": [
                    "workload_name",
                    "measurement_class",
                    "ac_connected_at_start",
                    "charging_at_start",
                    "sampling_interval_seconds",
                    "duration_seconds",
                ],
            },
        }
        request_snapshot = copy.deepcopy(request)
        report = build_report_from_request(request)
        self.assertEqual(request, request_snapshot)
        self.assertEqual(report.overall_status, PIPELINE_SUCCESSFUL)

        manifest_snapshot = copy.deepcopy(candidate)
        analyze_report(candidate)
        self.assertEqual(candidate, manifest_snapshot)

    def test_invalid_baseline_manifest_marks_baseline_analysis_incomplete(self):
        candidate = make_manifest(RUN_ID_CANDIDATE, base_minute=4)
        baselines = [
            make_manifest(run_id, base_minute=index)
            for index, run_id in enumerate(RUN_ID_BASELINES)
        ]
        invalid_baseline = make_manifest(
            "55555555-5555-4555-8555-555555555555",
            base_minute=4,
            levels=(150, 79, 78),
        )
        report = analyze_report(
            candidate,
            baseline_runs=baselines + [invalid_baseline],
            preferences=UserPreferences(profile="battery_saver"),
        )

        self.assertEqual(report.overall_status, PIPELINE_PARTIAL)
        baseline = report.baseline_analysis
        self.assertEqual(baseline["status"], "evaluated")
        self.assertFalse(baseline["complete"])
        self.assertEqual(baseline["invalid_benchmark_manifest_count"], 1)
        self.assertEqual(baseline["skipped_invalid_fixture_count"], 0)
        self.assertEqual(len(report.validation_results["baseline_runs"]), 4)
        self.assertFalse(report.validation_results["baseline_runs"][-1]["valid"])
        self.assertTrue(
            any(
                "benchmark manifests failed Phase 1 validation" in warning
                for warning in report.warnings_and_limitations
            )
        )
        dataset_report = baseline["dataset_report"]
        self.assertEqual(len(dataset_report["excluded_runs"]), 1)
        self.assertIn(
            report.baseline_analysis["comparison_status"],
            {"identical", "compatible"},
        )


# HARDENING_TESTS_CONTINUE



class ReportCliTests(unittest.TestCase):
    def _run_cli(self, arguments):
        from batteryos.cli.report_cli import main as report_main

        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch("sys.argv", ["battery-report", *arguments]), contextlib.redirect_stdout(
            stdout
        ), contextlib.redirect_stderr(stderr):
            exit_code = report_main()
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def test_cli_reads_explicit_fixture_files_and_emits_machine_json(self):
        candidate = make_manifest(RUN_ID_CANDIDATE, base_minute=3)
        baselines = [
            make_manifest(run_id, base_minute=index)
            for index, run_id in enumerate(RUN_ID_BASELINES)
        ]
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            input_path = root / "request.json"
            input_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "candidate": candidate,
                        "preferences": {"profile": "battery_saver"},
                    }
                ),
                encoding="utf-8",
            )
            baseline_paths = []
            for index, baseline in enumerate(baselines):
                path = root / f"baseline-{index}.json"
                path.write_text(json.dumps(baseline), encoding="utf-8")
                baseline_paths.append(path)
            arguments = ["--input", str(input_path)]
            for path in baseline_paths:
                arguments.extend(["--baseline-run", str(path)])
            exit_code, stdout, stderr = self._run_cli(arguments)

        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr, "")
        payload = json.loads(stdout)
        self.assertEqual(payload["overall_status"], PIPELINE_SUCCESSFUL)
        self.assertFalse(payload["execution_performed"])
        self.assertEqual(
            payload["input_metadata"]["candidate"]["input_kind"], "benchmark_manifest"
        )
        self.assertEqual(payload["input_metadata"]["baseline"]["run_count"], 3)

    def test_cli_partial_deferred_unavailable_and_invalid_telemetry_exit_codes(self):
        cases = [
            (
                "partial",
                {
                    "schema_version": 1,
                    "candidate": make_manifest(),
                    "preferences": {"profile": "battery_saver"},
                },
                PIPELINE_PARTIAL,
                0,
            ),
            (
                "deferred",
                {"schema_version": 1, "candidate": make_manifest()},
                PIPELINE_DEFERRED,
                0,
            ),
            (
                "unavailable",
                {
                    "schema_version": 1,
                    "candidate": make_manifest(levels=(80,), energies=(20.0,)),
                },
                PIPELINE_UNAVAILABLE_EVIDENCE,
                2,
            ),
            (
                "invalid_telemetry",
                {
                    "schema_version": 1,
                    "candidate": make_manifest(levels=(150, 79, 78)),
                },
                PIPELINE_INVALID_INPUT,
                2,
            ),
        ]
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            for name, payload, expected_status, expected_exit in cases:
                with self.subTest(case=name):
                    path = root / f"{name}.json"
                    path.write_text(json.dumps(payload), encoding="utf-8")
                    exit_code, stdout, stderr = self._run_cli(
                        ["--input", str(path)]
                    )
                    self.assertEqual(exit_code, expected_exit)
                    self.assertEqual(stderr, "")
                    report = json.loads(stdout)
                    self.assertEqual(report["overall_status"], expected_status)
                    self.assertFalse(report["execution_performed"])

    def test_cli_argument_and_encoding_errors_use_structured_stderr(self):
        exit_code, stdout, stderr = self._run_cli([])
        self.assertEqual(exit_code, 2)
        self.assertEqual(stdout, "")
        self.assertIn("arguments:", json.loads(stderr)["error"])
        self.assertNotIn("Traceback", stderr)

        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            valid_path = root / "valid.json"
            valid_path.write_text(
                json.dumps({"schema_version": 1, "candidate": make_manifest()}),
                encoding="utf-8",
            )
            exit_code, stdout, stderr = self._run_cli(
                ["--input", str(valid_path), "--unknown"]
            )
            self.assertEqual(exit_code, 2)
            self.assertEqual(stdout, "")
            self.assertIn("arguments:", json.loads(stderr)["error"])
            self.assertNotIn("Traceback", stderr)

            invalid_encoding = root / "invalid-utf8.json"
            invalid_encoding.write_bytes(b"\xff\xfe\xfa")
            exit_code, stdout, stderr = self._run_cli(
                ["--input", str(invalid_encoding)]
            )
            self.assertEqual(exit_code, 2)
            self.assertEqual(stdout, "")
            self.assertIn("cannot read input file", json.loads(stderr)["error"])
            self.assertNotIn("Traceback", stderr)

            invalid_config = root / "invalid-config.json"
            invalid_config.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "candidate": make_manifest(),
                        "preferences": {"profile": 123},
                    }
                ),
                encoding="utf-8",
            )
            exit_code, stdout, stderr = self._run_cli(
                ["--input", str(invalid_config)]
            )
            self.assertEqual(exit_code, 2)
            self.assertEqual(stderr, "")
            report = json.loads(stdout)
            self.assertEqual(report["overall_status"], PIPELINE_INVALID_INPUT)
            self.assertTrue(
                any(
                    "preferences" in error
                    for error in report["input_metadata"]["input_errors"]
                )
            )

    def test_cli_unexpected_internal_exception_is_distinguishable(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            path = root / "valid.json"
            path.write_text(
                json.dumps({"schema_version": 1, "candidate": make_manifest()}),
                encoding="utf-8",
            )
            with patch(
                "batteryos.cli.report_cli.build_report_from_request",
                side_effect=RuntimeError("boom"),
            ):
                exit_code, stdout, stderr = self._run_cli(
                    ["--input", str(path)]
                )

        self.assertEqual(exit_code, 1)
        self.assertEqual(stdout, "")
        error_payload = json.loads(stderr)
        self.assertIn("report processing failed", error_payload["error"])
        self.assertIn("RuntimeError", error_payload["error"])
        self.assertNotIn("Traceback", stderr)

    def test_cli_invalid_file_and_invalid_request_exit_nonzero(self):
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            missing = root / "missing.json"
            exit_code, stdout, stderr = self._run_cli(["--input", str(missing)])
            self.assertEqual(exit_code, 2)
            self.assertEqual(stdout, "")
            self.assertIn("cannot read input file", json.loads(stderr)["error"])

            malformed = root / "malformed.json"
            malformed.write_text("{not valid json", encoding="utf-8")
            exit_code, stdout, stderr = self._run_cli(["--input", str(malformed)])
            self.assertEqual(exit_code, 2)
            self.assertEqual(stdout, "")
            self.assertIn("invalid JSON", json.loads(stderr)["error"])

            invalid_request = root / "invalid-request.json"
            invalid_request.write_text(
                json.dumps({"schema_version": 1}), encoding="utf-8"
            )
            exit_code, stdout, stderr = self._run_cli(
                ["--input", str(invalid_request)]
            )
            self.assertEqual(exit_code, 2)
            self.assertEqual(stderr, "")
            payload = json.loads(stdout)
            self.assertEqual(payload["overall_status"], PIPELINE_INVALID_INPUT)
            self.assertFalse(payload["execution_performed"])
            self.assertTrue(
                any(
                    "candidate" in error
                    for error in payload["input_metadata"]["input_errors"]
                )
            )


if __name__ == "__main__":
    unittest.main()
