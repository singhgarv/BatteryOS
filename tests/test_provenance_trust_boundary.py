"""R2.3 adversarial tests for the provenance trust boundary."""

import contextlib
import copy
from datetime import datetime, timedelta, timezone
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from batteryos.cli.capture_cli import main as capture_main
from batteryos.integration import (
    bridge_capture_to_report,
    capture_to_json,
    validate_capture_bundle,
)
from batteryos.baseline import BaselineRequirements
from batteryos.policy import OperatingConstraints, UserPreferences
from batteryos.reporting import (
    ATTESTATION_STATUS_UNAVAILABLE,
    PIPELINE_INVALID_INPUT,
    TRUST_LEVEL_EXTERNAL_CLAIM,
    TRUST_LEVEL_TRUSTED_HOST_ATTESTATION,
    TRUST_LEVEL_VALIDATED_CLASSIFICATION,
    TRUST_LEVELS,
    analyze_report,
    build_report_from_request,
    inspect_external_claims,
    report_to_json,
)
from batteryos.telemetry.linux_validation import RawTelemetryRecord, DeviceIdentity

RUN_ID_CANDIDATE = "11111111-1111-4111-8111-111111111111"
RUN_ID_BASELINE = "22222222-2222-4222-8222-222222222222"
CAPTURE_ID = "44444444-4444-4444-8444-444444444444"
BASE_TIMES = (
    "2026-10-22T12:00:00Z",
    "2026-10-22T12:00:10Z",
    "2026-10-22T12:00:20Z",
)


def _timestamp(base, index, interval=10.0):
    return (
        (base + timedelta(seconds=interval * index))
        .isoformat()
        .replace("+00:00", "Z")
    )


def make_manifest(
    run_id=RUN_ID_CANDIDATE,
    *,
    base_minute=0,
    provenance="synthetic_fixture",
    temperature=40.0,
    levels=(80, 79, 78),
    energies=(20.0, 19.9, 19.8),
):
    base = datetime(2026, 10, 22, 12, base_minute, 0, tzinfo=timezone.utc)
    samples = []
    for index, level in enumerate(levels):
        battery = {
            "battery_level": level,
            "battery_health": 63.5,
            "charging": False,
            "ac_connected": False,
            "energy_now_wh": energies[index] if index < len(energies) else energies[-1],
            "energy_full_wh": 24.0,
            "energy_design_wh": 37.8,
            "voltage_v": 12.0,
            "current_a": 1.0,
            "power_w": 12.0,
            "measurement_provenance": {
                "battery_level": provenance,
                "battery_health": provenance,
                "energy_now_wh": provenance,
                "energy_full_wh": provenance,
                "energy_design_wh": provenance,
                "power_w": provenance,
            },
        }
        samples.append(
            {
                "schema_version": 1,
                "timestamp": _timestamp(base, index),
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
        )
    environment = {
        "platform": "linux",
        "distribution": "fixture",
        "kernel_version": "fixture",
        "python_version": "3.11",
        "batteryos_version": "0.1.0",
        "ambient_temperature_c": 25.0,
    }
    return {
        "schema_version": 1,
        "run_id": run_id,
        "state": "completed",
        "start_timestamp": samples[0]["timestamp"],
        "end_timestamp": samples[-1]["timestamp"],
        "test_name": "provenance-trust-fixture",
        "workload": {
            "name": "idle",
            "description": "fixture workload",
            "execution": "observe_only",
            "start_timestamp": samples[0]["timestamp"],
            "end_timestamp": samples[-1]["timestamp"],
        },
        "initial_battery_state": copy.deepcopy(samples[0]["battery"]),
        "final_battery_state": copy.deepcopy(samples[-1]["battery"]),
        "telemetry_samples": samples,
        "configuration": {
            "telemetry_schema_version": 1,
            "telemetry_interval_seconds": 10.0,
        },
        "environment": environment,
        "data_errors": [],
    }


def make_fixture_wrapper(*, provenance="fixture"):
    records = []
    for index in range(3):
        records.append(
            {
                "device": {
                    "device_id": "usb-battery-01",
                    "transport": "usb",
                    "device_kind": "battery",
                },
                "timestamp": BASE_TIMES[index],
                "measurements": {
                    "battery_percent": 80 - index,
                    "battery_health_percent": 63.5,
                    "energy_now_wh": 20.0 - index * 0.1,
                    "energy_full_wh": 24.0,
                    "energy_design_wh": 37.8,
                    "voltage_v": 12.0,
                    "current_a": 1.0,
                    "power_w": 12.0,
                    "temperature_c": 40.0,
                    "charging": False,
                    "ac_connected": False,
                },
                "source": {
                    "record_source": provenance,
                    "measurement_provenance": {},
                },
            }
        )
    return {
        "kind": "linux_telemetry_fixture",
        "run_id": RUN_ID_CANDIDATE,
        "test_name": "provenance-trust-fixture",
        "description": "fixture wrapper for trust tests",
        "workload": "idle",
        "interval_seconds": 10.0,
        "records": records,
        "environment": {"ambient_temperature_c": 25.0},
    }


def make_capture_bundle(**overrides):
    source = {
        "source_id": "battery-1",
        "role": "battery",
        "status": "supplied",
        "provenance": "fixture",
        "transport": "usb",
        "device_kind": "battery",
        "source_root": "/fixture/root/battery-1",
        "units": {},
        "attributes": {"capacity": "capacity"},
        "issues": [],
    }
    record = {
        "source_id": "battery-1",
        "status": "valid",
        "provenance": "fixture",
        "timestamp": BASE_TIMES[0],
        "measurements": {
            "battery_percent": 80.0,
            "energy_now_wh": 20.0,
            "energy_full_wh": 24.0,
            "energy_design_wh": 37.8,
            "voltage_v": 12.0,
            "current_a": 1.0,
            "power_w": 12.0,
            "temperature_c": 40.0,
            "charging": False,
            "ac_connected": False,
        },
        "units": {},
        "field_provenance": {},
        "issues": [],
    }
    bundle = {
        "kind": "batteryos_linux_capture",
        "schema_version": 1,
        "capture_id": CAPTURE_ID,
        "capture_origin": "fixture",
        "provenance": "fixture",
        "status": "complete",
        "capture_metadata": {"test_name": "fixture-idle", "workload": "idle"},
        "sampling_interval_seconds": 10.0,
        "sources": [source],
        "records": [
            record,
            dict(record, timestamp=BASE_TIMES[1]),
            dict(record, timestamp=BASE_TIMES[2]),
        ],
        "capture_issues": [],
    }
    bundle.update(overrides)
    return bundle


def assert_no_trusted_host(test, report):
    trust = report.evidence_provenance["provenance_trust"]
    test.assertEqual(trust["trust_level"], TRUST_LEVEL_EXTERNAL_CLAIM)
    test.assertEqual(trust["classification_status"], TRUST_LEVEL_VALIDATED_CLASSIFICATION)
    test.assertEqual(trust["attestation_status"], ATTESTATION_STATUS_UNAVAILABLE)
    test.assertFalse(trust["trusted_host_observation"])
    test.assertFalse(trust["hardware_observed"])
    test.assertFalse(trust["hardware_access_performed"])
    test.assertFalse(trust["hardware_validated"])
    candidate = report.evidence_provenance["candidate"]
    test.assertFalse(candidate["hardware_observed"])
    test.assertFalse(candidate["hardware_validated"])
    test.assertEqual(candidate["trusted_host_observation"], False)
    test.assertFalse(report.evidence_provenance["overall"]["hardware_observed"])
    test.assertFalse(report.evidence_provenance["overall"]["hardware_access_performed"])
    test.assertFalse(report.evidence_provenance["overall"]["trusted_host_observation"])
    test.assertFalse(report.hardware_validated)
    if report.battery_intelligence.get("report"):
        test.assertFalse(report.battery_intelligence["report"]["hardware_observed"])
        test.assertFalse(report.battery_intelligence["report"]["hardware_validated"])
    if report.policy_evaluation.get("report"):
        test.assertFalse(report.policy_evaluation["report"]["hardware_observed"])
        test.assertFalse(report.policy_evaluation["report"]["hardware_validated"])


class TrustLevelAndScannerTests(unittest.TestCase):
    def test_trust_levels_are_distinct_and_no_public_trusted_boolean_exists(self):
        import inspect
        from batteryos.reporting import build_external_trust_summary

        self.assertEqual(len(set(TRUST_LEVELS)), len(TRUST_LEVELS))
        self.assertIn(TRUST_LEVEL_EXTERNAL_CLAIM, TRUST_LEVELS)
        self.assertIn(TRUST_LEVEL_VALIDATED_CLASSIFICATION, TRUST_LEVELS)
        self.assertIn(TRUST_LEVEL_TRUSTED_HOST_ATTESTATION, TRUST_LEVELS)
        signature = inspect.signature(build_external_trust_summary)
        self.assertNotIn("trusted", signature.parameters)
        summary = build_external_trust_summary()
        self.assertEqual(summary["trust_level"], TRUST_LEVEL_EXTERNAL_CLAIM)
        self.assertFalse(summary["trusted_host_observation"])
        self.assertEqual(summary["attestation_status"], ATTESTATION_STATUS_UNAVAILABLE)
        self.assertFalse(summary["hardware_observed"])
        self.assertFalse(summary["hardware_validated"])

    def test_scanner_detects_nested_host_attestation_and_kernel_claims(self):
        payload = {
            "nested": {
                "host_observed": True,
                "trusted": True,
                "hardware_validated": True,
                "provenance": "kernel_reported",
            },
            "list": [{"record_source": "host_observed"}],
        }
        findings = inspect_external_claims(payload, path="candidate")
        codes = {finding.code for finding in findings}
        self.assertIn("provenance.host_observed_forbidden", codes)
        self.assertIn("provenance.attestation_claim_forbidden", codes)
        self.assertIn("provenance.validation_claim_forbidden", codes)
        self.assertIn("provenance.unverified_kernel_reported", codes)
        self.assertTrue(any(f.path.endswith("nested.provenance") for f in findings))


class FixtureIngestionProtectionTests(unittest.TestCase):
    def test_direct_manifest_kernel_claim_is_quarantined_and_preserved(self):
        manifest = make_manifest(RUN_ID_CANDIDATE, provenance="kernel_reported")
        original = copy.deepcopy(manifest)
        report = analyze_report(
            manifest,
            constraints=OperatingConstraints(require_kernel_reported_for_safety=True),
        )

        self.assertEqual(manifest, original)
        self.assertNotEqual(report.overall_status, PIPELINE_INVALID_INPUT)
        assert_no_trusted_host(self, report)
        candidate = report.evidence_provenance["candidate"]
        self.assertEqual(candidate["measurement_class"], "unknown")
        trust = report.evidence_provenance["provenance_trust"]
        self.assertTrue(trust["claimed_kernel_reported"])
        self.assertTrue(trust["quarantined_kernel_reported"])
        self.assertEqual(trust["original_claimed_provenance_classes"], ["kernel_reported"])
        self.assertTrue(trust["unverified_claims"])
        self.assertEqual(
            trust["unverified_claims"][0]["treatment"], "quarantined_as_unknown"
        )
        self.assertTrue(
            any("quarantined" in warning for warning in report.warnings_and_limitations)
        )
        self.assertEqual(report.battery_intelligence["report"]["measurement_class"], "unknown")
        self.assertEqual(report.policy_evaluation["report"]["measurement_class"], "unknown")
        payload = json.loads(report_to_json(report))
        self.assertFalse(payload["evidence_provenance"]["provenance_trust"]["trusted_host_observation"])
        self.assertTrue(payload["evidence_provenance"]["provenance_trust"]["claimed_kernel_reported"])


    def test_fixture_wrapper_kernel_claim_is_untrusted_and_policy_gate_rejects_it(self):
        wrapper = make_fixture_wrapper()
        keys = (
            "battery_percent",
            "battery_health_percent",
            "energy_now_wh",
            "energy_full_wh",
            "energy_design_wh",
            "voltage_v",
            "current_a",
            "power_w",
            "charging",
            "ac_connected",
        )
        for record in wrapper["records"]:
            record["source"] = {
                "record_source": "kernel_reported",
                "measurement_provenance": {key: "kernel_reported" for key in keys},
            }
        original = copy.deepcopy(wrapper)
        report = analyze_report(
            wrapper,
            constraints=OperatingConstraints(require_kernel_reported_for_safety=True),
        )

        self.assertEqual(wrapper, original)
        assert_no_trusted_host(self, report)
        self.assertEqual(report.evidence_provenance["candidate"]["measurement_class"], "unknown")
        self.assertTrue(report.evidence_provenance["provenance_trust"]["claimed_kernel_reported"])
        self.assertEqual(report.battery_intelligence["report"]["measurement_class"], "unknown")
        self.assertEqual(report.policy_evaluation["report"]["measurement_class"], "unknown")
        self.assertEqual(
            report.policy_evaluation["report"]["decision"]["decision_status"], "deferred"
        )

    def test_host_observed_claims_rejected_direct_and_nested(self):
        cases = []
        manifest = make_manifest()
        manifest["telemetry_samples"][0]["source"]["record_source"] = "host_observed"
        cases.append(("manifest_record_source", manifest))
        nested_manifest = make_manifest()
        nested_manifest["environment"]["nested"] = {"host_observed": True}
        cases.append(("manifest_nested_host", nested_manifest))
        hardware_manifest = make_manifest()
        hardware_manifest["telemetry_samples"][0]["source"]["acquisition"] = {
            "hardware_observed": True
        }
        cases.append(("manifest_hardware_observed", hardware_manifest))
        trusted_manifest = make_manifest()
        trusted_manifest["environment"]["nested"] = {"trusted": True}
        cases.append(("manifest_trusted_flag", trusted_manifest))
        wrapper = make_fixture_wrapper()
        wrapper["records"][0]["source"]["record_source"] = "host_observed"
        cases.append(("fixture_record_source", wrapper))
        nested_wrapper = make_fixture_wrapper()
        nested_wrapper["environment"]["nested"] = {"host_observed": True}
        cases.append(("fixture_nested_host", nested_wrapper))

        raw_record = RawTelemetryRecord(
            device=DeviceIdentity(
                device_id="usb-battery-01", transport="usb", device_kind="battery"
            ),
            timestamp=BASE_TIMES[0],
            measurements={"battery_percent": 80.0},
            source={"record_source": "host_observed"},
        )
        direct_wrapper = make_fixture_wrapper()
        direct_wrapper["records"] = [raw_record]
        cases.append(("direct_raw_record_host", direct_wrapper))

        for name, payload in cases:
            with self.subTest(case=name):
                snapshot = copy.deepcopy(payload)
                report = analyze_report(payload)
                self.assertEqual(report.overall_status, PIPELINE_INVALID_INPUT)
                self.assertTrue(report.input_metadata["input_errors"])
                self.assertTrue(
                    any("forbidden" in error for error in report.input_metadata["input_errors"])
                )
                self.assertEqual(payload, snapshot)

    def test_unknown_mixed_and_replay_provenance_never_become_trusted_host(self):
        unknown = analyze_report(make_manifest(provenance="unknown"))
        assert_no_trusted_host(self, unknown)
        self.assertEqual(unknown.evidence_provenance["candidate"]["measurement_class"], "unknown")

        mixed_manifest = make_manifest(provenance="synthetic_fixture")
        mixed_manifest["telemetry_samples"][1]["battery"]["measurement_provenance"][
            "battery_level"
        ] = "kernel_reported"
        mixed_manifest["telemetry_samples"][1]["source"]["record_source"] = "kernel_reported"
        mixed = analyze_report(mixed_manifest)
        assert_no_trusted_host(self, mixed)
        self.assertEqual(
            mixed.evidence_provenance["candidate"]["measurement_class"], "synthetic_fixture"
        )
        self.assertTrue(mixed.evidence_provenance["provenance_trust"]["claimed_kernel_reported"])

        replay_bundle = make_capture_bundle(
            capture_origin="replay",
            provenance="replay",
            sources=[dict(make_capture_bundle()["sources"][0], provenance="replay")],
            records=[
                dict(record, provenance="replay")
                for record in make_capture_bundle()["records"]
            ],
            capture_metadata={
                "test_name": "fixture-replay",
                "workload": "idle",
                "original_capture": {"provenance": "kernel_reported"},
            },
        )
        replay = bridge_capture_to_report(replay_bundle)
        self.assertIsNotNone(replay.report)
        assert_no_trusted_host(self, replay.report)
        self.assertEqual(replay.integration_metadata["capture_origin"], "replay")
        self.assertTrue(
            replay.integration_metadata["provenance_trust"]["claimed_kernel_reported"]
        )
        self.assertEqual(
            replay.report.evidence_provenance["candidate"]["measurement_class"],
            "synthetic_fixture",
        )


class ReportingAndBaselineTrustTests(unittest.TestCase):
    def test_serialization_and_deserialization_preserve_untrusted_status(self):
        manifest = make_manifest(provenance="kernel_reported")
        serialized_manifest = json.loads(json.dumps(manifest))
        report = analyze_report(serialized_manifest)
        assert_no_trusted_host(self, report)
        self.assertTrue(report.evidence_provenance["provenance_trust"]["claimed_kernel_reported"])
        first = report_to_json(report)
        loaded = json.loads(first)
        self.assertEqual(
            loaded["evidence_provenance"]["provenance_trust"]["trust_level"],
            TRUST_LEVEL_EXTERNAL_CLAIM,
        )
        self.assertFalse(
            loaded["evidence_provenance"]["provenance_trust"]["trusted_host_observation"]
        )
        self.assertFalse(
            loaded["evidence_provenance"]["candidate"]["hardware_observed"]
        )
        roundtrip = analyze_report(json.loads(json.dumps(manifest)))
        assert_no_trusted_host(self, roundtrip)
        self.assertTrue(
            roundtrip.evidence_provenance["provenance_trust"]["claimed_kernel_reported"]
        )

    def test_baseline_and_intelligence_propagation_do_not_promote_kernel_claims(self):
        candidate = make_manifest(
            RUN_ID_CANDIDATE, base_minute=0, provenance="kernel_reported"
        )
        baseline = make_manifest(
            RUN_ID_BASELINE, base_minute=1, provenance="kernel_reported"
        )
        report = analyze_report(
            candidate,
            baseline_runs=[baseline],
            requirements=BaselineRequirements(
                minimum_independent_runs=1,
                maximum_missing_data_percentage=50.0,
                require_hardware_observation=True,
            ),
            constraints=OperatingConstraints(require_kernel_reported_for_safety=True),
        )
        assert_no_trusted_host(self, report)
        trust = report.evidence_provenance["provenance_trust"]
        self.assertTrue(trust["claimed_kernel_reported"])
        self.assertTrue(trust["unverified_claims"])
        baseline_provenance = report.evidence_provenance["baseline"]
        self.assertIsNotNone(baseline_provenance)
        self.assertNotEqual(baseline_provenance["measurement_class"], "kernel_reported")
        self.assertFalse(baseline_provenance["hardware_observed"])
        dataset_report = report.baseline_analysis["dataset_report"]
        self.assertIsNotNone(dataset_report)
        self.assertNotEqual(
            dataset_report["provenance"]["measurement_class"], "kernel_reported"
        )
        self.assertFalse(dataset_report["provenance"]["hardware_observed"])
        self.assertFalse(
            dataset_report["eligibility"]["rule_results"]["hardware_observation_required"]
        )
        self.assertEqual(
            report.battery_intelligence["report"]["measurement_class"], "unknown"
        )
        self.assertFalse(report.battery_intelligence["report"]["hardware_observed"])
        self.assertEqual(report.policy_evaluation["report"]["measurement_class"], "unknown")
        self.assertFalse(report.policy_evaluation["report"]["hardware_observed"])

    def test_policy_evidence_gate_rejects_untrusted_kernel_claim(self):
        manifest = make_manifest(
            RUN_ID_CANDIDATE, provenance="kernel_reported", temperature=80.0
        )
        report = analyze_report(
            manifest,
            preferences=UserPreferences(profile="balanced"),
            constraints=OperatingConstraints(require_kernel_reported_for_safety=True),
        )
        policy = report.policy_evaluation["report"]
        self.assertEqual(policy["measurement_class"], "unknown")
        self.assertFalse(policy["hardware_observed"])
        self.assertEqual(policy["decision"]["decision_status"], "deferred")
        self.assertTrue(
            any(
                "gate" in warning or "quarantined" in warning
                for warning in report.warnings_and_limitations
            )
        )
        self.assertFalse(
            any(
                reference.get("field") == "intelligence.assessment.average_temperature_c"
                and "reliable_for_policy_safety=True" in str(reference)
                for reference in policy["intelligence_report"].get("evidence", [])
            )
        )

    def test_valid_fixture_workflow_retains_trust_block_without_host_claim(self):
        report = analyze_report(
            make_fixture_wrapper(),
            preferences=UserPreferences(profile="battery_saver"),
        )
        assert_no_trusted_host(self, report)
        trust = report.evidence_provenance["provenance_trust"]
        self.assertFalse(trust["claimed_kernel_reported"])
        self.assertEqual(trust["unverified_claims"], [])
        self.assertEqual(report.evidence_provenance["candidate"]["measurement_class"], "synthetic_fixture")
        self.assertFalse(
            any("quarantined" in warning for warning in report.warnings_and_limitations)
        )
        self.assertTrue(json.loads(report_to_json(report))["evidence_provenance"]["provenance_trust"])


class CliAndCaptureTrustTests(unittest.TestCase):
    def _run_capture_cli(self, arguments):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = capture_main(arguments)
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def _run_report_cli(self, arguments):
        from batteryos.cli.report_cli import main as report_main

        stdout = io.StringIO()
        stderr = io.StringIO()
        with patch("sys.argv", ["battery-report", *arguments]), contextlib.redirect_stdout(
            stdout
        ), contextlib.redirect_stderr(stderr):
            exit_code = report_main()
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def test_capture_validation_rejects_nested_host_attestation_claims(self):
        cases = (
            ("nested_host", {"nested": {"host_observed": True}}, "provenance.host_observed_forbidden"),
            ("nested_trusted", {"nested": {"trusted": True}}, "provenance.attestation_claim_forbidden"),
            (
                "nested_validation",
                {"nested": {"hardware_validated": True}},
                "provenance.validation_claim_forbidden",
            ),
            (
                "nested_hardware_observed",
                {"nested": {"hardware_observed": True}},
                "provenance.host_observed_forbidden",
            ),
        )
        for name, metadata_extra, expected_code in cases:
            with self.subTest(case=name):
                bundle = make_capture_bundle(
                    capture_metadata={
                        "test_name": "fixture-idle",
                        "workload": "idle",
                        **metadata_extra,
                    }
                )
                result = validate_capture_bundle(bundle)
                self.assertFalse(result.valid)
                self.assertIsNone(result.bundle)
                self.assertIn(expected_code, {issue.code for issue in result.issues})

    def test_capture_structured_kernel_reported_is_rejected_and_replay_kernel_is_untrusted(self):
        source = make_capture_bundle()["sources"][0]
        structured = make_capture_bundle(
            sources=[dict(source, provenance="kernel_reported")]
        )
        invalid = validate_capture_bundle(structured)
        self.assertFalse(invalid.valid)
        self.assertIn("provenance.invalid_class", {issue.code for issue in invalid.issues})

        replay = make_capture_bundle(
            capture_origin="replay",
            provenance="replay",
            sources=[dict(source, provenance="replay")],
            records=[
                dict(record, provenance="replay")
                for record in make_capture_bundle()["records"]
            ],
            capture_metadata={
                "test_name": "fixture-replay",
                "workload": "idle",
                "original_capture": {"provenance": "kernel_reported"},
            },
        )
        original = copy.deepcopy(replay)
        result = bridge_capture_to_report(replay)
        self.assertEqual(replay, original)
        self.assertIsNotNone(result.report)
        self.assertFalse(result.report.hardware_validated)
        assert_no_trusted_host(self, result.report)
        self.assertTrue(
            result.integration_metadata["provenance_trust"]["claimed_kernel_reported"]
        )
        self.assertEqual(result.integration_metadata["capture_origin"], "replay")
        self.assertFalse(
            result.integration_metadata["provenance_trust"]["trusted_host_observation"]
        )


    def test_capture_cli_structured_errors_and_nested_host_rejection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            nested_host = root / "nested-host.json"
            nested_host.write_text(
                json.dumps(
                    make_capture_bundle(
                        capture_metadata={
                            "test_name": "fixture-idle",
                            "workload": "idle",
                            "nested": {"host_observed": True},
                        }
                    )
                ),
                encoding="utf-8",
            )
            exit_code, stdout, stderr = self._run_capture_cli(
                ["--input", str(nested_host)]
            )
            self.assertEqual(exit_code, 2)
            self.assertEqual(stderr, "")
            payload = json.loads(stdout)
            self.assertEqual(payload["status"], PIPELINE_INVALID_INPUT)
            self.assertIn(
                "provenance.host_observed_forbidden",
                {issue["code"] for issue in payload["issues"]},
            )
            self.assertFalse(payload["hardware_validated"])
            self.assertFalse(payload["host_access_performed"])

            nested_kernel = root / "nested-kernel.json"
            nested_kernel.write_text(
                json.dumps(
                    make_capture_bundle(
                        capture_metadata={
                            "test_name": "fixture-idle",
                            "workload": "idle",
                            "original_capture": {"provenance": "kernel_reported"},
                        }
                    )
                ),
                encoding="utf-8",
            )
            exit_code, stdout, stderr = self._run_capture_cli(
                ["--input", str(nested_kernel)]
            )
            self.assertIn(exit_code, {0, 2})
            self.assertEqual(stderr, "")
            payload = json.loads(stdout)
            self.assertFalse(payload["hardware_validated"])
            self.assertFalse(payload["host_access_performed"])
            trust = payload["integration_metadata"]["provenance_trust"]
            self.assertTrue(trust["claimed_kernel_reported"])
            self.assertFalse(trust["trusted_host_observation"])

    def test_report_cli_rejects_host_claim_and_marks_kernel_claim_untrusted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            host_manifest = make_manifest()
            host_manifest["environment"]["nested"] = {"host_observed": True}
            host_path = root / "host.json"
            host_path.write_text(json.dumps(host_manifest), encoding="utf-8")
            exit_code, stdout, stderr = self._run_report_cli(
                ["--input", str(host_path)]
            )
            self.assertEqual(exit_code, 2)
            self.assertEqual(stderr, "")
            host_report = json.loads(stdout)
            self.assertEqual(host_report["overall_status"], PIPELINE_INVALID_INPUT)
            self.assertTrue(host_report["input_metadata"]["input_errors"])
            self.assertFalse(host_report["execution_performed"])

            kernel_path = root / "kernel.json"
            kernel_path.write_text(
                json.dumps(make_manifest(provenance="kernel_reported")),
                encoding="utf-8",
            )
            exit_code, stdout, stderr = self._run_report_cli(
                ["--input", str(kernel_path)]
            )
            self.assertIn(exit_code, {0, 2})
            self.assertEqual(stderr, "")
            kernel_report = json.loads(stdout)
            self.assertFalse(kernel_report["hardware_validated"])
            trust = kernel_report["evidence_provenance"]["provenance_trust"]
            self.assertTrue(trust["claimed_kernel_reported"])
            self.assertFalse(trust["trusted_host_observation"])
            self.assertEqual(trust["attestation_status"], ATTESTATION_STATUS_UNAVAILABLE)
            self.assertEqual(
                kernel_report["evidence_provenance"]["candidate"]["measurement_class"],
                "unknown",
            )


    def test_capture_bridge_valid_workflow_has_trust_metadata_and_strict_json(self):
        result = bridge_capture_to_report(make_capture_bundle())
        self.assertIsNotNone(result.report)
        assert_no_trusted_host(self, result.report)
        self.assertFalse(
            result.integration_metadata["provenance_trust"]["trusted_host_observation"]
        )
        first = capture_to_json(result)
        self.assertEqual(first, capture_to_json(result))
        loaded = json.loads(first)
        self.assertFalse(loaded["hardware_validated"])
        self.assertFalse(loaded["host_access_performed"])
        self.assertFalse(
            loaded["integration_metadata"]["provenance_trust"]["trusted_host_observation"]
        )

    def test_input_immutability_and_no_fixture_path_creates_trusted_host_evidence(self):
        source = (
            Path(__file__).resolve().parents[1]
            / "src/batteryos/reporting/provenance_trust.py"
        )
        text = source.read_text(encoding="utf-8")
        self.assertNotIn('"trusted_host_observation": True', text)
        self.assertNotIn("trusted=True", text)
        self.assertNotIn('"attestation_status": "verified"', text)

        manifest = make_manifest(provenance="kernel_reported")
        snapshot = copy.deepcopy(manifest)
        first = analyze_report(manifest)
        second = analyze_report(manifest)
        self.assertEqual(manifest, snapshot)
        self.assertEqual(report_to_json(first), report_to_json(second))
        assert_no_trusted_host(self, first)

        bundle = make_capture_bundle(
            capture_metadata={
                "test_name": "fixture-idle",
                "workload": "idle",
                "nested": {"provenance": "kernel_reported"},
            }
        )
        bundle_snapshot = copy.deepcopy(bundle)
        bridge = bridge_capture_to_report(bundle)
        self.assertEqual(bundle, bundle_snapshot)
        self.assertIsNotNone(bridge.report)
        assert_no_trusted_host(self, bridge.report)


if __name__ == "__main__":
    unittest.main()
