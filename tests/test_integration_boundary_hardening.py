"""R2.6 end-to-end integration boundary hardening tests.

All inputs are synthetic fixture objects or temporary fixture files. No live host,
filesystem discovery, hardware, sysfs/procfs/dev/run, subprocess, network, or
system-control access is performed.
"""

import ast
import contextlib
import copy
from dataclasses import dataclass
import io
import json
from pathlib import Path
import re
import tempfile
import unittest
from unittest.mock import patch

from batteryos.baseline import BaselineRequirements
from batteryos.cli.capture_cli import main as capture_main
from batteryos.cli.report_cli import main as report_main
from batteryos.integration import (
    adapt_capture_to_phase2,
    bridge_capture_to_report,
    canonical_result_to_json,
    capture_bundle_to_json,
    capture_to_json,
    evaluate_canonical_capture,
    validate_capture_bundle,
)
from batteryos.reporting import (
    PIPELINE_DEFERRED,
    PIPELINE_INVALID_INPUT,
    PIPELINE_PARTIAL,
    PIPELINE_UNAVAILABLE_EVIDENCE,
    AnalysisTrustState,
    analyze_report,
    analyze_trust_aware_report,
    report_to_json,
)
from batteryos.reporting.provenance_trust import (
    TRUST_LEVEL_EXTERNAL_CLAIM,
    inspect_external_claims,
    sanitize_kernel_reported_claims,
)

CAPTURE_ID = "44444444-4444-4444-8444-444444444444"
RUN_ID = "11111111-1111-4111-8111-111111111111"
BASE_TIMES = (
    "2026-10-22T12:00:00Z",
    "2026-10-22T12:00:10Z",
    "2026-10-22T12:00:20Z",
)
FLAG_VALUES = {
    "read_only": True,
    "advisory_only": True,
    "execution_performed": False,
    "hardware_validated": False,
    "hardware_observed": False,
    "host_access_performed": False,
    "trusted_host_observation": False,
}


def make_source(**overrides):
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
    source.update(overrides)
    return source


def make_measurements(index=0):
    return {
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
        "backlight_percent": 40.0,
        "charging": False,
        "ac_connected": False,
        "wifi_connected": True,
    }


def make_record(index=0, **overrides):
    record = {
        "source_id": "battery-1",
        "status": "valid",
        "provenance": "fixture",
        "timestamp": BASE_TIMES[index % len(BASE_TIMES)],
        "measurements": make_measurements(index),
        "units": {},
        "field_provenance": {},
        "issues": [],
    }
    record.update(overrides)
    return record


def make_bundle(**overrides):
    bundle = {
        "kind": "batteryos_linux_capture",
        "schema_version": 1,
        "capture_id": CAPTURE_ID,
        "capture_origin": "fixture",
        "provenance": "fixture",
        "status": "complete",
        "capture_metadata": {"test_name": "fixture-idle", "workload": "idle"},
        "sampling_interval_seconds": 10.0,
        "sources": [make_source()],
        "records": [make_record(i) for i in range(3)],
        "capture_issues": [],
    }
    bundle.update(overrides)
    return bundle


def issue_codes(result):
    return {issue.code for issue in result.issues}


def make_benchmark_manifest(provenance="synthetic_fixture"):
    samples = []
    for index in range(3):
        samples.append(
            {
                "schema_version": 1,
                "timestamp": BASE_TIMES[index],
                "battery": {
                    "battery_level": 80 - index,
                    "battery_health": 63.5,
                    "charging": False,
                    "ac_connected": False,
                    "energy_now_wh": round(20.0 - index * 0.1, 3),
                    "energy_full_wh": 24.0,
                    "energy_design_wh": 37.8,
                    "voltage_v": 12.0,
                    "current_a": 1.0,
                    "power_w": 12.0,
                    "measurement_provenance": {
                        key: provenance
                        for key in (
                            "battery_level",
                            "battery_health",
                            "energy_now_wh",
                            "energy_full_wh",
                            "energy_design_wh",
                            "power_w",
                        )
                    },
                },
                "cpu": {"utilization_percent": 10.0},
                "thermal": {"zones": [{"name": "fixture", "temperature_c": 40.0}]},
                "devices": {"wifi_connected": True, "backlight_percent": 40.0},
                "errors": [],
                "source": {
                    "device_id": "usb-battery-01",
                    "transport": "usb",
                    "device_kind": "battery",
                    "record_source": provenance,
                },
            }
        )
    return {
        "schema_version": 1,
        "run_id": RUN_ID,
        "state": "completed",
        "start_timestamp": BASE_TIMES[0],
        "end_timestamp": BASE_TIMES[2],
        "test_name": "hardening-fixture",
        "workload": {
            "name": "idle",
            "description": "fixture idle workload",
            "execution": "observe_only",
        },
        "initial_battery_state": copy.deepcopy(samples[0]["battery"]),
        "final_battery_state": copy.deepcopy(samples[-1]["battery"]),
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


class EndToEndIntegrationBoundaryTests(unittest.TestCase):
    def test_usb_fixture_to_phase2_to_trust_aware_report(self):
        bundle = make_bundle()
        original = copy.deepcopy(bundle)
        result = bridge_capture_to_report(bundle)
        self.assertEqual(bundle, original)
        self.assertEqual(result.status, PIPELINE_DEFERRED)
        self.assertIsNotNone(result.report)
        self.assertIsNone(result.canonical_evaluation)
        self.assertEqual(
            result.integration_metadata["selected_battery_source_id"], "battery-1"
        )
        trust = result.report.evidence_provenance["provenance_trust"]
        self.assertEqual(trust["trust_level"], TRUST_LEVEL_EXTERNAL_CLAIM)
        self.assertFalse(trust["trusted_host_observation"])
        self.assertFalse(trust["hardware_observed"])
        self.assertFalse(trust["hardware_validated"])
        self.assertFalse(trust["host_access_performed"])
        for name, expected in FLAG_VALUES.items():
            self.assertIs(getattr(result, name), expected, name)
            self.assertIs(getattr(result.report, name), expected, name)

    def test_platform_and_acpi_fixtures_use_canonical_trust_aware_path(self):
        for transport in ("platform", "acpi"):
            with self.subTest(transport=transport):
                bundle = make_bundle(
                    sources=[make_source(transport=transport, device_kind="battery")]
                )
                canonical = evaluate_canonical_capture(bundle)
                self.assertTrue(canonical.valid)
                self.assertEqual(canonical.status, "evaluated")
                self.assertEqual(canonical.sources[0].transport, transport)
                self.assertEqual(canonical.sources[0].transport_support, "not_claimed")
                manifest = canonical.to_benchmark_manifest(
                    run_id=CAPTURE_ID,
                    test_name="fixture-idle",
                    workload="idle",
                )
                self.assertEqual(
                    manifest["telemetry_samples"][0]["source"]["transport"], transport
                )
                self.assertFalse(
                    manifest["telemetry_samples"][0]["source"]["acquisition"][
                        "provenance_trust"
                    ]["trusted_host_observation"]
                )
                report = analyze_trust_aware_report(
                    manifest,
                    requirements=BaselineRequirements(
                        minimum_independent_runs=1,
                        maximum_missing_data_percentage=50.0,
                        require_hardware_observation=True,
                    ),
                )
                self.assertFalse(
                    report.evidence_provenance["provenance_trust"][
                        "trusted_host_observation"
                    ]
                )
                self.assertFalse(report.hardware_validated)
                self.assertFalse(
                    report.battery_intelligence["report"]["hardware_observed"]
                )
                bridged = bridge_capture_to_report(bundle)
                self.assertIsNotNone(bridged.report)
                self.assertIsNotNone(bridged.canonical_evaluation)
                self.assertIsNone(bridged.phase2_evaluation)
                self.assertFalse(bridged.report.hardware_validated)
                self.assertFalse(
                    bridged.report.evidence_provenance["provenance_trust"][
                        "trusted_host_observation"
                    ]
                )
                self.assertFalse(
                    bridged.report.battery_intelligence["report"]["hardware_observed"]
                )

    def test_unsupported_transport_is_rejected_or_deferred_without_support_claim(self):
        unknown = make_bundle(
            sources=[make_source(transport="mystery-bus", device_kind="battery")]
        )
        canonical = evaluate_canonical_capture(unknown)
        self.assertEqual(canonical.status, "evaluated")
        self.assertEqual(canonical.sources[0].transport_support, "not_claimed")
        self.assertFalse(canonical.sources[0].transport_recognized)
        self.assertIn(
            "canonical.transport_unrecognized",
            {issue.code for issue in canonical.sources[0].issues},
        )
        bridged = bridge_capture_to_report(unknown)
        self.assertEqual(bridged.status, PIPELINE_INVALID_INPUT)
        self.assertIsNone(bridged.report)
        self.assertIsNone(bridged.canonical_evaluation)
        self.assertIsNotNone(bridged.phase2_evaluation)
        self.assertIn("device.transport_not_usb", issue_codes(bridged))

        unsupported = make_bundle(
            status="partial",
            sources=[make_source(status="unsupported", transport="platform")],
            records=[],
        )
        result = bridge_capture_to_report(unsupported)
        self.assertEqual(result.status, PIPELINE_DEFERRED)
        self.assertIsNone(result.report)
        self.assertIsNone(result.canonical_evaluation)

    def test_source_ambiguity_multiple_battery_and_mixed_devices(self):
        two_batteries = make_bundle(
            status="partial",
            sources=[
                make_source(source_id="battery-1", transport="usb"),
                make_source(
                    source_id="battery-2",
                    transport="platform",
                    source_root="/fixture/root/battery-2",
                ),
            ],
            records=[
                make_record(0, source_id="battery-1"),
                make_record(0, source_id="battery-2", timestamp=BASE_TIMES[1]),
            ],
        )
        canonical = evaluate_canonical_capture(two_batteries)
        self.assertEqual(canonical.source_count, 2)
        self.assertEqual(canonical.record_count, 2)
        with self.assertRaises(ValueError):
            canonical.to_benchmark_manifest(
                run_id=CAPTURE_ID, test_name="ambiguous", workload="idle"
            )
        selected_eval = evaluate_canonical_capture(
            two_batteries, source_id="battery-2"
        )
        self.assertEqual(selected_eval.source_count, 1)
        self.assertEqual(selected_eval.sources[0].source_id, "battery-2")
        selected_manifest = selected_eval.to_benchmark_manifest(
            run_id=CAPTURE_ID, test_name="selected", workload="idle"
        )
        self.assertEqual(
            selected_manifest["telemetry_samples"][0]["source"]["transport"],
            "platform",
        )

        ambiguous = adapt_capture_to_phase2(two_batteries)
        self.assertFalse(ambiguous.phase2_valid)
        self.assertIn("phase2.multiple_battery_sources", issue_codes(ambiguous))
        bridged = bridge_capture_to_report(two_batteries)
        self.assertEqual(bridged.status, PIPELINE_DEFERRED)
        self.assertIsNone(bridged.report)
        self.assertIn("phase2.multiple_battery_sources", issue_codes(bridged))

        mixed = make_bundle(
            status="partial",
            sources=[
                make_source(source_id="battery-1", transport="platform"),
                make_source(
                    source_id="ac-1",
                    role="ac",
                    status="unavailable",
                    provenance="unavailable",
                    transport="fixture",
                    device_kind="ac",
                    source_root="/fixture/root/ac-1",
                    attributes={"online": "online"},
                ),
                make_source(
                    source_id="thermal-1",
                    role="thermal_primary",
                    status="unsupported",
                    provenance="unknown",
                    transport="fixture",
                    device_kind="thermal",
                    source_root="/fixture/root/thermal-1",
                ),
            ],
            records=[make_record(i, source_id="battery-1") for i in range(3)],
        )
        validated = validate_capture_bundle(mixed)
        self.assertTrue(validated.valid, [i.to_dict() for i in validated.issues])
        mixed_bridge = bridge_capture_to_report(mixed)
        self.assertIsNotNone(mixed_bridge.report)
        self.assertIsNotNone(mixed_bridge.canonical_evaluation)
        self.assertEqual(len(mixed_bridge.canonical_evaluation.sources), 1)
        self.assertEqual(
            mixed_bridge.integration_metadata["canonical_evaluation"]["source_ids"],
            ["battery-1"],
        )
        self.assertIn("ac-1", mixed_bridge.integration_metadata["unavailable_sources"])
        self.assertIn("thermal-1", mixed_bridge.integration_metadata["unsupported_sources"])

    def test_duplicate_missing_and_conflicting_source_ids(self):
        duplicate = validate_capture_bundle(
            make_bundle(sources=[make_source(), make_source()])
        )
        self.assertFalse(duplicate.valid)
        self.assertIn("source.duplicate_id", issue_codes(duplicate))

        missing_source = validate_capture_bundle(
            make_bundle(records=[make_record(0, source_id="missing")])
        )
        self.assertFalse(missing_source.valid)
        self.assertIn("record.unknown_source", issue_codes(missing_source))

        missing_id = validate_capture_bundle(
            make_bundle(sources=[make_source(source_id="")])
        )
        self.assertFalse(missing_id.valid)
        self.assertIn("source.id_invalid", issue_codes(missing_id))

        conflicting = validate_capture_bundle(
            make_bundle(
                provenance="fixture",
                sources=[make_source(provenance="synthetic")],
                records=[make_record(i, provenance="synthetic") for i in range(3)],
            )
        )
        self.assertFalse(conflicting.valid)
        self.assertIn("provenance.capture_mismatch", issue_codes(conflicting))

    def test_partial_invalid_and_capture_status_propagation(self):
        for capture_status in ("partial", "interrupted"):
            with self.subTest(capture_status=capture_status):
                canonical = evaluate_canonical_capture(make_bundle(status=capture_status))
                self.assertTrue(canonical.valid)
                self.assertEqual(canonical.status, "partial")
                self.assertEqual(canonical.capture_status, capture_status)

        invalid_capture = evaluate_canonical_capture(make_bundle(status="invalid"))
        self.assertFalse(invalid_capture.valid)
        self.assertEqual(invalid_capture.status, "invalid")
        self.assertEqual(invalid_capture.source_count, 0)
        self.assertIn("capture.invalid_status", issue_codes(invalid_capture))

        mixed_records = make_bundle(
            status="partial",
            provenance="mixed",
            records=[
                make_record(0),
                make_record(
                    1,
                    status="partial",
                    timestamp=BASE_TIMES[1],
                    measurements={"battery_percent": 70.0, "energy_now_wh": None},
                ),
                make_record(
                    2,
                    status="unavailable",
                    provenance="unavailable",
                    timestamp=None,
                    measurements={},
                ),
                make_record(
                    0,
                    status="invalid",
                    timestamp=BASE_TIMES[2],
                    measurements={},
                ),
            ],
        )
        partial = evaluate_canonical_capture(mixed_records)
        self.assertEqual(partial.status, "partial")
        self.assertEqual(
            [record.status for record in partial.records],
            ["evaluated", "partial", "unavailable", "invalid"],
        )
        self.assertIsNone(partial.records[1].measurements["energy_now_wh"])
        self.assertEqual(
            partial.records[1].measurement_states["energy_now_wh"], "unavailable"
        )
        self.assertIsNone(partial.records[2].measurements["battery_percent"])
        self.assertEqual(
            partial.records[2].measurement_states["battery_percent"], "unavailable"
        )

        partial_bridge = bridge_capture_to_report(
            make_bundle(status="partial", records=[make_record(i) for i in range(3)])
        )
        self.assertTrue(partial_bridge.integration_metadata["bridge_partial"])
        self.assertIn(
            partial_bridge.status,
            {PIPELINE_PARTIAL, PIPELINE_DEFERRED, PIPELINE_UNAVAILABLE_EVIDENCE},
        )

    def test_nested_forged_claims_and_kernel_key_sanitization(self):
        for metadata_extra, expected in (
            ({"nested": {"host_observed": True}}, "provenance.host_observed_forbidden"),
            ({"nested": {"trusted": True}}, "provenance.attestation_claim_forbidden"),
            (
                {"nested": {"hardware_validated": True}},
                "provenance.validation_claim_forbidden",
            ),
        ):
            with self.subTest(metadata_extra=metadata_extra):
                bundle = make_bundle(
                    capture_metadata={
                        "test_name": "fixture-idle",
                        "workload": "idle",
                        **metadata_extra,
                    }
                )
                result = validate_capture_bundle(bundle)
                self.assertFalse(result.valid)
                self.assertIn(expected, issue_codes(result))

        source_attribute_claim = make_bundle(
            sources=[make_source(attributes={"host_observed": "capacity"})],
            records=[make_record(0)],
        )
        result = validate_capture_bundle(source_attribute_claim)
        self.assertFalse(result.valid)
        self.assertIn("provenance.host_observed_forbidden", issue_codes(result))

        key_claim = {"nested": {"kernel_reported": True}}
        findings = inspect_external_claims(key_claim, path="capture_metadata")
        self.assertEqual(
            [finding.code for finding in findings],
            ["provenance.unverified_kernel_reported"],
        )
        sanitized, sanitize_findings = sanitize_kernel_reported_claims(key_claim)
        self.assertEqual(sanitized, {"nested": {"unknown": True}})
        self.assertTrue(sanitize_findings)
        state = AnalysisTrustState.from_findings(findings)
        self.assertTrue(state.claimed_kernel_reported)
        self.assertFalse(state.trusted_host_observation)

        @dataclass(frozen=True)
        class ForgedRecord:
            kernel_reported: bool = True
            trusted_host_observation: bool = True
            hardware_validated: bool = True

        dataclass_codes = {
            finding.code for finding in inspect_external_claims(ForgedRecord())
        }
        self.assertIn("provenance.unverified_kernel_reported", dataclass_codes)
        self.assertIn("provenance.attestation_claim_forbidden", dataclass_codes)
        self.assertIn("provenance.validation_claim_forbidden", dataclass_codes)

        @dataclass(frozen=True)
        class NestedClaimRecord:
            source: dict

        sanitized_record, record_findings = sanitize_kernel_reported_claims(
            NestedClaimRecord(source={"record_source": "kernel_reported"})
        )
        self.assertEqual(
            sanitized_record.source, {"record_source": "unknown"}
        )
        self.assertTrue(record_findings)
        sanitized_forged, forged_findings = sanitize_kernel_reported_claims(
            ForgedRecord()
        )
        self.assertNotIn("kernel_reported", sanitized_forged)
        self.assertTrue(forged_findings)

        from batteryos.reporting import prepare_evidence

        prepared = prepare_evidence(
            {
                **make_benchmark_manifest(),
                "environment": {"original_capture": {"kernel_reported": True}},
            }
        )
        self.assertTrue(prepared.provenance_trust["claimed_kernel_reported"])
        self.assertEqual(
            prepared.manifest["environment"]["original_capture"],
            {"unknown": True},
        )

        manifest = make_benchmark_manifest()
        manifest["environment"]["original_capture"] = {"kernel_reported": True}
        report = analyze_report(manifest)
        self.assertTrue(
            report.evidence_provenance["provenance_trust"]["claimed_kernel_reported"]
        )
        self.assertFalse(
            report.evidence_provenance["provenance_trust"][
                "trusted_host_observation"
            ]
        )

        capture_key_claim = make_bundle(
            capture_metadata={
                "test_name": "fixture-idle",
                "workload": "idle",
                "original_capture": {"kernel_reported": True},
            }
        )
        bridge = bridge_capture_to_report(capture_key_claim)
        self.assertTrue(
            bridge.integration_metadata["provenance_trust"]["claimed_kernel_reported"]
        )
        self.assertFalse(
            bridge.integration_metadata["provenance_trust"][
                "trusted_host_observation"
            ]
        )
        self.assertTrue(
            bridge.report.evidence_provenance["provenance_trust"][
                "claimed_kernel_reported"
            ]
        )
        self.assertFalse(
            bridge.report.evidence_provenance["provenance_trust"][
                "trusted_host_observation"
            ]
        )

    def test_report_metadata_validation_and_metadata_claims(self):
        bundle = make_bundle()
        forbidden = bridge_capture_to_report(
            bundle, report_metadata={"environment": {"trusted": True}}
        )
        self.assertEqual(forbidden.status, PIPELINE_INVALID_INPUT)
        self.assertIsNone(forbidden.report)
        self.assertIn("provenance.attestation_claim_forbidden", issue_codes(forbidden))

        non_json = bridge_capture_to_report(
            bundle, report_metadata={"environment": {"nested": {1, 2}}}
        )
        self.assertEqual(non_json.status, PIPELINE_INVALID_INPUT)
        self.assertIsNone(non_json.report)
        self.assertIn("report.metadata_invalid_value", issue_codes(non_json))

        kernel_metadata = bridge_capture_to_report(
            bundle,
            report_metadata={
                "environment": {"original_capture": {"kernel_reported": True}}
            },
        )
        self.assertIsNotNone(kernel_metadata.report)
        self.assertTrue(
            kernel_metadata.integration_metadata["provenance_trust"][
                "claimed_kernel_reported"
            ]
        )
        self.assertFalse(
            kernel_metadata.integration_metadata["provenance_trust"][
                "trusted_host_observation"
            ]
        )
        self.assertTrue(
            kernel_metadata.report.evidence_provenance["provenance_trust"][
                "claimed_kernel_reported"
            ]
        )

    def test_canonical_manifest_metadata_is_normalized_and_claim_checked(self):
        canonical = evaluate_canonical_capture(
            make_bundle(sources=[make_source(transport="platform")])
        )
        with self.assertRaises(ValueError):
            canonical.to_benchmark_manifest(
                run_id=CAPTURE_ID,
                test_name="forged",
                workload={"name": "idle", "host_observed": True},
            )
        with self.assertRaises(ValueError):
            canonical.to_benchmark_manifest(
                run_id=CAPTURE_ID,
                test_name="unknown",
                workload={"name": "not-a-supported-workload"},
            )
        with self.assertRaises(ValueError):
            canonical.to_benchmark_manifest(
                run_id=CAPTURE_ID,
                test_name="env-forged",
                workload="idle",
                environment={"hardware_validated": True},
            )
        manifest = canonical.to_benchmark_manifest(
            run_id=CAPTURE_ID,
            test_name="normalized",
            workload={
                "name": "idle",
                "description": "custom",
                "host_observed": False,
            },
            environment={"os_name": "Linux"},
        )
        self.assertEqual(
            set(manifest["workload"]), {"name", "description", "execution"}
        )
        self.assertEqual(manifest["workload"]["name"], "idle")
        self.assertEqual(manifest["environment"], {"os_name": "Linux"})

    def test_mutation_attempts_fail_and_exports_are_defensive_copies(self):
        bundle = make_bundle()
        snapshot = copy.deepcopy(bundle)
        validated = validate_capture_bundle(bundle)
        self.assertEqual(bundle, snapshot)
        frozen_bundle = validated.bundle
        with self.assertRaises(TypeError):
            frozen_bundle.capture_metadata["mutated"] = True
        with self.assertRaises(TypeError):
            frozen_bundle.sources[0].units["battery_percent"] = "Wh"
        with self.assertRaises(TypeError):
            frozen_bundle.records[0].measurements["battery_percent"] = 0
        exported_bundle = frozen_bundle.to_dict()
        exported_bundle["capture_metadata"]["mutated"] = True
        self.assertNotIn("mutated", frozen_bundle.to_dict()["capture_metadata"])

        canonical = evaluate_canonical_capture(bundle)
        with self.assertRaises(TypeError):
            canonical.records[0].measurements["battery_percent"] = 0
        with self.assertRaises(TypeError):
            canonical.provenance_trust["trusted_host_observation"] = True
        exported_canonical = canonical.to_dict()
        exported_canonical["records"][0]["measurements"]["battery_percent"] = 0
        self.assertEqual(canonical.records[0].measurements["battery_percent"], 80.0)
        self.assertFalse(
            json.loads(canonical_result_to_json(canonical))["provenance_trust"][
                "trusted_host_observation"
            ]
        )

        phase2 = adapt_capture_to_phase2(bundle)
        with self.assertRaises(TypeError):
            phase2.evaluation["validation"]["valid"] = False
        validation = validate_capture_bundle(bundle)
        with self.assertRaises(TypeError):
            validation.bundle.capture_metadata["x"] = 1

        bridge = bridge_capture_to_report(bundle)
        with self.assertRaises(TypeError):
            bridge.integration_metadata["provenance_trust"][
                "trusted_host_observation"
            ] = True
        if bridge.report is not None:
            with self.assertRaises(TypeError):
                bridge.report.evidence_provenance["provenance_trust"][
                    "trusted_host_observation"
                ] = True
            exported_report = bridge.report.to_dict()
            exported_report["evidence_provenance"]["provenance_trust"][
                "trusted_host_observation"
            ] = True
            self.assertFalse(
                bridge.report.to_dict()["evidence_provenance"]["provenance_trust"][
                    "trusted_host_observation"
                ]
            )
        self.assertEqual(
            json.loads(capture_to_json(bridge))["status"], bridge.status
        )

    def test_serialization_round_trips_preserve_flags_and_trust(self):
        bundle = make_bundle(
            capture_metadata={
                "test_name": "fixture-idle",
                "workload": "idle",
                "original": {"kernel_reported": True},
            }
        )
        validation = validate_capture_bundle(bundle)
        first_capture = capture_bundle_to_json(validation.bundle)
        round_trip = validate_capture_bundle(json.loads(first_capture))
        self.assertTrue(round_trip.valid, [i.to_dict() for i in round_trip.issues])
        self.assertEqual(capture_bundle_to_json(round_trip.bundle), first_capture)
        bridge = bridge_capture_to_report(round_trip.bundle)
        payload = json.loads(capture_to_json(bridge))
        for name in (
            "trusted_host_observation",
            "hardware_observed",
            "hardware_validated",
            "host_access_performed",
            "execution_performed",
        ):
            self.assertIs(payload[name], False, name)
        self.assertTrue(payload["read_only"])
        self.assertTrue(payload["advisory_only"])
        self.assertFalse(
            payload["integration_metadata"]["provenance_trust"][
                "trusted_host_observation"
            ]
        )
        self.assertTrue(
            payload["integration_metadata"]["provenance_trust"][
                "claimed_kernel_reported"
            ]
        )
        if payload["report"] is not None:
            self.assertFalse(payload["report"]["hardware_observed"])
            self.assertFalse(payload["report"]["hardware_validated"])
            self.assertFalse(payload["report"]["host_access_performed"])
            self.assertFalse(payload["report"]["trusted_host_observation"])

        manifest = make_benchmark_manifest(provenance="kernel_reported")
        report = analyze_report(manifest)
        report_payload = json.loads(report_to_json(report))
        for name in (
            "execution_performed",
            "hardware_observed",
            "hardware_validated",
            "host_access_performed",
            "trusted_host_observation",
        ):
            self.assertIs(report_payload[name], False, name)
        self.assertFalse(
            report_payload["evidence_provenance"]["provenance_trust"][
                "trusted_host_observation"
            ]
        )
        self.assertTrue(
            report_payload["evidence_provenance"]["provenance_trust"][
                "claimed_kernel_reported"
            ]
        )
        roundtrip_report = analyze_report(json.loads(json.dumps(manifest)))
        self.assertTrue(
            roundtrip_report.evidence_provenance["provenance_trust"][
                "claimed_kernel_reported"
            ]
        )
        self.assertFalse(
            roundtrip_report.evidence_provenance["provenance_trust"][
                "trusted_host_observation"
            ]
        )
        canonical_payload = json.loads(
            canonical_result_to_json(
                evaluate_canonical_capture(
                    make_bundle(sources=[make_source(transport="platform")])
                )
            )
        )
        for name, expected in FLAG_VALUES.items():
            self.assertIs(canonical_payload[name], expected, name)

    def test_safety_flags_are_invariant_across_public_outputs(self):
        bundle = make_bundle()
        validation = validate_capture_bundle(bundle)
        phase2 = adapt_capture_to_phase2(bundle)
        canonical = evaluate_canonical_capture(bundle)
        bridge = bridge_capture_to_report(bundle)
        outputs = [
            validation,
            validation.bundle,
            phase2,
            canonical,
            bridge,
            bridge.report,
        ]
        for output in outputs:
            if output is None:
                continue
            for name, expected in FLAG_VALUES.items():
                if hasattr(output, name):
                    self.assertIs(
                        getattr(output, name), expected, (type(output), name)
                    )
        payloads = [
            validation.to_dict(),
            json.loads(capture_bundle_to_json(validation.bundle)),
            phase2.to_dict(),
            canonical.to_dict(),
            bridge.to_dict(),
            bridge.report.to_dict(),
        ]
        for payload in payloads:
            for name, expected in FLAG_VALUES.items():
                if name in payload:
                    self.assertIs(payload[name], expected, name)
        for name, expected in FLAG_VALUES.items():
            self.assertIs(bridge.integration_metadata[name], expected, name)
        self.assertIs(
            bridge.to_dict()["integration_metadata"]["trusted_host_observation"],
            False,
        )
        self.assertIs(
            bridge.to_dict()["integration_metadata"]["hardware_observed"], False
        )

    def test_cli_success_error_and_protected_paths(self):
        def run_capture(arguments):
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                code = capture_main(arguments)
            return code, stdout.getvalue(), stderr.getvalue()

        def run_report(arguments):
            stdout = io.StringIO()
            stderr = io.StringIO()
            with patch("sys.argv", ["battery-report", *arguments]), contextlib.redirect_stdout(
                stdout
            ), contextlib.redirect_stderr(stderr):
                code = report_main()
            return code, stdout.getvalue(), stderr.getvalue()

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            capture_path = root / "capture.json"
            capture_path.write_text(json.dumps(make_bundle()), encoding="utf-8")
            code, stdout, stderr = run_capture(["--input", str(capture_path)])
            self.assertEqual(code, 0)
            self.assertEqual(stderr, "")
            capture_payload = json.loads(stdout)
            for name, expected in FLAG_VALUES.items():
                self.assertIs(capture_payload[name], expected, name)

            request_path = root / "request.json"
            request_path.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "candidate": make_benchmark_manifest(),
                        "preferences": {"profile": "battery_saver"},
                    }
                ),
                encoding="utf-8",
            )
            code, stdout, stderr = run_report(["--input", str(request_path)])
            self.assertEqual(code, 0)
            self.assertEqual(stderr, "")
            report_payload = json.loads(stdout)
            for name, expected in FLAG_VALUES.items():
                self.assertIs(report_payload[name], expected, name)
            self.assertFalse(
                report_payload["evidence_provenance"]["provenance_trust"][
                    "trusted_host_observation"
                ]
            )

        with patch.object(
            Path, "read_text", side_effect=AssertionError("host read attempted")
        ), patch.object(
            Path, "stat", side_effect=AssertionError("host stat attempted")
        ):
            for path in (
                "/sys/class/power_supply/BAT0/capacity",
                "/tmp/../sys/class/power_supply/BAT0/capacity",
                "\\\\sys\\\\class\\\\power_supply\\\\BAT0",
            ):
                code, stdout, stderr = run_capture(["--input", path])
                self.assertEqual(code, 2)
                self.assertEqual(stdout, "")
                self.assertIn("live host interface path", json.loads(stderr)["error"])
                code, stdout, stderr = run_report(["--input", path])
                self.assertEqual(code, 2)
                self.assertEqual(stdout, "")
                self.assertIn("live host interface path", json.loads(stderr)["error"])

    def test_no_trust_aware_bypass_or_legacy_fallback(self):
        root = Path(__file__).resolve().parents[1]
        bridge_source = (root / "src/batteryos/integration/report_bridge.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("analyze_trust_aware_report(", bridge_source)
        self.assertIsNone(
            re.search(r"(?<!trust_aware_)\banalyze_report\s*\(", bridge_source)
        )
        self.assertNotIn("from batteryos.reporting import analyze_report", bridge_source)
        pipeline_source = (root / "src/batteryos/reporting/pipeline.py").read_text(
            encoding="utf-8"
        )
        for wrapper in (
            "build_trust_aware_baseline_dataset(",
            "compare_trust_aware_run_to_baseline(",
            "analyze_trust_aware_battery_run(",
            "evaluate_trust_aware_policy(",
        ):
            self.assertIn(wrapper, pipeline_source)
        capture_cli = (root / "src/batteryos/cli/capture_cli.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("bridge_capture_to_report(", capture_cli)
        report_cli = (root / "src/batteryos/cli/report_cli.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("build_report_from_request(", report_cli)
        self.assertIn("is_protected_host_path(", report_cli)
        capture_cli_text = (root / "src/batteryos/cli/capture_cli.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("is_protected_host_path(", capture_cli_text)
        self.assertIn("normalized_path_for_guard(", capture_cli_text)

    def test_static_no_host_control_or_network_imports_in_new_helpers(self):
        root = Path(__file__).resolve().parents[1]
        files = [
            root / "src/batteryos/immutability.py",
            root / "src/batteryos/cli/_path_guard.py",
            root / "src/batteryos/cli/report_cli.py",
        ]
        forbidden_imports = {
            "subprocess",
            "socket",
            "ssl",
            "http",
            "urllib",
            "requests",
            "ctypes",
            "os",
            "shutil",
            "power",
            "thermal",
            "settings",
            "boot",
            "shell",
        }
        for path in files:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    modules = [node.module or ""]
                else:
                    modules = []
                for module in modules:
                    for forbidden in forbidden_imports:
                        self.assertFalse(
                            module == forbidden or module.startswith(forbidden + "."),
                            f"{path} imports forbidden module {module}",
                        )


if __name__ == "__main__":
    unittest.main()
