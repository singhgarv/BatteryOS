"""R2.5 canonical transport-neutral telemetry evaluation tests."""

import copy
import json
import unittest

from batteryos.baseline import BaselineRequirements
from batteryos.integration import (
    adapt_capture_to_phase2,
    bridge_capture_to_report,
    canonical_result_to_json,
    evaluate_canonical_capture,
    evaluate_transport_neutral_capture,
)
from batteryos.reporting import (
    AnalysisTrustState,
    analyze_trust_aware_battery_run,
    analyze_trust_aware_report,
    build_trust_aware_baseline_dataset,
    evaluate_trust_aware_policy,
)
from batteryos.telemetry.linux_validation import check_device_eligibility
from batteryos.telemetry.linux_validation.model import DeviceIdentity

CAPTURE_ID = "44444444-4444-4444-8444-444444444444"
BASE_TIMES = (
    "2026-10-22T12:00:00Z",
    "2026-10-22T12:00:10Z",
    "2026-10-22T12:00:20Z",
)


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


def make_environment():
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


class CanonicalEvaluationTests(unittest.TestCase):
    def test_equivalent_canonical_values_are_independent_of_transport_label(self):
        values = {}
        for transport in ("usb", "platform", "acpi", "fixture", "i2c"):
            with self.subTest(transport=transport):
                bundle = make_bundle(
                    sources=[make_source(transport=transport, device_kind="battery")]
                )
                result = evaluate_canonical_capture(bundle)
                self.assertTrue(result.valid)
                self.assertEqual(result.status, "evaluated")
                self.assertEqual(result.source_count, 1)
                self.assertEqual(result.record_count, 3)
                source = result.sources[0]
                self.assertEqual(source.transport, transport)
                self.assertEqual(source.transport_support, "not_claimed")
                self.assertTrue(source.transport_recognized)
                self.assertFalse(result.hardware_observed)
                self.assertFalse(result.hardware_validated)
                self.assertFalse(result.host_access_performed)
                self.assertFalse(result.trusted_host_observation)
                self.assertEqual(source.records[0].measurements["battery_percent"], 80.0)
                self.assertEqual(source.records[0].measurements["voltage_v"], 12.0)
                values[transport] = json.dumps(
                    source.records[0].measurements, sort_keys=True
                )
        self.assertEqual(len(set(values.values())), 1)

    def test_unknown_transport_label_is_preserved_and_flagged_not_relabelled(self):
        bundle = make_bundle(sources=[make_source(transport="mystery-bus")])
        result = evaluate_canonical_capture(bundle)
        self.assertEqual(result.status, "evaluated")
        source = result.sources[0]
        self.assertEqual(source.transport, "mystery-bus")
        self.assertFalse(source.transport_recognized)
        self.assertEqual(source.transport_support, "not_claimed")
        self.assertIn(
            "canonical.transport_unrecognized",
            {issue.code for issue in source.issues},
        )

    def test_non_usb_canonical_result_does_not_bypass_phase2_usb_eligibility(self):
        platform_bundle = make_bundle(
            sources=[make_source(transport="platform", device_kind="battery")]
        )
        canonical = evaluate_canonical_capture(platform_bundle)
        self.assertEqual(canonical.status, "evaluated")
        self.assertFalse(
            check_device_eligibility(
                DeviceIdentity(
                    device_id="battery-1", transport="platform", device_kind="battery"
                )
            ).eligible
        )
        phase2 = adapt_capture_to_phase2(platform_bundle)
        self.assertFalse(phase2.phase2_valid)
        phase2_codes = {
            issue.get("code")
            for issue in (phase2.evaluation or {}).get("validation", {}).get("issues", [])
        }
        self.assertIn("device.transport_not_usb", phase2_codes)
        self.assertEqual(phase2.raw_records[0].device.transport, "platform")

        bridged = bridge_capture_to_report(platform_bundle)
        self.assertIsNotNone(bridged.report)
        self.assertIsNotNone(bridged.canonical_evaluation)
        self.assertEqual(bridged.canonical_evaluation.status, "evaluated")
        self.assertIsNone(bridged.phase2_evaluation)
        self.assertFalse(bridged.report.hardware_validated)
        self.assertFalse(
            bridged.report.evidence_provenance["provenance_trust"][
                "trusted_host_observation"
            ]
        )
        self.assertTrue(
            bridged.report.battery_intelligence.get("provenance_trust") is not None
        )
        self.assertTrue(
            bridged.report.policy_evaluation.get("provenance_trust") is not None
        )


    def test_partial_unavailable_unsupported_and_invalid_are_distinguishable(self):
        partial_bundle = make_bundle(
            status="partial",
            provenance="mixed",
            records=[
                make_record(0),
                make_record(
                    1,
                    status="partial",
                    measurements={
                        "battery_percent": 70.0,
                        "energy_now_wh": None,
                        "voltage_v": 12.0,
                    },
                ),
                make_record(
                    2,
                    status="unavailable",
                    provenance="unavailable",
                    timestamp=None,
                    measurements={},
                ),
            ],
        )
        partial = evaluate_canonical_capture(partial_bundle)
        self.assertTrue(partial.valid)
        self.assertEqual(partial.status, "partial")
        self.assertEqual(
            [record.status for record in partial.records],
            ["evaluated", "partial", "unavailable"],
        )
        self.assertIsNone(partial.records[2].measurements["battery_percent"])
        self.assertEqual(
            partial.records[2].measurement_states["battery_percent"], "unavailable"
        )
        self.assertIsNone(partial.records[1].measurements["energy_now_wh"])
        self.assertEqual(
            partial.records[1].measurement_states["energy_now_wh"], "unavailable"
        )

        unsupported_bundle = make_bundle(
            status="partial",
            sources=[make_source(status="unsupported")],
            records=[],
        )
        unsupported = evaluate_canonical_capture(unsupported_bundle)
        self.assertEqual(unsupported.status, "unsupported")
        self.assertEqual(unsupported.sources[0].status, "unsupported")

        unavailable_bundle = make_bundle(
            status="partial",
            provenance="unavailable",
            sources=[make_source(status="unavailable", provenance="unavailable")],
            records=[],
        )
        unavailable = evaluate_canonical_capture(unavailable_bundle)
        self.assertEqual(unavailable.status, "unavailable")
        self.assertEqual(unavailable.sources[0].status, "unavailable")

        invalid = evaluate_canonical_capture({"kind": "batteryos_linux_capture"})
        self.assertFalse(invalid.valid)
        self.assertEqual(invalid.status, "invalid")
        self.assertIsNone(invalid.sampling)
        self.assertEqual(invalid.record_count, 0)

    def test_unknown_fields_and_malformed_metrics_are_diagnosable(self):
        unknown = make_bundle()
        unknown["records"][0]["measurements"]["mystery_metric"] = 1
        result = evaluate_canonical_capture(unknown)
        self.assertFalse(result.valid)
        self.assertEqual(result.status, "invalid")
        self.assertIn(
            "record.unknown_measurement",
            {issue.code for issue in result.issues},
        )
        self.assertFalse(result.hardware_validated)
        self.assertFalse(result.hardware_observed)

        malformed = make_bundle()
        malformed["records"][0]["measurements"]["battery_percent"] = "not-a-number"
        result = evaluate_canonical_capture(malformed)
        self.assertFalse(result.valid)
        self.assertEqual(result.status, "invalid")
        self.assertTrue(
            {issue.code for issue in result.issues}
            & {"record.measurement_invalid_type", "measurement.invalid_number"}
        )

    def test_units_aliases_and_field_mapping_are_reused_without_transport_effect(self):
        raw_measurements = {
            "capacity": 85,
            "energy_now": 20_000_000,
            "energy_full": 24_000_000,
            "energy_full_design": 37_800_000,
            "voltage_now": 12_000_000,
            "current_now": -1_500_000,
            "power_now": 12_000_000,
            "temp": 400,
            "status": "Discharging",
            "online": 1,
        }
        units = {
            "capacity": "percent",
            "energy_now": "microwatt_hour",
            "energy_full": "microwatt_hour",
            "energy_full_design": "microwatt_hour",
            "voltage_now": "microvolt",
            "current_now": "microampere",
            "power_now": "microwatt",
            "temp": "tenth_degree_celsius",
            "status": "status",
            "online": "flag",
        }
        bundle = make_bundle(
            sources=[make_source(transport="platform", units=units)],
            records=[
                make_record(
                    0,
                    measurements=raw_measurements,
                    units=units,
                    field_provenance={"battery_percent": "fixture"},
                )
            ],
        )
        result = evaluate_canonical_capture(bundle)
        self.assertTrue(result.valid, [issue.to_dict() for issue in result.issues])
        record = result.records[0]
        self.assertEqual(record.measurements["battery_percent"], 85.0)
        self.assertEqual(record.measurements["energy_now_wh"], 20.0)
        self.assertEqual(record.measurements["energy_full_wh"], 24.0)
        self.assertEqual(record.measurements["energy_design_wh"], 37.8)
        self.assertEqual(record.measurements["voltage_v"], 12.0)
        self.assertEqual(record.measurements["current_a"], 1.5)
        self.assertEqual(record.measurements["power_w"], 12.0)
        self.assertEqual(record.measurements["temperature_c"], 40.0)
        self.assertFalse(record.measurements["charging"])
        self.assertTrue(record.measurements["ac_connected"])
        self.assertEqual(record.source_keys["battery_percent"], "capacity")
        self.assertEqual(record.source_keys["energy_design_wh"], "energy_full_design")
        self.assertEqual(record.conversions["temperature_c"]["source_unit"], "tenth_degree_celsius")
        self.assertEqual(record.conversions["current_a"]["absolute"], True)
        self.assertEqual(record.field_provenance["battery_percent"], "fixture")
        self.assertEqual(result.sources[0].transport, "platform")
        self.assertFalse(result.hardware_observed)


    def test_provenance_matrix_and_forged_host_claim_never_promote(self):
        for provenance in ("fixture", "synthetic", "replay", "unknown"):
            with self.subTest(provenance=provenance):
                bundle = make_bundle(
                    capture_origin=provenance,
                    provenance=provenance,
                    sources=[make_source(provenance=provenance)],
                    records=[make_record(i, provenance=provenance) for i in range(3)],
                )
                result = evaluate_canonical_capture(bundle)
                self.assertEqual(result.status, "evaluated")
                self.assertEqual(result.capture_provenance, provenance)
                self.assertEqual(result.sources[0].provenance, provenance)
                self.assertEqual(result.records[0].provenance, provenance)
                self.assertFalse(result.provenance_trust["trusted_host_observation"])
                self.assertFalse(result.provenance_trust["hardware_observed"])
                self.assertFalse(result.provenance_trust["hardware_validated"])

        forged = make_bundle(
            capture_metadata={
                "test_name": "fixture-idle",
                "workload": "idle",
                "nested": {"host_observed": True},
            }
        )
        rejected = evaluate_canonical_capture(forged)
        self.assertFalse(rejected.valid)
        self.assertEqual(rejected.status, "invalid")
        self.assertFalse(rejected.provenance_trust["trusted_host_observation"])
        self.assertFalse(rejected.hardware_observed)
        self.assertIn(
            "provenance.host_observed_forbidden",
            {issue.code for issue in rejected.issues},
        )

        nested_kernel = make_bundle(
            capture_metadata={
                "test_name": "fixture-idle",
                "workload": "idle",
                "original_capture": {"provenance": "kernel_reported"},
            }
        )
        untrusted = evaluate_canonical_capture(nested_kernel)
        self.assertEqual(untrusted.status, "evaluated")
        self.assertTrue(untrusted.provenance_trust["claimed_kernel_reported"])
        self.assertFalse(untrusted.provenance_trust["trusted_host_observation"])
        self.assertFalse(untrusted.hardware_observed)

    def test_source_selection_multi_source_and_input_immutability(self):
        bundle = make_bundle(
            sources=[
                make_source(source_id="battery-usb", transport="usb"),
                make_source(
                    source_id="battery-platform",
                    transport="platform",
                    source_root="/fixture/root/platform",
                ),
            ],
            records=[
                make_record(0, source_id="battery-usb", measurements={"battery_percent": 80.0}),
                make_record(
                    1,
                    source_id="battery-platform",
                    measurements={"battery_percent": 65.0},
                ),
            ],
        )
        snapshot = copy.deepcopy(bundle)
        result = evaluate_canonical_capture(bundle)
        self.assertEqual(bundle, snapshot)
        self.assertEqual(result.source_count, 2)
        self.assertEqual(result.record_count, 2)
        by_id = {source.source_id: source for source in result.sources}
        self.assertEqual(
            by_id["battery-usb"].records[0].measurements["battery_percent"], 80.0
        )
        self.assertEqual(
            by_id["battery-platform"].records[0].measurements["battery_percent"],
            65.0,
        )
        selected = evaluate_canonical_capture(bundle, source_id="battery-platform")
        self.assertEqual(selected.source_count, 1)
        self.assertEqual(selected.source_id, "battery-platform")
        self.assertEqual(selected.sources[0].transport, "platform")
        missing = evaluate_canonical_capture(bundle, source_id="does-not-exist")
        self.assertFalse(missing.valid)
        self.assertIn("canonical.source_not_found", {issue.code for issue in missing.issues})
        self.assertEqual(bundle, snapshot)

    def test_serialization_is_deterministic_and_preserves_safety_flags(self):
        result = evaluate_canonical_capture(make_bundle())
        first = canonical_result_to_json(result)
        second = canonical_result_to_json(result)
        self.assertEqual(first, second)
        payload = json.loads(first)
        self.assertEqual(payload["kind"], "batteryos_canonical_telemetry_evaluation")
        self.assertEqual(payload["evaluation_boundary"], "transport_neutral_canonical_evaluation")
        self.assertFalse(payload["hardware_observed"])
        self.assertFalse(payload["hardware_validated"])
        self.assertFalse(payload["host_access_performed"])
        self.assertFalse(payload["trusted_host_observation"])
        self.assertTrue(payload["read_only"])
        self.assertFalse(payload["execution_performed"])
        exported = result.to_dict()
        exported["sources"][0]["records"][0]["measurements"]["battery_percent"] = 0
        self.assertEqual(result.records[0].measurements["battery_percent"], 80.0)


class CanonicalDownstreamAndSafetyTests(unittest.TestCase):
    def test_canonical_result_manifest_feeds_trust_aware_downstream_apis(self):
        bundle = make_bundle(
            sources=[make_source(transport="platform", device_kind="battery")]
        )
        canonical = evaluate_canonical_capture(bundle)
        manifest = canonical.to_benchmark_manifest(
            run_id=CAPTURE_ID,
            test_name="fixture-idle",
            workload="idle",
            environment=make_environment(),
        )
        self.assertEqual(manifest["telemetry_samples"][0]["source"]["transport"], "platform")
        self.assertFalse(
            manifest["telemetry_samples"][0]["source"]["acquisition"][
                "provenance_trust"
            ]["trusted_host_observation"]
        )

        baseline = build_trust_aware_baseline_dataset(
            [manifest],
            requirements=BaselineRequirements(
                minimum_independent_runs=1,
                maximum_missing_data_percentage=50.0,
                require_hardware_observation=True,
            ),
        )
        self.assertFalse(baseline.dataset.hardware_observed)
        self.assertFalse(
            baseline.dataset.eligibility.rule_results["hardware_observation_required"]
        )
        self.assertFalse(baseline.trust_state.trusted_host_observation)

        intelligence = analyze_trust_aware_battery_run(manifest)
        self.assertNotEqual(intelligence.report.measurement_class, "kernel_reported")
        self.assertFalse(intelligence.report.hardware_observed)
        self.assertFalse(intelligence.report.hardware_validated)
        self.assertFalse(intelligence.trust_state.trusted_host_observation)

        policy = evaluate_trust_aware_policy(intelligence)
        self.assertFalse(policy.report.hardware_observed)
        self.assertFalse(policy.report.execution_performed)
        self.assertTrue(policy.trust_gate_enforced)

        report = analyze_trust_aware_report(manifest, requirements=BaselineRequirements(
            minimum_independent_runs=1,
            maximum_missing_data_percentage=50.0,
        ))
        self.assertFalse(report.hardware_validated)
        self.assertFalse(
            report.evidence_provenance["provenance_trust"]["trusted_host_observation"]
        )
        self.assertFalse(report.policy_evaluation["report"]["hardware_observed"])

        with self.assertRaises(ValueError):
            canonical.to_benchmark_manifest(
                run_id=CAPTURE_ID,
                test_name="fixture-idle",
                workload=None,
            )

    def test_nested_trust_state_mapping_and_sequence_are_immutable(self):
        state = AnalysisTrustState.external_evidence(
            {
                "unverified_claims": [
                    {
                        "path": "evidence",
                        "nested": {
                            "items": [{"key": "value"}],
                            "tags": ("a", "b"),
                        },
                    }
                ]
            }
        )
        claim = state.unverified_claims[0]
        self.assertIsInstance(claim["nested"], type(claim["nested"]))
        with self.assertRaises(TypeError):
            claim["nested"] = {}
        with self.assertRaises(TypeError):
            claim["nested"]["items"] = []
        with self.assertRaises(TypeError):
            claim["nested"]["items"][0]["key"] = "changed"
        with self.assertRaises(TypeError):
            claim["nested"]["tags"][0] = "changed"
        exported = state.to_dict()
        exported["unverified_claims"][0]["nested"]["items"][0]["key"] = "mutated"
        self.assertEqual(
            state.to_dict()["unverified_claims"][0]["nested"]["items"][0]["key"],
            "value",
        )

    def test_canonical_evaluator_does_not_call_phase2_usb_evaluator(self):
        from pathlib import Path

        source = (
            Path(__file__).resolve().parents[1]
            / "src/batteryos/integration/canonical_evaluation.py"
        ).read_text(encoding="utf-8")
        for forbidden in (
            "check_device_eligibility",
            "evaluate_fixture_telemetry",
            "validate_telemetry",
            "usb_only_eligibility_enforced",
        ):
            self.assertNotIn(forbidden, source)
        for forbidden in ("subprocess", "socket", "urllib", "requests", "os.system"):
            self.assertNotIn(forbidden, source)

    def test_alias_and_canonical_result_invalid_bundle_preserve_flags(self):
        bundle = make_bundle()
        first = evaluate_canonical_capture(bundle)
        second = evaluate_transport_neutral_capture(bundle)
        self.assertEqual(first.to_dict(), second.to_dict())
        invalid = evaluate_canonical_capture(
            make_bundle(
                read_only=False,
                hardware_validated=True,
                host_access_performed=True,
            )
        )
        self.assertFalse(invalid.valid)
        self.assertEqual(invalid.status, "invalid")
        self.assertFalse(invalid.read_only is False)
        self.assertTrue(invalid.read_only)
        self.assertFalse(invalid.hardware_validated)
        self.assertFalse(invalid.host_access_performed)
        self.assertFalse(invalid.hardware_observed)


if __name__ == "__main__":
    unittest.main()
