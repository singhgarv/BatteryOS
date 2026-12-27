"""R2.4 trust-aware analysis API and downstream gating tests."""

import copy
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
import json
import unittest

from batteryos.baseline import BaselineRequirements, build_baseline_dataset
from batteryos.integration import bridge_capture_to_report
from batteryos.intelligence import analyze_battery_run
from batteryos.policy import OperatingConstraints, UserPreferences, evaluate_policy
from batteryos.reporting import (
    AnalysisTrustState,
    TrustAwareBaselineResult,
    TrustAwareIntelligenceResult,
    TrustBoundaryError,
    analyze_trust_aware_battery_run,
    analyze_trust_aware_report,
    build_trust_aware_baseline_dataset,
    compare_trust_aware_run_to_baseline,
    evaluate_trust_aware_policy,
    report_to_json,
)
from batteryos.reporting.provenance_trust import (
    ATTESTATION_STATUS_UNAVAILABLE,
    TRUST_LEVEL_EXTERNAL_CLAIM,
    TRUST_LEVEL_TRUSTED_HOST_ATTESTATION,
)

RUN_ID_CANDIDATE = "11111111-1111-4111-8111-111111111111"
RUN_ID_BASELINE = "22222222-2222-4222-8222-222222222222"
CAPTURE_ID = "44444444-4444-4444-8444-444444444444"
BASE_TIMES = (
    "2026-10-22T12:00:00Z",
    "2026-10-22T12:00:10Z",
    "2026-10-22T12:00:20Z",
)


def _timestamp(base, index):
    return (
        (base + timedelta(seconds=10 * index))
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
):
    base = datetime(2026, 10, 22, 12, base_minute, 0, tzinfo=timezone.utc)
    samples = []
    for index, level in enumerate(levels):
        samples.append(
            {
                "schema_version": 1,
                "timestamp": _timestamp(base, index),
                "battery": {
                    "battery_level": level,
                    "battery_health": 63.5,
                    "charging": False,
                    "ac_connected": False,
                    "energy_now_wh": 20.0 - index * 0.1,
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
                },
                "cpu": {
                    "utilization_percent": 10.0,
                    "frequency": {"current_khz": 1_600_000},
                    "load_average": {"1m": 0.5, "5m": 0.4, "15m": 0.3},
                },
                "thermal": {
                    "zones": [{"name": "synthetic", "temperature_c": temperature}]
                },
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
    return {
        "schema_version": 1,
        "run_id": run_id,
        "state": "completed",
        "start_timestamp": samples[0]["timestamp"],
        "end_timestamp": samples[-1]["timestamp"],
        "test_name": "trust-aware-fixture",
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


def make_capture_bundle():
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
    return {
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


class TrustStateTests(unittest.TestCase):
    def test_trust_state_is_immutable_and_rejects_host_trust_construction(self):
        state = AnalysisTrustState.external_evidence()
        self.assertEqual(state.trust_level, TRUST_LEVEL_EXTERNAL_CLAIM)
        self.assertEqual(state.attestation_status, ATTESTATION_STATUS_UNAVAILABLE)
        self.assertFalse(state.trusted_host_observation)
        self.assertFalse(state.hardware_observed)
        self.assertFalse(state.hardware_validated)
        self.assertFalse(state.kernel_only_evidence_allowed)
        self.assertFalse(state.trusted_host_state_available)

        with self.assertRaises(FrozenInstanceError):
            state.trusted_host_observation = True
        with self.assertRaises(TypeError):
            AnalysisTrustState(trusted_host_observation=True)
        with self.assertRaises(ValueError):
            AnalysisTrustState(trust_level=TRUST_LEVEL_TRUSTED_HOST_ATTESTATION)
        with self.assertRaises(ValueError):
            AnalysisTrustState(attestation_status="verified")

        claimed = AnalysisTrustState.external_evidence(
            {
                "trusted_host_observation": True,
                "attestation_status": "verified",
                "unverified_claims": [
                    {
                        "path": "records[0].source.record_source",
                        "claimed_provenance": "kernel_reported",
                    }
                ],
            }
        )
        self.assertFalse(claimed.trusted_host_observation)
        self.assertEqual(claimed.attestation_status, ATTESTATION_STATUS_UNAVAILABLE)
        self.assertTrue(claimed.claimed_kernel_reported)
        self.assertFalse(claimed.to_dict()["trusted_host_observation"])
        with self.assertRaises(TypeError):
            claimed.unverified_claims[0]["path"] = "mutated"
        exported = claimed.to_dict()
        exported["unverified_claims"][0]["path"] = "mutated-copy"
        self.assertEqual(
            claimed.to_dict()["unverified_claims"][0]["path"],
            "records[0].source.record_source",
        )

    def test_mutated_trust_state_is_rejected_by_trust_aware_apis(self):
        state = AnalysisTrustState.external_evidence()
        object.__setattr__(state, "trusted_host_observation", True)
        with self.assertRaises(TrustBoundaryError) as captured:
            build_trust_aware_baseline_dataset(
                [make_manifest(RUN_ID_BASELINE)], trust_states=[state]
            )
        self.assertEqual(captured.exception.code, "trust.invalid_state")

    def test_trust_state_unavailable_denies_host_observation(self):
        state = AnalysisTrustState.unavailable("fixture unavailable")
        self.assertEqual(state.trust_level, "unavailable")
        self.assertFalse(state.trusted_host_observation)
        self.assertFalse(state.hardware_observed)
        self.assertEqual(state.reason, "fixture unavailable")
        self.assertFalse(state.to_dict()["trusted_host_observation"])


class BaselineTrustBoundaryTests(unittest.TestCase):
    def test_trust_aware_baseline_quarantines_kernel_claim_and_denies_hardware_requirement(self):
        manifest = make_manifest(RUN_ID_BASELINE, provenance="kernel_reported")
        original = copy.deepcopy(manifest)
        requirements = BaselineRequirements(
            minimum_independent_runs=1,
            maximum_missing_data_percentage=50.0,
            require_hardware_observation=True,
        )
        legacy = build_baseline_dataset([manifest], requirements=requirements)
        self.assertTrue(legacy.hardware_observed)

        result = build_trust_aware_baseline_dataset([manifest], requirements=requirements)
        self.assertEqual(manifest, original)
        self.assertFalse(result.dataset.hardware_observed)
        self.assertFalse(result.dataset.eligibility.hardware_observed)
        self.assertFalse(
            result.dataset.eligibility.rule_results["hardware_observation_required"]
        )
        self.assertNotEqual(result.dataset.eligibility.status, "eligible")
        self.assertTrue(result.trust_state.claimed_kernel_reported)
        self.assertFalse(result.trust_state.trusted_host_observation)
        self.assertFalse(result.to_dict()["hardware_observed"])
        self.assertTrue(result.to_dict()["trust_limitations"])
        self.assertIn("kernel_reported", " ".join(result.trust_limitations))
        json.dumps(result.to_dict(), default=str)

    def test_trust_aware_baseline_preserves_useful_fixture_analysis(self):
        result = build_trust_aware_baseline_dataset(
            [make_manifest(RUN_ID_BASELINE, base_minute=1)],
            requirements=BaselineRequirements(
                minimum_independent_runs=1,
                maximum_missing_data_percentage=50.0,
            ),
        )
        self.assertIn(
            result.dataset.eligibility.status,
            {"eligible", "eligible_with_warnings"},
        )
        self.assertFalse(result.dataset.hardware_observed)
        self.assertFalse(result.trust_state.claimed_kernel_reported)
        self.assertFalse(result.trust_state.trusted_host_observation)
        self.assertTrue(result.trust_limitations)

    def test_trust_aware_baseline_rejects_nested_host_and_attestation_claims(self):
        cases = (
            ("nested_host", {"nested": {"host_observed": True}}, "provenance.host_observed_forbidden"),
            ("trusted_flag", {"nested": {"trusted": True}}, "provenance.attestation_claim_forbidden"),
            (
                "hardware_validated",
                {"nested": {"hardware_validated": True}},
                "provenance.validation_claim_forbidden",
            ),
        )
        for name, extra, code in cases:
            with self.subTest(case=name):
                manifest = make_manifest(RUN_ID_BASELINE)
                manifest["environment"].update(extra)
                with self.assertRaises(TrustBoundaryError) as captured:
                    build_trust_aware_baseline_dataset([manifest])
                self.assertEqual(captured.exception.code, code)

    def test_trust_aware_baseline_rejects_invalid_trust_states(self):
        manifest = make_manifest(RUN_ID_BASELINE)
        with self.assertRaises(TrustBoundaryError) as captured:
            build_trust_aware_baseline_dataset([manifest], trust_states=["not-a-trust-state"])
        self.assertEqual(captured.exception.code, "trust.invalid_state")
        with self.assertRaises(TrustBoundaryError):
            build_trust_aware_baseline_dataset([manifest], trust_states=[])


class IntelligenceTrustBoundaryTests(unittest.TestCase):
    def test_trust_aware_intelligence_propagates_quarantine_and_trust_metadata(self):
        manifest = make_manifest(RUN_ID_CANDIDATE, provenance="kernel_reported")
        original = copy.deepcopy(manifest)
        baseline = make_manifest(
            RUN_ID_BASELINE, base_minute=1, provenance="kernel_reported"
        )
        baseline_result = build_trust_aware_baseline_dataset(
            [baseline],
            requirements=BaselineRequirements(
                minimum_independent_runs=1,
                maximum_missing_data_percentage=50.0,
            ),
        )
        comparison_result = compare_trust_aware_run_to_baseline(manifest, baseline_result)
        result = analyze_trust_aware_battery_run(
            manifest,
            baseline=baseline_result,
            comparison=comparison_result,
        )
        self.assertEqual(manifest, original)
        self.assertEqual(result.report.measurement_class, "unknown")
        self.assertFalse(result.report.hardware_observed)
        self.assertFalse(result.report.hardware_validated)
        self.assertNotIn(result.report.evidence_quality, {"high", "medium"})
        self.assertTrue(result.trust_state.claimed_kernel_reported)
        self.assertFalse(result.trust_state.trusted_host_observation)
        self.assertIn("kernel_reported", " ".join(result.trust_limitations))
        self.assertFalse(result.to_dict()["hardware_observed"])
        self.assertFalse(result.to_dict()["provenance_trust"]["trusted_host_observation"])
        json.dumps(result.to_dict(), default=str)

    def test_trust_aware_intelligence_preserves_valid_fixture_calculations(self):
        result = analyze_trust_aware_battery_run(make_manifest(RUN_ID_CANDIDATE))
        self.assertTrue(result.report.assessment.valid)
        self.assertEqual(result.report.measurement_class, "synthetic_fixture")
        self.assertFalse(result.report.hardware_observed)
        self.assertFalse(result.trust_state.trusted_host_observation)
        self.assertTrue(result.trust_limitations)
        self.assertFalse(result.to_dict()["hardware_observed"])
        self.assertEqual(result.to_dict()["read_only"], True)

    def test_trust_aware_intelligence_rejects_legacy_wrappers_and_nested_host_claims(self):
        manifest = make_manifest(RUN_ID_CANDIDATE)
        legacy_baseline = build_baseline_dataset(
            [make_manifest(RUN_ID_BASELINE, base_minute=1)],
            requirements=BaselineRequirements(
                minimum_independent_runs=1,
                maximum_missing_data_percentage=50.0,
            ),
        )
        with self.assertRaises(TrustBoundaryError) as captured:
            analyze_trust_aware_battery_run(manifest, baseline=legacy_baseline)
        self.assertEqual(captured.exception.code, "trust.invalid_baseline")
        with self.assertRaises(TrustBoundaryError) as captured:
            compare_trust_aware_run_to_baseline(manifest, legacy_baseline)
        self.assertEqual(captured.exception.code, "trust.invalid_baseline")

        nested = make_manifest(RUN_ID_CANDIDATE)
        nested["environment"]["nested"] = {"host_observed": True}
        with self.assertRaises(TrustBoundaryError) as captured:
            analyze_trust_aware_battery_run(nested)
        self.assertEqual(captured.exception.code, "provenance.host_observed_forbidden")

        raw_wrapper = make_manifest(RUN_ID_CANDIDATE)
        raw_wrapper["telemetry_samples"][0]["source"]["record_source"] = "host_observed"
        with self.assertRaises(TrustBoundaryError):
            analyze_trust_aware_battery_run(raw_wrapper)

    def test_trust_aware_intelligence_rejects_forged_trust_wrappers(self):
        manifest = make_manifest(RUN_ID_CANDIDATE, provenance="kernel_reported")
        legacy_intel = analyze_battery_run(manifest)
        forged_intel = TrustAwareIntelligenceResult(
            report=legacy_intel,
            trust_state=AnalysisTrustState.external_evidence(),
        )
        with self.assertRaises(TrustBoundaryError) as captured:
            evaluate_trust_aware_policy(forged_intel)
        self.assertEqual(captured.exception.code, "trust.host_observation_unavailable")

        legacy_baseline = build_baseline_dataset(
            [manifest],
            requirements=BaselineRequirements(
                minimum_independent_runs=1,
                maximum_missing_data_percentage=50.0,
            ),
        )
        forged_baseline = TrustAwareBaselineResult(
            dataset=legacy_baseline,
            trust_state=AnalysisTrustState.external_evidence(),
        )
        with self.assertRaises(TrustBoundaryError) as captured:
            compare_trust_aware_run_to_baseline(
                make_manifest(), forged_baseline
            )
        self.assertEqual(captured.exception.code, "trust.host_observation_unavailable")


class PolicyTrustBoundaryTests(unittest.TestCase):
    def test_policy_enforces_kernel_only_safety_gate_even_when_constraint_disabled(self):
        manifest = make_manifest(
            RUN_ID_CANDIDATE, provenance="kernel_reported", temperature=80.0
        )
        intelligence = analyze_trust_aware_battery_run(manifest)
        result = evaluate_trust_aware_policy(
            intelligence,
            preferences=UserPreferences(profile="balanced"),
            constraints=OperatingConstraints(require_kernel_reported_for_safety=False),
        )
        report = result.report
        self.assertEqual(report.measurement_class, "unknown")
        self.assertFalse(report.hardware_observed)
        self.assertFalse(report.hardware_validated)
        self.assertFalse(report.execution_performed)
        self.assertTrue(report.read_only)
        self.assertTrue(report.advisory_only)
        self.assertTrue(report.constraints["require_kernel_reported_for_safety"])
        self.assertEqual(report.decision.decision_status, "deferred")
        self.assertTrue(result.trust_gate_enforced)
        self.assertFalse(result.requested_require_kernel_reported_for_safety)
        self.assertTrue(result.effective_require_kernel_reported_for_safety)
        self.assertIn("trusted host observation", " ".join(result.trust_limitations))
        self.assertIn("kernel-only", " ".join(result.trust_limitations))
        self.assertFalse(result.to_dict()["execution_performed"])
        self.assertFalse(result.to_dict()["hardware_observed"])
        self.assertTrue(result.to_dict()["trust_gate_enforced"])
        json.dumps(result.to_dict(), default=str)

    def test_policy_preserves_fixture_advisory_behavior_without_host_claim(self):
        intelligence = analyze_trust_aware_battery_run(make_manifest(RUN_ID_CANDIDATE))
        result = evaluate_trust_aware_policy(
            intelligence,
            preferences=UserPreferences(profile="battery_saver"),
        )
        report = result.report
        self.assertFalse(report.execution_performed)
        self.assertFalse(report.hardware_observed)
        self.assertFalse(report.hardware_validated)
        self.assertEqual(report.measurement_class, "synthetic_fixture")
        self.assertIsNotNone(report.decision)
        self.assertEqual(report.decision.decision_status, "recommendation")
        self.assertTrue(result.trust_limitations)
        self.assertTrue(result.trust_gate_enforced)

    def test_policy_rejects_legacy_intelligence_report(self):
        legacy_intel = analyze_battery_run(
            make_manifest(RUN_ID_CANDIDATE, provenance="kernel_reported")
        )
        with self.assertRaises(TrustBoundaryError) as captured:
            evaluate_trust_aware_policy(legacy_intel)
        self.assertEqual(captured.exception.code, "trust.invalid_intelligence")


class IntegrationAndLegacyCompatibilityTests(unittest.TestCase):
    def test_r1_report_uses_trust_aware_analysis_sections(self):
        candidate = make_manifest(RUN_ID_CANDIDATE, provenance="kernel_reported")
        baseline = make_manifest(
            RUN_ID_BASELINE, base_minute=1, provenance="kernel_reported"
        )
        requirements = BaselineRequirements(
            minimum_independent_runs=1,
            maximum_missing_data_percentage=50.0,
            require_hardware_observation=True,
        )
        report = analyze_trust_aware_report(
            candidate,
            baseline_runs=[baseline],
            requirements=requirements,
            constraints=OperatingConstraints(require_kernel_reported_for_safety=True),
        )
        self.assertFalse(report.hardware_validated)
        self.assertFalse(report.evidence_provenance["provenance_trust"]["trusted_host_observation"])
        self.assertTrue(report.evidence_provenance["provenance_trust"]["claimed_kernel_reported"])
        self.assertTrue(report.baseline_analysis["provenance_trust"]["claimed_kernel_reported"])
        self.assertTrue(
            report.battery_intelligence["provenance_trust"]["claimed_kernel_reported"]
        )
        self.assertTrue(
            report.policy_evaluation["provenance_trust"]["claimed_kernel_reported"]
        )
        self.assertTrue(report.policy_evaluation["trust_gate_enforced"])
        self.assertTrue(
            any("trusted host observation" in warning for warning in report.warnings_and_limitations)
            or any("kernel_reported" in warning for warning in report.warnings_and_limitations)
        )
        loaded = json.loads(report_to_json(report))
        self.assertFalse(loaded["hardware_validated"])
        self.assertFalse(
            loaded["evidence_provenance"]["provenance_trust"][
                "trusted_host_observation"
            ]
        )
        self.assertFalse(loaded["battery_intelligence"]["report"]["hardware_observed"])
        self.assertFalse(loaded["policy_evaluation"]["report"]["hardware_observed"])
        self.assertFalse(loaded["policy_evaluation"]["report"]["execution_performed"])

    def test_r21_capture_bridge_uses_trust_aware_report_path(self):
        bundle = make_capture_bundle()
        bundle["capture_metadata"]["original_capture"] = {
            "provenance": "kernel_reported"
        }
        result = bridge_capture_to_report(bundle)
        self.assertIsNotNone(result.report)
        self.assertFalse(result.hardware_validated)
        self.assertFalse(result.host_access_performed)
        self.assertTrue(
            result.integration_metadata["provenance_trust"]["claimed_kernel_reported"]
        )
        self.assertTrue(
            result.report.evidence_provenance["provenance_trust"][
                "claimed_kernel_reported"
            ]
        )
        self.assertTrue(
            result.report.battery_intelligence["provenance_trust"][
                "claimed_kernel_reported"
            ]
        )
        self.assertTrue(
            result.report.policy_evaluation["provenance_trust"][
                "claimed_kernel_reported"
            ]
        )
        self.assertFalse(
            result.report.evidence_provenance["provenance_trust"][
                "trusted_host_observation"
            ]
        )
        self.assertFalse(result.report.policy_evaluation["report"]["hardware_observed"])

    def test_legacy_direct_apis_remain_metadata_trusting_for_compatibility(self):
        manifest = make_manifest(RUN_ID_CANDIDATE, provenance="kernel_reported")
        requirements = BaselineRequirements(
            minimum_independent_runs=1,
            maximum_missing_data_percentage=50.0,
        )
        legacy_dataset = build_baseline_dataset([manifest], requirements=requirements)
        legacy_intel = analyze_battery_run(manifest)
        legacy_policy = evaluate_policy(legacy_intel)
        self.assertTrue(legacy_dataset.hardware_observed)
        self.assertTrue(legacy_intel.hardware_observed)
        self.assertTrue(legacy_policy.hardware_observed)
        self.assertEqual(legacy_intel.measurement_class, "kernel_reported")
        self.assertEqual(legacy_policy.measurement_class, "kernel_reported")

        trusted_dataset = build_trust_aware_baseline_dataset(
            [manifest], requirements=requirements
        )
        trusted_intel = analyze_trust_aware_battery_run(manifest)
        trusted_policy = evaluate_trust_aware_policy(trusted_intel)
        self.assertFalse(trusted_dataset.dataset.hardware_observed)
        self.assertFalse(trusted_intel.report.hardware_observed)
        self.assertFalse(trusted_policy.report.hardware_observed)
        self.assertNotEqual(trusted_intel.report.measurement_class, "kernel_reported")
        self.assertNotEqual(trusted_policy.report.measurement_class, "kernel_reported")

    def test_inputs_are_immutable_across_trust_aware_analysis(self):
        manifest = make_manifest(RUN_ID_CANDIDATE, provenance="kernel_reported")
        baseline = make_manifest(
            RUN_ID_BASELINE, base_minute=1, provenance="kernel_reported"
        )
        manifest_before = copy.deepcopy(manifest)
        baseline_before = copy.deepcopy(baseline)
        result = build_trust_aware_baseline_dataset([baseline])
        comparison = compare_trust_aware_run_to_baseline(manifest, result)
        intel = analyze_trust_aware_battery_run(
            manifest, baseline=result, comparison=comparison
        )
        evaluate_trust_aware_policy(intel)
        self.assertEqual(manifest, manifest_before)
        self.assertEqual(baseline, baseline_before)
        self.assertFalse(result.to_dict()["provenance_trust"]["trusted_host_observation"])
        self.assertFalse(intel.to_dict()["provenance_trust"]["trusted_host_observation"])


if __name__ == "__main__":
    unittest.main()
