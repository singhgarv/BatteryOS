import ast
import contextlib
import copy
import io
import json
from pathlib import Path
import tempfile
import unittest
import uuid
from unittest.mock import patch

from batteryos.cli.capture_cli import main as capture_main
from batteryos.integration import (
    CAPTURE_KIND,
    SCHEMA_VERSION,
    adapt_capture_to_phase2,
    bridge_capture_to_report,
    capture_bundle_to_json,
    capture_to_json,
    validate_capture_bundle,
)
from batteryos.reporting import (
    PIPELINE_DEFERRED,
    PIPELINE_INVALID_INPUT,
    PIPELINE_PARTIAL,
    PIPELINE_SUCCESSFUL,
    PIPELINE_UNAVAILABLE_EVIDENCE,
)
from batteryos.telemetry.linux_validation import RawTelemetryRecord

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
        "charging": False,
        "ac_connected": False,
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
        "kind": CAPTURE_KIND,
        "schema_version": SCHEMA_VERSION,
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


class CaptureBundleValidationTests(unittest.TestCase):
    def test_valid_single_source_bundle(self):
        result = validate_capture_bundle(make_bundle())
        self.assertTrue(result.valid, [issue.to_dict() for issue in result.issues])
        self.assertIsNotNone(result.bundle)
        self.assertEqual(result.bundle.capture_id, CAPTURE_ID)
        self.assertEqual(result.bundle.capture_origin, "fixture")
        self.assertEqual(result.bundle.provenance, "fixture")
        self.assertEqual(len(result.bundle.sources), 1)
        self.assertEqual(len(result.bundle.records), 3)

    def test_multiple_independent_source_roots_and_auxiliary_sources(self):
        ac_source = make_source(
            source_id="ac-1",
            role="ac",
            provenance="fixture",
            transport="fixture",
            device_kind="ac",
            source_root="/fixture/root/ac-1",
            attributes={"online": "online"},
        )
        thermal_source = make_source(
            source_id="thermal-1",
            role="thermal_primary",
            status="unavailable",
            provenance="unknown",
            transport="fixture",
            device_kind="thermal",
            source_root="/fixture/root/thermal-1",
        )
        bundle = make_bundle(
            sources=[make_source(), ac_source, thermal_source],
            records=[make_record(i) for i in range(3)],
        )
        result = validate_capture_bundle(bundle)
        self.assertTrue(result.valid, [i.to_dict() for i in result.issues])
        self.assertEqual(
            [source.source_root for source in result.bundle.sources],
            [
                "/fixture/root/battery-1",
                "/fixture/root/ac-1",
                "/fixture/root/thermal-1",
            ],
        )
        self.assertEqual(result.bundle.sources[2].status, "unavailable")

    def test_synthetic_provenance_is_accepted_and_preserved(self):
        bundle = make_bundle(
            capture_origin="synthetic",
            provenance="synthetic",
            sources=[make_source(provenance="synthetic")],
            records=[make_record(i, provenance="synthetic") for i in range(3)],
        )
        result = validate_capture_bundle(bundle)
        self.assertTrue(result.valid, [i.to_dict() for i in result.issues])
        self.assertEqual(result.bundle.provenance, "synthetic")

    def test_host_observed_claims_are_rejected_at_every_level(self):
        cases = {
            "capture_origin": {"capture_origin": "host_observed"},
            "capture_provenance": {"provenance": "host_observed"},
            "source_provenance": {
                "sources": [make_source(provenance="host_observed")],
            },
            "record_provenance": {
                "records": [make_record(0, provenance="host_observed")],
            },
            "field_provenance": {
                "records": [
                    make_record(
                        0,
                        field_provenance={"battery_percent": "host_observed"},
                    )
                ],
            },
        }
        for name, overrides in cases.items():
            with self.subTest(level=name):
                result = validate_capture_bundle(make_bundle(**overrides))
                self.assertFalse(result.valid)
                self.assertIsNone(result.bundle)
                self.assertIn("provenance.host_observed_forbidden", issue_codes(result))

    def test_mixed_and_unknown_provenance_are_explicit(self):
        mixed_sources = [
            make_source(source_id="battery-1", provenance="fixture"),
            make_source(
                source_id="battery-2",
                role="other",
                provenance="synthetic",
                source_root="/fixture/root/battery-2",
            ),
        ]
        mixed = make_bundle(sources=mixed_sources, provenance=None)
        mixed.pop("provenance")
        result = validate_capture_bundle(mixed)
        self.assertTrue(result.valid, [i.to_dict() for i in result.issues])
        self.assertEqual(result.bundle.provenance, "mixed")

        mismatch = make_bundle(sources=mixed_sources, provenance="fixture")
        result = validate_capture_bundle(mismatch)
        self.assertFalse(result.valid)
        self.assertIn("provenance.capture_mismatch", issue_codes(result))

        unknown = make_bundle(
            capture_origin="unknown",
            provenance="unknown",
            sources=[make_source(provenance="unknown")],
            records=[make_record(i, provenance="unknown") for i in range(2)],
        )
        result = validate_capture_bundle(unknown)
        self.assertTrue(result.valid, [i.to_dict() for i in result.issues])
        self.assertEqual(result.bundle.provenance, "unknown")

    def test_missing_unavailable_and_unsupported_sources(self):
        bundle = make_bundle(
            status="partial",
            sources=[
                make_source(),
                make_source(
                    source_id="ac-missing",
                    role="ac",
                    status="unavailable",
                    provenance="unavailable",
                    source_root="/fixture/root/ac",
                ),
                make_source(
                    source_id="thermal-unsupported",
                    role="thermal",
                    status="unsupported",
                    provenance="unknown",
                    source_root="/fixture/root/thermal",
                ),
            ],
        )
        result = validate_capture_bundle(bundle)
        self.assertTrue(result.valid, [i.to_dict() for i in result.issues])
        statuses = {source.source_id: source.status for source in result.bundle.sources}
        self.assertEqual(statuses["ac-missing"], "unavailable")
        self.assertEqual(statuses["thermal-unsupported"], "unsupported")

    def test_duplicate_source_identifiers_rejected(self):
        result = validate_capture_bundle(make_bundle(sources=[make_source(), make_source()]))
        self.assertFalse(result.valid)
        self.assertIn("source.duplicate_id", issue_codes(result))

    def test_invalid_source_bindings_rejected(self):
        cases = [
            {"sources": [make_source(source_id="")]},
            {"sources": [make_source(role="unknown-role")]},
            {"sources": [make_source(status="weird")]},
            {"sources": [make_source(source_root="/")]},
            {"sources": [make_source(source_root="../escape")]},
            {"sources": [make_source(source_root="/fixture/*")]},
            {"sources": [make_source(attributes={"capacity": "../escape"})]},
            {"sources": [make_source(attributes={"capacity": "/absolute"})]},
            {"records": [make_record(0, source_id="missing-source")]},
        ]
        for overrides in cases:
            with self.subTest(overrides=overrides):
                result = validate_capture_bundle(make_bundle(**overrides))
                self.assertFalse(result.valid)
                self.assertIsNone(result.bundle)

    def test_invalid_units_and_unit_conflicts_rejected(self):
        cases = [
            (
                make_bundle(
                    records=[
                        make_record(
                            0,
                            measurements={"battery_percent": 80},
                            units={"battery_percent": "Wh"},
                        )
                    ]
                ),
                "unit.invalid",
            ),
            (
                make_bundle(
                    records=[
                        make_record(
                            0,
                            measurements={"energy_now": 20_000_000},
                            units={},
                        )
                    ]
                ),
                "unit.missing",
            ),
            (
                make_bundle(
                    sources=[make_source(units={"energy_now": "microwatt_hour"})],
                    records=[
                        make_record(
                            0,
                            measurements={"energy_now": 20_000_000},
                            units={"energy_now": "watt_hour"},
                        )
                    ],
                ),
                "unit.conflict",
            ),
            (
                make_bundle(sources=[make_source(units={"capacity": "bananas"})]),
                "source.unit_unknown",
            ),
            (
                make_bundle(
                    records=[
                        make_record(
                            0,
                            measurements={"battery_percent": 80},
                            units={"capacity": "percent"},
                        )
                    ]
                ),
                "unit.unknown_measurement",
            ),
        ]
        for bundle, expected_code in cases:
            with self.subTest(expected_code=expected_code):
                result = validate_capture_bundle(bundle)
                self.assertFalse(result.valid)
                self.assertIn(expected_code, issue_codes(result))

    def test_invalid_timestamps_and_sampling_intervals_rejected(self):
        cases = [
            (make_bundle(records=[make_record(0, timestamp=None)]), "timestamp.missing"),
            (
                make_bundle(records=[make_record(0, timestamp="2026-10-22T12:00:00")]),
                "timestamp.timezone_required",
            ),
            (
                make_bundle(records=[make_record(0, timestamp="not-a-timestamp")]),
                "timestamp.invalid",
            ),
            (make_bundle(sampling_interval_seconds=0), "sampling_interval.invalid"),
            (make_bundle(sampling_interval_seconds=-1), "sampling_interval.invalid"),
            (make_bundle(sampling_interval_seconds=True), "sampling_interval.invalid"),
            (make_bundle(sampling_interval_seconds=float("nan")), "sampling_interval.invalid"),
        ]
        for bundle, expected in cases:
            with self.subTest(expected=expected):
                result = validate_capture_bundle(bundle)
                self.assertFalse(result.valid)
                self.assertIn(expected, issue_codes(result))

    def test_non_finite_out_of_range_and_oversized_values_are_structured(self):
        cases = [
            (
                make_bundle(records=[make_record(0, measurements={"battery_percent": float("nan")})]),
                "record.measurement_non_finite",
            ),
            (
                make_bundle(records=[make_record(0, measurements={"battery_percent": float("inf")})]),
                "record.measurement_non_finite",
            ),
            (
                make_bundle(records=[make_record(0, measurements={"battery_percent": 101})]),
                "record.measurement_out_of_range",
            ),
            (
                make_bundle(records=[make_record(0, measurements={"energy_now_wh": -1})]),
                "record.measurement_out_of_range",
            ),
            (
                make_bundle(records=[make_record(0, measurements={"battery_percent": "80"})]),
                "record.measurement_invalid_type",
            ),
            (
                make_bundle(records=[make_record(0, measurements={"charging": "false"})]),
                "record.measurement_invalid_type",
            ),
            (
                make_bundle(records=[make_record(0, measurements={"battery_percent": 10**400})]),
                "record.measurement_invalid_type",
            ),
            (
                make_bundle(capture_metadata={"note": "x" * 5000}),
                "metadata.string_too_long",
            ),
            (
                make_bundle(capture_metadata={"note": 10**400}),
                "metadata.integer_overflow",
            ),
            (
                make_bundle(sources=[make_source(attributes={f"a{i}": "attr" for i in range(65)})]),
                "source.attributes_too_many",
            ),
        ]
        for bundle, expected in cases:
            with self.subTest(expected=expected):
                result = validate_capture_bundle(bundle)
                self.assertFalse(result.valid)
                self.assertIsNone(result.bundle)
                self.assertIn(expected, issue_codes(result))

    def test_deeply_nested_malformed_inputs_return_structured_results(self):
        nested = {"leaf": True}
        for _ in range(12):
            nested = {"nested": nested}
        deep_result = validate_capture_bundle(make_bundle(capture_metadata=nested))
        self.assertFalse(deep_result.valid)
        self.assertIn("metadata.too_deep", issue_codes(deep_result))

        non_mapping = validate_capture_bundle(["not", "a", "mapping"])
        self.assertFalse(non_mapping.valid)
        self.assertIn("capture.invalid_structure", issue_codes(non_mapping))

        malformed = make_bundle()
        malformed[1] = "non-string-key"
        malformed["unknown_field"] = True
        malformed["capture_metadata"]["unsupported"] = {1, 2}
        malformed["sources"][0]["unknown_source_field"] = True
        malformed["records"][0]["unknown_record_field"] = True
        malformed["records"][0]["measurements"]["battery_percent"] = object()
        malformed_result = validate_capture_bundle(malformed)
        self.assertFalse(malformed_result.valid)
        self.assertIsNone(malformed_result.bundle)
        codes = issue_codes(malformed_result)
        self.assertIn("schema.non_string_key", codes)
        self.assertIn("schema.unknown_field", codes)
        self.assertIn("metadata.unsupported_value", codes)
        self.assertIn("record.measurement_invalid_type", codes)

    def test_schema_version_kind_and_safety_flags_are_strict(self):
        cases = [
            (make_bundle(schema_version=2), "schema.unsupported_version"),
            (make_bundle(schema_version=True), "schema.version_invalid"),
            (make_bundle(schema_version=1.0), "schema.version_invalid"),
            (make_bundle(kind="other"), "capture.kind_invalid"),
            (make_bundle(read_only=False), "safety.flag_invalid"),
            (make_bundle(advisory_only=False), "safety.flag_invalid"),
            (make_bundle(execution_performed=True), "safety.flag_invalid"),
            (make_bundle(hardware_validated=True), "safety.flag_invalid"),
            (make_bundle(host_access_performed=True), "safety.flag_invalid"),
        ]
        for bundle, expected in cases:
            with self.subTest(expected=expected):
                result = validate_capture_bundle(bundle)
                self.assertFalse(result.valid)
                self.assertIn(expected, issue_codes(result))

        missing_kind = make_bundle()
        missing_kind.pop("kind")
        result = validate_capture_bundle(missing_kind)
        self.assertFalse(result.valid)
        self.assertIn("schema.missing_field", issue_codes(result))

    def test_input_immutability_and_deterministic_round_trip(self):
        payload = make_bundle()
        original = copy.deepcopy(payload)
        validation = validate_capture_bundle(payload)
        self.assertTrue(validation.valid)
        self.assertEqual(payload, original)
        bundle = validation.bundle
        first_json = capture_bundle_to_json(bundle)
        second_json = capture_bundle_to_json(bundle)
        self.assertEqual(first_json, second_json)
        round_trip = validate_capture_bundle(json.loads(first_json))
        self.assertTrue(round_trip.valid, [issue.to_dict() for issue in round_trip.issues])
        self.assertEqual(round_trip.bundle.to_dict(), bundle.to_dict())
        self.assertEqual(payload, original)

    def test_unexpected_adversarial_objects_return_structured_results(self):
        class ExplodingMapping(dict):
            def __iter__(self):
                raise RuntimeError("adversarial iterator")

        result = validate_capture_bundle(ExplodingMapping(capture_id="x"))
        self.assertFalse(result.valid)
        self.assertIsNone(result.bundle)
        self.assertIn("capture.validation_error", issue_codes(result))
        bridged = bridge_capture_to_report(ExplodingMapping(capture_id="x"))
        self.assertEqual(bridged.status, PIPELINE_INVALID_INPUT)
        self.assertIsNone(bridged.report)

    def test_validation_safety_flags_are_invariant(self):
        validation = validate_capture_bundle(make_bundle())
        self.assertTrue(validation.valid)
        self.assertTrue(validation.read_only)
        self.assertTrue(validation.advisory_only)
        self.assertFalse(validation.execution_performed)
        self.assertFalse(validation.hardware_validated)
        self.assertFalse(validation.host_access_performed)
        bundle = validation.bundle
        self.assertTrue(bundle.read_only)
        self.assertTrue(bundle.advisory_only)
        self.assertFalse(bundle.execution_performed)
        self.assertFalse(bundle.hardware_validated)
        self.assertFalse(bundle.host_access_performed)


class Phase2AdapterTests(unittest.TestCase):
    def _phase2_result(self, payload):
        return adapt_capture_to_phase2(payload)

    def test_phase2_compatibility_and_provenance_preservation(self):
        result = self._phase2_result(make_bundle())
        self.assertTrue(result.phase2_valid)
        self.assertEqual(result.source_id, "battery-1")
        self.assertEqual(result.included_record_count, 3)
        self.assertEqual(result.excluded_record_count, 0)
        self.assertIsNotNone(result.evaluation)
        validation = result.evaluation["validation"]
        self.assertTrue(validation["valid"])
        self.assertTrue(all(isinstance(record, RawTelemetryRecord) for record in result.raw_records))
        raw = result.raw_records[0]
        self.assertEqual(raw.device.transport, "usb")
        self.assertEqual(raw.device.device_kind, "battery")
        self.assertNotIn("source_root", raw.source["acquisition"])
        self.assertEqual(raw.source["record_source"], "fixture")
        self.assertEqual(raw.source["acquisition"]["original_provenance"], "fixture")
        self.assertFalse(raw.source["acquisition"]["hardware_observed"])
        samples = result.evaluation["normalized_samples"]
        self.assertEqual(len(samples), 3)
        self.assertEqual(
            samples[0]["battery"]["measurement_provenance"]["battery_level"],
            "synthetic_fixture",
        )
        self.assertEqual(samples[0]["source"]["record_source"], "fixture")
        self.assertEqual(
            samples[0]["source"]["acquisition"]["original_provenance"],
            "fixture",
        )

    def test_raw_alias_conversion_and_conversion_metadata(self):
        source = make_source(
            units={
                "capacity": "percent",
                "energy_now": "microwatt_hour",
                "energy_full": "microwatt_hour",
                "energy_full_design": "microwatt_hour",
                "temp": "tenth_degree_celsius",
                "status": "status",
                "online": "flag",
            }
        )
        records = []
        for index in range(3):
            records.append(
                make_record(
                    index,
                    measurements={
                        "capacity": 80 - index,
                        "energy_now": 20_000_000 - index * 100_000,
                        "energy_full": 24_000_000,
                        "energy_full_design": 37_800_000,
                        "temp": 400,
                        "status": "Discharging",
                        "online": 0,
                    },
                    units={},
                )
            )
        bundle = make_bundle(sources=[source], records=records)
        result = self._phase2_result(bundle)
        self.assertTrue(result.phase2_valid, [i.to_dict() for i in result.issues])
        evaluation = result.evaluation
        self.assertTrue(evaluation["validation"]["valid"])
        sample = evaluation["normalized_samples"][0]
        self.assertEqual(sample["battery"]["battery_level"], 80.0)
        self.assertAlmostEqual(sample["battery"]["energy_now_wh"], 20.0)
        self.assertAlmostEqual(sample["battery"]["energy_design_wh"], 37.8)
        self.assertAlmostEqual(sample["thermal"]["hottest_temperature_c"], 40.0)
        self.assertFalse(sample["battery"]["charging"])
        self.assertFalse(sample["battery"]["ac_connected"])
        conversion = result.raw_records[0].source["acquisition"]["conversions"]
        self.assertEqual(conversion["energy_now_wh"]["target_unit"], "Wh")
        self.assertEqual(conversion["energy_now_wh"]["source_unit"], "microwatt_hour")
        self.assertEqual(conversion["temperature_c"]["method"], "divide")
        self.assertEqual(conversion["charging"]["method"], "status_value_map")

    def test_non_usb_transport_is_not_reinterpreted(self):
        bundle = make_bundle(
            sources=[make_source(transport="fixture", device_kind="battery")]
        )
        result = self._phase2_result(bundle)
        self.assertFalse(result.phase2_valid)
        self.assertEqual(result.raw_records[0].device.transport, "fixture")
        self.assertEqual(result.raw_records[0].device.device_kind, "battery")
        issue_codes = {
            issue.get("code")
            for issue in result.evaluation["validation"]["issues"]
        }
        self.assertIn("device.transport_not_usb", issue_codes)

    def test_multiple_battery_sources_require_explicit_selection(self):
        bundle = make_bundle(
            sources=[make_source(), make_source(source_id="battery-2")],
            records=[
                make_record(0, source_id="battery-1"),
                make_record(0, source_id="battery-2", timestamp="2026-10-22T12:00:05Z"),
            ],
        )
        ambiguous = self._phase2_result(bundle)
        self.assertFalse(ambiguous.phase2_valid)
        self.assertIn("phase2.multiple_battery_sources", issue_codes(ambiguous))
        selected = adapt_capture_to_phase2(bundle, source_id="battery-2")
        self.assertTrue(selected.phase2_valid)
        self.assertEqual(selected.source_id, "battery-2")
        self.assertIn("battery-1", selected.auxiliary_source_ids)
        self.assertEqual(len(selected.raw_records), 1)

    def test_invalid_record_is_not_adapted_as_valid_evidence(self):
        invalid_record = make_record(
            1,
            status="invalid",
            timestamp=None,
            measurements={},
            issues=[
                {
                    "code": "record.invalid",
                    "severity": "error",
                    "path": "records[1]",
                    "message": "fixture record invalid",
                }
            ],
        )
        bundle = make_bundle(
            status="partial",
            records=[make_record(0), invalid_record],
        )
        result = self._phase2_result(bundle)
        self.assertTrue(result.phase2_valid)
        self.assertEqual(result.included_record_count, 1)
        self.assertEqual(result.excluded_record_count, 1)
        self.assertEqual(len(result.raw_records), 1)
        self.assertIn("phase2.record_excluded", issue_codes(result))

    def test_unknown_provenance_maps_conservatively_to_mixed(self):
        bundle = make_bundle(
            capture_origin="unknown",
            provenance="unknown",
            sources=[make_source(provenance="unknown")],
            records=[make_record(i, provenance="unknown") for i in range(2)],
        )
        result = self._phase2_result(bundle)
        self.assertTrue(result.phase2_valid)
        sample = result.evaluation["normalized_samples"][0]
        self.assertEqual(
            sample["battery"]["measurement_provenance"]["battery_level"],
            "mixed",
        )
        self.assertEqual(
            result.raw_records[0].source["acquisition"]["original_provenance"],
            "unknown",
        )


class ReportBridgeTests(unittest.TestCase):
    def test_bridge_produces_report_with_safety_flags_and_no_promotion(self):
        result = bridge_capture_to_report(make_bundle())
        self.assertIsNotNone(result.report)
        self.assertIn(
            result.status,
            {
                PIPELINE_SUCCESSFUL,
                PIPELINE_PARTIAL,
                PIPELINE_DEFERRED,
                PIPELINE_INVALID_INPUT,
                PIPELINE_UNAVAILABLE_EVIDENCE,
            },
        )
        self.assertTrue(result.read_only)
        self.assertTrue(result.advisory_only)
        self.assertFalse(result.execution_performed)
        self.assertFalse(result.hardware_validated)
        self.assertFalse(result.host_access_performed)
        self.assertTrue(result.report.read_only)
        self.assertTrue(result.report.advisory_only)
        self.assertFalse(result.report.execution_performed)
        self.assertFalse(result.report.hardware_validated)
        self.assertEqual(result.integration_metadata["capture_origin"], "fixture")
        self.assertEqual(result.integration_metadata["capture_provenance"], "fixture")
        self.assertEqual(result.integration_metadata["selected_battery_source_id"], "battery-1")
        self.assertFalse(result.integration_metadata["hardware_validated"])
        self.assertFalse(result.integration_metadata["execution_performed"])
        candidate_provenance = result.report.evidence_provenance["candidate"]
        self.assertEqual(candidate_provenance["measurement_class"], "synthetic_fixture")
        self.assertFalse(candidate_provenance["hardware_observed"])
        self.assertFalse(candidate_provenance["hardware_validated"])
        self.assertTrue(result.report.validation_results["candidate"]["valid"])

    def test_bridge_partial_capture_remains_partial(self):
        bundle = make_bundle(
            status="partial",
            sources=[
                make_source(),
                make_source(
                    source_id="ac-missing",
                    role="ac",
                    status="unavailable",
                    provenance="unavailable",
                    source_root="/fixture/root/ac",
                ),
            ],
        )
        result = bridge_capture_to_report(bundle)
        self.assertIsNotNone(result.report)
        self.assertEqual(result.status, PIPELINE_PARTIAL)
        self.assertTrue(result.integration_metadata["bridge_partial"])
        self.assertIn("ac-missing", result.integration_metadata["unavailable_sources"])
        self.assertEqual(result.integration_metadata["capture_status"], "partial")

    def test_bridge_missing_workload_is_deferred_and_preserves_metadata(self):
        bundle = make_bundle(
            capture_metadata={"test_name": "no-workload"},
            capture_issues=[
                {
                    "code": "capture.fixture_note",
                    "severity": "warning",
                    "path": "capture",
                    "message": "fixture metadata note",
                }
            ],
        )
        result = bridge_capture_to_report(bundle)
        self.assertEqual(result.status, PIPELINE_DEFERRED)
        self.assertIsNone(result.report)
        self.assertIn("report.workload_missing", issue_codes(result))
        self.assertEqual(result.integration_metadata["capture_metadata"], {"test_name": "no-workload"})
        self.assertEqual(result.integration_metadata["capture_issues"][0]["code"], "capture.fixture_note")
        self.assertFalse(result.hardware_validated)
        self.assertFalse(result.execution_performed)

    def test_bridge_missing_uuid_run_id_defers_without_fabrication(self):
        bundle = make_bundle(capture_id="capture-not-a-uuid")
        result = bridge_capture_to_report(bundle)
        self.assertEqual(result.status, PIPELINE_DEFERRED)
        self.assertIsNone(result.report)
        self.assertIn("report.run_id_missing", issue_codes(result))
        explicit = bridge_capture_to_report(
            bundle,
            report_metadata={"run_id": "55555555-5555-4555-8555-555555555555"},
        )
        self.assertIsNotNone(explicit.report)
        self.assertEqual(explicit.integration_metadata["capture_id"], "capture-not-a-uuid")
        bad_metadata = bridge_capture_to_report(bundle, report_metadata=["not", "a", "mapping"])
        self.assertEqual(bad_metadata.status, PIPELINE_INVALID_INPUT)
        self.assertIn("report.metadata_invalid", issue_codes(bad_metadata))

    def test_bridge_capture_issues_remain_traceable(self):
        bundle = make_bundle(
            sources=[
                make_source(
                    issues=[
                        {
                            "code": "source.fixture_note",
                            "severity": "info",
                            "path": "sources[0]",
                            "message": "source note",
                        }
                    ]
                )
            ],
            records=[
                make_record(
                    0,
                    issues=[
                        {
                            "code": "record.fixture_note",
                            "severity": "warning",
                            "path": "records[0]",
                            "message": "record note",
                        }
                    ],
                ),
                make_record(1),
                make_record(2),
            ],
            capture_issues=[
                {
                    "code": "capture.fixture_note",
                    "severity": "warning",
                    "path": "capture",
                    "message": "capture note",
                }
            ],
        )
        result = bridge_capture_to_report(bundle)
        self.assertIsNotNone(result.report)
        codes = {issue.code for issue in result.issues}
        self.assertIn("capture.fixture_note", codes)
        self.assertIn("source.fixture_note", codes)
        self.assertIn("record.fixture_note", codes)
        self.assertGreaterEqual(
            result.integration_metadata["r1_wrapper_data_error_count"],
            3,
        )
        self.assertIn(
            "capture.fixture_note",
            {issue["code"] for issue in result.integration_metadata["capture_issues"]},
        )

    def test_bridge_invalid_bundle_and_invalid_phase2_are_structured(self):
        invalid = bridge_capture_to_report(
            make_bundle(sources=[make_source(provenance="host_observed")])
        )
        self.assertEqual(invalid.status, PIPELINE_INVALID_INPUT)
        self.assertIsNone(invalid.report)
        self.assertIn("provenance.host_observed_forbidden", issue_codes(invalid))
        self.assertFalse(invalid.hardware_validated)

        non_usb = bridge_capture_to_report(
            make_bundle(sources=[make_source(transport="fixture", device_kind="battery")])
        )
        self.assertEqual(non_usb.status, PIPELINE_INVALID_INPUT)
        self.assertIsNone(non_usb.report)
        self.assertIsNotNone(non_usb.phase2_evaluation)
        self.assertIn("device.transport_not_usb", issue_codes(non_usb))

    def test_bridge_multiple_battery_sources_are_deferred(self):
        result = bridge_capture_to_report(
            make_bundle(
                sources=[make_source(), make_source(source_id="battery-2")],
                records=[
                    make_record(0, source_id="battery-1"),
                    make_record(0, source_id="battery-2", timestamp="2026-10-22T12:00:05Z"),
                ],
            )
        )
        self.assertEqual(result.status, PIPELINE_DEFERRED)
        self.assertIsNone(result.report)
        self.assertIn("phase2.multiple_battery_sources", issue_codes(result))
        self.assertEqual(len(result.integration_metadata["supplied_sources"]), 2)

    def test_bridge_serialization_is_deterministic_and_preserves_flags(self):
        result = bridge_capture_to_report(make_bundle())
        first = capture_to_json(result)
        second = capture_to_json(result)
        self.assertEqual(first, second)
        payload = json.loads(first)
        self.assertTrue(payload["read_only"])
        self.assertTrue(payload["advisory_only"])
        self.assertFalse(payload["execution_performed"])
        self.assertFalse(payload["hardware_validated"])
        self.assertFalse(payload["host_access_performed"])
        self.assertEqual(payload["status"], result.status)
        self.assertEqual(result.report.to_dict()["hardware_validated"], False)
        self.assertEqual(result.report.to_dict()["execution_performed"], False)


    def test_replay_and_synthetic_bridge_never_claim_host_observation(self):
        for origin in ("synthetic", "replay"):
            with self.subTest(origin=origin):
                bundle = make_bundle(
                    capture_origin=origin,
                    provenance=origin,
                    sources=[make_source(provenance=origin)],
                    records=[make_record(i, provenance=origin) for i in range(3)],
                )
                result = bridge_capture_to_report(bundle)
                self.assertIsNotNone(result.report)
                self.assertEqual(result.integration_metadata["capture_origin"], origin)
                self.assertEqual(result.integration_metadata["capture_provenance"], origin)
                self.assertFalse(result.report.hardware_validated)
                self.assertFalse(
                    result.report.evidence_provenance["candidate"]["hardware_observed"]
                )
                self.assertEqual(
                    result.report.evidence_provenance["candidate"]["measurement_class"],
                    "synthetic_fixture",
                )
                self.assertFalse(result.hardware_validated)
                self.assertFalse(result.execution_performed)


class CaptureCliTests(unittest.TestCase):
    def _run_cli(self, arguments):
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = capture_main(arguments)
        return exit_code, stdout.getvalue(), stderr.getvalue()

    def test_cli_valid_fixture_file_outputs_strict_json(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "capture.json"
            path.write_text(json.dumps(make_bundle()), encoding="utf-8")
            exit_code, stdout, stderr = self._run_cli(["--input", str(path)])
        self.assertEqual(exit_code, 0)
        self.assertEqual(stderr, "")
        payload = json.loads(stdout)
        self.assertEqual(payload["status"], PIPELINE_DEFERRED)
        self.assertFalse(payload["execution_performed"])
        self.assertFalse(payload["hardware_validated"])
        self.assertIn("integration_metadata", payload)

    def test_cli_invalid_bundle_prints_structured_result_and_exit_2(self):
        bundle = make_bundle(
            capture_id="capture-invalid",
            sources=[make_source(provenance="host_observed")],
        )
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid.json"
            path.write_text(json.dumps(bundle), encoding="utf-8")
            exit_code, stdout, stderr = self._run_cli(["--input", str(path)])
        self.assertEqual(exit_code, 2)
        self.assertEqual(stderr, "")
        payload = json.loads(stdout)
        self.assertEqual(payload["status"], PIPELINE_INVALID_INPUT)
        self.assertFalse(payload["hardware_validated"])
        self.assertTrue(payload["issues"])

    def test_cli_rejects_protected_host_paths_without_reading(self):
        with patch.object(
            Path, "read_text", side_effect=AssertionError("host read attempted")
        ), patch.object(Path, "stat", side_effect=AssertionError("host stat attempted")):
            exit_code, stdout, stderr = self._run_cli(
                ["--input", "/sys/class/power_supply/BAT0/capacity"]
            )
        self.assertEqual(exit_code, 2)
        self.assertEqual(stdout, "")
        error = json.loads(stderr)
        self.assertIn("live host interface path", error["error"])
        self.assertNotIn("Traceback", stderr)

    def test_cli_malformed_json_and_argument_errors_are_structured(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "bad.json"
            path.write_text("{not-json", encoding="utf-8")
            exit_code, stdout, stderr = self._run_cli(["--input", str(path)])
        self.assertEqual(exit_code, 2)
        self.assertEqual(stdout, "")
        self.assertIn("invalid JSON", json.loads(stderr)["error"])
        self.assertNotIn("Traceback", stderr)

        missing_exit, missing_stdout, missing_stderr = self._run_cli([])
        self.assertEqual(missing_exit, 2)
        self.assertEqual(missing_stdout, "")
        self.assertIn("arguments", json.loads(missing_stderr)["error"])


class StaticSafetyTests(unittest.TestCase):
    def test_integration_sources_have_no_host_io_commands_or_legacy_imports(self):
        repo_root = Path(__file__).resolve().parents[1]
        root = repo_root / "src/batteryos/integration"
        files = sorted(root.glob("*.py")) + [
            repo_root / "src/batteryos/cli/capture_cli.py"
        ]
        forbidden_imports = {
            "subprocess",
            "socket",
            "ssl",
            "http",
            "urllib",
            "requests",
            "ctypes",
            "pty",
            "shlex",
            "shutil",
            "glob",
            "os",
            "power",
            "thermal",
            "settings",
            "boot",
            "shell",
            "ui",
            "apps",
            "commands",
            "system",
            "sensors",
            "batteryos.telemetry.collector",
            "batteryos.hardware.profile",
            "batteryos.daemon",
            "batteryos.cli.battery_d",
            "batteryos.cli.batteryctl",
        }
        forbidden_calls = {
            "open",
            "exec",
            "eval",
            "__import__",
            "system",
            "popen",
            "run",
            "Popen",
            "call",
            "check_output",
            "write",
            "write_text",
            "write_bytes",
            "writelines",
            "unlink",
            "remove",
            "mkdir",
            "makedirs",
            "rename",
            "glob",
            "rglob",
            "iterdir",
            "listdir",
            "scandir",
            "walk",
            "chmod",
            "chown",
            "mount",
            "umount",
            "symlink",
            "link",
            "truncate",
        }
        for path in files:
            text = path.read_text(encoding="utf-8")
            tree = ast.parse(text, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    modules = [node.module or ""]
                else:
                    modules = []
                for module_name in modules:
                    for forbidden in forbidden_imports:
                        self.assertFalse(
                            module_name == forbidden
                            or module_name.startswith(forbidden + "."),
                            f"{path} imports forbidden module {module_name}",
                        )
                if isinstance(node, ast.Call):
                    func = node.func
                    if isinstance(func, ast.Name):
                        self.assertNotIn(func.id, forbidden_calls, f"{path} calls {func.id}")
                        self.assertNotEqual(func.id, "compile", f"{path} calls builtin compile")
                    elif isinstance(func, ast.Attribute):
                        self.assertNotIn(
                            func.attr,
                            forbidden_calls,
                            f"{path} calls .{func.attr}",
                        )
            if path.parts[:3] == ("src", "batteryos", "integration"):
                for prefix in ("/sys/", "/proc/", "/dev/", "/run/", "/var/run/"):
                    self.assertNotIn(prefix, text, f"{path} contains live path {prefix}")
