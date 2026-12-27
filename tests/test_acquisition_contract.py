"""R3.1 acquisition-contract offline tests (no host or filesystem access)."""

import copy
import json
import unittest

from batteryos.acquisition_contract import (
    ACQUISITION_SCHEMA_VERSION,
    ACQUISITION_SESSION_KIND,
    AcquisitionDeviceIdentity,
    AcquisitionFreshness,
    AcquisitionMeasurement,
    AcquisitionSession,
    AcquisitionSessionIdentity,
    AcquisitionSourceIdentity,
    acquisition_contract_from_json,
    acquisition_contract_to_json,
    acquisition_session_from_dict,
    acquisition_session_from_json,
    acquisition_session_to_json,
    validate_acquisition_contract,
    validate_acquisition_session,
)


def make_device(**overrides):
    device = {
        "device_id": "battery-device-1",
        "device_kind": "battery",
        "transport": "platform",
        "vendor_id": None,
        "product_id": None,
        "model": "Fixture Battery",
        "metadata": {"fixture": True},
    }
    device.update(overrides)
    return device


def make_source(**overrides):
    source = {
        "source_id": "battery-1",
        "device_id": "battery-device-1",
        "role": "battery",
        "status": "supplied",
        "provenance": "fixture",
        "source_root": "/fixture/root/battery-1",
        "metadata": {"fixture": True},
    }
    source.update(overrides)
    return source


def make_measurement(**overrides):
    measurement = {
        "metric": "battery_percent",
        "value": 80.0,
        "unit": "percent",
        "timestamp": "2026-10-22T12:00:00Z",
        "source_id": "battery-1",
        "device_id": "battery-device-1",
        "status": "valid",
        "provenance": "fixture",
        "metadata": {"quality": "fixture"},
        "issues": [],
    }
    measurement.update(overrides)
    return measurement


def make_payload(**overrides):
    payload = {
        "kind": ACQUISITION_SESSION_KIND,
        "schema_version": ACQUISITION_SCHEMA_VERSION,
        "session_id": "session-1",
        "capture_origin": "fixture",
        "start_timestamp": "2026-10-22T12:00:00Z",
        "end_timestamp": "2026-10-22T12:00:20Z",
        "sampling_interval_seconds": 10.0,
        "status": "complete",
        "devices": [make_device()],
        "sources": [make_source()],
        "measurements": [make_measurement()],
        "freshness": {
            "status": "fresh",
            "max_age_seconds": 30.0,
            "age_seconds": 5.0,
            "assessed_at": "2026-10-22T12:00:05Z",
            "metadata": {"fixture": True},
        },
        "metadata": {"session": "fixture"},
        "issues": [],
    }
    payload.update(overrides)
    return payload


def make_model_session():
    result = validate_acquisition_session(make_payload())
    if not result.valid or result.session is None:
        raise AssertionError([issue.to_dict() for issue in result.issues])
    return result.session


def issue_codes(result):
    return {issue.code for issue in result.issues}


class R31AcquisitionContractTests(unittest.TestCase):
    def test_valid_models_serialize_and_round_trip(self):
        session = make_model_session()
        self.assertEqual(session.session_id, "session-1")
        self.assertEqual(session.schema_version, 1)
        self.assertEqual(len(session.devices), 1)
        self.assertEqual(len(session.sources), 1)
        self.assertEqual(len(session.measurements), 1)
        self.assertEqual(session.measurements[0].metric, "battery_percent")
        self.assertEqual(session.measurements[0].value, 80.0)
        self.assertEqual(session.measurements[0].status, "valid")
        self.assertEqual(session.freshness.status, "fresh")
        self.assertEqual(session.identity.session_id, "session-1")
        self.assertIsInstance(session.identity, AcquisitionSessionIdentity)

        first = acquisition_session_to_json(session)
        second = acquisition_session_to_json(session)
        self.assertEqual(first, second)
        self.assertTrue(first.endswith("\n"))
        self.assertEqual(first, acquisition_contract_to_json(session))
        parsed = json.loads(first)
        self.assertEqual(parsed["kind"], ACQUISITION_SESSION_KIND)
        self.assertTrue(parsed["read_only"])
        loaded = acquisition_session_from_json(first)
        self.assertTrue(loaded.valid, [issue.to_dict() for issue in loaded.issues])
        self.assertEqual(loaded.session.to_dict(), session.to_dict())
        self.assertEqual(
            acquisition_session_from_dict(parsed).session.to_dict(), session.to_dict()
        )
        self.assertEqual(
            acquisition_contract_from_json(first).session.to_dict(), session.to_dict()
        )

    def test_identity_validation_and_identifier_bounds(self):
        invalid_cases = (
            ("session_id", {"session_id": ""}, "session.id_invalid"),
            ("session_space", {"session_id": "bad id"}, "session.id_invalid"),
            ("session_path", {"session_id": "../session"}, "session.id_invalid"),
            ("devices", {"devices": [make_device(device_id="")]}, "device.id_invalid"),
            (
                "sources",
                {"sources": [make_source(source_id="bad/source")]},
                "source.id_invalid",
            ),
            (
                "source_device",
                {"sources": [make_source(device_id="")]},
                "source.device_id_invalid",
            ),
            (
                "measurement_source",
                {"measurements": [make_measurement(source_id="bad source")]},
                "measurement.source_id_invalid",
            ),
            (
                "measurement_device",
                {"measurements": [make_measurement(device_id="")]},
                "measurement.device_id_invalid",
            ),
            (
                "metric",
                {"measurements": [make_measurement(metric="bad metric")]},
                "measurement.metric_invalid",
            ),
        )
        for name, overrides, expected in invalid_cases:
            with self.subTest(case=name):
                result = validate_acquisition_session(make_payload(**overrides))
                self.assertFalse(result.valid)
                self.assertIsNone(result.session)
                self.assertIn(expected, issue_codes(result))

        source_identity = AcquisitionSourceIdentity(
            source_id="battery-1", device_id="battery-device-1"
        )
        self.assertEqual(source_identity.to_dict()["source_id"], "battery-1")
        self.assertFalse(
            source_identity.to_dict().get("trusted_host_observation", False)
        )

    def test_invalid_units_timestamps_and_intervals(self):
        cases = (
            (
                "unknown_unit",
                {"measurements": [make_measurement(unit="bananas")]},
                "measurement.unit_invalid",
            ),
            (
                "missing_unit",
                {"measurements": [make_measurement(unit=None)]},
                "measurement.unit_missing",
            ),
            (
                "naive_timestamp",
                {"measurements": [make_measurement(timestamp="2026-10-22T12:00:00")]},
                "timestamp.timezone_required",
            ),
            (
                "malformed_timestamp",
                {"measurements": [make_measurement(timestamp="not-a-time")]},
                "timestamp.invalid",
            ),
            (
                "missing_valid_timestamp",
                {"measurements": [make_measurement(timestamp=None)]},
                "timestamp.missing",
            ),
            (
                "session_bad_start",
                {"start_timestamp": "2026-10-22T12:00:00"},
                "timestamp.timezone_required",
            ),
            (
                "timestamp_order",
                {
                    "start_timestamp": "2026-10-22T12:00:20Z",
                    "end_timestamp": "2026-10-22T12:00:00Z",
                },
                "session.timestamp_order_invalid",
            ),
            (
                "interval_zero",
                {"sampling_interval_seconds": 0},
                "session.sampling_interval_invalid",
            ),
            (
                "interval_boolean",
                {"sampling_interval_seconds": True},
                "session.sampling_interval_invalid",
            ),
            (
                "invalid_origin",
                {"capture_origin": "host_observed"},
                "session.origin_invalid",
            ),
            (
                "invalid_status",
                {"status": "complete-ish"},
                "session.status_invalid",
            ),
        )
        for name, overrides, expected in cases:
            with self.subTest(case=name):
                result = validate_acquisition_session(make_payload(**overrides))
                self.assertFalse(result.valid)
                self.assertIn(expected, issue_codes(result))

    def test_non_finite_numeric_values_and_no_coercion(self):
        for value, expected in (
            (float("nan"), "measurement.value_non_finite"),
            (float("inf"), "measurement.value_non_finite"),
            (float("-inf"), "measurement.value_non_finite"),
            (True, "measurement.value_invalid"),
            ("80", "measurement.value_invalid"),
            (10**400, "measurement.value_overflow"),
        ):
            with self.subTest(value=repr(value)):
                result = validate_acquisition_session(
                    make_payload(measurements=[make_measurement(value=value)])
                )
                self.assertFalse(result.valid)
                self.assertIn(expected, issue_codes(result))

        boolean_valid = validate_acquisition_session(
            make_payload(
                measurements=[
                    make_measurement(
                        metric="charging",
                        value=True,
                        unit="bool",
                        timestamp="2026-10-22T12:00:00Z",
                    )
                ]
            )
        )
        self.assertTrue(boolean_valid.valid)
        self.assertIs(boolean_valid.session.measurements[0].value, True)
        self.assertFalse(
            validate_acquisition_session(
                make_payload(
                    measurements=[
                        make_measurement(
                            metric="charging", value="true", unit="bool"
                        )
                    ]
                )
            ).valid
        )

    def test_missing_unavailable_invalid_and_partial_distinctions(self):
        statuses = (
            make_measurement(
                metric="battery_percent",
                status="missing",
                value=None,
                unit="percent",
                timestamp=None,
            ),
            make_measurement(
                metric="voltage_v",
                status="unavailable",
                value=None,
                unit="V",
                timestamp="2026-10-22T12:00:00Z",
            ),
            make_measurement(
                metric="power_w",
                status="invalid",
                value="malformed",
                unit="W",
                timestamp="2026-10-22T12:00:00Z",
                metadata={"raw": "malformed"},
            ),
            make_measurement(
                metric="current_a",
                status="malformed",
                value="not-a-number",
                unit="A",
                timestamp="2026-10-22T12:00:00Z",
            ),
            make_measurement(
                metric="energy_now_wh",
                status="partial",
                value=None,
                unit=None,
                timestamp=None,
            ),
        )
        result = validate_acquisition_session(
            make_payload(status="partial", measurements=list(statuses))
        )
        self.assertTrue(result.valid, [issue.to_dict() for issue in result.issues])
        self.assertEqual(
            [measurement.status for measurement in result.session.measurements],
            ["missing", "unavailable", "invalid", "malformed", "partial"],
        )
        self.assertIsNone(result.session.measurements[0].value)
        self.assertIsNone(result.session.measurements[1].value)
        self.assertEqual(result.session.measurements[3].value, "not-a-number")
        self.assertIsNone(result.session.measurements[4].value)

        conflict = validate_acquisition_session(
            make_payload(
                status="partial",
                measurements=[
                    make_measurement(status="missing", value=80.0)
                ],
            )
        )
        self.assertFalse(conflict.valid)
        self.assertIn("measurement.value_conflict", issue_codes(conflict))

    def test_multiple_devices_sources_and_reference_consistency(self):
        payload = make_payload(
            devices=[
                make_device(),
                make_device(
                    device_id="ac-device-1",
                    device_kind="ac",
                    transport="platform",
                    model="Fixture AC",
                ),
            ],
            sources=[
                make_source(),
                make_source(
                    source_id="ac-1",
                    device_id="ac-device-1",
                    role="ac",
                    status="supplied",
                ),
            ],
            measurements=[
                make_measurement(),
                make_measurement(
                    metric="ac_online",
                    source_id="ac-1",
                    device_id="ac-device-1",
                    value=True,
                    unit="bool",
                    timestamp="2026-10-22T12:00:00Z",
                ),
            ],
        )
        result = validate_acquisition_session(payload)
        self.assertTrue(result.valid, [issue.to_dict() for issue in result.issues])
        self.assertEqual(len(result.session.devices), 2)
        self.assertEqual(len(result.session.sources), 2)
        self.assertEqual(len(result.session.measurements), 2)

        cases = (
            (
                "source_unknown_device",
                {"sources": [make_source(device_id="missing-device")]},
                "source.device_unknown",
            ),
            (
                "measurement_unknown_source",
                {"measurements": [make_measurement(source_id="missing-source")]},
                "measurement.source_unknown",
            ),
            (
                "measurement_unknown_device",
                {"measurements": [make_measurement(device_id="missing-device")]},
                "measurement.device_unknown",
            ),
            (
                "measurement_mismatch",
                {
                    "devices": [make_device(), make_device(device_id="device-2")],
                    "sources": [make_source(device_id="device-2")],
                    "measurements": [make_measurement(device_id="battery-device-1")],
                },
                "measurement.source_device_mismatch",
            ),
        )
        for name, overrides, expected in cases:
            with self.subTest(case=name):
                result = validate_acquisition_session(make_payload(**overrides))
                self.assertFalse(result.valid)
                self.assertIn(expected, issue_codes(result))

    def test_duplicate_identity_and_measurement_rejection(self):
        duplicate_device = validate_acquisition_session(
            make_payload(devices=[make_device(), make_device()])
        )
        self.assertFalse(duplicate_device.valid)
        self.assertIn("device.duplicate_id", issue_codes(duplicate_device))

        duplicate_source = validate_acquisition_session(
            make_payload(sources=[make_source(), make_source()])
        )
        self.assertFalse(duplicate_source.valid)
        self.assertIn("source.duplicate_id", issue_codes(duplicate_source))

        duplicate_measurement = validate_acquisition_session(
            make_payload(measurements=[make_measurement(), make_measurement()])
        )
        self.assertFalse(duplicate_measurement.valid)
        self.assertIn("measurement.duplicate", issue_codes(duplicate_measurement))

        different_timestamp = validate_acquisition_session(
            make_payload(
                measurements=[
                    make_measurement(),
                    make_measurement(timestamp="2026-10-22T12:00:10Z"),
                ]
            )
        )
        self.assertTrue(different_timestamp.valid)

    def test_invalid_schema_versions_unknown_fields_and_missing_fields(self):
        cases = (
            ("version_2", {"schema_version": 2}, "schema.unsupported_version"),
            ("version_bool", {"schema_version": True}, "schema.version_invalid"),
            ("version_string", {"schema_version": "1"}, "schema.version_invalid"),
            ("kind_wrong", {"kind": "other"}, "session.kind_invalid"),
            ("unknown_top", {"extra": True}, "schema.unknown_field"),
            (
                "unknown_device",
                {"devices": [dict(make_device(), extra=True)]},
                "schema.unknown_field",
            ),
            (
                "unknown_source",
                {"sources": [dict(make_source(), extra=True)]},
                "schema.unknown_field",
            ),
            (
                "unknown_measurement",
                {"measurements": [dict(make_measurement(), extra=True)]},
                "schema.unknown_field",
            ),
            (
                "non_string_key",
                {"metadata": {1: "bad"}},
                "metadata.invalid_key",
            ),
        )
        for name, overrides, expected in cases:
            with self.subTest(case=name):
                result = validate_acquisition_session(make_payload(**overrides))
                self.assertFalse(result.valid)
                self.assertIn(expected, issue_codes(result))

        for missing in ("session_id", "schema_version", "devices", "sources", "measurements"):
            payload = make_payload()
            payload.pop(missing)
            result = validate_acquisition_session(payload)
            self.assertFalse(result.valid, missing)
            self.assertIn("schema.missing_field", issue_codes(result), missing)

        empty_complete = validate_acquisition_session(
            make_payload(devices=[], sources=[], measurements=[])
        )
        self.assertFalse(empty_complete.valid)
        self.assertIn("session.devices_empty", issue_codes(empty_complete))
        self.assertIn("session.sources_empty", issue_codes(empty_complete))
        self.assertIn("session.measurements_empty", issue_codes(empty_complete))
        empty_partial = validate_acquisition_session(
            make_payload(
                status="partial", devices=[], sources=[], measurements=[]
            )
        )
        self.assertTrue(
            empty_partial.valid,
            [issue.to_dict() for issue in empty_partial.issues],
        )

    def test_malformed_json_and_non_json_values(self):
        for text, expected in (
            ("{not json", "json.invalid"),
            ("", "json.invalid_input"),
            ("[]", "session.invalid_structure"),
            ('{"schema_version": NaN}', "json.non_finite"),
            ("[" * 2000 + "]" * 2000, "json.invalid"),
        ):
            with self.subTest(text=text[:20]):
                result = acquisition_session_from_json(text)
                self.assertFalse(result.valid)
                self.assertIsNone(result.session)
                self.assertTrue(result.issues)

        session = make_model_session()
        for metadata in (
            {"bad": {1, 2}},
            {"bad": object()},
            {"bad": float("nan")},
            {"bad": 10**400},
        ):
            with self.subTest(metadata=type(metadata).__name__):
                payload = make_payload(metadata=metadata)
                result = validate_acquisition_session(payload)
                self.assertFalse(result.valid)
                self.assertTrue(
                    any(issue.code.startswith("metadata.") for issue in result.issues)
                )

        with self.assertRaises((TypeError, ValueError)):
            bad_model = AcquisitionSession(
                session_id="bad-json",
                metadata={"bad": object()},
            )
            acquisition_session_to_json(bad_model)

    def test_oversized_and_deep_metadata(self):
        deep = {"leaf": True}
        for _ in range(12):
            deep = {"nested": deep}
        cases = (
            ("too_deep", {"too_deep": deep}),
            ("too_long", {"too_long": "x" * 3000}),
            ("too_many", {"too_many": {f"k{i}": i for i in range(2100)}}),
            ("nested_bad", {"nested_bad": {"list": [{1, 2}]}}),
        )
        for name, metadata in cases:
            with self.subTest(case=name):
                result = validate_acquisition_session(make_payload(metadata=metadata))
                self.assertFalse(result.valid)
                self.assertTrue(
                    any(issue.code.startswith("metadata.") for issue in result.issues)
                )

        device_meta = validate_acquisition_session(
            make_payload(devices=[make_device(metadata={"bad": {1, 2}})])
        )
        self.assertFalse(device_meta.valid)
        self.assertTrue(
            any(issue.code.startswith("metadata.") for issue in device_meta.issues)
        )
        measurement_meta = validate_acquisition_session(
            make_payload(
                measurements=[make_measurement(metadata={"bad": float("nan")})]
            )
        )
        self.assertFalse(measurement_meta.valid)
        self.assertIn("metadata.non_finite", issue_codes(measurement_meta))
        cyclic = {}
        cyclic["self"] = cyclic
        cyclic_result = validate_acquisition_session(make_payload(metadata=cyclic))
        self.assertFalse(cyclic_result.valid)
        self.assertIn("metadata.too_deep", issue_codes(cyclic_result))

    def test_nested_immutability_and_defensive_exports(self):
        session = make_model_session()
        with self.assertRaises(Exception):
            session.session_id = "mutated"
        with self.assertRaises(TypeError):
            session.metadata["session"] = "mutated"
        with self.assertRaises(TypeError):
            session.devices[0].metadata["fixture"] = False
        with self.assertRaises(TypeError):
            session.sources[0].metadata["fixture"] = False
        with self.assertRaises(TypeError):
            session.measurements[0].metadata["quality"] = "mutated"

        exported = session.to_dict()
        exported["metadata"]["session"] = "mutated"
        exported["devices"][0]["metadata"]["fixture"] = False
        self.assertEqual(session.metadata["session"], "fixture")
        self.assertTrue(session.devices[0].metadata["fixture"])

        nested_model = AcquisitionSession(
            session_id="nested",
            metadata={"nested": {"list": [1, 2]}},
        )
        with self.assertRaises(TypeError):
            nested_model.metadata["nested"]["list"].append(3)
        exported_nested = nested_model.to_dict()
        exported_nested["metadata"]["nested"]["list"].append(3)
        self.assertEqual(nested_model.metadata["nested"]["list"], [1, 2])

    def test_trust_boundary_never_mints_trusted_host_observation(self):
        session = make_model_session()
        for name, expected in (
            ("read_only", True),
            ("advisory_only", True),
            ("execution_performed", False),
            ("hardware_validated", False),
            ("host_access_performed", False),
            ("hardware_observed", False),
            ("trusted_host_observation", False),
        ):
            self.assertIs(getattr(session, name), expected, name)
            self.assertIs(session.to_dict()[name], expected, name)
        for flag in (
            "trusted_host_observation",
            "hardware_observed",
            "host_access_performed",
            "hardware_validated",
        ):
            with self.assertRaises(TypeError):
                AcquisitionSession(session_id="bad-trust", **{flag: True})

        for flag in (
            "trusted_host_observation",
            "hardware_observed",
            "host_access_performed",
            "hardware_validated",
        ):
            payload = make_payload()
            payload[flag] = True
            result = validate_acquisition_session(payload)
            self.assertFalse(result.valid, flag)
            self.assertIn("safety.flag_invalid", issue_codes(result), flag)

        for metadata in (
            {"trusted": True},
            {"trusted_host_observation": True},
            {"host_observed": True},
            {"hardware_validated": True},
        ):
            result = validate_acquisition_session(make_payload(metadata=metadata))
            self.assertFalse(result.valid)
            self.assertTrue(
                any(code.startswith("provenance.") for code in issue_codes(result))
            )

        host_provenance = validate_acquisition_session(
            make_payload(
                measurements=[make_measurement(provenance="host_observed")]
            )
        )
        self.assertFalse(host_provenance.valid)
        self.assertIn(
            "provenance.host_observed_forbidden", issue_codes(host_provenance)
        )

        kernel_claim = validate_acquisition_session(
            make_payload(
                status="partial",
                measurements=[
                    make_measurement(
                        provenance="kernel_reported",
                        status="missing",
                        value=None,
                        timestamp=None,
                    )
                ],
            )
        )
        self.assertTrue(
            kernel_claim.valid, [issue.to_dict() for issue in kernel_claim.issues]
        )
        self.assertFalse(kernel_claim.session.trusted_host_observation)
        self.assertFalse(kernel_claim.session.hardware_observed)

    def test_freshness_validation(self):
        valid = validate_acquisition_session(
            make_payload(
                freshness={
                    "status": "stale",
                    "max_age_seconds": 10.0,
                    "age_seconds": 30.0,
                    "assessed_at": "2026-10-22T12:00:30Z",
                }
            )
        )
        self.assertTrue(valid.valid)
        self.assertEqual(valid.session.freshness.status, "stale")

        cases = (
            (
                "fresh_too_old",
                {"status": "fresh", "max_age_seconds": 10.0, "age_seconds": 30.0},
                "freshness.age_exceeds_max",
            ),
            (
                "negative_age",
                {"status": "fresh", "age_seconds": -1},
                "freshness.duration_invalid",
            ),
            (
                "boolean_duration",
                {"status": "fresh", "age_seconds": True},
                "freshness.duration_invalid",
            ),
            (
                "bad_status",
                {"status": "trusted"},
                "freshness.status_invalid",
            ),
            (
                "bad_timestamp",
                {"status": "fresh", "assessed_at": "not-a-time"},
                "timestamp.invalid",
            ),
        )
        for name, freshness, expected in cases:
            with self.subTest(case=name):
                result = validate_acquisition_session(
                    make_payload(freshness=freshness)
                )
                self.assertFalse(result.valid)
                self.assertIn(expected, issue_codes(result))

    def test_source_status_conflicts_and_identity_semantics(self):
        unavailable = validate_acquisition_session(
            make_payload(
                status="partial",
                sources=[make_source(status="unavailable")],
                measurements=[
                    make_measurement(
                        status="unavailable", value=None, timestamp=None
                    )
                ],
            )
        )
        self.assertTrue(unavailable.valid)

        conflict = validate_acquisition_session(
            make_payload(
                status="partial",
                sources=[make_source(status="unavailable")],
                measurements=[make_measurement()],
            )
        )
        self.assertFalse(conflict.valid)
        self.assertIn("measurement.source_status_conflict", issue_codes(conflict))

        bad_root = validate_acquisition_session(
            make_payload(sources=[make_source(source_root="../escape")])
        )
        self.assertFalse(bad_root.valid)
        self.assertIn("source.root_traversal", issue_codes(bad_root))

        identity = AcquisitionSessionIdentity(
            session_id="fixture-session",
            capture_origin="fixture",
            metadata={"note": "identifier only"},
        )
        self.assertEqual(identity.to_dict()["session_id"], "fixture-session")

    def test_direct_invalid_models_odd_objects_and_aliases(self):
        class ExplodingMapping(dict):
            def __iter__(self):
                raise RuntimeError("adversarial iterator")

        direct_bad = AcquisitionSession(
            session_id="",
            schema_version=99,
            devices=(AcquisitionDeviceIdentity(device_id=""),),
            metadata={"bad": {1, 2}},
        )
        result = validate_acquisition_session(direct_bad)
        self.assertFalse(result.valid)
        self.assertIsNone(result.session)
        self.assertTrue(result.issues)

        exploding = validate_acquisition_session(ExplodingMapping())
        self.assertFalse(exploding.valid)
        self.assertIsNone(exploding.session)
        self.assertIn("session.validation_error", issue_codes(exploding))

        valid_result = validate_acquisition_session(make_payload())
        self.assertTrue(validate_acquisition_contract(make_payload()).valid)
        self.assertTrue(
            validate_acquisition_session(acquisition_session_to_json(valid_result.session)).valid
        )
        self.assertIsNone(validate_acquisition_session("not a mapping").session)
        self.assertIsNone(validate_acquisition_session(b"not json").session)
        self.assertEqual(valid_result.validated_session, valid_result.session)
        for name, expected in (
            ("read_only", True),
            ("advisory_only", True),
            ("execution_performed", False),
            ("hardware_validated", False),
            ("host_access_performed", False),
            ("hardware_observed", False),
            ("trusted_host_observation", False),
        ):
            self.assertIs(getattr(valid_result, name), expected, name)
            self.assertIs(valid_result.to_dict()[name], expected, name)


if __name__ == "__main__":
    unittest.main()
