"""R3.4 deterministic simulated acquisition-session orchestration tests."""

import copy
import dataclasses
import json
import unittest

from batteryos.acquisition_session import (
    SESSION_STATUS_CANCELLED,
    SESSION_STATUS_COMPLETE,
    SESSION_STATUS_DEADLINE_EXPIRED,
    SESSION_STATUS_EMPTY,
    SESSION_STATUS_FAILED,
    SESSION_STATUS_INVALID,
    SESSION_STATUS_PARTIAL,
    SimulatedSessionConfig,
    SimulatedSessionOrchestrator,
    SimulatedSessionRequest,
    SimulatedSessionResult,
    orchestrate_simulated_session,
    simulated_session_config_from_json,
    simulated_session_config_to_json,
    simulated_session_request_from_json,
    simulated_session_request_to_json,
    simulated_session_result_to_json,
    validate_simulated_session_config,
    validate_simulated_session_request,
)
from batteryos.acquisition_simulator import (
    SimulatedAcquisitionReader,
    SimulatedSourceBinding,
    VirtualFilesystem,
)

POLICY_ID = "policy-session-1"
ALLOWLIST_ID = "allowlist-session-1"
APPROVAL_ID = "approval-session-1"
DEVICE_ID = "battery-device-1"
SOURCE_ID = "battery-1"
CAPACITY_INTERFACE = "battery.capacity"
CAPACITY_METRIC = "battery_percent"
HEALTH_INTERFACE = "battery.health"
HEALTH_METRIC = "battery_health"
ROOT = "/virtual/battery"
CAPACITY_PATH = "/virtual/battery/capacity"
HEALTH_PATH = "/virtual/battery/health"
NOW = "2026-10-22T12:00:00Z"
NEXT = "2026-10-22T12:01:00Z"
LATER = "2026-10-22T13:00:00Z"
EXPIRED = "2026-10-22T14:00:00Z"


def make_policy(**overrides):
    policy = {
        "kind": "batteryos_acquisition_policy",
        "schema_version": 1,
        "policy_id": POLICY_ID,
        "policy_version": 1,
        "allowed_modes": ["simulated", "fixture", "read_only"],
        "allowed_device_kinds": ["battery"],
        "allowed_source_kinds": ["battery"],
        "allowed_metrics": [CAPACITY_METRIC, HEALTH_METRIC],
        "allowed_interfaces": [CAPACITY_INTERFACE, HEALTH_INTERFACE],
        "allowlist_ids": [ALLOWLIST_ID],
        "allowed_source_roots": [ROOT],
        "min_sampling_interval_seconds": 1.0,
        "max_sampling_interval_seconds": 60.0,
        "max_session_duration_seconds": 300.0,
        "max_measurements": 50,
        "max_payload_bytes": 5000,
        "require_approval": True,
        "valid_from": NOW,
        "expires_at": EXPIRED,
    }
    policy.update(overrides)
    return policy


def make_allowlist(entries=None, **overrides):
    if entries is None:
        entries = [
            {
                "interface_id": CAPACITY_INTERFACE,
                "metric": CAPACITY_METRIC,
                "device_scope": [DEVICE_ID],
                "source_scope": [SOURCE_ID],
                "expected_format": "decimal",
                "expected_unit": "percent",
                "source_root": ROOT,
                "denied": False,
            },
            {
                "interface_id": HEALTH_INTERFACE,
                "metric": HEALTH_METRIC,
                "device_scope": [DEVICE_ID],
                "source_scope": [SOURCE_ID],
                "expected_format": "decimal",
                "expected_unit": "percent",
                "source_root": ROOT,
                "denied": False,
            },
        ]
    allowlist = {
        "kind": "batteryos_acquisition_allowlist",
        "schema_version": 1,
        "allowlist_id": ALLOWLIST_ID,
        "allowlist_version": 1,
        "entries": entries,
        "denied_interfaces": ["battery.brightness"],
    }
    allowlist.update(overrides)
    return allowlist


def make_approval(**overrides):
    approval = {
        "kind": "batteryos_acquisition_approval",
        "approval_id": APPROVAL_ID,
        "requested_operation": "read_snapshot",
        "policy_id": POLICY_ID,
        "policy_version": 1,
        "issuing_authority": "fixture-authority",
        "created_at": NOW,
        "expires_at": LATER,
        "target_device_ids": [DEVICE_ID],
        "target_source_ids": [SOURCE_ID],
        "target_metrics": [CAPACITY_METRIC, HEALTH_METRIC],
        "target_interfaces": [CAPACITY_INTERFACE, HEALTH_INTERFACE],
        "status": "approved",
        "revoked": False,
    }
    approval.update(overrides)
    return approval


def make_request(**overrides):
    request = {
        "kind": "batteryos_acquisition_request",
        "request_id": "request-session-1",
        "operation": "read_snapshot",
        "mode": "simulated",
        "device_id": DEVICE_ID,
        "source_id": SOURCE_ID,
        "device_kind": "battery",
        "source_kind": "battery",
        "metric": CAPACITY_METRIC,
        "interface_id": CAPACITY_INTERFACE,
        "requested_sampling_interval_seconds": 10.0,
        "requested_session_duration_seconds": 60.0,
        "requested_measurement_count": 1,
        "requested_payload_bytes": 100,
        "expected_format": "decimal",
        "expected_unit": "percent",
        "policy_id": POLICY_ID,
        "policy_version": 1,
        "request_timestamp": NOW,
    }
    request.update(overrides)
    return request


def health_request(request_id="request-health-1", **overrides):
    return make_request(
        request_id=request_id,
        metric=HEALTH_METRIC,
        interface_id=HEALTH_INTERFACE,
        **overrides,
    )


def make_binding(**overrides):
    binding = {
        "binding_id": "binding-session-1",
        "source_id": SOURCE_ID,
        "device_id": DEVICE_ID,
        "interface_id": CAPACITY_INTERFACE,
        "metric": CAPACITY_METRIC,
        "virtual_path": CAPACITY_PATH,
        "source_root": ROOT,
        "device_kind": "battery",
        "source_kind": "battery",
        "expected_format": "decimal",
        "expected_unit": "percent",
        "provenance": "synthetic",
    }
    binding.update(overrides)
    return SimulatedSourceBinding(**binding)


def make_config(**overrides):
    config = {
        "kind": "batteryos_simulated_session_config",
        "schema_version": 1,
        "policy": make_policy(),
        "allowlist": make_allowlist(),
        "approval": make_approval(),
        "max_requests": 8,
        "max_measurements": 8,
        "max_total_bytes": 1000,
        "max_metadata_size": 4096,
        "order_by": "request_id",
        "evaluated_at": NOW,
    }
    config.update(overrides)
    return config


def make_session_request(requests=None, session_id="session-1", **overrides):
    payload = {
        "kind": "batteryos_simulated_session_request",
        "schema_version": 1,
        "session_id": session_id,
        "requests": list(requests or []),
    }
    payload.update(overrides)
    return payload


def build_case(*, config_overrides=None, race_hooks=None):
    vfs = VirtualFilesystem()
    battery = vfs.add_directory(vfs.root_id, "battery")
    capacity_file = vfs.add_file(battery, "capacity", "87")
    health_file = vfs.add_file(battery, "health", "garbage")
    capacity_binding = make_binding()
    health_binding = make_binding(
        binding_id="binding-session-health",
        interface_id=HEALTH_INTERFACE,
        metric=HEALTH_METRIC,
        virtual_path=HEALTH_PATH,
    )
    reader = SimulatedAcquisitionReader(
        vfs,
        source_bindings=(capacity_binding, health_binding),
        race_hooks=race_hooks,
    )
    return {
        "vfs": vfs,
        "battery": battery,
        "capacity_file": capacity_file,
        "health_file": health_file,
        "reader": reader,
        "config": make_config(**(config_overrides or {})),
    }


class R34SimulatedSessionTests(unittest.TestCase):
    def test_empty_single_and_complete_simulated_session(self):
        case = build_case()
        config = case["config"]
        empty = orchestrate_simulated_session(
            make_session_request([]), config, case["reader"]
        )
        self.assertEqual(empty.status, SESSION_STATUS_EMPTY)
        self.assertTrue(empty.success)
        self.assertEqual(empty.request_count, 0)
        self.assertEqual(empty.processed_count, 0)
        self.assertEqual(empty.outcomes, ())
        self.assertEqual(empty.measurements, ())
        self.assertIsNone(empty.acquisition_session)
        self.assertIn("session.empty", empty.reason_codes)

        session_request = make_session_request([make_request()])
        result = orchestrate_simulated_session(
            session_request, config, case["reader"]
        )
        self.assertEqual(result.status, SESSION_STATUS_COMPLETE)
        self.assertTrue(result.success)
        self.assertEqual(result.request_count, 1)
        self.assertEqual(result.processed_count, 1)
        self.assertEqual(result.success_count, 1)
        self.assertEqual(result.failure_count, 0)
        self.assertEqual(result.outcomes[0].status, "ok")
        self.assertTrue(result.outcomes[0].success)
        self.assertEqual(len(result.measurements), 1)
        self.assertEqual(result.measurements[0].provenance, "synthetic")
        self.assertIsNotNone(result.acquisition_session)
        self.assertEqual(result.acquisition_session.status, "complete")
        self.assertEqual(result.acquisition_session.capture_origin, "synthetic")
        self.assertEqual(
            result.acquisition_session.measurements[0].provenance, "synthetic"
        )
        self.assertTrue(result.simulated)
        self.assertTrue(result.offline_only)
        self.assertFalse(result.real_filesystem_access_performed)
        self.assertFalse(result.grants_hardware_access)

        for name, expected in (
            ("hardware_observed", False),
            ("hardware_validated", False),
            ("host_access_performed", False),
            ("trusted_host_observation", False),
            ("read_only", True),
            ("advisory_only", True),
            ("execution_performed", False),
            ("grants_hardware_access", False),
        ):
            self.assertIs(getattr(result, name), expected, name)
            self.assertIs(result.to_dict()[name], expected, name)
            self.assertIs(getattr(result.outcomes[0], name), expected, name)
            if name != "grants_hardware_access":
                self.assertIs(
                    getattr(result.acquisition_session, name),
                    expected,
                    f"contract.{name}",
                )

        second_case = build_case()
        second = orchestrate_simulated_session(
            session_request, second_case["config"], second_case["reader"]
        )
        self.assertEqual(second.to_dict(), result.to_dict())
        payload = json.loads(
            json.dumps(
                result.to_dict(), sort_keys=True, allow_nan=False
            )
        )
        self.assertEqual(payload["status"], SESSION_STATUS_COMPLETE)
        self.assertTrue(payload["simulated"])
        self.assertFalse(payload["hardware_observed"])
        self.assertFalse(payload["trusted_host_observation"])
        text = simulated_session_result_to_json(result)
        self.assertEqual(text, simulated_session_result_to_json(result))
        self.assertTrue(text.endswith("\n"))

    def test_multiple_requests_ordering_and_session_contract(self):
        case = build_case()
        requests = [
            make_request(request_id="request-b", request_timestamp=NEXT),
            make_request(request_id="request-a", request_timestamp=NOW),
        ]
        result = orchestrate_simulated_session(
            make_session_request(requests, session_id="session-ordered"),
            make_config(order_by="request_id"),
            case["reader"],
        )
        self.assertEqual(result.status, SESSION_STATUS_COMPLETE)
        self.assertEqual(
            [outcome.request_id for outcome in result.outcomes],
            ["request-a", "request-b"],
        )
        self.assertEqual(result.success_count, 2)
        self.assertEqual(len(result.measurements), 2)
        self.assertEqual(
            [measurement.timestamp for measurement in result.measurements],
            [NOW, NEXT],
        )
        self.assertIsNotNone(result.acquisition_session)
        self.assertEqual(result.acquisition_session.status, "complete")
        self.assertEqual(len(result.acquisition_session.devices), 1)
        self.assertEqual(len(result.acquisition_session.sources), 1)
        self.assertEqual(len(result.acquisition_session.measurements), 2)

        input_case = build_case()
        input_result = orchestrate_simulated_session(
            make_session_request(requests, session_id="session-input"),
            make_config(order_by="input_order"),
            input_case["reader"],
        )
        self.assertEqual(
            [outcome.request_id for outcome in input_result.outcomes],
            ["request-b", "request-a"],
        )
        self.assertEqual(input_result.status, SESSION_STATUS_COMPLETE)
        self.assertEqual(
            [outcome.index for outcome in input_result.outcomes], [0, 1]
        )

    def test_partial_success_and_total_failure(self):
        case = build_case()
        requests = [make_request(request_id="request-good"), health_request()]
        result = orchestrate_simulated_session(
            make_session_request(requests), case["config"], case["reader"]
        )
        self.assertEqual(result.status, SESSION_STATUS_PARTIAL)
        self.assertFalse(result.success)
        self.assertEqual(result.success_count, 1)
        self.assertEqual(result.failure_count, 1)
        self.assertEqual(len(result.outcomes), 2)
        good = next(
            outcome for outcome in result.outcomes if outcome.request_id == "request-good"
        )
        bad = next(
            outcome
            for outcome in result.outcomes
            if outcome.request_id == "request-health-1"
        )
        self.assertTrue(good.success)
        self.assertIsNotNone(good.measurement)
        self.assertEqual(bad.status, "malformed_content")
        self.assertFalse(bad.success)
        self.assertIsNone(bad.measurement)
        self.assertEqual(len(result.measurements), 1)
        self.assertEqual(result.measurements[0].metric, CAPACITY_METRIC)
        self.assertIsNotNone(result.acquisition_session)
        self.assertEqual(result.acquisition_session.status, "partial")
        self.assertEqual(len(result.acquisition_session.measurements), 1)
        self.assertIn("session.partial", result.reason_codes)

        failure_case = build_case()
        failed = orchestrate_simulated_session(
            make_session_request([health_request()]),
            failure_case["config"],
            failure_case["reader"],
        )
        self.assertEqual(failed.status, SESSION_STATUS_FAILED)
        self.assertFalse(failed.success)
        self.assertEqual(failed.success_count, 0)
        self.assertEqual(failed.failure_count, 1)
        self.assertEqual(failed.measurements, ())
        self.assertIsNone(failed.acquisition_session)
        self.assertEqual(failed.outcomes[0].status, "malformed_content")
        self.assertIsNone(failed.outcomes[0].measurement)
        self.assertIn("session.failed", failed.reason_codes)

    def test_duplicates_conflicting_identities_and_malformed_inputs(self):
        case = build_case()
        validation_cases = (
            (
                "duplicate_id",
                make_session_request([make_request(), make_request(request_timestamp=NEXT)]),
                "session.duplicate_request_id",
            ),
            (
                "duplicate_identity",
                make_session_request(
                    [
                        make_request(request_id="request-a"),
                        make_request(request_id="request-b"),
                    ]
                ),
                "session.duplicate_request_identity",
            ),
            (
                "conflicting_source_identity",
                make_session_request(
                    [
                        make_request(request_id="request-a"),
                        make_request(
                            request_id="request-b",
                            device_id="battery-device-2",
                            source_id=SOURCE_ID,
                            request_timestamp=NEXT,
                        ),
                    ]
                ),
                "session.conflicting_source_identity",
            ),
            (
                "invalid_request",
                make_session_request(
                    [make_request(requested_payload_bytes=-1)]
                ),
                "session.request_invalid",
            ),
            (
                "requests_not_list",
                {**make_session_request([make_request()]), "requests": "bad"},
                "session.requests_invalid",
            ),
        )
        for name, payload, expected in validation_cases:
            with self.subTest(case=name):
                validation = validate_simulated_session_request(payload)
                self.assertFalse(validation.valid)
                self.assertIn(expected, {issue.code for issue in validation.issues})
                result = orchestrate_simulated_session(
                    payload, case["config"], case["reader"]
                )
                self.assertEqual(result.status, SESSION_STATUS_INVALID)
                self.assertFalse(result.success)
                self.assertEqual(result.outcomes, ())
                self.assertEqual(result.measurements, ())
                self.assertIsNone(result.acquisition_session)

        config_cases = (
            ("bad_schema", make_config(schema_version=9), "schema.unsupported_version"),
            ("bad_order", make_config(order_by="random"), "session.order_invalid"),
            ("bad_limit", make_config(max_requests=0), "session.config_limit_invalid"),
            ("bad_approval", make_config(approval=make_approval(revoked=True)), "approval.state_conflict"),
            ("missing_policy", make_config(policy=None), "policy.invalid_structure"),
            (
                "policy_allowlist_mismatch",
                make_config(
                    policy=make_policy(allowed_interfaces=[CAPACITY_INTERFACE]),
                    allowlist=make_allowlist(),
                ),
                "allowlist.interface_not_allowed",
            ),
            ("unknown_field", make_config(extra=True), "schema.unknown_field"),
        )
        for name, config, expected in config_cases:
            with self.subTest(config_case=name):
                validation = validate_simulated_session_config(config)
                self.assertFalse(validation.valid)
                self.assertIn(expected, {issue.code for issue in validation.issues})
                result = orchestrate_simulated_session(
                    make_session_request([make_request()]), config, case["reader"]
                )
                self.assertEqual(result.status, SESSION_STATUS_INVALID)
                self.assertFalse(result.success)
                self.assertEqual(result.processed_count, 0)

        class ExplodingMapping(dict):
            def __iter__(self):
                raise RuntimeError("adversarial iterator")

        result = orchestrate_simulated_session(
            ExplodingMapping(), case["config"], case["reader"]
        )
        self.assertEqual(result.status, SESSION_STATUS_INVALID)
        self.assertFalse(result.success)

    def test_missing_invalid_expired_and_revoked_approvals_and_policy_scope(self):
        cases = (
            ("missing", None, "approval.required"),
            ("expired_status", make_approval(status="expired"), "approval.expired"),
            (
                "revoked",
                make_approval(status="revoked", revoked=True),
                "approval.revoked",
            ),
            (
                "scope_mismatch",
                make_approval(target_source_ids=["other-source"]),
                "approval.source_scope_mismatch",
            ),
        )
        for name, approval, expected in cases:
            with self.subTest(case=name):
                case = build_case()
                config = make_config(approval=approval)
                result = orchestrate_simulated_session(
                    make_session_request([make_request()]), config, case["reader"]
                )
                self.assertEqual(result.status, SESSION_STATUS_FAILED)
                self.assertFalse(result.success)
                self.assertEqual(result.success_count, 0)
                self.assertEqual(result.measurements, ())
                self.assertIsNone(result.acquisition_session)
                self.assertEqual(result.outcomes[0].status, "denied")
                self.assertIn(expected, result.outcomes[0].reason_codes)
                self.assertIn(expected, result.reason_codes)

        expired_time_case = build_case()
        expired_time = orchestrate_simulated_session(
            make_session_request([make_request()]),
            make_config(evaluated_at="2026-10-22T15:00:00Z"),
            expired_time_case["reader"],
        )
        self.assertEqual(expired_time.status, SESSION_STATUS_FAILED)
        self.assertIn("policy.expired", expired_time.reason_codes)

        invalid_case = build_case()
        invalid_approval = orchestrate_simulated_session(
            make_session_request([make_request()]),
            make_config(approval=make_approval(status="approved", revoked=True)),
            invalid_case["reader"],
        )
        self.assertEqual(invalid_approval.status, SESSION_STATUS_INVALID)
        self.assertFalse(invalid_approval.success)

        capacity_only_policy = make_policy(
            allowed_metrics=[CAPACITY_METRIC],
            allowed_interfaces=[CAPACITY_INTERFACE],
        )
        capacity_only_allowlist = make_allowlist(
            entries=[make_allowlist()["entries"][0]]
        )
        scope_case = build_case()
        scope_result = orchestrate_simulated_session(
            make_session_request([make_request(), health_request()]),
            make_config(
                policy=capacity_only_policy,
                allowlist=capacity_only_allowlist,
            ),
            scope_case["reader"],
        )
        self.assertEqual(scope_result.status, SESSION_STATUS_PARTIAL)
        self.assertEqual(scope_result.success_count, 1)
        self.assertEqual(scope_result.failure_count, 1)
        denied = next(
            outcome
            for outcome in scope_result.outcomes
            if outcome.request_id == "request-health-1"
        )
        self.assertFalse(denied.success)
        self.assertIsNone(denied.measurement)
        self.assertIn("policy.interface_not_allowed", denied.reason_codes)
        self.assertEqual(len(scope_result.measurements), 1)
        self.assertEqual(scope_result.measurements[0].metric, CAPACITY_METRIC)

        no_approval_case = build_case()
        no_approval = orchestrate_simulated_session(
            make_session_request([make_request()]),
            make_config(
                policy=make_policy(require_approval=False),
                approval=None,
            ),
            no_approval_case["reader"],
        )
        self.assertEqual(no_approval.status, SESSION_STATUS_COMPLETE)
        self.assertTrue(no_approval.success)

    def test_cancellation_and_deadline_handling(self):
        requests = [
            make_request(request_id="request-a", request_timestamp=NOW),
            make_request(request_id="request-b", request_timestamp=NEXT),
        ]
        cancelled_case = build_case()
        cancelled = orchestrate_simulated_session(
            make_session_request(requests),
            make_config(cancel_after_requests=1),
            cancelled_case["reader"],
        )
        self.assertEqual(cancelled.status, SESSION_STATUS_CANCELLED)
        self.assertTrue(cancelled.cancelled)
        self.assertFalse(cancelled.success)
        self.assertEqual(cancelled.processed_count, 1)
        self.assertEqual(cancelled.success_count, 1)
        self.assertEqual(cancelled.cancelled_count, 1)
        self.assertEqual(
            [outcome.status for outcome in cancelled.outcomes],
            ["ok", "cancelled"],
        )
        self.assertIsNone(cancelled.outcomes[1].measurement)
        self.assertEqual(len(cancelled.measurements), 1)
        self.assertIsNotNone(cancelled.acquisition_session)
        self.assertEqual(cancelled.acquisition_session.status, "interrupted")
        self.assertIn("session.cancelled", cancelled.reason_codes)

        cancel_zero_case = build_case()
        cancel_zero = orchestrate_simulated_session(
            make_session_request(requests),
            make_config(cancel_after_requests=0),
            cancel_zero_case["reader"],
        )
        self.assertEqual(cancel_zero.status, SESSION_STATUS_CANCELLED)
        self.assertEqual(cancel_zero.processed_count, 0)
        self.assertEqual(cancel_zero.success_count, 0)
        self.assertEqual(cancel_zero.cancelled_count, 2)
        self.assertEqual(cancel_zero.measurements, ())
        self.assertIsNone(cancel_zero.acquisition_session)

        deadline_case = build_case()
        deadline = orchestrate_simulated_session(
            make_session_request(requests),
            make_config(deadline_after_requests=1),
            deadline_case["reader"],
        )
        self.assertEqual(deadline.status, SESSION_STATUS_DEADLINE_EXPIRED)
        self.assertTrue(deadline.deadline_expired)
        self.assertFalse(deadline.success)
        self.assertEqual(deadline.processed_count, 1)
        self.assertEqual(deadline.success_count, 1)
        self.assertEqual(deadline.deadline_expired_count, 1)
        self.assertEqual(
            [outcome.status for outcome in deadline.outcomes],
            ["ok", "deadline_expired"],
        )
        self.assertEqual(deadline.acquisition_session.status, "interrupted")
        self.assertIn("session.deadline_expired", deadline.reason_codes)

        deadline_zero_case = build_case()
        deadline_zero = orchestrate_simulated_session(
            make_session_request(requests),
            make_config(deadline_after_requests=0),
            deadline_zero_case["reader"],
        )
        self.assertEqual(deadline_zero.status, SESSION_STATUS_DEADLINE_EXPIRED)
        self.assertEqual(deadline_zero.processed_count, 0)
        self.assertEqual(deadline_zero.deadline_expired_count, 2)
        self.assertEqual(deadline_zero.measurements, ())
        self.assertIsNone(deadline_zero.acquisition_session)

    def test_per_session_resource_limits(self):
        requests = [
            make_request(request_id="request-a", request_timestamp=NOW),
            make_request(request_id="request-b", request_timestamp=NEXT),
        ]

        request_limit_case = build_case()
        request_limit = orchestrate_simulated_session(
            make_session_request(requests),
            make_config(max_requests=1),
            request_limit_case["reader"],
        )
        self.assertEqual(request_limit.status, SESSION_STATUS_FAILED)
        self.assertTrue(request_limit.resource_limit_exceeded)
        self.assertEqual(request_limit.processed_count, 0)
        self.assertEqual(request_limit.resource_limited_count, 2)
        self.assertEqual(request_limit.measurements, ())
        self.assertIn("session.request_limit_exceeded", request_limit.reason_codes)

        measurement_limit_case = build_case()
        measurement_limit = orchestrate_simulated_session(
            make_session_request(requests),
            make_config(max_measurements=1),
            measurement_limit_case["reader"],
        )
        self.assertEqual(measurement_limit.status, SESSION_STATUS_PARTIAL)
        self.assertTrue(measurement_limit.resource_limit_exceeded)
        self.assertEqual(measurement_limit.success_count, 1)
        self.assertEqual(len(measurement_limit.measurements), 1)
        self.assertEqual(
            [outcome.status for outcome in measurement_limit.outcomes],
            ["ok", "resource_limit_exceeded"],
        )
        self.assertIn(
            "session.measurement_limit_exceeded",
            measurement_limit.outcomes[1].reason_codes,
        )

        bytes_limit_case = build_case()
        bytes_limit = orchestrate_simulated_session(
            make_session_request(requests),
            make_config(max_total_bytes=2),
            bytes_limit_case["reader"],
        )
        self.assertEqual(bytes_limit.status, SESSION_STATUS_PARTIAL)
        self.assertEqual(bytes_limit.success_count, 1)
        self.assertEqual(len(bytes_limit.measurements), 1)
        self.assertEqual(
            [outcome.status for outcome in bytes_limit.outcomes],
            ["ok", "resource_limit_exceeded"],
        )
        self.assertIn(
            "session.total_bytes_limit_exceeded",
            bytes_limit.outcomes[1].reason_codes,
        )

        single_bytes_case = build_case()
        single_bytes = orchestrate_simulated_session(
            make_session_request([requests[0]]),
            make_config(max_total_bytes=1),
            single_bytes_case["reader"],
        )
        self.assertEqual(single_bytes.status, SESSION_STATUS_FAILED)
        self.assertEqual(single_bytes.measurements, ())
        self.assertIsNone(single_bytes.acquisition_session)
        self.assertEqual(
            single_bytes.outcomes[0].status, "resource_limit_exceeded"
        )
        self.assertIn(
            "session.total_bytes_limit_exceeded",
            single_bytes.outcomes[0].reason_codes,
        )

        metadata_config = make_config(
            metadata={"blob": "x" * 200}, max_metadata_size=20
        )
        metadata_validation = validate_simulated_session_config(metadata_config)
        self.assertFalse(metadata_validation.valid)
        self.assertIn(
            "session.metadata_limit_exceeded",
            {issue.code for issue in metadata_validation.issues},
        )
        metadata_result = orchestrate_simulated_session(
            make_session_request([requests[0]]),
            metadata_config,
            build_case()["reader"],
        )
        self.assertEqual(metadata_result.status, SESSION_STATUS_INVALID)

        request_metadata_case = build_case()
        request_metadata = orchestrate_simulated_session(
            make_session_request(
                [make_request(metadata={"blob": "x" * 100})]
            ),
            make_config(max_metadata_size=20),
            request_metadata_case["reader"],
        )
        self.assertEqual(request_metadata.status, SESSION_STATUS_FAILED)
        self.assertIn("session.metadata_limit_exceeded", request_metadata.reason_codes)
        self.assertEqual(request_metadata.processed_count, 0)

    def test_failed_read_promotion_attempts_and_safety_violation_fail_closed(self):
        class TamperedReader(SimulatedAcquisitionReader):
            def __init__(self, delegate, mode):
                self.delegate = delegate
                self.mode = mode

            def read(self, request, policy, allowlist, approval=None, **kwargs):
                result = self.delegate.read(
                    request, policy, allowlist, approval, **kwargs
                )
                if request.request_id != "request-bad":
                    return result
                if self.mode == "failed_measurement":
                    return dataclasses.replace(
                        result,
                        status="denied",
                        success=False,
                        reason_codes=("simulator.policy_denied",),
                        measurement=result.measurement,
                        session=result.session,
                    )
                if self.mode == "provenance":
                    bad_measurement = dataclasses.replace(
                        result.measurement,
                        provenance="kernel_reported",
                    )
                    return dataclasses.replace(
                        result, measurement=bad_measurement
                    )
                if self.mode == "safety":
                    object.__setattr__(result, "hardware_observed", True)
                    return result
                return result

        requests = [
            make_request(request_id="request-good"),
            make_request(request_id="request-bad", request_timestamp=NEXT),
        ]
        failed_promotion_case = build_case()
        promoted_failed = TamperedReader(
            failed_promotion_case["reader"], "failed_measurement"
        )
        result = orchestrate_simulated_session(
            make_session_request(requests),
            failed_promotion_case["config"],
            promoted_failed,
        )
        self.assertEqual(result.status, SESSION_STATUS_PARTIAL)
        self.assertEqual(result.success_count, 1)
        self.assertEqual(result.failure_count, 1)
        self.assertEqual(len(result.measurements), 1)
        self.assertEqual(len(result.acquisition_session.measurements), 1)
        bad = next(
            outcome for outcome in result.outcomes if outcome.request_id == "request-bad"
        )
        self.assertFalse(bad.success)
        self.assertIsNone(bad.measurement)
        self.assertIsNone(bad.read_result)
        self.assertIn(
            "session.failed_read_measurement_rejected", bad.reason_codes
        )
        self.assertIn(
            "session.failed_read_measurement_rejected", result.reason_codes
        )

        provenance_case = build_case()
        provenance_reader = TamperedReader(provenance_case["reader"], "provenance")
        provenance_result = orchestrate_simulated_session(
            make_session_request(
                [make_request(request_id="request-bad")]
            ),
            provenance_case["config"],
            provenance_reader,
        )
        self.assertEqual(provenance_result.status, SESSION_STATUS_FAILED)
        self.assertEqual(provenance_result.measurements, ())
        self.assertIsNone(provenance_result.acquisition_session)
        self.assertIn(
            "session.measurement_provenance_rejected",
            provenance_result.outcomes[0].reason_codes,
        )
        self.assertIsNone(provenance_result.outcomes[0].measurement)

        safety_case = build_case()
        safety_reader = TamperedReader(safety_case["reader"], "safety")
        safety_result = orchestrate_simulated_session(
            make_session_request(requests),
            safety_case["config"],
            safety_reader,
        )
        self.assertEqual(safety_result.status, SESSION_STATUS_FAILED)
        self.assertFalse(safety_result.success)
        self.assertEqual(safety_result.measurements, ())
        self.assertIsNone(safety_result.acquisition_session)
        self.assertEqual(
            [outcome.status for outcome in safety_result.outcomes],
            ["safety_violation", "not_executed"],
        )
        self.assertEqual(safety_result.not_executed_count, 1)
        self.assertIn(
            "session.safety_invariant_violation", safety_result.reason_codes
        )
        self.assertFalse(safety_result.hardware_observed)
        self.assertFalse(safety_result.trusted_host_observation)

    def test_strict_validation_immutability_serialization_and_invariants(self):
        request_payload = make_session_request([make_request()])
        config_payload = make_config()
        request_validation = validate_simulated_session_request(request_payload)
        config_validation = validate_simulated_session_config(config_payload)
        self.assertTrue(request_validation.valid)
        self.assertTrue(config_validation.valid)
        request_text = simulated_session_request_to_json(request_validation.request)
        config_text = simulated_session_config_to_json(config_validation.config)
        self.assertTrue(request_text.endswith("\n"))
        self.assertTrue(config_text.endswith("\n"))
        self.assertEqual(
            request_text,
            simulated_session_request_to_json(request_validation.request),
        )
        request_round_trip = simulated_session_request_from_json(request_text)
        self.assertTrue(request_round_trip.valid)
        self.assertEqual(
            request_round_trip.request.to_dict(),
            request_validation.request.to_dict(),
        )
        config_round_trip = simulated_session_config_from_json(config_text)
        self.assertTrue(
            config_round_trip.valid,
            [issue.to_dict() for issue in config_round_trip.issues],
        )

        for malformed in ("{bad json", "", '{"max_requests": NaN}'):
            with self.subTest(malformed=malformed):
                self.assertFalse(simulated_session_request_from_json(malformed).valid)
                self.assertFalse(simulated_session_config_from_json(malformed).valid)

        invalid_requests = (
            {**request_payload, "schema_version": 9},
            {**request_payload, "kind": "other"},
            {**request_payload, "session_id": "bad id"},
            {**request_payload, "extra": True},
            {**request_payload, "metadata": {"trusted": True}},
            {**request_payload, "read_only": False},
        )
        for payload in invalid_requests:
            with self.subTest(invalid_request=payload.get("extra", "field")):
                self.assertFalse(
                    validate_simulated_session_request(payload).valid
                )
        invalid_configs = (
            {**config_payload, "schema_version": 9},
            {**config_payload, "kind": "other"},
            {**config_payload, "order_by": "random"},
            {**config_payload, "max_requests": True},
            {**config_payload, "max_measurements": 0},
            {**config_payload, "max_total_bytes": -1},
            {**config_payload, "cancel_after_requests": -1},
            {**config_payload, "deadline_after_requests": True},
            {**config_payload, "evaluated_at": "naive"},
            {**config_payload, "extra": True},
            {**config_payload, "metadata": {"trusted": True}},
            {**config_payload, "hardware_observed": True},
        )
        for payload in invalid_configs:
            with self.subTest(invalid_config=payload.get("extra", "field")):
                self.assertFalse(validate_simulated_session_config(payload).valid)

        request_model = SimulatedSessionRequest(
            session_id="session-meta",
            metadata={"nested": {"items": [1, 2]}},
        )
        with self.assertRaises(TypeError):
            request_model.metadata["nested"]["items"].append(3)
        exported_request = request_model.to_dict()
        exported_request["metadata"]["nested"]["items"].append(3)
        self.assertEqual(request_model.metadata["nested"]["items"], [1, 2])

        config_model = SimulatedSessionConfig(
            policy=make_policy(),
            allowlist=make_allowlist(),
            metadata={"nested": {"items": [1, 2]}},
        )
        with self.assertRaises(TypeError):
            config_model.metadata["nested"]["items"].append(3)
        result = orchestrate_simulated_session(
            request_payload, config_payload, build_case()["reader"]
        )
        with self.assertRaises(TypeError):
            result.metadata["x"] = True
        defensive = copy.deepcopy(result.to_dict())
        defensive["metadata"]["x"] = True
        self.assertNotIn("x", result.metadata)
        result_text = simulated_session_result_to_json(result)
        parsed_result = json.loads(result_text)
        self.assertEqual(parsed_result["session_id"], "session-1")
        self.assertEqual(parsed_result["status"], SESSION_STATUS_COMPLETE)
        self.assertFalse(parsed_result["hardware_observed"])
        self.assertFalse(parsed_result["trusted_host_observation"])
        self.assertFalse(parsed_result["real_filesystem_access_performed"])

        for flag in (
            "simulated",
            "offline_only",
            "real_filesystem_access_performed",
            "hardware_observed",
            "hardware_validated",
            "host_access_performed",
            "trusted_host_observation",
            "read_only",
            "advisory_only",
            "execution_performed",
            "grants_hardware_access",
        ):
            with self.assertRaises(TypeError):
                SimulatedSessionResult(status=SESSION_STATUS_COMPLETE, success=True, **{flag: True})
            with self.assertRaises(TypeError):
                SimulatedSessionConfig(**{flag: True})
            with self.assertRaises(TypeError):
                SimulatedSessionRequest(session_id="session-bad", **{flag: True})

        with self.assertRaises(TypeError):
            SimulatedSessionOrchestrator(object(), make_config())


if __name__ == "__main__":
    unittest.main()
