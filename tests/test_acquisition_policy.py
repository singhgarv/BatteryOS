"""R3.2 offline acquisition policy/allowlist/approval tests (no host access)."""

import copy
import json
import unittest

from batteryos.acquisition_policy import (
    ACQUISITION_ALLOWLIST_KIND,
    ACQUISITION_APPROVAL_KIND,
    ACQUISITION_POLICY_KIND,
    ACQUISITION_POLICY_SCHEMA_VERSION,
    ACQUISITION_REQUEST_KIND,
    DECISION_ALLOWED,
    DECISION_APPROVAL_EXPIRED,
    DECISION_APPROVAL_REQUIRED,
    DECISION_APPROVAL_REVOKED,
    DECISION_DENIED,
    DECISION_INVALID_REQUEST,
    AcquisitionAllowlist,
    AcquisitionAllowlistEntry,
    AcquisitionApproval,
    AcquisitionPolicy,
    AcquisitionRequest,
    acquisition_allowlist_from_json,
    acquisition_allowlist_to_json,
    acquisition_approval_from_json,
    acquisition_approval_to_json,
    acquisition_policy_decision_to_json,
    acquisition_policy_from_json,
    acquisition_policy_to_json,
    acquisition_request_from_json,
    acquisition_request_to_json,
    evaluate_acquisition_request,
    validate_acquisition_allowlist,
    validate_acquisition_approval,
    validate_acquisition_policy,
    validate_acquisition_request,
    validate_policy_allowlist_consistency,
)

POLICY_ID = "policy-fixture-1"
ALLOWLIST_ID = "allowlist-fixture-1"
APPROVAL_ID = "approval-fixture-1"
REQUEST_ID = "request-fixture-1"
DEVICE_ID = "battery-device-1"
SOURCE_ID = "battery-1"
INTERFACE_ID = "battery.capacity"
METRIC = "battery_percent"
NOW = "2026-10-22T12:00:00Z"
LATER = "2026-10-22T13:00:00Z"
EXPIRED = "2026-10-22T14:00:00Z"


def make_policy(**overrides):
    policy = {
        "kind": ACQUISITION_POLICY_KIND,
        "schema_version": ACQUISITION_POLICY_SCHEMA_VERSION,
        "policy_id": POLICY_ID,
        "policy_version": 1,
        "allowed_modes": ["simulated", "fixture", "read_only"],
        "allowed_device_kinds": ["battery", "ac"],
        "allowed_source_kinds": ["battery", "ac"],
        "allowed_metrics": [METRIC, "ac_online"],
        "allowed_interfaces": [INTERFACE_ID, "ac.online"],
        "allowlist_ids": [ALLOWLIST_ID],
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


def make_allowlist(**overrides):
    allowlist = {
        "kind": ACQUISITION_ALLOWLIST_KIND,
        "schema_version": ACQUISITION_POLICY_SCHEMA_VERSION,
        "allowlist_id": ALLOWLIST_ID,
        "allowlist_version": 1,
        "entries": [
            {
                "interface_id": INTERFACE_ID,
                "metric": METRIC,
                "device_scope": [DEVICE_ID],
                "source_scope": [SOURCE_ID],
                "expected_format": "decimal",
                "expected_unit": "percent",
                "denied": False,
            }
        ],
        "denied_interfaces": ["battery.brightness"],
    }
    allowlist.update(overrides)
    return allowlist


def make_approval(**overrides):
    approval = {
        "kind": ACQUISITION_APPROVAL_KIND,
        "approval_id": APPROVAL_ID,
        "requested_operation": "read_snapshot",
        "policy_id": POLICY_ID,
        "policy_version": 1,
        "issuing_authority": "fixture-authority",
        "created_at": NOW,
        "expires_at": LATER,
        "target_device_ids": [DEVICE_ID],
        "target_source_ids": [SOURCE_ID],
        "target_metrics": [METRIC],
        "target_interfaces": [INTERFACE_ID],
        "status": "approved",
        "revoked": False,
    }
    approval.update(overrides)
    return approval


def make_request(**overrides):
    request = {
        "kind": ACQUISITION_REQUEST_KIND,
        "request_id": REQUEST_ID,
        "operation": "read_snapshot",
        "mode": "simulated",
        "device_id": DEVICE_ID,
        "source_id": SOURCE_ID,
        "device_kind": "battery",
        "source_kind": "battery",
        "metric": METRIC,
        "interface_id": INTERFACE_ID,
        "requested_sampling_interval_seconds": 10.0,
        "requested_session_duration_seconds": 60.0,
        "requested_measurement_count": 10,
        "requested_payload_bytes": 1000,
        "expected_format": "decimal",
        "expected_unit": "percent",
        "policy_id": POLICY_ID,
        "policy_version": 1,
        "request_timestamp": NOW,
    }
    request.update(overrides)
    return request


def issue_codes(result):
    return {issue.code for issue in result.issues}


def valid_policy(**overrides):
    result = validate_acquisition_policy(make_policy(**overrides))
    if not result.valid:
        raise AssertionError([issue.to_dict() for issue in result.issues])
    return result.policy


def valid_allowlist(**overrides):
    result = validate_acquisition_allowlist(make_allowlist(**overrides))
    if not result.valid:
        raise AssertionError([issue.to_dict() for issue in result.issues])
    return result.allowlist


def valid_approval(**overrides):
    result = validate_acquisition_approval(make_approval(**overrides))
    if not result.valid:
        raise AssertionError([issue.to_dict() for issue in result.issues])
    return result.approval


def valid_request(**overrides):
    result = validate_acquisition_request(make_request(**overrides))
    if not result.valid:
        raise AssertionError([issue.to_dict() for issue in result.issues])
    return result.request


class R32AcquisitionPolicyTests(unittest.TestCase):
    def test_valid_contracts_serialize_round_trip_and_invariants(self):
        policy = valid_policy()
        allowlist = valid_allowlist()
        approval = valid_approval()
        request = valid_request()
        consistency = validate_policy_allowlist_consistency(policy, allowlist)
        self.assertTrue(consistency.valid)
        self.assertIsNotNone(consistency.policy)
        self.assertIsNotNone(consistency.allowlist)

        decision = evaluate_acquisition_request(
            request, policy, allowlist, approval, evaluated_at=NOW
        )
        self.assertEqual(decision.decision, DECISION_ALLOWED)
        self.assertTrue(decision.allowed)
        self.assertIn("policy.allowed", decision.reason_codes)
        self.assertEqual(decision.policy_id, POLICY_ID)
        self.assertEqual(decision.approval_id, APPROVAL_ID)
        self.assertEqual(decision.request_id, REQUEST_ID)
        self.assertFalse(decision.grants_hardware_access)
        self.assertTrue(decision.offline_only)
        self.assertEqual(
            evaluate_acquisition_request(
                request, policy, allowlist, approval, evaluated_at=NOW
            ).to_dict(),
            decision.to_dict(),
        )

        policy_json = acquisition_policy_to_json(policy)
        allowlist_json = acquisition_allowlist_to_json(allowlist)
        approval_json = acquisition_approval_to_json(approval)
        request_json = acquisition_request_to_json(request)
        decision_json = acquisition_policy_decision_to_json(decision)
        for text in (policy_json, allowlist_json, approval_json, request_json, decision_json):
            self.assertTrue(text.endswith("\n"))
            json.loads(text)
        self.assertEqual(
            acquisition_policy_from_json(policy_json).policy.to_dict(), policy.to_dict()
        )
        self.assertEqual(
            acquisition_allowlist_from_json(allowlist_json).allowlist.to_dict(),
            allowlist.to_dict(),
        )
        self.assertEqual(
            acquisition_approval_from_json(approval_json).approval.to_dict(),
            approval.to_dict(),
        )
        self.assertEqual(
            acquisition_request_from_json(request_json).request.to_dict(),
            request.to_dict(),
        )
        self.assertEqual(
            acquisition_policy_from_json(policy_json).policy.to_dict(), policy.to_dict()
        )

        for artifact in (policy, allowlist, approval, request, decision):
            for name, expected in (
                ("read_only", True),
                ("advisory_only", True),
                ("execution_performed", False),
                ("hardware_validated", False),
                ("host_access_performed", False),
                ("hardware_observed", False),
                ("trusted_host_observation", False),
                ("grants_hardware_access", False),
            ):
                self.assertIs(getattr(artifact, name), expected, (type(artifact), name))
                self.assertIs(artifact.to_dict()[name], expected, (type(artifact), name))

    def test_policy_validation_rejects_unknown_and_invalid_limits(self):
        cases = (
            ("schema", {"schema_version": 2}, "schema.unsupported_version"),
            ("schema_bool", {"schema_version": True}, "schema.version_invalid"),
            ("kind", {"kind": "other"}, "policy.kind_invalid"),
            ("id", {"policy_id": "bad id"}, "policy.id_invalid"),
            ("version", {"policy_version": 0}, "policy.version_invalid"),
            ("version_unknown", {"policy_version": 2}, "policy.unsupported_version"),
            ("mode", {"allowed_modes": ["write"]}, "policy.mode_invalid"),
            ("device_kind", {"allowed_device_kinds": []}, "policy.device_kind_invalid.empty"),
            ("source_kind", {"allowed_source_kinds": [""]}, "policy.source_kind_invalid"),
            ("metric", {"allowed_metrics": ["bad metric"]}, "policy.metric_invalid"),
            ("interface", {"allowed_interfaces": ["bad/interface"]}, "policy.interface_invalid"),
            ("interval_zero", {"min_sampling_interval_seconds": 0}, "policy.sampling_interval_invalid"),
            ("interval_nan", {"max_sampling_interval_seconds": float("nan")}, "policy.sampling_interval_invalid"),
            (
                "interval_order",
                {
                    "min_sampling_interval_seconds": 10.0,
                    "max_sampling_interval_seconds": 5.0,
                },
                "policy.sampling_bounds_invalid",
            ),
            ("duration", {"max_session_duration_seconds": -1}, "policy.duration_invalid"),
            ("measurements", {"max_measurements": 0}, "policy.max_measurements_invalid"),
            ("payload", {"max_payload_bytes": True}, "policy.max_payload_invalid"),
            ("approval_flag", {"require_approval": "yes"}, "policy.require_approval_invalid"),
            ("valid_from", {"valid_from": "2026-10-22T12:00:00"}, "timestamp.timezone_required"),
            (
                "validity_order",
                {"valid_from": LATER, "expires_at": NOW},
                "policy.validity_order_invalid",
            ),
            ("unknown_field", {"extra": True}, "schema.unknown_field"),
            ("metadata_trusted", {"metadata": {"trusted": True}}, "provenance.attestation_claim_forbidden"),
            ("metadata_bad", {"metadata": {"bad": object()}}, "metadata.unsupported_value"),
        )
        for name, overrides, expected in cases:
            with self.subTest(case=name):
                result = validate_acquisition_policy(make_policy(**overrides))
                self.assertFalse(result.valid)
                self.assertIsNone(result.policy)
                self.assertIn(expected, issue_codes(result))

    def test_allowlist_validation_and_policy_consistency(self):
        allowlist = valid_allowlist()
        self.assertIn(INTERFACE_ID, allowlist.allowed_interfaces)
        self.assertIn(METRIC, allowlist.allowed_metrics)
        self.assertIn("battery.brightness", allowlist.denied_interfaces)

        cases = (
            ("id", {"allowlist_id": "bad/id"}, "allowlist.id_invalid"),
            ("version", {"allowlist_version": 0}, "allowlist.version_invalid"),
            ("schema", {"schema_version": 9}, "schema.unsupported_version"),
            ("entries", {"entries": "not-list"}, "allowlist.entries_invalid"),
            (
                "entry_interface",
                {"entries": [dict(make_allowlist()["entries"][0], interface_id="bad/id")]},
                "allowlist.interface_id_invalid",
            ),
            (
                "entry_metric",
                {"entries": [dict(make_allowlist()["entries"][0], metric="bad metric")]},
                "allowlist.metric_invalid",
            ),
            (
                "entry_format",
                {"entries": [dict(make_allowlist()["entries"][0], expected_format="xml")]},
                "allowlist.format_invalid",
            ),
            (
                "entry_unit",
                {"entries": [dict(make_allowlist()["entries"][0], expected_unit="bananas")]},
                "allowlist.unit_invalid",
            ),
            (
                "entry_scope_missing",
                {
                    "entries": [
                        dict(
                            make_allowlist()["entries"][0],
                            device_scope=[],
                            source_scope=[],
                        )
                    ]
                },
                "allowlist.scope_missing",
            ),
            (
                "denied_conflict",
                {"denied_interfaces": [INTERFACE_ID]},
                "allowlist.denied_conflict",
            ),
            (
                "denied_entry_conflict",
                {
                    "entries": [
                        make_allowlist()["entries"][0],
                        {
                            "interface_id": INTERFACE_ID,
                            "denied": True,
                        },
                    ]
                },
                "allowlist.denied_conflict",
            ),
            (
                "duplicate_entry",
                {"entries": [make_allowlist()["entries"][0], make_allowlist()["entries"][0]]},
                "allowlist.duplicate_entry",
            ),
            (
                "metadata_bad",
                {"metadata": {"bad": {1, 2}}},
                "metadata.unsupported_value",
            ),
            ("unknown_field", {"extra": True}, "schema.unknown_field"),
        )
        for name, overrides, expected in cases:
            with self.subTest(case=name):
                result = validate_acquisition_allowlist(
                    make_allowlist(**overrides)
                )
                self.assertFalse(result.valid)
                self.assertIsNone(result.allowlist)
                self.assertIn(expected, issue_codes(result))

        deny_entry = validate_acquisition_allowlist(
            make_allowlist(
                entries=[
                    make_allowlist()["entries"][0],
                    {"interface_id": "battery.brightness", "denied": True},
                ],
                denied_interfaces=[],
            )
        )
        self.assertTrue(deny_entry.valid)
        self.assertIn("battery.brightness", deny_entry.allowlist.denied_interfaces)

        for name, allow_overrides, expected in (
            (
                "allowlist_id",
                {"allowlist_ids": ["other"]},
                "allowlist.policy_id_mismatch",
            ),
            (
                "interface",
                {"allowed_interfaces": ["other.interface"]},
                "allowlist.interface_not_allowed",
            ),
            (
                "metric",
                {"allowed_metrics": ["other_metric"]},
                "allowlist.metric_not_allowed",
            ),
        ):
            with self.subTest(consistency=name):
                consistency = validate_policy_allowlist_consistency(
                    make_policy(**allow_overrides), make_allowlist()
                )
                self.assertFalse(consistency.valid)
                self.assertIsNone(consistency.policy)
                self.assertIn(expected, set(consistency.reason_codes))

    def test_approval_states_validation_and_invalid_states(self):
        minimal_not_requested = validate_acquisition_approval(
            {"kind": ACQUISITION_APPROVAL_KIND, "approval_id": "a1", "status": "not_requested"}
        )
        self.assertTrue(
            minimal_not_requested.valid,
            [issue.to_dict() for issue in minimal_not_requested.issues],
        )
        for status in ("pending", "approved", "denied", "expired", "revoked"):
            with self.subTest(status=status):
                result = validate_acquisition_approval(make_approval(status=status))
                self.assertTrue(
                    result.valid, [issue.to_dict() for issue in result.issues]
                )
                self.assertEqual(result.approval.status, status)
        revoked = validate_acquisition_approval(
            make_approval(status="revoked", revoked=True)
        )
        self.assertEqual(revoked.approval.revocation_state, "revoked")

        cases = (
            ("status", {"status": "trusted"}, "approval.status_invalid"),
            ("operation", {"requested_operation": "write_device"}, "approval.operation_invalid"),
            ("policy_id", {"policy_id": "bad id"}, "approval.policy_id_invalid"),
            ("policy_version", {"policy_version": 0}, "approval.policy_version_invalid"),
            ("authority", {"issuing_authority": ""}, "approval.authority_invalid"),
            ("created", {"created_at": "not-time"}, "timestamp.invalid"),
            ("expiry_order", {"expires_at": "2026-10-22T11:00:00Z"}, "approval.expiry_order_invalid"),
            (
                "scope_missing",
                {"target_device_ids": [], "target_source_ids": []},
                "approval.scope_missing",
            ),
            (
                "state_conflict",
                {"status": "approved", "revoked": True},
                "approval.state_conflict",
            ),
            (
                "revocation_state_conflict",
                {"status": "approved", "revocation_state": "revoked"},
                "approval.revocation_state_conflict",
            ),
            (
                "revocation_reason_conflict",
                {"status": "approved", "revocation_reason": "unexpected"},
                "approval.revocation_state_conflict",
            ),
            ("unknown_field", {"extra": True}, "schema.unknown_field"),
            ("metadata_bad", {"metadata": {"trusted": True}}, "provenance.attestation_claim_forbidden"),
            ("bad_scope", {"target_device_ids": ["bad/id"]}, "approval.device_scope_invalid"),
        )
        for name, overrides, expected in cases:
            with self.subTest(case=name):
                result = validate_acquisition_approval(make_approval(**overrides))
                self.assertFalse(result.valid)
                self.assertIsNone(result.approval)
                self.assertIn(expected, issue_codes(result))

        for flag in (
            "trusted_host_observation",
            "hardware_observed",
            "host_access_performed",
            "grants_hardware_access",
        ):
            payload = make_approval()
            payload[flag] = True
            result = validate_acquisition_approval(payload)
            self.assertFalse(result.valid)
            self.assertIn("safety.flag_invalid", issue_codes(result))
        with self.assertRaises(TypeError):
            AcquisitionApproval(approval_id="bad", grants_hardware_access=True)

    def test_request_validation_and_limit_bounds(self):
        valid = validate_acquisition_request(make_request())
        self.assertTrue(valid.valid, [issue.to_dict() for issue in valid.issues])
        self.assertEqual(valid.request.request_id, REQUEST_ID)

        cases = (
            ("request_id", {"request_id": ""}, "request.id_invalid"),
            ("operation", {"operation": "write"}, "request.operation_invalid"),
            ("mode", {"mode": "live_write"}, "request.mode_invalid"),
            ("device_id", {"device_id": "bad/id"}, "request.identifier_invalid"),
            ("source_id", {"source_id": ""}, "request.identifier_invalid"),
            ("device_kind", {"device_kind": ""}, "request.kind_invalid"),
            ("source_kind", {"source_kind": ""}, "request.kind_invalid"),
            ("metric", {"metric": "bad metric"}, "request.metric_invalid"),
            ("interface", {"interface_id": "bad/interface"}, "request.interface_invalid"),
            ("interval", {"requested_sampling_interval_seconds": 0}, "request.sampling_interval_invalid"),
            ("duration", {"requested_session_duration_seconds": float("nan")}, "request.duration_invalid"),
            ("count", {"requested_measurement_count": True}, "request.measurement_count_invalid"),
            ("payload", {"requested_payload_bytes": -1}, "request.payload_invalid"),
            ("format", {"expected_format": "xml"}, "request.format_invalid"),
            ("unit", {"expected_unit": "bananas"}, "request.unit_invalid"),
            ("policy_id", {"policy_id": "bad id"}, "request.policy_id_invalid"),
            ("policy_version", {"policy_version": 0}, "request.policy_version_invalid"),
            ("timestamp", {"request_timestamp": "naive"}, "timestamp.invalid"),
            ("unknown_field", {"extra": True}, "schema.unknown_field"),
            ("metadata_bad", {"metadata": {"bad": {1, 2}}}, "metadata.unsupported_value"),
        )
        for name, overrides, expected in cases:
            with self.subTest(case=name):
                result = validate_acquisition_request(make_request(**overrides))
                self.assertFalse(result.valid)
                self.assertIsNone(result.request)
                self.assertIn(expected, issue_codes(result))

    def test_evaluator_allowed_and_approval_state_decisions(self):
        policy = valid_policy()
        allowlist = valid_allowlist()
        request = valid_request()
        approval = valid_approval()

        required = evaluate_acquisition_request(request, policy, allowlist)
        self.assertEqual(required.decision, DECISION_APPROVAL_REQUIRED)
        self.assertFalse(required.allowed)
        self.assertIn("approval.required", required.reason_codes)
        self.assertFalse(required.grants_hardware_access)

        pending = evaluate_acquisition_request(
            request, policy, allowlist, valid_approval(status="pending")
        )
        self.assertEqual(pending.decision, DECISION_APPROVAL_REQUIRED)
        self.assertIn("approval.pending", pending.reason_codes)
        not_requested = evaluate_acquisition_request(
            request,
            policy,
            allowlist,
            {"approval_id": "a1", "status": "not_requested"},
        )
        self.assertEqual(not_requested.decision, DECISION_APPROVAL_REQUIRED)
        self.assertIn("approval.not_requested", not_requested.reason_codes)

        no_approval_policy = valid_policy(require_approval=False)
        no_approval = evaluate_acquisition_request(
            request, no_approval_policy, allowlist, evaluated_at=NOW
        )
        self.assertEqual(no_approval.decision, DECISION_ALLOWED)
        self.assertTrue(no_approval.allowed)
        self.assertIn("policy.allowed", no_approval.reason_codes)

        live_request = valid_request(mode="live_read_only")
        live_policy = valid_policy(
            require_approval=False,
            allowed_modes=["simulated", "fixture", "read_only", "live_read_only"],
        )
        live_without = evaluate_acquisition_request(
            live_request, live_policy, allowlist, evaluated_at=NOW
        )
        self.assertEqual(live_without.decision, DECISION_APPROVAL_REQUIRED)
        live_approved = evaluate_acquisition_request(
            live_request, live_policy, allowlist, approval, evaluated_at=NOW
        )
        self.assertEqual(live_approved.decision, DECISION_ALLOWED)
        self.assertFalse(live_approved.grants_hardware_access)

        for status, decision, expected in (
            ("denied", DECISION_DENIED, "approval.denied"),
            ("expired", DECISION_APPROVAL_EXPIRED, "approval.expired"),
            ("revoked", DECISION_APPROVAL_REVOKED, "approval.revoked"),
        ):
            with self.subTest(status=status):
                result = evaluate_acquisition_request(
                    request,
                    policy,
                    allowlist,
                    valid_approval(
                        status=status,
                        revoked=status == "revoked",
                    ),
                    evaluated_at=NOW,
                )
                self.assertEqual(result.decision, decision)
                self.assertFalse(result.allowed)
                self.assertIn(expected, result.reason_codes)

        expired_by_time = evaluate_acquisition_request(
            request, policy, allowlist, approval, evaluated_at=EXPIRED
        )
        self.assertEqual(expired_by_time.decision, DECISION_APPROVAL_EXPIRED)
        self.assertIn("approval.expired", expired_by_time.reason_codes)
        no_expiry_policy = valid_policy(valid_from=None, expires_at=None)
        missing_time = evaluate_acquisition_request(
            valid_request(request_timestamp=None),
            no_expiry_policy,
            allowlist,
            approval,
        )
        self.assertEqual(missing_time.decision, DECISION_DENIED)
        self.assertIn("approval.evaluation_time_missing", missing_time.reason_codes)

        for name, approval_overrides, expected in (
            ("policy_id", {"policy_id": "other-policy"}, "approval.policy_id_mismatch"),
            ("version", {"policy_version": 2}, "approval.policy_version_mismatch"),
            ("operation", {"requested_operation": "read_telemetry"}, "approval.operation_mismatch"),
            ("device", {"target_device_ids": ["other-device"]}, "approval.device_scope_mismatch"),
            ("source", {"target_source_ids": ["other-source"]}, "approval.source_scope_mismatch"),
            ("metric", {"target_metrics": ["other_metric"]}, "approval.metric_scope_mismatch"),
            (
                "interface",
                {"target_interfaces": ["other.interface"]},
                "approval.interface_scope_mismatch",
            ),
        ):
            with self.subTest(approval_scope=name):
                evil_approval = valid_approval(**approval_overrides)
                result = evaluate_acquisition_request(
                    request, policy, allowlist, evil_approval, evaluated_at=NOW
                )
                self.assertEqual(result.decision, DECISION_DENIED)
                self.assertIn(expected, result.reason_codes)

    def test_evaluator_policy_allowlist_scope_and_limit_reasons(self):
        policy = valid_policy()
        allowlist = valid_allowlist()
        request = valid_request()
        approval = valid_approval()

        cases = (
            ("policy_id", make_request(policy_id="other"), "policy.id_mismatch"),
            ("policy_version", make_request(policy_version=2), "policy.version_mismatch"),
            ("mode", make_request(mode="live_read_only"), "policy.mode_not_allowed"),
            ("device_kind", make_request(device_kind="thermal"), "policy.device_kind_not_allowed"),
            ("source_kind", make_request(source_kind="thermal"), "policy.source_kind_not_allowed"),
            ("metric", make_request(metric="other_metric"), "policy.metric_not_allowed"),
            ("interface", make_request(interface_id="other.interface"), "policy.interface_not_allowed"),
            ("below_min", make_request(requested_sampling_interval_seconds=0.5), "limits.interval_below_min"),
            ("above_max", make_request(requested_sampling_interval_seconds=61.0), "limits.interval_above_max"),
            ("duration", make_request(requested_session_duration_seconds=301.0), "limits.duration_exceeded"),
            ("measurements", make_request(requested_measurement_count=51), "limits.measurements_exceeded"),
            ("payload", make_request(requested_payload_bytes=5001), "limits.payload_exceeded"),
            ("denied_interface", make_request(interface_id="battery.brightness"), "allowlist.interface_denied"),
            ("format", make_request(expected_format="integer"), "allowlist.format_mismatch"),
            ("unit", make_request(expected_unit="Wh"), "allowlist.unit_mismatch"),
        )
        for name, req, expected in cases:
            with self.subTest(case=name):
                result = evaluate_acquisition_request(
                    req, policy, allowlist, approval, evaluated_at=NOW
                )
                self.assertEqual(result.decision, DECISION_DENIED)
                self.assertFalse(result.allowed)
                self.assertIn(expected, result.reason_codes)

        deny = make_allowlist(denied_interfaces=["battery.brightness"])
        denied_eval = evaluate_acquisition_request(
            make_request(interface_id="battery.brightness"),
            policy,
            deny,
            approval,
            evaluated_at=NOW,
        )
        self.assertIn("allowlist.interface_denied", denied_eval.reason_codes)

        scope_cases = (
            (
                "device_scope",
                make_allowlist(
                    entries=[
                        dict(
                            make_allowlist()["entries"][0],
                            device_scope=["other-device"],
                        )
                    ]
                ),
                "allowlist.device_scope_mismatch",
            ),
            (
                "source_scope",
                make_allowlist(
                    entries=[
                        dict(
                            make_allowlist()["entries"][0],
                            source_scope=["other-source"],
                        )
                    ]
                ),
                "allowlist.source_scope_mismatch",
            ),
            (
                "metric_missing",
                make_allowlist(
                    entries=[
                        dict(make_allowlist()["entries"][0], metric="ac_online")
                    ]
                ),
                "allowlist.metric_not_allowed",
            ),
        )
        for name, allow, expected in scope_cases:
            with self.subTest(scope=name):
                result = evaluate_acquisition_request(
                    request, policy, allow, approval, evaluated_at=NOW
                )
                self.assertEqual(result.decision, DECISION_DENIED)
                self.assertIn(expected, result.reason_codes)

        empty_allow = make_allowlist(entries=[])
        result = evaluate_acquisition_request(
            request, policy, empty_allow, approval, evaluated_at=NOW
        )
        self.assertIn("allowlist.interface_not_allowed", result.reason_codes)

        inconsistent = evaluate_acquisition_request(
            request,
            valid_policy(allowed_interfaces=["other.interface"]),
            allowlist,
            approval,
            evaluated_at=NOW,
        )
        self.assertEqual(inconsistent.decision, DECISION_DENIED)
        self.assertIn("allowlist.interface_not_allowed", inconsistent.reason_codes)

        for text, expected in (
            ("2026-10-22T11:00:00Z", "policy.not_yet_valid"),
            ("2026-10-22T15:00:00Z", "policy.expired"),
        ):
            expiry_result = evaluate_acquisition_request(
                request, policy, allowlist, approval, evaluated_at=text
            )
            self.assertEqual(expiry_result.decision, DECISION_DENIED)
            self.assertIn(expected, expiry_result.reason_codes)
        no_time = evaluate_acquisition_request(
            valid_request(request_timestamp=None), policy, allowlist, approval
        )
        self.assertIn("policy.evaluation_time_missing", no_time.reason_codes)

    def test_evaluator_fails_closed_for_invalid_inputs_and_bad_objects(self):
        policy = valid_policy()
        allowlist = valid_allowlist()
        request = valid_request()
        approval = valid_approval()

        invalid_request = evaluate_acquisition_request(
            make_request(requested_payload_bytes=-1), policy, allowlist, approval
        )
        self.assertEqual(invalid_request.decision, DECISION_INVALID_REQUEST)
        self.assertFalse(invalid_request.allowed)
        self.assertIn("request.invalid", invalid_request.reason_codes)

        invalid_policy = evaluate_acquisition_request(
            request, make_policy(schema_version=9), allowlist, approval
        )
        self.assertEqual(invalid_policy.decision, DECISION_DENIED)
        self.assertIn("policy.invalid", invalid_policy.reason_codes)

        invalid_allowlist = evaluate_acquisition_request(
            request, policy, make_allowlist(entries="bad"), approval
        )
        self.assertEqual(invalid_allowlist.decision, DECISION_DENIED)
        self.assertIn("allowlist.invalid", invalid_allowlist.reason_codes)

        invalid_approval = evaluate_acquisition_request(
            request,
            policy,
            allowlist,
            make_approval(status="approved", revoked=True),
        )
        self.assertEqual(invalid_approval.decision, DECISION_DENIED)
        self.assertIn("approval.invalid", invalid_approval.reason_codes)

        class ExplodingMapping(dict):
            def __iter__(self):
                raise RuntimeError("adversarial iterator")

        bad_request = evaluate_acquisition_request(
            ExplodingMapping(), policy, allowlist, approval
        )
        self.assertEqual(bad_request.decision, DECISION_INVALID_REQUEST)
        bad_policy = evaluate_acquisition_request(
            request, ExplodingMapping(), allowlist, approval
        )
        self.assertEqual(bad_policy.decision, DECISION_DENIED)

    def test_nested_immutability_strict_json_and_trust_flags(self):
        policy = valid_policy()
        allowlist = valid_allowlist()
        approval = valid_approval()
        request = valid_request()
        nested = AcquisitionPolicy(
            policy_id=POLICY_ID,
            metadata={"nested": {"list": [1, 2]}},
        )
        with self.assertRaises(TypeError):
            nested.metadata["nested"]["list"].append(3)
        exported = nested.to_dict()
        exported["metadata"]["nested"]["list"].append(3)
        self.assertEqual(nested.metadata["nested"]["list"], [1, 2])
        with self.assertRaises(TypeError):
            approval.metadata["x"] = True
        with self.assertRaises(TypeError):
            request.metadata["x"] = True

        for artifact, to_json, from_json, attr in (
            (policy, acquisition_policy_to_json, acquisition_policy_from_json, "policy"),
            (
                allowlist,
                acquisition_allowlist_to_json,
                acquisition_allowlist_from_json,
                "allowlist",
            ),
            (
                approval,
                acquisition_approval_to_json,
                acquisition_approval_from_json,
                "approval",
            ),
            (
                request,
                acquisition_request_to_json,
                acquisition_request_from_json,
                "request",
            ),
        ):
            text = to_json(artifact)
            self.assertEqual(text, to_json(artifact))
            self.assertTrue(text.endswith("\n"))
            loaded = from_json(text)
            self.assertTrue(loaded.valid, [issue.to_dict() for issue in loaded.issues])
            loaded_obj = getattr(loaded, attr)
            self.assertEqual(loaded_obj.to_dict(), artifact.to_dict())

        for malformed, expected in (
            ("{bad json", "json.invalid"),
            ("", "json.invalid_input"),
            ('{"policy_id": NaN}', "json.non_finite"),
        ):
            with self.subTest(malformed=malformed):
                result = acquisition_policy_from_json(malformed)
                self.assertFalse(result.valid)
                self.assertIn(expected, issue_codes(result))
                self.assertFalse(acquisition_allowlist_from_json(malformed).valid)
                self.assertFalse(acquisition_approval_from_json(malformed).valid)
                self.assertFalse(acquisition_request_from_json(malformed).valid)

        for flag in (
            "trusted_host_observation",
            "hardware_observed",
            "host_access_performed",
            "grants_hardware_access",
        ):
            for factory, kwargs in (
                (AcquisitionPolicy, {"policy_id": "bad"}),
                (AcquisitionAllowlist, {"allowlist_id": "bad"}),
                (
                    AcquisitionAllowlistEntry,
                    {"interface_id": INTERFACE_ID, "metric": METRIC},
                ),
                (AcquisitionApproval, {"approval_id": "bad"}),
                (AcquisitionRequest, {"request_id": "bad"}),
            ):
                with self.subTest(flag=flag, model=factory.__name__):
                    if factory is AcquisitionAllowlistEntry:
                        continue
                    with self.assertRaises(TypeError):
                        factory(**kwargs, **{flag: True})

        policy_json = acquisition_policy_to_json(policy)
        self.assertEqual(
            json.loads(policy_json)["policy_id"], POLICY_ID
        )
        decision = evaluate_acquisition_request(
            request, policy, allowlist, approval, evaluated_at=NOW
        )
        decision_payload = json.loads(acquisition_policy_decision_to_json(decision))
        self.assertEqual(decision_payload["decision"], DECISION_ALLOWED)
        self.assertFalse(decision_payload["grants_hardware_access"])
        self.assertTrue(decision_payload["offline_only"])
        for name, expected in (
            ("read_only", True),
            ("advisory_only", True),
            ("execution_performed", False),
            ("hardware_validated", False),
            ("host_access_performed", False),
            ("hardware_observed", False),
            ("trusted_host_observation", False),
        ):
            self.assertIs(decision_payload[name], expected, name)

    def test_oversized_deep_ambiguous_metadata_and_result_flags(self):
        deep = {"leaf": True}
        for _ in range(12):
            deep = {"nested": deep}
        cyclic = {}
        cyclic["self"] = cyclic
        metadata_cases = (
            {"too_deep": deep},
            {"too_long": "x" * 3000},
            {"bad": {1, 2}},
            {"bad": float("nan")},
            {"cycle": cyclic},
        )
        for metadata in metadata_cases:
            with self.subTest(metadata_kind=next(iter(metadata))):
                for validator, payload in (
                    (validate_acquisition_policy, make_policy(metadata=metadata)),
                    (validate_acquisition_allowlist, make_allowlist(metadata=metadata)),
                    (validate_acquisition_approval, make_approval(metadata=metadata)),
                    (validate_acquisition_request, make_request(metadata=metadata)),
                ):
                    result = validator(payload)
                    self.assertFalse(result.valid, validator.__name__)
                    self.assertTrue(
                        any(issue.code.startswith("metadata.") for issue in result.issues)
                    )

        policy = validate_acquisition_policy(
            make_policy(
                allowed_modes=["simulated", "simulated"],
            )
        )
        self.assertFalse(policy.valid)
        self.assertIn("policy.mode_invalid.duplicate", issue_codes(policy))
        metric_dup = validate_acquisition_policy(
            make_policy(allowed_metrics=[METRIC, METRIC])
        )
        self.assertIn("policy.metric_invalid.duplicate", issue_codes(metric_dup))

        for result in (
            validate_acquisition_policy(make_policy()),
            validate_acquisition_allowlist(make_allowlist()),
            validate_acquisition_approval(make_approval()),
            validate_acquisition_request(make_request()),
            validate_policy_allowlist_consistency(make_policy(), make_allowlist()),
        ):
            for name, expected in (
                ("read_only", True),
                ("advisory_only", True),
                ("execution_performed", False),
                ("hardware_validated", False),
                ("host_access_performed", False),
                ("hardware_observed", False),
                ("trusted_host_observation", False),
            ):
                self.assertIs(getattr(result, name), expected, (type(result), name))
                self.assertIs(result.to_dict()[name], expected, (type(result), name))


    def test_descriptive_source_roots_are_metadata_only(self):
        root = "/fixture/root"
        entry = dict(
            make_allowlist()["entries"][0],
            source_root=root,
            source_paths=[
                "/fixture/root/power_supply/BAT0/capacity",
                "/fixture/root/class/power_supply/BAT0/status",
            ],
        )
        policy = valid_policy(allowed_source_roots=[root, "/fixture/root/power_supply/BAT0/capacity", "/fixture/root/class/power_supply/BAT0/status"])
        allowlist = validate_acquisition_allowlist(make_allowlist(entries=[entry]))
        self.assertTrue(
            allowlist.valid, [issue.to_dict() for issue in allowlist.issues]
        )
        self.assertEqual(allowlist.allowlist.entries[0].source_root, root)
        consistency = validate_policy_allowlist_consistency(policy, allowlist.allowlist)
        self.assertTrue(
            consistency.valid, [issue.to_dict() for issue in consistency.issues]
        )
        decision = evaluate_acquisition_request(
            valid_request(),
            policy,
            allowlist.allowlist,
            valid_approval(),
            evaluated_at=NOW,
        )
        self.assertEqual(decision.decision, DECISION_ALLOWED)
        self.assertFalse(decision.grants_hardware_access)
        self.assertTrue(decision.offline_only)

        traversal = validate_acquisition_allowlist(
            make_allowlist(
                entries=[dict(entry, source_paths=["/fixture/../sys/class/power_supply"])]
            )
        )
        self.assertFalse(traversal.valid)
        self.assertIn("source.root_traversal", issue_codes(traversal))
        broad = validate_acquisition_allowlist(
            make_allowlist(entries=[dict(entry, source_root="/")])
        )
        self.assertFalse(broad.valid)
        self.assertIn("source.root_broad", issue_codes(broad))

        mismatched = validate_policy_allowlist_consistency(
            valid_policy(allowed_source_roots=["/other/root"]),
            allowlist.allowlist,
        )
        self.assertFalse(mismatched.valid)
        self.assertIn("allowlist.source_root_not_allowed", set(mismatched.reason_codes))


if __name__ == "__main__":
    unittest.main()
