"""R3.6 deterministic R3 reporting and integration bridge tests."""

import copy
import dataclasses
import json
import unittest

from batteryos.acquisition_session import orchestrate_simulated_session
from batteryos.attestation import (
    EVIDENCE_DIGEST_MISMATCH,
    EVIDENCE_INCOMPLETE,
    EVIDENCE_INVALID_MALFORMED,
    collect_evidence_from_session,
    evidence_bundle_to_json,
    seal_evidence_bundle,
    validate_evidence_bundle,
)
from batteryos.reporting import (
    R3_DATA_STATE_REPORTED,
    R3_OUTCOME_COMPLETE_VALID,
    R3_OUTCOME_EMPTY,
    R3_OUTCOME_FAILED,
    R3_OUTCOME_INVALID_REPORT,
    R3_OUTCOME_INVALID_SESSION,
    R3_OUTCOME_PARTIAL,
    R3_REPORT_STATUS_INVALID,
    R3_REPORT_STATUS_VALID,
    R3_VALIDATION_FORGED_TRUST_CLAIM,
    R3_VALIDATION_INVALID,
    R3_VALIDATION_RESOURCE_LIMIT,
    R3_VALIDATION_TAMPERED,
    R3_VALIDATION_VALID,
    R3AcquisitionReport,
    R3MeasurementSummary,
    R3ReportLimitError,
    R3ReportLimits,
    R3SessionSummary,
    build_r3_acquisition_report,
    canonical_r3_report_text,
    compute_r3_report_digest,
    r3_acquisition_report_from_json,
    r3_acquisition_report_to_json,
    seal_r3_acquisition_report,
    validate_r3_acquisition_report,
)
from batteryos.reporting.r3_models import (
    R3_FAILURE_APPROVAL_FAILURE,
    R3_FAILURE_EVIDENCE_DIGEST_MISMATCH,
    R3_FAILURE_EVIDENCE_INCOMPLETE,
    R3_FAILURE_EVIDENCE_INVALID,
    R3_FAILURE_EVIDENCE_MISSING,
    R3_FAILURE_FAILED_READ_PROMOTED,
    R3_FAILURE_MEASUREMENT_MISSING,
    R3_FAILURE_MEASUREMENT_UNIT_INVALID,
    R3_FAILURE_POLICY_DENIED,
    R3_FAILURE_REPORT_FORGED_CLAIM,
    R3_FAILURE_REPORT_IDENTITY_MISMATCH,
    R3_FAILURE_SESSION_FAILED,
    R3_FAILURE_SESSION_INVALID,
    R3_FAILURE_SESSION_PARTIAL,
)
from tests.test_acquisition_simulator_session import (
    NEXT,
    NOW,
    build_case,
    health_request,
    make_allowlist,
    make_config,
    make_policy,
    make_request,
    make_session_request,
)


def make_session(requests=None, *, config_overrides=None, session_id="session-1"):
    case = build_case()
    effective = [make_request()] if requests is None else list(requests)
    result = orchestrate_simulated_session(
        make_session_request(effective, session_id=session_id),
        make_config(**(config_overrides or {})),
        case["reader"],
    )
    return result


def make_evidence(result, *, bundle_id="evidence-bundle-1"):
    bundle = collect_evidence_from_session(result, bundle_id=bundle_id)
    validation = validate_evidence_bundle(bundle)
    return bundle, validation


def make_report(requests=None, *, config_overrides=None, session_id="session-1"):
    result = make_session(
        requests, config_overrides=config_overrides, session_id=session_id
    )
    bundle, validation = make_evidence(result)
    report = build_r3_acquisition_report(result, validation, bundle=bundle)
    return result, bundle, validation, report


class R36ReportingIntegrationTests(unittest.TestCase):
    def test_successful_session_report_traceability_serialization_and_invariants(self):
        result, bundle, validation, report = make_report()
        self.assertEqual(report.report_status, R3_REPORT_STATUS_VALID)
        self.assertEqual(report.outcome_classification, R3_OUTCOME_COMPLETE_VALID)
        self.assertEqual(report.session_summary.session_id, result.session_id)
        self.assertEqual(report.session_summary.status, "complete")
        self.assertTrue(report.session_summary.success)
        self.assertEqual(
            report.session_summary.contract_session_id,
            result.acquisition_session.session_id,
        )
        self.assertEqual(
            report.session_summary.contract_session_capture_origin, "synthetic"
        )
        self.assertEqual(len(report.measurement_summaries), 1)
        measurement = report.measurement_summaries[0]
        self.assertEqual(measurement.provenance, "synthetic")
        self.assertEqual(measurement.unit, "percent")
        self.assertEqual(measurement.data_state, R3_DATA_STATE_REPORTED)
        self.assertTrue(measurement.evidence_integrity_verified)
        self.assertFalse(measurement.authenticity_verified)
        self.assertFalse(measurement.hardware_observed)
        self.assertIn(measurement.evidence_id, bundle.expected_record_ids)
        self.assertTrue(measurement.claim_ids)
        self.assertTrue(
            any(
                measurement.evidence_id in reference.evidence_ids
                and measurement.claim_ids[0] == reference.claim_id
                for reference in report.claim_references
            )
        )
        self.assertEqual(report.evidence_summary.classification, "valid_synthetic")
        self.assertTrue(report.evidence_summary.validation_valid)
        self.assertTrue(report.evidence_summary.integrity_verified)
        self.assertFalse(report.evidence_summary.authenticity_verified)
        self.assertFalse(report.evidence_summary.hardware_attestation_available)
        self.assertEqual(report.evidence_summary.bundle_id, bundle.bundle_id)
        self.assertEqual(report.evidence_summary.session_id, result.session_id)
        self.assertEqual(report.evidence_summary.record_count, 1)
        self.assertEqual(report.policy_summary.allowed_count, 1)
        self.assertEqual(report.policy_summary.denial_count, 0)
        self.assertEqual(report.policy_summary.policy_id, "policy-session-1")
        self.assertEqual(report.failure_classifications, ())
        self.assertEqual(
            report.data_state_counts[R3_DATA_STATE_REPORTED], 1
        )
        self.assertEqual(report.outcome_summaries[0].data_state, R3_DATA_STATE_REPORTED)
        self.assertEqual(report.outcome_summaries[0].status, "ok")
        self.assertTrue(report.outcome_summaries[0].measurement_present)
        self.assertFalse(
            report.outcome_summaries[0].failed_read_measurement_present
        )

        for artifact in (
            report,
            report.session_summary,
            report.policy_summary,
            report.evidence_summary,
            measurement,
            report.outcome_summaries[0],
            report.claim_references[0],
        ):
            for name, expected in (
                ("hardware_observed", False),
                ("hardware_validated", False),
                ("host_access_performed", False),
                ("trusted_host_observation", False),
                ("read_only", True),
                ("advisory_only", True),
                ("execution_performed", False),
                ("authenticity_verified", False),
                ("hardware_attestation_available", False),
                ("grants_hardware_access", False),
            ):
                self.assertIs(getattr(artifact, name), expected, name)

        self.assertEqual(report.report_digest, compute_r3_report_digest(report))
        self.assertEqual(len(report.report_digest), 64)
        self.assertTrue(report.report_id.startswith("r3_report_"))
        self.assertEqual(
            report.report_id, "r3_report_" + report.report_digest[:24]
        )
        repeated_result, repeated_bundle, repeated_validation, repeated = make_report()
        self.assertEqual(repeated.to_dict(), report.to_dict())
        self.assertEqual(repeated.report_id, report.report_id)

        validation_result = validate_r3_acquisition_report(report)
        self.assertTrue(validation_result.valid)
        self.assertEqual(validation_result.classification, R3_VALIDATION_VALID)
        self.assertEqual(validation_result.report.to_dict(), report.to_dict())
        report_json = r3_acquisition_report_to_json(report)
        self.assertEqual(report_json, r3_acquisition_report_to_json(report))
        self.assertTrue(report_json.endswith("\n"))
        loaded = r3_acquisition_report_from_json(report_json)
        self.assertTrue(loaded.valid, [i.to_dict() for i in loaded.issues])
        self.assertEqual(loaded.report.to_dict(), report.to_dict())
        self.assertTrue(canonical_r3_report_text(report).startswith("{"))

    def test_partial_failed_cancelled_empty_and_invalid_session_reports(self):
        partial_result = make_session(
            [make_request(request_id="request-good"), health_request()]
        )
        partial_bundle, partial_validation = make_evidence(partial_result)
        partial_report = build_r3_acquisition_report(
            partial_result, partial_validation, bundle=partial_bundle
        )
        self.assertEqual(partial_report.report_status, R3_REPORT_STATUS_VALID)
        self.assertEqual(partial_report.outcome_classification, R3_OUTCOME_PARTIAL)
        self.assertEqual(partial_report.session_summary.status, "partial")
        self.assertFalse(partial_report.session_summary.success)
        self.assertEqual(len(partial_report.measurement_summaries), 1)
        self.assertEqual(partial_report.evidence_summary.classification, EVIDENCE_INCOMPLETE)
        self.assertIn(R3_FAILURE_SESSION_PARTIAL, partial_report.failure_classifications)
        self.assertIn(
            R3_FAILURE_EVIDENCE_INCOMPLETE, partial_report.failure_classifications
        )
        self.assertEqual(
            partial_report.data_state_counts[R3_DATA_STATE_REPORTED], 1
        )
        self.assertEqual(partial_report.outcome_summaries[1].status, "malformed_content")
        self.assertFalse(partial_report.outcome_summaries[1].success)
        self.assertEqual(
            partial_report.outcome_summaries[1].policy_decision, "allowed"
        )
        self.assertTrue(validate_r3_acquisition_report(partial_report).valid)

        failed_result = make_session([health_request()])
        failed_bundle, failed_validation = make_evidence(failed_result)
        self.assertEqual(failed_validation.classification, EVIDENCE_INVALID_MALFORMED)
        failed_report = build_r3_acquisition_report(
            failed_result, failed_validation, bundle=failed_bundle
        )
        self.assertEqual(failed_report.report_status, R3_REPORT_STATUS_VALID)
        self.assertEqual(failed_report.outcome_classification, R3_OUTCOME_FAILED)
        self.assertEqual(failed_report.session_summary.status, "failed")
        self.assertEqual(failed_report.measurement_summaries, ())
        self.assertEqual(failed_report.evidence_summary.classification, EVIDENCE_INVALID_MALFORMED)
        self.assertIn(R3_FAILURE_SESSION_FAILED, failed_report.failure_classifications)
        self.assertIn(R3_FAILURE_EVIDENCE_INVALID, failed_report.failure_classifications)
        self.assertTrue(validate_r3_acquisition_report(failed_report).valid)

        cancelled_result = make_session(
            [
                make_request(request_id="request-a", request_timestamp=NOW),
                make_request(request_id="request-b", request_timestamp=NEXT),
            ],
            config_overrides={"cancel_after_requests": 1},
        )
        cancelled_bundle, cancelled_validation = make_evidence(cancelled_result)
        cancelled_report = build_r3_acquisition_report(
            cancelled_result, cancelled_validation, bundle=cancelled_bundle
        )
        self.assertEqual(cancelled_report.report_status, R3_REPORT_STATUS_VALID)
        self.assertEqual(cancelled_report.session_summary.status, "cancelled")
        self.assertEqual(cancelled_report.outcome_classification, "cancelled")
        self.assertEqual(len(cancelled_report.measurement_summaries), 1)
        self.assertEqual(
            cancelled_report.outcome_summaries[1].data_state, "not_executed"
        )
        self.assertIn(
            "session.cancelled", cancelled_report.failure_classifications
        )
        self.assertTrue(validate_r3_acquisition_report(cancelled_report).valid)

        empty_result = make_session([])
        empty_bundle, empty_validation = make_evidence(empty_result)
        empty_report = build_r3_acquisition_report(
            empty_result, empty_validation, bundle=empty_bundle
        )
        self.assertEqual(empty_report.report_status, R3_REPORT_STATUS_VALID)
        self.assertEqual(empty_report.outcome_classification, R3_OUTCOME_EMPTY)
        self.assertEqual(empty_report.session_summary.status, "empty")
        self.assertEqual(empty_report.measurement_summaries, ())
        self.assertEqual(empty_report.outcome_summaries, ())
        self.assertTrue(validate_r3_acquisition_report(empty_report).valid)

        invalid_result = make_session(
            [make_request()], config_overrides={"order_by": "invalid"}
        )
        self.assertEqual(invalid_result.status, "invalid")
        invalid_bundle, invalid_validation = make_evidence(invalid_result)
        invalid_report = build_r3_acquisition_report(
            invalid_result, invalid_validation, bundle=invalid_bundle
        )
        self.assertEqual(invalid_report.report_status, R3_REPORT_STATUS_VALID)
        self.assertEqual(
            invalid_report.outcome_classification, R3_OUTCOME_INVALID_SESSION
        )
        self.assertEqual(invalid_report.session_summary.status, "invalid")
        self.assertIn(R3_FAILURE_SESSION_INVALID, invalid_report.failure_classifications)
        self.assertTrue(validate_r3_acquisition_report(invalid_report).valid)

    def test_missing_invalid_digest_mismatched_and_untraced_evidence(self):
        result = make_session()
        bundle, validation = make_evidence(result)
        report_without_bundle = build_r3_acquisition_report(result, validation)
        self.assertEqual(report_without_bundle.report_status, R3_REPORT_STATUS_VALID)
        self.assertEqual(len(report_without_bundle.measurement_summaries), 1)
        self.assertTrue(
            validate_r3_acquisition_report(report_without_bundle).valid,
            [i.to_dict() for i in validate_r3_acquisition_report(report_without_bundle).issues],
        )

        tampered_record = dataclasses.replace(bundle.records[0], value=99.0)
        tampered_bundle = dataclasses.replace(
            bundle, records=(tampered_record,)
        )
        tampered_validation = validate_evidence_bundle(tampered_bundle)
        self.assertEqual(
            tampered_validation.classification, EVIDENCE_DIGEST_MISMATCH
        )
        report = build_r3_acquisition_report(result, tampered_validation, bundle=tampered_bundle)
        self.assertEqual(report.report_status, R3_REPORT_STATUS_INVALID)
        self.assertEqual(report.outcome_classification, R3_OUTCOME_INVALID_REPORT)
        self.assertEqual(report.measurement_summaries, ())
        self.assertIn(
            R3_FAILURE_EVIDENCE_DIGEST_MISMATCH, report.failure_classifications
        )
        self.assertTrue(validate_r3_acquisition_report(report).valid)

        mismatched_bundle_report = build_r3_acquisition_report(
            result, validation, bundle=tampered_bundle
        )
        self.assertEqual(mismatched_bundle_report.report_status, R3_REPORT_STATUS_INVALID)
        self.assertIn(
            "report.evidence_bundle_inconsistent",
            mismatched_bundle_report.reason_codes,
        )

        other_result = make_session(session_id="session-2")
        other_bundle, other_validation = make_evidence(
            other_result, bundle_id="evidence-bundle-2"
        )
        identity_report = build_r3_acquisition_report(
            result, other_validation, bundle=other_bundle
        )
        self.assertEqual(identity_report.report_status, R3_REPORT_STATUS_INVALID)
        self.assertIn(
            R3_FAILURE_REPORT_IDENTITY_MISMATCH, identity_report.failure_classifications
        )

        missing_bundle = seal_evidence_bundle(
            dataclasses.replace(bundle, records=(), claims=())
        )
        missing_validation = validate_evidence_bundle(missing_bundle)
        self.assertEqual(missing_validation.classification, "missing_record")
        missing_report = build_r3_acquisition_report(
            result, missing_validation, bundle=missing_bundle
        )
        self.assertEqual(missing_report.report_status, R3_REPORT_STATUS_INVALID)
        self.assertIn(R3_FAILURE_EVIDENCE_MISSING, missing_report.failure_classifications)
        self.assertEqual(missing_report.measurement_summaries, ())

    def test_policy_denial_and_approval_failure_reporting(self):
        capacity_only_policy = make_policy(
            allowed_metrics=["battery_percent"],
            allowed_interfaces=["battery.capacity"],
        )
        capacity_only_allowlist = make_allowlist(
            entries=[make_allowlist()["entries"][0]]
        )
        denied_result = make_session(
            [health_request()],
            config_overrides={
                "policy": capacity_only_policy,
                "allowlist": capacity_only_allowlist,
            },
        )
        denied_bundle, denied_validation = make_evidence(denied_result)
        denied_report = build_r3_acquisition_report(
            denied_result, denied_validation, bundle=denied_bundle
        )
        self.assertEqual(denied_report.report_status, R3_REPORT_STATUS_VALID)
        self.assertEqual(denied_report.outcome_classification, R3_OUTCOME_FAILED)
        self.assertGreaterEqual(denied_report.policy_summary.denial_count, 1)
        self.assertTrue(denied_report.policy_summary.decisions)
        self.assertFalse(denied_report.policy_summary.decisions[0].allowed)
        self.assertEqual(
            denied_report.policy_summary.decisions[0].decision, "denied"
        )
        self.assertIn(
            "policy.interface_not_allowed",
            denied_report.policy_summary.decisions[0].reason_codes,
        )
        self.assertIn(R3_FAILURE_POLICY_DENIED, denied_report.failure_classifications)
        self.assertNotIn(R3_FAILURE_APPROVAL_FAILURE, denied_report.failure_classifications)
        self.assertEqual(denied_report.measurement_summaries, ())
        self.assertTrue(validate_r3_acquisition_report(denied_report).valid)

        approval_result = make_session(
            [make_request()], config_overrides={"approval": None}
        )
        approval_bundle, approval_validation = make_evidence(approval_result)
        approval_report = build_r3_acquisition_report(
            approval_result, approval_validation, bundle=approval_bundle
        )
        self.assertEqual(approval_report.report_status, R3_REPORT_STATUS_VALID)
        self.assertEqual(approval_report.outcome_classification, R3_OUTCOME_FAILED)
        self.assertGreaterEqual(
            approval_report.policy_summary.approval_failure_count, 1
        )
        self.assertEqual(
            approval_report.policy_summary.decisions[0].decision,
            "approval_required",
        )
        self.assertIn(
            "approval.required",
            approval_report.policy_summary.decisions[0].reason_codes,
        )
        self.assertIn(
            R3_FAILURE_APPROVAL_FAILURE, approval_report.failure_classifications
        )
        self.assertNotIn(
            R3_FAILURE_POLICY_DENIED, approval_report.failure_classifications
        )
        self.assertEqual(approval_report.measurement_summaries, ())
        self.assertTrue(validate_r3_acquisition_report(approval_report).valid)

    def test_failed_read_promotion_missing_measurement_invalid_unit_and_forged_claims(self):
        result, bundle, validation, report = make_report()
        failed_outcome = dataclasses.replace(result.outcomes[0], success=False)
        promoted_result = dataclasses.replace(result, outcomes=(failed_outcome,))
        promoted_report = build_r3_acquisition_report(
            promoted_result, validation, bundle=bundle
        )
        self.assertEqual(promoted_report.report_status, R3_REPORT_STATUS_INVALID)
        self.assertEqual(promoted_report.outcome_classification, R3_OUTCOME_INVALID_REPORT)
        self.assertEqual(promoted_report.measurement_summaries, ())
        self.assertIn(
            R3_FAILURE_FAILED_READ_PROMOTED, promoted_report.failure_classifications
        )
        self.assertTrue(
            promoted_report.outcome_summaries[0].failed_read_measurement_present
        )
        self.assertEqual(promoted_report.outcome_summaries[0].data_state, "invalid")
        self.assertTrue(validate_r3_acquisition_report(promoted_report).valid)

        missing_outcome = dataclasses.replace(
            result.outcomes[0], measurement=None
        )
        missing_result = dataclasses.replace(
            result, outcomes=(missing_outcome,), measurements=()
        )
        missing_report = build_r3_acquisition_report(
            missing_result, validation, bundle=bundle
        )
        self.assertEqual(missing_report.report_status, R3_REPORT_STATUS_INVALID)
        self.assertIn(
            R3_FAILURE_MEASUREMENT_MISSING, missing_report.failure_classifications
        )
        self.assertEqual(missing_report.measurement_summaries, ())

        bad_measurement = dataclasses.replace(
            result.measurements[0], unit="bananas"
        )
        bad_outcome = dataclasses.replace(
            result.outcomes[0], measurement=bad_measurement
        )
        bad_unit_result = dataclasses.replace(
            result,
            outcomes=(bad_outcome,),
            measurements=(bad_measurement,),
        )
        bad_unit_report = build_r3_acquisition_report(
            bad_unit_result, validation, bundle=bundle
        )
        self.assertEqual(bad_unit_report.report_status, R3_REPORT_STATUS_INVALID)
        self.assertIn(
            R3_FAILURE_MEASUREMENT_UNIT_INVALID,
            bad_unit_report.failure_classifications,
        )
        self.assertEqual(bad_unit_report.measurement_summaries, ())

        forged_validation = dataclasses.replace(
            validation, metadata={"trusted": True}
        )
        forged_validation_report = build_r3_acquisition_report(
            result, forged_validation, bundle=bundle
        )
        self.assertEqual(
            forged_validation_report.report_status, R3_REPORT_STATUS_INVALID
        )
        self.assertIn(
            R3_FAILURE_REPORT_FORGED_CLAIM,
            forged_validation_report.failure_classifications,
        )
        self.assertEqual(forged_validation_report.measurement_summaries, ())

        forged_session = dataclasses.replace(
            result, metadata={"hardware_observed": True}
        )
        forged_session_report = build_r3_acquisition_report(
            forged_session, validation, bundle=bundle
        )
        self.assertEqual(
            forged_session_report.report_status, R3_REPORT_STATUS_INVALID
        )
        self.assertIn(
            R3_FAILURE_REPORT_FORGED_CLAIM,
            forged_session_report.failure_classifications,
        )
        self.assertFalse(forged_session_report.hardware_observed)

        forged_bundle = dataclasses.replace(
            bundle, metadata={"trusted": True}
        )
        forged_bundle_validation = validate_evidence_bundle(forged_bundle)
        forged_bundle_report = build_r3_acquisition_report(
            result, forged_bundle_validation, bundle=forged_bundle
        )
        self.assertEqual(
            forged_bundle_report.report_status, R3_REPORT_STATUS_INVALID
        )
        self.assertFalse(forged_bundle_report.evidence_summary.authenticity_verified)

    def test_report_tampering_unknown_fields_limits_and_nested_inconsistencies(self):
        result, bundle, validation, report = make_report()
        for malformed in ("{bad json", "", '{"report_digest": NaN}'):
            with self.subTest(malformed=malformed):
                invalid = r3_acquisition_report_from_json(malformed)
                self.assertFalse(invalid.valid)
                self.assertEqual(invalid.classification, R3_VALIDATION_INVALID)

        payload = report.to_dict()
        payload["measurement_summaries"][0]["value"] = 99.0
        validation_result = validate_r3_acquisition_report(payload)
        self.assertFalse(validation_result.valid)
        self.assertEqual(validation_result.classification, R3_VALIDATION_TAMPERED)
        self.assertIsNone(validation_result.report)

        unknown = report.to_dict()
        unknown["unknown_report_field"] = True
        validation_result = validate_r3_acquisition_report(unknown)
        self.assertFalse(validation_result.valid)
        self.assertEqual(validation_result.classification, R3_VALIDATION_INVALID)

        unknown_nested = report.to_dict()
        unknown_nested["measurement_summaries"][0]["unknown_field"] = True
        validation_result = validate_r3_acquisition_report(unknown_nested)
        self.assertFalse(validation_result.valid)
        self.assertEqual(validation_result.classification, R3_VALIDATION_INVALID)

        forged = seal_r3_acquisition_report(
            dataclasses.replace(report, metadata={"trusted": True})
        )
        validation_result = validate_r3_acquisition_report(forged)
        self.assertEqual(
            validation_result.classification, R3_VALIDATION_FORGED_TRUST_CLAIM
        )
        self.assertFalse(validation_result.valid)

        forged_flags = report.to_dict()
        forged_flags["hardware_observed"] = True
        validation_result = validate_r3_acquisition_report(forged_flags)
        self.assertEqual(
            validation_result.classification, R3_VALIDATION_FORGED_TRUST_CLAIM
        )
        self.assertFalse(validation_result.valid)

        with self.assertRaises(R3ReportLimitError):
            build_r3_acquisition_report(
                result,
                validation,
                bundle=bundle,
                limits=R3ReportLimits(max_measurements=0),
            )
        resource_limit = validate_r3_acquisition_report(
            report, limits=R3ReportLimits(max_measurements=0)
        )
        self.assertEqual(resource_limit.classification, R3_VALIDATION_RESOURCE_LIMIT)
        resource_bytes = validate_r3_acquisition_report(
            report, limits=R3ReportLimits(max_report_bytes=10)
        )
        self.assertEqual(resource_bytes.classification, R3_VALIDATION_RESOURCE_LIMIT)
        resource_metadata = validate_r3_acquisition_report(
            report, limits=R3ReportLimits(max_metadata_size=1)
        )
        self.assertEqual(
            resource_metadata.classification, R3_VALIDATION_RESOURCE_LIMIT
        )

        wrong_counts = seal_r3_acquisition_report(
            dataclasses.replace(
                report,
                data_state_counts={state: 0 for state in report.data_state_counts},
            )
        )
        validation_result = validate_r3_acquisition_report(wrong_counts)
        self.assertEqual(validation_result.classification, R3_VALIDATION_INVALID)
        self.assertIn(
            "report.data_state_counts_inconsistent", validation_result.reason_codes
        )

        wrong_session = seal_r3_acquisition_report(
            dataclasses.replace(
                report,
                measurement_summaries=(
                    dataclasses.replace(
                        report.measurement_summaries[0], session_id="other-session"
                    ),
                ),
            )
        )
        validation_result = validate_r3_acquisition_report(wrong_session)
        self.assertEqual(validation_result.classification, R3_VALIDATION_INVALID)
        self.assertIn("report.measurement_session_mismatch", validation_result.reason_codes)

        wrong_unit = seal_r3_acquisition_report(
            dataclasses.replace(
                report,
                measurement_summaries=(
                    dataclasses.replace(
                        report.measurement_summaries[0], unit="bananas"
                    ),
                ),
            )
        )
        validation_result = validate_r3_acquisition_report(wrong_unit)
        self.assertEqual(validation_result.classification, R3_VALIDATION_INVALID)
        self.assertIn("report.measurement_unit_invalid", validation_result.reason_codes)

        wrong_evidence = seal_r3_acquisition_report(
            dataclasses.replace(
                report,
                evidence_summary=dataclasses.replace(
                    report.evidence_summary,
                    classification="incomplete",
                    validation_valid=True,
                ),
            )
        )
        validation_result = validate_r3_acquisition_report(wrong_evidence)
        self.assertEqual(validation_result.classification, R3_VALIDATION_INVALID)
        self.assertIn(
            "report.evidence_validation_inconsistent", validation_result.reason_codes
        )

        wrong_claim = seal_r3_acquisition_report(
            dataclasses.replace(
                report,
                claim_references=(
                    dataclasses.replace(
                        report.claim_references[0], complete=False
                    ),
                    *report.claim_references[1:],
                ),
            )
        )
        validation_result = validate_r3_acquisition_report(wrong_claim)
        self.assertEqual(validation_result.classification, R3_VALIDATION_INVALID)
        self.assertIn("report.claim_reference_incomplete", validation_result.reason_codes)

    def test_immutability_deterministic_ids_failure_report_flags_and_serialization(self):
        result, bundle, validation, report = make_report()
        with self.assertRaises(TypeError):
            report.metadata["x"] = True
        with self.assertRaises(TypeError):
            report.session_summary.metadata["x"] = True
        with self.assertRaises(TypeError):
            report.evidence_summary.metadata["x"] = True
        with self.assertRaises(TypeError):
            report.measurement_summaries[0].metadata["x"] = True
        exported = report.to_dict()
        exported["metadata"]["x"] = True
        exported["measurement_summaries"][0]["metadata"]["x"] = True
        self.assertNotIn("x", report.metadata)
        self.assertNotIn("x", report.measurement_summaries[0].metadata)
        defensive = copy.deepcopy(report.to_dict())
        defensive["metadata"]["x"] = True
        self.assertNotIn("x", report.metadata)

        validation_result = validate_r3_acquisition_report(report)
        for artifact in (report, validation_result):
            for name, expected in (
                ("hardware_observed", False),
                ("hardware_validated", False),
                ("host_access_performed", False),
                ("trusted_host_observation", False),
                ("read_only", True),
                ("advisory_only", True),
                ("execution_performed", False),
                ("authenticity_verified", False),
                ("hardware_attestation_available", False),
                ("grants_hardware_access", False),
            ):
                self.assertIs(getattr(artifact, name), expected, name)

        failure_result = make_session([health_request()])
        failure_bundle, failure_validation = make_evidence(failure_result)
        failure_report = build_r3_acquisition_report(
            failure_result, failure_validation, bundle=failure_bundle
        )
        self.assertEqual(failure_report.report_status, R3_REPORT_STATUS_VALID)
        for name, expected in (
            ("hardware_observed", False),
            ("hardware_validated", False),
            ("host_access_performed", False),
            ("trusted_host_observation", False),
            ("read_only", True),
            ("advisory_only", True),
            ("execution_performed", False),
            ("authenticity_verified", False),
            ("hardware_attestation_available", False),
            ("grants_hardware_access", False),
        ):
            self.assertIs(getattr(failure_report, name), expected, name)

        changed_measurement = dataclasses.replace(
            report.measurement_summaries[0], value=99.0
        )
        changed_report = seal_r3_acquisition_report(
            dataclasses.replace(
                report, measurement_summaries=(changed_measurement,)
            )
        )
        self.assertNotEqual(changed_report.report_digest, report.report_digest)
        self.assertNotEqual(changed_report.report_id, report.report_id)
        self.assertEqual(
            changed_report.report_digest, compute_r3_report_digest(changed_report)
        )

        for flag in (
            "simulated",
            "offline_only",
            "real_filesystem_access_performed",
            "authenticity_verified",
            "hardware_attestation_available",
            "hardware_observed",
            "hardware_validated",
            "host_access_performed",
            "trusted_host_observation",
            "read_only",
            "advisory_only",
            "execution_performed",
            "grants_hardware_access",
        ):
            for factory in (
                lambda **kw: R3AcquisitionReport(
                    report_id="bad",
                    session_summary=report.session_summary,
                    policy_summary=report.policy_summary,
                    evidence_summary=report.evidence_summary,
                    **kw,
                ),
                lambda **kw: R3SessionSummary(
                    session_id="bad", status="invalid", success=False, **kw
                ),
                lambda **kw: R3MeasurementSummary(
                    evidence_id="bad",
                    session_id="bad",
                    device_id="bad",
                    source_id="bad",
                    metric="m",
                    timestamp=NOW,
                    unit="percent",
                    value=1.0,
                    provenance="synthetic",
                    **kw,
                ),
            ):
                with self.assertRaises(TypeError):
                    factory(**{flag: True})

        report_text = r3_acquisition_report_to_json(report)
        self.assertEqual(report_text, r3_acquisition_report_to_json(report))
        self.assertTrue(report_text.endswith("\n"))
        parsed = json.loads(report_text)
        self.assertEqual(parsed["report_id"], report.report_id)
        self.assertFalse(parsed["hardware_observed"])
        self.assertFalse(parsed["trusted_host_observation"])
        self.assertFalse(parsed["authenticity_verified"])
        loaded = r3_acquisition_report_from_json(report_text)
        self.assertTrue(loaded.valid, [i.to_dict() for i in loaded.issues])
