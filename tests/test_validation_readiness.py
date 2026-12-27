"""R3.7 validation readiness and safety-gate tests."""

import copy
import dataclasses
import json
import unittest

from batteryos.acquisition_session import orchestrate_simulated_session
from batteryos.attestation import (
    EVIDENCE_DIGEST_MISMATCH,
    EVIDENCE_DUPLICATE_RECORD,
    EVIDENCE_MISSING_RECORD,
    collect_evidence_from_session,
    seal_evidence_bundle,
    validate_evidence_bundle,
)
from batteryos.reporting import (
    R3_REPORT_STATUS_INVALID,
    build_r3_acquisition_report,
    seal_r3_acquisition_report,
    validate_r3_acquisition_report,
)
from batteryos.validation_readiness import (
    FAILURE_EVIDENCE_MISSING,
    FAILURE_PREREQUISITE_MISSING,
    FAILURE_POLICY_APPROVAL,
    FAILURE_POLICY_DENIED,
    FAILURE_RESOURCE_LIMIT,
    FAILURE_SAFETY_FLAG_MODIFIED,
    FAILURE_SESSION_CANCELLED,
    FAILURE_SESSION_DEADLINE_EXPIRED,
    FAILURE_SESSION_EMPTY,
    FAILURE_SESSION_FAILED,
    FAILURE_SESSION_PARTIAL,
    FAILURE_TIMESTAMP_CONFLICT,
    FAILURE_TRUST_UNSUPPORTED_CLAIM,
    OUTCOME_BLOCKED,
    OUTCOME_INVALID_INPUT,
    OUTCOME_NOT_READY,
    OUTCOME_READY,
    READINESS_LIMITATION_NOTE,
    READINESS_VALIDATION_FORGED_CLAIM,
    READINESS_VALIDATION_INVALID,
    READINESS_VALIDATION_RESOURCE_LIMIT,
    READINESS_VALIDATION_TAMPERED,
    READINESS_VALIDATION_VALID,
    REQUIRED_PREREQUISITE_NAMES,
    REQUIREMENT_CONTRACT,
    REQUIREMENT_EVIDENCE,
    REQUIREMENT_POLICY,
    REQUIREMENT_PREREQUISITES,
    REQUIREMENT_REPORT,
    REQUIREMENT_RESOURCES,
    REQUIREMENT_SESSION,
    ReadinessLimits,
    ValidationReadinessInput,
    assess_validation_readiness,
    compute_readiness_digest,
    validate_validation_readiness_assessment,
    validation_readiness_from_json,
    validation_readiness_to_json,
)
from tests.test_acquisition_simulator_session import (
    CAPACITY_INTERFACE,
    CAPACITY_METRIC,
    HEALTH_INTERFACE,
    HEALTH_METRIC,
    NEXT,
    NOW,
    build_case,
    health_request,
    make_allowlist,
    make_approval,
    make_config,
    make_policy,
    make_request,
    make_session_request,
)

CORE_FLAGS = (
    ("hardware_observed", False),
    ("hardware_validated", False),
    ("host_access_performed", False),
    ("trusted_host_observation", False),
    ("read_only", True),
    ("advisory_only", True),
    ("execution_performed", False),
)
ADDITIONAL_FLAGS = (
    ("simulated", True),
    ("offline_only", True),
    ("real_filesystem_access_performed", False),
    ("authenticity_verified", False),
    ("hardware_attestation_available", False),
    ("grants_hardware_access", False),
)
ALL_FLAGS = CORE_FLAGS + ADDITIONAL_FLAGS


def build_readiness_case(
    *,
    requests=None,
    config_overrides=None,
    session_id="session-1",
    bundle_id="evidence-bundle-1",
):
    case = build_case()
    effective_requests = [make_request()] if requests is None else list(requests)
    config = make_config(**(config_overrides or {}))
    result = orchestrate_simulated_session(
        make_session_request(effective_requests, session_id=session_id),
        config,
        case["reader"],
    )
    bundle = collect_evidence_from_session(result, bundle_id=bundle_id)
    evidence_validation = validate_evidence_bundle(bundle)
    report = build_r3_acquisition_report(
        result, evidence_validation, bundle=bundle
    )
    input_value = ValidationReadinessInput(
        acquisition_session=result.acquisition_session,
        policy=config["policy"],
        allowlist=config["allowlist"],
        approval=config["approval"],
        session_result=result,
        evidence_bundle=bundle,
        evidence_validation=evidence_validation,
        report=report,
    )
    return {
        "case": case,
        "config": config,
        "result": result,
        "bundle": bundle,
        "evidence_validation": evidence_validation,
        "report": report,
        "input": input_value,
    }


class R37ReadyAndDeterminismTests(unittest.TestCase):
    def test_fully_consistent_real_r31_r36_ready_serialization_and_determinism(self):
        built = build_readiness_case()
        result = built["result"]
        bundle = built["bundle"]
        report = built["report"]
        self.assertEqual(result.status, "complete")
        self.assertEqual(built["evidence_validation"].classification, "valid_synthetic")
        self.assertEqual(report.report_status, "valid")
        self.assertTrue(validate_r3_acquisition_report(report).valid)

        assessment = assess_validation_readiness(built["input"])
        self.assertEqual(assessment.outcome, OUTCOME_READY)
        self.assertTrue(assessment.ready)
        self.assertEqual(assessment.failure_classifications, ())
        self.assertEqual(assessment.missing_prerequisites, ())
        self.assertEqual(len(assessment.requirement_results), 10)
        self.assertTrue(
            all(item.status == "satisfied" for item in assessment.requirement_results)
        )
        self.assertEqual(assessment.summary.satisfied_count, 10)
        self.assertEqual(assessment.summary.unsatisfied_count, 0)
        self.assertEqual(assessment.summary.failed_components, ())
        self.assertEqual(assessment.affected_components, ())
        self.assertIn(READINESS_LIMITATION_NOTE, assessment.limitations)
        self.assertTrue(assessment.software_readiness_only)
        self.assertTrue(assessment.separate_validation_authorization_required)
        self.assertFalse(assessment.hardware_validation_phase_authorized)

        identifiers = assessment.traceability.artifact_identifiers
        self.assertEqual(identifiers["session_id"], result.session_id)
        self.assertEqual(identifiers["policy_id"], built["config"]["policy"]["policy_id"])
        self.assertEqual(
            identifiers["approval_id"], built["config"]["approval"]["approval_id"]
        )
        self.assertEqual(identifiers["bundle_id"], bundle.bundle_id)
        self.assertEqual(identifiers["evidence_digest"], bundle.digest)
        self.assertEqual(identifiers["report_id"], report.report_id)
        self.assertEqual(identifiers["report_digest"], report.report_digest)
        self.assertEqual(
            set(assessment.traceability.input_names), set(REQUIRED_PREREQUISITE_NAMES)
        )

        for artifact in (
            assessment,
            assessment.summary,
            assessment.traceability,
            *assessment.requirement_results,
        ):
            for name, expected in ALL_FLAGS:
                self.assertIs(getattr(artifact, name), expected, name)

        validation = validate_validation_readiness_assessment(assessment)
        self.assertTrue(validation.valid, [i.to_dict() for i in validation.issues])
        self.assertEqual(validation.classification, READINESS_VALIDATION_VALID)
        self.assertEqual(validation.assessment.to_dict(), assessment.to_dict())
        for name, expected in ALL_FLAGS:
            self.assertIs(getattr(validation, name), expected, name)

        text = validation_readiness_to_json(assessment)
        self.assertEqual(text, validation_readiness_to_json(assessment))
        self.assertTrue(text.endswith("\n"))
        parsed = json.loads(text)
        self.assertEqual(parsed["outcome"], OUTCOME_READY)
        self.assertTrue(parsed["ready"])
        for name, expected in ALL_FLAGS:
            self.assertIs(parsed[name], expected, name)
        loaded = validation_readiness_from_json(text)
        self.assertTrue(loaded.valid, [i.to_dict() for i in loaded.issues])
        self.assertEqual(loaded.assessment.to_dict(), assessment.to_dict())
        self.assertEqual(loaded.assessment.assessment_digest, compute_readiness_digest(assessment))
        self.assertEqual(
            loaded.assessment.assessment_id,
            "r3_readiness_" + loaded.assessment.assessment_digest[:24],
        )

        repeated = assess_validation_readiness(build_readiness_case()["input"])
        self.assertEqual(repeated.to_dict(), assessment.to_dict())
        self.assertEqual(repeated.assessment_id, assessment.assessment_id)
        self.assertEqual(repeated.assessment_digest, assessment.assessment_digest)

    def test_fixed_safety_flags_cannot_be_overridden_at_construction(self):
        assessment = assess_validation_readiness(build_readiness_case()["input"])
        validation = validate_validation_readiness_assessment(assessment)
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
            "authenticity_verified",
            "hardware_attestation_available",
            "grants_hardware_access",
        ):
            with self.subTest(flag=flag):
                with self.assertRaises((TypeError, ValueError)):
                    dataclasses.replace(assessment, **{flag: True})
                with self.assertRaises((TypeError, ValueError)):
                    dataclasses.replace(assessment.summary, **{flag: True})
                with self.assertRaises((TypeError, ValueError)):
                    dataclasses.replace(assessment.requirement_results[0], **{flag: True})
                with self.assertRaises((TypeError, ValueError)):
                    dataclasses.replace(validation, **{flag: True})


class R37PrerequisiteSafetyInputTests(unittest.TestCase):
    def test_each_missing_individual_prerequisite_blocks_readiness(self):
        built = build_readiness_case()
        for name in REQUIRED_PREREQUISITE_NAMES:
            with self.subTest(missing=name):
                incomplete = dataclasses.replace(built["input"], **{name: None})
                assessment = assess_validation_readiness(incomplete)
                self.assertEqual(assessment.outcome, OUTCOME_BLOCKED)
                self.assertFalse(assessment.ready)
                self.assertIn(name, assessment.missing_prerequisites)
                prerequisite = assessment.requirement(REQUIREMENT_PREREQUISITES)
                self.assertEqual(prerequisite.status, "missing")
                self.assertIn(
                    FAILURE_PREREQUISITE_MISSING,
                    prerequisite.failure_classifications,
                )
                self.assertIn(prerequisite.component, assessment.affected_components)
                validation = validate_validation_readiness_assessment(assessment)
                self.assertTrue(
                    validation.valid,
                    [issue.to_dict() for issue in validation.issues],
                )

    def test_invalid_and_contradictory_contracts_fail_closed(self):
        built = build_readiness_case()
        contract = built["result"].acquisition_session
        invalid_contract = dataclasses.replace(contract, session_id="")
        assessment = assess_validation_readiness(
            dataclasses.replace(built["input"], acquisition_session=invalid_contract)
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn("contract.invalid", assessment.failure_classifications)
        self.assertIn("r3.1", assessment.affected_components)

        bad_measurement = dataclasses.replace(
            contract.measurements[0], timestamp=NEXT
        )
        timestamp_contract = dataclasses.replace(
            contract, measurements=(bad_measurement,)
        )
        assessment = assess_validation_readiness(
            dataclasses.replace(built["input"], acquisition_session=timestamp_contract)
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn(FAILURE_TIMESTAMP_CONFLICT, assessment.failure_classifications)
        self.assertIn("timestamp.conflict", assessment.reason_codes)

        other_contract = dataclasses.replace(
            contract, session_id="other-session"
        )
        assessment = assess_validation_readiness(
            dataclasses.replace(built["input"], acquisition_session=other_contract)
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn("identity.conflict", assessment.failure_classifications)

    def test_forged_safety_authenticity_and_hardware_claims_fail_closed(self):
        built = build_readiness_case()
        forged_policy = copy.deepcopy(built["config"]["policy"])
        forged_policy["hardware_observed"] = True
        assessment = assess_validation_readiness(
            dataclasses.replace(built["input"], policy=forged_policy)
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn(FAILURE_SAFETY_FLAG_MODIFIED, assessment.failure_classifications)
        self.assertIn("safety", assessment.affected_components)

        assessment = assess_validation_readiness(
            dataclasses.replace(
                built["input"], metadata={"authenticity_verified": True}
            )
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn(
            FAILURE_TRUST_UNSUPPORTED_CLAIM, assessment.failure_classifications
        )

        forged_report = seal_r3_acquisition_report(
            dataclasses.replace(
                built["report"],
                metadata={**built["report"].metadata, "trusted": True},
            )
        )
        assessment = assess_validation_readiness(
            dataclasses.replace(built["input"], report=forged_report)
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn(
            FAILURE_TRUST_UNSUPPORTED_CLAIM, assessment.failure_classifications
        )
        self.assertIn("trust", assessment.affected_components)

        bundle = built["bundle"]
        object.__setattr__(bundle, "hardware_observed", True)
        assessment = assess_validation_readiness(built["input"])
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn(
            FAILURE_SAFETY_FLAG_MODIFIED, assessment.failure_classifications
        )

    def test_unknown_fields_and_malformed_serialization_are_rejected(self):
        built = build_readiness_case()
        payload = {
            "acquisition_session": built["input"].acquisition_session,
            "policy": built["input"].policy,
            "allowlist": built["input"].allowlist,
            "approval": built["input"].approval,
            "session_result": built["input"].session_result,
            "evidence_bundle": built["input"].evidence_bundle,
            "evidence_validation": built["input"].evidence_validation,
            "report": built["input"].report,
            "unknown_field": True,
        }
        assessment = assess_validation_readiness(payload)
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn("structure.unknown_field", assessment.failure_classifications)
        self.assertIn("readiness.unknown_field", assessment.reason_codes)

        ready = assess_validation_readiness(built["input"])
        valid_mapping = ready.to_dict()
        unknown = copy.deepcopy(valid_mapping)
        unknown["unknown_assessment_field"] = True
        result = validate_validation_readiness_assessment(unknown)
        self.assertFalse(result.valid)
        self.assertEqual(result.classification, READINESS_VALIDATION_INVALID)
        self.assertIn("assessment.unknown_field", result.reason_codes)

        unknown_nested = copy.deepcopy(valid_mapping)
        unknown_nested["requirement_results"][0]["unknown_field"] = True
        result = validate_validation_readiness_assessment(unknown_nested)
        self.assertEqual(result.classification, READINESS_VALIDATION_INVALID)

        tampered = copy.deepcopy(valid_mapping)
        tampered["summary"]["summary_text"] = "tampered summary"
        result = validate_validation_readiness_assessment(tampered)
        self.assertEqual(result.classification, READINESS_VALIDATION_TAMPERED)

        bad_id = copy.deepcopy(valid_mapping)
        bad_id["assessment_id"] = "r3_readiness_" + "0" * 24
        result = validate_validation_readiness_assessment(bad_id)
        self.assertEqual(result.classification, READINESS_VALIDATION_TAMPERED)

        forged = copy.deepcopy(valid_mapping)
        forged["hardware_observed"] = True
        result = validate_validation_readiness_assessment(forged)
        self.assertEqual(result.classification, READINESS_VALIDATION_FORGED_CLAIM)
        self.assertIn("safety.flag_invalid", result.reason_codes)
        self.assertIn("trust.unsupported_claim", result.reason_codes)

        for malformed in ("{bad json", "", '{"assessment_digest": NaN}'):
            with self.subTest(malformed=malformed):
                loaded = validation_readiness_from_json(malformed)
                self.assertFalse(loaded.valid)
                self.assertEqual(loaded.classification, READINESS_VALIDATION_INVALID)

        oversized = validation_readiness_from_json(
            validation_readiness_to_json(ready),
            limits=ReadinessLimits(max_input_bytes=10),
        )
        self.assertFalse(oversized.valid)
        self.assertEqual(
            oversized.classification, READINESS_VALIDATION_RESOURCE_LIMIT
        )



class R37PolicyAndSessionTests(unittest.TestCase):
    def test_policy_denial_and_approval_failure_are_not_ready(self):
        capacity_policy = make_policy(
            allowed_metrics=[CAPACITY_METRIC],
            allowed_interfaces=[CAPACITY_INTERFACE],
        )
        capacity_allowlist = make_allowlist(
            entries=[make_allowlist()["entries"][0]]
        )
        denied = build_readiness_case(
            requests=[make_request(), health_request()],
            config_overrides={
                "policy": capacity_policy,
                "allowlist": capacity_allowlist,
            },
        )
        self.assertEqual(denied["result"].status, "partial")
        assessment = assess_validation_readiness(denied["input"])
        self.assertEqual(assessment.outcome, OUTCOME_NOT_READY)
        self.assertFalse(assessment.ready)
        policy_result = assessment.requirement(REQUIREMENT_POLICY)
        self.assertEqual(policy_result.status, "failed")
        self.assertIn(FAILURE_POLICY_DENIED, policy_result.failure_classifications)
        self.assertIn("policy.interface_not_allowed", policy_result.reason_codes)
        self.assertEqual(policy_result.component, "r3.2")
        self.assertIn("r3.2", assessment.affected_components)
        self.assertTrue(validate_validation_readiness_assessment(assessment).valid)

        approval_denied = build_readiness_case(
            config_overrides={"approval": make_approval(status="denied")}
        )
        self.assertEqual(approval_denied["result"].status, "failed")
        self.assertIsNone(approval_denied["input"].acquisition_session)
        assessment = assess_validation_readiness(approval_denied["input"])
        self.assertEqual(assessment.outcome, OUTCOME_NOT_READY)
        self.assertEqual(
            assessment.requirement(REQUIREMENT_PREREQUISITES).status, "satisfied"
        )
        policy_result = assessment.requirement(REQUIREMENT_POLICY)
        self.assertEqual(policy_result.status, "failed")
        self.assertIn(FAILURE_POLICY_APPROVAL, policy_result.failure_classifications)
        self.assertIn("approval.denied", policy_result.reason_codes)
        self.assertIn("r3.2", assessment.affected_components)
        self.assertTrue(validate_validation_readiness_assessment(assessment).valid)

    def test_partial_cancelled_deadline_empty_and_failed_sessions(self):
        partial = build_readiness_case(
            requests=[make_request(), health_request()]
        )
        self.assertEqual(partial["result"].status, "partial")
        assessment = assess_validation_readiness(partial["input"])
        self.assertEqual(assessment.outcome, OUTCOME_NOT_READY)
        session_result = assessment.requirement(REQUIREMENT_SESSION)
        self.assertEqual(session_result.status, "incomplete")
        self.assertIn(FAILURE_SESSION_PARTIAL, session_result.failure_classifications)

        two_requests = [
            make_request(request_id="request-a", request_timestamp=NOW),
            make_request(request_id="request-b", request_timestamp=NEXT),
        ]
        cancelled = build_readiness_case(
            requests=two_requests,
            config_overrides={"cancel_after_requests": 1},
        )
        self.assertEqual(cancelled["result"].status, "cancelled")
        assessment = assess_validation_readiness(cancelled["input"])
        self.assertEqual(assessment.outcome, OUTCOME_NOT_READY)
        session_result = assessment.requirement(REQUIREMENT_SESSION)
        self.assertIn(
            FAILURE_SESSION_CANCELLED, session_result.failure_classifications
        )
        self.assertIn("session.cancelled", session_result.reason_codes)

        deadline = build_readiness_case(
            requests=two_requests,
            config_overrides={"deadline_after_requests": 1},
        )
        self.assertEqual(deadline["result"].status, "deadline_expired")
        assessment = assess_validation_readiness(deadline["input"])
        self.assertEqual(assessment.outcome, OUTCOME_NOT_READY)
        session_result = assessment.requirement(REQUIREMENT_SESSION)
        self.assertIn(
            FAILURE_SESSION_DEADLINE_EXPIRED,
            session_result.failure_classifications,
        )

        empty = build_readiness_case(requests=[])
        self.assertEqual(empty["result"].status, "empty")
        self.assertIsNone(empty["input"].acquisition_session)
        assessment = assess_validation_readiness(empty["input"])
        self.assertEqual(assessment.outcome, OUTCOME_NOT_READY)
        self.assertEqual(
            assessment.requirement(REQUIREMENT_PREREQUISITES).status, "satisfied"
        )
        self.assertIn(
            FAILURE_SESSION_EMPTY,
            assessment.requirement(REQUIREMENT_SESSION).failure_classifications,
        )
        self.assertTrue(validate_validation_readiness_assessment(assessment).valid)

        failed = build_readiness_case(requests=[health_request()])
        self.assertEqual(failed["result"].status, "failed")
        self.assertIsNone(failed["input"].acquisition_session)
        assessment = assess_validation_readiness(failed["input"])
        self.assertEqual(assessment.outcome, OUTCOME_NOT_READY)
        self.assertEqual(
            assessment.requirement(REQUIREMENT_PREREQUISITES).status, "satisfied"
        )
        self.assertIn(
            FAILURE_SESSION_FAILED,
            assessment.requirement(REQUIREMENT_SESSION).failure_classifications,
        )
        self.assertTrue(validate_validation_readiness_assessment(assessment).valid)



class R37EvidenceAndReportTests(unittest.TestCase):
    def test_missing_duplicate_mismatched_tampered_and_bad_digest_evidence(self):
        built = build_readiness_case()
        bundle = built["bundle"]
        record = bundle.records[0]

        missing_bundle = seal_evidence_bundle(
            dataclasses.replace(bundle, records=(), claims=())
        )
        missing_validation = validate_evidence_bundle(missing_bundle)
        self.assertEqual(
            missing_validation.classification, EVIDENCE_MISSING_RECORD
        )
        assessment = assess_validation_readiness(
            dataclasses.replace(
                built["input"],
                evidence_bundle=missing_bundle,
                evidence_validation=missing_validation,
            )
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn(FAILURE_EVIDENCE_MISSING, assessment.failure_classifications)
        self.assertIn("r3.5", assessment.affected_components)

        duplicate_bundle = seal_evidence_bundle(
            dataclasses.replace(bundle, records=(record, record))
        )
        duplicate_validation = validate_evidence_bundle(duplicate_bundle)
        self.assertEqual(
            duplicate_validation.classification, EVIDENCE_DUPLICATE_RECORD
        )
        assessment = assess_validation_readiness(
            dataclasses.replace(
                built["input"],
                evidence_bundle=duplicate_bundle,
                evidence_validation=duplicate_validation,
            )
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn("evidence.duplicate", assessment.failure_classifications)

        other = build_readiness_case(
            session_id="session-2", bundle_id="evidence-bundle-2"
        )
        assessment = assess_validation_readiness(
            dataclasses.replace(
                built["input"],
                evidence_bundle=other["bundle"],
                evidence_validation=other["evidence_validation"],
            )
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn("identity.conflict", assessment.failure_classifications)
        self.assertIn("r3.5", assessment.affected_components)

        tampered_record = dataclasses.replace(record, value=99.0)
        tampered_bundle = dataclasses.replace(
            bundle, records=(tampered_record,)
        )
        assessment = assess_validation_readiness(
            dataclasses.replace(
                built["input"], evidence_bundle=tampered_bundle
            )
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn(
            "evidence.digest_mismatch", assessment.failure_classifications
        )

        bad_digest_bundle = dataclasses.replace(bundle, digest="0" * 64)
        bad_digest_validation = validate_evidence_bundle(bad_digest_bundle)
        self.assertEqual(
            bad_digest_validation.classification, EVIDENCE_DIGEST_MISMATCH
        )
        assessment = assess_validation_readiness(
            dataclasses.replace(
                built["input"],
                evidence_bundle=bad_digest_bundle,
                evidence_validation=bad_digest_validation,
            )
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn(
            "evidence.digest_mismatch", assessment.failure_classifications
        )
        self.assertTrue(validate_validation_readiness_assessment(assessment).valid)

    def test_report_id_digest_tampering_and_broken_traceability(self):
        built = build_readiness_case()
        report = built["report"]

        tampered_digest = dataclasses.replace(report, report_digest="0" * 64)
        assessment = assess_validation_readiness(
            dataclasses.replace(built["input"], report=tampered_digest)
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn("report.tampered", assessment.failure_classifications)
        self.assertIn("r3.6", assessment.affected_components)

        tampered_id = dataclasses.replace(
            report, report_id="r3_report_" + "0" * 24
        )
        assessment = assess_validation_readiness(
            dataclasses.replace(built["input"], report=tampered_id)
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn("report.tampered", assessment.failure_classifications)

        broken_reference = dataclasses.replace(
            report.claim_references[0], complete=False
        )
        broken_claims = seal_r3_acquisition_report(
            dataclasses.replace(
                report,
                claim_references=(
                    broken_reference,
                    *report.claim_references[1:],
                ),
            )
        )
        assessment = assess_validation_readiness(
            dataclasses.replace(built["input"], report=broken_claims)
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn("report.validation_failed", assessment.failure_classifications)
        self.assertIn("report.claim_reference_incomplete", assessment.reason_codes)
        self.assertIn("r3.6", assessment.affected_components)

        untraced_measurement = dataclasses.replace(
            report.measurement_summaries[0], evidence_id="unknown-evidence"
        )
        untraced_report = seal_r3_acquisition_report(
            dataclasses.replace(
                report,
                measurement_summaries=(untraced_measurement,),
            )
        )
        assessment = assess_validation_readiness(
            dataclasses.replace(built["input"], report=untraced_report)
        )
        self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn("report.measurement_untraced", assessment.reason_codes)
        self.assertIn("r3.6", assessment.affected_components)
        self.assertTrue(validate_validation_readiness_assessment(assessment).valid)



class R37ResourceAndTraceabilityTests(unittest.TestCase):
    def test_resource_limits_are_enforced_before_processing(self):
        built = build_readiness_case()
        ready = assess_validation_readiness(built["input"])
        for limits in (
            ReadinessLimits(max_session_outcomes=0),
            ReadinessLimits(max_evidence_records=0),
            ReadinessLimits(max_assessment_bytes=10),
        ):
            with self.subTest(limits=limits.to_dict()):
                assessment = assess_validation_readiness(
                    built["input"], limits=limits
                )
                self.assertEqual(assessment.outcome, OUTCOME_INVALID_INPUT)
                self.assertFalse(assessment.ready)
                self.assertIn(
                    FAILURE_RESOURCE_LIMIT, assessment.failure_classifications
                )
                resource_result = assessment.requirement(REQUIREMENT_RESOURCES)
                self.assertEqual(resource_result.status, "invalid")
                self.assertIn("resources", assessment.affected_components)

        validation = validate_validation_readiness_assessment(
            ready, limits=ReadinessLimits(max_assessment_bytes=10)
        )
        self.assertFalse(validation.valid)
        self.assertEqual(
            validation.classification, READINESS_VALIDATION_RESOURCE_LIMIT
        )
        metadata_limit = validate_validation_readiness_assessment(
            ready, limits=ReadinessLimits(max_metadata_size=1)
        )
        self.assertEqual(
            metadata_limit.classification, READINESS_VALIDATION_RESOURCE_LIMIT
        )

    def test_failure_reasons_and_component_traceability_are_precise(self):
        capacity_policy = make_policy(
            allowed_metrics=[CAPACITY_METRIC],
            allowed_interfaces=[CAPACITY_INTERFACE],
        )
        capacity_allowlist = make_allowlist(
            entries=[make_allowlist()["entries"][0]]
        )
        built = build_readiness_case(
            requests=[make_request(), health_request()],
            config_overrides={
                "policy": capacity_policy,
                "allowlist": capacity_allowlist,
            },
        )
        assessment = assess_validation_readiness(built["input"])
        self.assertEqual(assessment.outcome, OUTCOME_NOT_READY)
        self.assertEqual(assessment.summary.component_statuses["r3.2"], "failed")
        self.assertEqual(
            assessment.summary.component_statuses["r3.4"], "incomplete"
        )
        self.assertIn("r3.2", assessment.affected_components)
        self.assertIn("r3.4", assessment.affected_components)
        policy_result = assessment.requirement(REQUIREMENT_POLICY)
        self.assertIn("policy.interface_not_allowed", policy_result.reason_codes)
        report_result = assessment.requirement(REQUIREMENT_REPORT)
        self.assertIn("report.outcome_not_ready", report_result.reason_codes)
        self.assertEqual(report_result.component, "r3.6")
        self.assertTrue(validate_validation_readiness_assessment(assessment).valid)

        malformed = assess_validation_readiness("not-a-readiness-input")
        self.assertEqual(malformed.outcome, OUTCOME_INVALID_INPUT)
        self.assertIn("structure.malformed", malformed.failure_classifications)
        self.assertIn("resources", malformed.affected_components)
