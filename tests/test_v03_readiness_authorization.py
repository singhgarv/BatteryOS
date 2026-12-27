"""V0.3 readiness recomputation, authorization binding and host-contract tests."""

import dataclasses
import unittest

from collections.abc import Mapping

from batteryos.execution import (
    APPROVAL_APPROVED,
    APPROVAL_REVOKED,
    EXECUTION_VALIDATION_TAMPERED,
    FAILURE_APPROVAL_EXPIRED,
    FAILURE_APPROVAL_MISMATCH,
    FAILURE_APPROVAL_PENDING,
    FAILURE_APPROVAL_REVOKED,
    FAILURE_PRECONDITION_FAILED,
    FAILURE_READINESS_NOT_READY,
    OUTCOME_AWAITING_APPROVAL,
    OUTCOME_PRECONDITION_FAILED,
    build_execution_authorization,
    evaluate_controlled_execution,
    evaluate_execution_authorization,
    seal_execution_authorization,
    validate_execution_authorization,
)
from batteryos.telemetry.linux_acquisition.config import AcquisitionPolicy
from batteryos.trust import (
    TRUST_REASON_ARTIFACT_MODIFIED,
    TRUST_REASON_AUTH_EXPIRED,
    TRUST_REASON_AUTH_REQUEST_REUSE,
    TRUST_REASON_AUTH_REVOKED,
    TRUST_REASON_AUTH_TIME_INCONSISTENT,
    TRUST_REASON_AUTH_UPSTREAM_MISMATCH,
    TRUST_REASON_HOST_AUTH_APPROVAL_MISMATCH,
    TRUST_REASON_HOST_AUTH_BOOLEAN_NOT_SUFFICIENT,
    TRUST_REASON_HOST_AUTH_EXPIRED,
    TRUST_REASON_HOST_AUTH_REVOKED,
    TRUST_REASON_HOST_AUTH_SCOPE_MISMATCH,
    TRUST_REASON_HOST_AUTH_TIME_SOURCE_MISMATCH,
    TRUST_REASON_READINESS_ARTIFACTS_MISSING,
    TRUST_REASON_SIGNATURE_MALFORMED,
    TRUST_REASON_TRUSTED_TIME_MISMATCH,
    TRUST_REASON_TRUSTED_TIME_MISSING,
    HostAccessAuthorization,
    recompute_validation_readiness,
    sign_host_access_authorization,
    verify_host_access_authorization,
)
from tests.test_acquisition_simulator_session import LATER, NEXT, NOW
from tests.test_execution import (
    ACTION_PROPOSE_BRIGHTNESS_CHANGE,
    build_execution_case,
)
from tests.test_validation_readiness import build_readiness_case
from tests.v03_trust_support import sign_test_trusted_time


class ReadinessRecomputationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = build_execution_case()
        self.input = self.base["input"]

    def recompute(self, **overrides):
        values = {
            "supplied_assessment": self.base["assessment"],
            "acquisition_session": self.input.acquisition_session,
            "policy": self.input.policy,
            "allowlist": self.input.allowlist,
            "approval": self.input.approval,
            "session_result": self.input.session_result,
            "evidence_bundle": self.input.evidence_bundle,
            "evidence_validation": self.input.evidence_validation,
            "report": self.input.report,
        }
        values.update(overrides)
        return recompute_validation_readiness(**values)

    def test_matching_upstream_artifacts_recompute_ready_assessment(self) -> None:
        result = self.recompute()

        self.assertTrue(result.passed)
        self.assertEqual(result.reason_codes, ())
        self.assertEqual(
            result.recomputed.assessment_digest,
            self.base["assessment"].assessment_digest,
        )
        self.assertEqual(result.metadata["supplied_outcome"], "ready_for_future_validation")

    def test_asserted_ready_claim_rejected_when_upstream_recompute_mismatches(self) -> None:
        other_built = build_readiness_case(
            session_id="session-2", bundle_id="evidence-bundle-2"
        )
        other_input = other_built["input"]
        result = self.recompute(
            acquisition_session=other_input.acquisition_session,
            session_result=other_input.session_result,
            evidence_bundle=other_built["bundle"],
            evidence_validation=other_built["evidence_validation"],
            report=other_built["report"],
        )

        self.assertFalse(result.passed)
        self.assertTrue(any(code.startswith("v03.readiness.") for code in result.reason_codes))
        report = evaluate_controlled_execution(
            dataclasses.replace(
                self.input,
                acquisition_session=other_input.acquisition_session,
                session_result=other_input.session_result,
                evidence_bundle=other_built["bundle"],
                evidence_validation=other_built["evidence_validation"],
                report=other_built["report"],
            )
        )
        self.assertEqual(report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_READINESS_NOT_READY,
            report.precondition_result.failure_classifications,
        )
        self.assertTrue(
            any(
                code.startswith("v03.readiness.")
                for code in report.precondition_result.reason_codes
            )
        )

    def test_evidence_session_mismatch_fails_closed(self) -> None:
        other_built = build_readiness_case(
            session_id="session-2", bundle_id="evidence-bundle-2"
        )
        result = self.recompute(
            session_result=other_built["input"].session_result,
            report=other_built["report"],
        )
        self.assertFalse(result.passed)
        self.assertTrue(any(code.startswith("v03.readiness.") for code in result.reason_codes))

    def test_missing_upstream_artifacts_fail_closed_at_r4_boundary(self) -> None:
        report = evaluate_controlled_execution(
            dataclasses.replace(self.input, report=None)
        )
        self.assertEqual(report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_READINESS_NOT_READY,
            report.precondition_result.failure_classifications,
        )
        self.assertIn(
            TRUST_REASON_READINESS_ARTIFACTS_MISSING,
            report.precondition_result.reason_codes,
        )

    def test_recomputation_is_deterministic(self) -> None:
        first = self.recompute()
        second = self.recompute()
        self.assertEqual(first.reason_codes, second.reason_codes)
        self.assertEqual(first.metadata, second.metadata)
        self.assertEqual(first.recomputed.to_dict(), second.recomputed.to_dict())


class ExecutionAuthorizationBindingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = build_execution_case()
        self.authorization = self.base["authorization"]
        self.request = self.base["request"]
        self.input = self.base["input"]

    def test_authorization_binds_complete_request_and_upstream_identities(self) -> None:
        self.assertEqual(len(self.authorization.authorization_digest), 64)
        self.assertEqual(self.authorization.request_id, self.request.request_id)
        self.assertEqual(self.authorization.request_digest, self.request.request_digest)
        self.assertEqual(self.authorization.evidence_digest, self.request.evidence_digest)
        self.assertEqual(self.authorization.report_digest, self.request.report_digest)
        self.assertEqual(
            self.authorization.readiness_assessment_digest,
            self.request.readiness_assessment_digest,
        )
        self.assertEqual(self.authorization.policy_id, self.request.policy_id)
        self.assertEqual(self.authorization.issued_at, NOW)
        validation = validate_execution_authorization(self.authorization)
        self.assertTrue(validation.valid, [i.to_dict() for i in validation.issues])

    def test_reused_authorization_for_different_request_is_rejected(self) -> None:
        other = build_execution_case(action_id=ACTION_PROPOSE_BRIGHTNESS_CHANGE)
        evaluation = evaluate_execution_authorization(
            self.authorization,
            other["request"],
            other["plan"],
            evaluation_time=NOW,
            trust_store=self.input.trust_store,
            trusted_time=self.input.trusted_time,
        )
        self.assertFalse(evaluation.passed)
        self.assertIn(FAILURE_APPROVAL_MISMATCH, evaluation.failure_classifications)
        self.assertIn(TRUST_REASON_AUTH_REQUEST_REUSE, evaluation.reason_codes)

    def test_modified_authorization_content_invalidates_digest(self) -> None:
        forged = dataclasses.replace(self.authorization, report_digest="0" * 64)
        validation = validate_execution_authorization(forged)
        self.assertFalse(validation.valid)
        self.assertEqual(
            validation.classification, EXECUTION_VALIDATION_TAMPERED
        )
        self.assertIn("execution.digest_mismatch", validation.reason_codes)

    def test_upstream_binding_mismatch_is_rejected_even_when_resealed(self) -> None:
        forged = seal_execution_authorization(
            dataclasses.replace(self.authorization, evidence_digest="0" * 64)
        )
        self.assertTrue(validate_execution_authorization(forged).valid)
        report = evaluate_controlled_execution(
            dataclasses.replace(self.input, execution_authorization=forged)
        )
        self.assertEqual(report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_APPROVAL_MISMATCH,
            report.precondition_result.failure_classifications,
        )
        self.assertIn(
            TRUST_REASON_AUTH_UPSTREAM_MISMATCH,
            report.precondition_result.reason_codes,
        )

    def test_missing_trusted_time_or_trust_store_fails_closed(self) -> None:
        missing_time = evaluate_controlled_execution(
            dataclasses.replace(self.input, trusted_time=None)
        )
        self.assertEqual(missing_time.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_PRECONDITION_FAILED,
            missing_time.precondition_result.failure_classifications,
        )
        self.assertIn(
            TRUST_REASON_TRUSTED_TIME_MISSING,
            missing_time.precondition_result.reason_codes,
        )

        missing_store = evaluate_controlled_execution(
            dataclasses.replace(self.input, trust_store=None)
        )
        self.assertEqual(missing_store.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            "v03.trust.configuration_missing",
            missing_store.precondition_result.reason_codes,
        )

    def test_tampered_trusted_time_and_evaluation_mismatch_are_rejected(self) -> None:
        tampered_time = dataclasses.replace(
            self.input.trusted_time, timestamp=LATER
        )
        report = evaluate_controlled_execution(
            dataclasses.replace(self.input, trusted_time=tampered_time)
        )
        self.assertEqual(report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_PRECONDITION_FAILED,
            report.precondition_result.failure_classifications,
        )
        self.assertIn(
            TRUST_REASON_ARTIFACT_MODIFIED,
            report.precondition_result.reason_codes,
        )

        mismatch = evaluate_controlled_execution(
            dataclasses.replace(self.input, evaluation_time=LATER)
        )
        self.assertIn(
            TRUST_REASON_TRUSTED_TIME_MISMATCH,
            mismatch.precondition_result.reason_codes,
        )
        self.assertIn(
            FAILURE_PRECONDITION_FAILED,
            mismatch.precondition_result.failure_classifications,
        )

    def test_future_dated_and_inconsistent_authorization_timestamps_rejected(self) -> None:
        future = build_execution_case(
            authorization_overrides={
                "created_at": LATER,
                "issued_at": LATER,
                "valid_from": LATER,
                "expires_at": "2026-10-22T14:00:00Z",
            }
        )
        report = evaluate_controlled_execution(future["input"])
        self.assertEqual(report.outcome_classification, OUTCOME_AWAITING_APPROVAL)
        self.assertIn(
            FAILURE_APPROVAL_PENDING,
            report.precondition_result.failure_classifications,
        )
        self.assertIn("approval.future_dated", report.precondition_result.reason_codes)
        self.assertIn(
            TRUST_REASON_AUTH_TIME_INCONSISTENT,
            report.precondition_result.reason_codes,
        )

        inconsistent = build_execution_authorization(
            self.request,
            self.base["plan"],
            status=APPROVAL_APPROVED,
            created_at=NOW,
            issued_at=NEXT,
            valid_from=NEXT,
            expires_at=LATER,
        )
        validation = validate_execution_authorization(inconsistent)
        self.assertFalse(validation.valid)
        self.assertIn("execution.timestamp_invalid", validation.reason_codes)

        missing_issued = build_execution_authorization(
            self.request,
            self.base["plan"],
            status=APPROVAL_APPROVED,
            valid_from=NOW,
            expires_at=LATER,
        )
        self.assertFalse(validate_execution_authorization(missing_issued).valid)

    def test_clock_assumption_cannot_be_weakened_to_caller_time(self) -> None:
        forged = seal_execution_authorization(
            dataclasses.replace(self.authorization, clock_assumption="caller_supplied")
        )
        validation = validate_execution_authorization(forged)
        self.assertFalse(validation.valid)
        self.assertIn("execution.field_invalid", validation.reason_codes)

    def test_missing_or_forged_artifact_provenance_fails_closed(self) -> None:
        missing = evaluate_controlled_execution(
            dataclasses.replace(self.input, provenance_envelopes=())
        )
        self.assertEqual(missing.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            "v03.provenance.missing", missing.precondition_result.reason_codes
        )
        self.assertIn(
            FAILURE_READINESS_NOT_READY,
            missing.precondition_result.failure_classifications,
        )

        evidence_envelope = next(
            envelope
            for envelope in self.input.provenance_envelopes
            if getattr(envelope, "artifact_kind", None) == "evidence_bundle"
        )
        forged_envelope = dataclasses.replace(
            evidence_envelope, signature="0" * 64
        )
        forged_envelopes = tuple(
            forged_envelope
            if envelope is evidence_envelope
            else envelope
            for envelope in self.input.provenance_envelopes
        )
        forged = evaluate_controlled_execution(
            dataclasses.replace(
                self.input, provenance_envelopes=forged_envelopes
            )
        )
        self.assertEqual(forged.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            "v03.provenance.signature_invalid",
            forged.precondition_result.reason_codes,
        )

    def test_revoked_and_expired_approvals_emit_v03_reasons(self) -> None:
        revoked_case = build_execution_case(
            authorization_status=APPROVAL_REVOKED,
            authorization_overrides={
                "revoked": True,
                "revoked_at": NOW,
                "revocation_reason": "synthetic revocation",
            },
        )
        revoked_report = evaluate_controlled_execution(revoked_case["input"])
        self.assertEqual(revoked_report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_APPROVAL_REVOKED,
            revoked_report.precondition_result.failure_classifications,
        )
        self.assertIn(
            TRUST_REASON_AUTH_REVOKED,
            revoked_report.precondition_result.reason_codes,
        )

        expired_report = evaluate_controlled_execution(
            dataclasses.replace(self.input, evaluation_time="2026-10-22T13:00:01Z")
        )
        self.assertIn(
            FAILURE_APPROVAL_EXPIRED,
            expired_report.precondition_result.failure_classifications,
        )
        self.assertIn(
            TRUST_REASON_AUTH_EXPIRED,
            expired_report.precondition_result.reason_codes,
        )


class HostAuthorizationContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = build_execution_case()
        self.input = self.base["input"]
        self.provenance = self.base["provenance"]
        self.approval = self.input.approval
        if isinstance(self.approval, Mapping):
            self.approval_id = self.approval.get("approval_id")
        else:
            self.approval_id = getattr(self.approval, "approval_id", None)
        decision = self.base["policy_decision"]
        self.host_auth = self._host_auth(
            policy_id=decision.policy_id,
            policy_version=decision.policy_version,
            evidence_bundle_id=self.base["readiness_built"]["bundle"].bundle_id,
            evidence_digest=self.base["readiness_built"]["bundle"].digest,
            readiness_assessment_id=self.base["assessment"].assessment_id,
            readiness_assessment_digest=self.base["assessment"].assessment_digest,
        )
        self.signed = sign_host_access_authorization(
            self.host_auth, provider=self.provenance["signer"]
        )

    def _host_auth(self, **overrides):
        defaults = {
            "authorization_id": "host-auth-001",
            "request_id": "host-request-001",
            "operation": "read_snapshot",
            "scope": "host_read_only_inventory",
            "policy_id": self.base["policy_decision"].policy_id,
            "policy_version": self.base["policy_decision"].policy_version,
            "approval_id": self.approval_id,
            "evidence_bundle_id": self.base["request"].evidence_bundle_id,
            "evidence_digest": self.base["request"].evidence_digest,
            "readiness_assessment_id": self.base["request"].readiness_assessment_id,
            "readiness_assessment_digest": self.base["request"].readiness_assessment_digest,
            "issued_at": NOW,
            "valid_from": NOW,
            "expires_at": LATER,
            "time_source": "synthetic_test_clock",
        }
        defaults.update(overrides)
        return HostAccessAuthorization(**defaults)

    def _verify_kwargs(self, signed, **overrides):
        values = {
            "trust_store": self.input.trust_store,
            "evaluation_time": NOW,
            "trusted_time": self.input.trusted_time,
            "expected_request_id": signed.request_id,
            "operation": signed.operation,
            "scope": signed.scope,
            "policy_id": signed.policy_id,
            "policy_version": signed.policy_version,
            "approval": self.approval,
            "evidence_bundle_id": signed.evidence_bundle_id,
            "evidence_digest": signed.evidence_digest,
            "readiness_assessment_id": signed.readiness_assessment_id,
            "readiness_assessment_digest": signed.readiness_assessment_digest,
        }
        values.update(overrides)
        return values

    def test_signed_host_authorization_contract_verifies_but_never_enables_host_access(self) -> None:
        result = verify_host_access_authorization(
            self.signed, **self._verify_kwargs(self.signed)
        )

        self.assertTrue(result.valid)
        self.assertTrue(result.integrity_verified)
        self.assertTrue(result.signature_verified)
        self.assertTrue(result.authenticity_verified)
        self.assertFalse(result.authorization_granted)
        self.assertFalse(result.host_access_performed)
        self.assertFalse(result.grants_hardware_access)
        self.assertFalse(result.real_execution_available)
        self.assertEqual(result.metadata["contract_scope"], "offline_verification_only")

    def test_caller_supplied_booleans_never_authorize_host_access(self) -> None:
        self.assertFalse(
            AcquisitionPolicy(
                allow_host_device_access=True,
                approval_reference="caller-supplied-approval",
            ).host_access_approved()
        )
        result = verify_host_access_authorization(
            True, **self._verify_kwargs(self.signed)
        )
        self.assertFalse(result.valid)
        self.assertIn(
            TRUST_REASON_HOST_AUTH_BOOLEAN_NOT_SUFFICIENT, result.reason_codes
        )
        self.assertFalse(result.authorization_granted)

    def test_scope_policy_and_time_source_mismatches_are_rejected(self) -> None:
        scope_result = verify_host_access_authorization(
            self.signed,
            **self._verify_kwargs(self.signed, scope="different_scope"),
        )
        self.assertFalse(scope_result.valid)
        self.assertIn(TRUST_REASON_HOST_AUTH_SCOPE_MISMATCH, scope_result.reason_codes)

        wrong_source = self._host_auth(time_source="configured_trusted_clock")
        signed_wrong_source = sign_host_access_authorization(
            wrong_source, provider=self.provenance["signer"]
        )
        source_result = verify_host_access_authorization(
            signed_wrong_source,
            **self._verify_kwargs(
                signed_wrong_source, trusted_time=self.input.trusted_time
            ),
        )
        self.assertFalse(source_result.valid)
        self.assertIn(
            TRUST_REASON_HOST_AUTH_TIME_SOURCE_MISMATCH,
            source_result.reason_codes,
        )

    def test_approval_identity_and_scope_mismatches_are_rejected(self) -> None:
        wrong_approval = sign_host_access_authorization(
            self._host_auth(approval_id="different-approval"),
            provider=self.provenance["signer"],
        )
        result = verify_host_access_authorization(
            wrong_approval, **self._verify_kwargs(wrong_approval)
        )
        self.assertFalse(result.valid)
        self.assertIn(
            TRUST_REASON_HOST_AUTH_APPROVAL_MISMATCH, result.reason_codes
        )

        missing_approval = verify_host_access_authorization(
            self.signed, **self._verify_kwargs(self.signed, approval=None)
        )
        self.assertFalse(missing_approval.valid)
        self.assertIn(
            TRUST_REASON_HOST_AUTH_APPROVAL_MISMATCH,
            missing_approval.reason_codes,
        )

    def test_revoked_and_expired_host_authorizations_are_rejected(self) -> None:
        revoked = sign_host_access_authorization(
            self._host_auth(
                status="revoked", revoked=True, revoked_at=NOW
            ),
            provider=self.provenance["signer"],
        )
        revoked_result = verify_host_access_authorization(
            revoked, **self._verify_kwargs(revoked)
        )
        self.assertFalse(revoked_result.valid)
        self.assertIn(TRUST_REASON_HOST_AUTH_REVOKED, revoked_result.reason_codes)

        expired = sign_host_access_authorization(
            self._host_auth(expires_at=NEXT),
            provider=self.provenance["signer"],
        )
        later_trusted_time = sign_test_trusted_time(
            LATER, signer=self.provenance["signer"]
        )
        expired_result = verify_host_access_authorization(
            expired,
            **self._verify_kwargs(
                expired,
                evaluation_time=LATER,
                trusted_time=later_trusted_time,
            ),
        )
        self.assertFalse(expired_result.valid)
        self.assertIn(TRUST_REASON_HOST_AUTH_EXPIRED, expired_result.reason_codes)

    def test_unsigned_or_tampered_host_authorization_is_rejected(self) -> None:
        unsigned = dataclasses.replace(self.signed, provenance=None)
        unsigned_result = verify_host_access_authorization(
            unsigned, **self._verify_kwargs(unsigned)
        )
        self.assertFalse(unsigned_result.valid)
        self.assertIn(TRUST_REASON_SIGNATURE_MALFORMED, unsigned_result.reason_codes)

        tampered = dataclasses.replace(self.signed, scope="tampered_scope")
        tampered_result = verify_host_access_authorization(
            tampered, **self._verify_kwargs(tampered)
        )
        self.assertFalse(tampered_result.valid)
        self.assertIn(TRUST_REASON_ARTIFACT_MODIFIED, tampered_result.reason_codes)
        self.assertFalse(tampered_result.authorization_granted)


if __name__ == "__main__":
    unittest.main()
