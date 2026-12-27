"""R3.5 deterministic synthetic attestation and evidence-validation tests."""

import copy
import dataclasses
import json
import unittest

from batteryos.acquisition_session import orchestrate_simulated_session
from batteryos.attestation import (
    EVIDENCE_ATTESTATION_SCOPE,
    EVIDENCE_CONFLICTING_IDENTITY,
    EVIDENCE_DIGEST_MISMATCH,
    EVIDENCE_DUPLICATE_RECORD,
    EVIDENCE_FORGED_TRUST_CLAIM,
    EVIDENCE_FUTURE_HARDWARE_ATTESTATION_REQUIRED,
    EVIDENCE_INCOMPLETE,
    EVIDENCE_INVALID_MALFORMED,
    EVIDENCE_INVALID_PROVENANCE,
    EVIDENCE_MISSING_RECORD,
    EVIDENCE_RESOURCE_LIMIT_EXCEEDED,
    EVIDENCE_STALE_OR_INCONSISTENT,
    EVIDENCE_UNVERIFIABLE,
    EVIDENCE_VALID_SYNTHETIC,
    EvidenceAttestation,
    EvidenceBundle,
    EvidenceClaim,
    EvidenceLimits,
    EvidenceLimitError,
    EvidenceValidationResult,
    SyntheticEvidenceRecord,
    build_evidence_bundle,
    canonical_json_text,
    collect_evidence_from_session,
    compute_evidence_digest,
    create_evidence_attestation,
    evidence_attestation_to_json,
    evidence_bundle_from_json,
    evidence_bundle_to_json,
    evidence_claim_to_json,
    evidence_record_to_json,
    evidence_validation_result_to_json,
    seal_evidence_bundle,
    validate_evidence_attestation,
    validate_evidence_bundle,
)
from tests.test_acquisition_simulator_session import (
    NEXT,
    NOW,
    build_case,
    health_request,
    make_config,
    make_request,
    make_session_request,
)


def make_result(requests=None, config_overrides=None):
    case = build_case()
    config = make_config(**(config_overrides or {}))
    effective_requests = [make_request()] if requests is None else list(requests)
    return orchestrate_simulated_session(
        make_session_request(effective_requests),
        config,
        case["reader"],
    )


def make_bundle(result=None, *, bundle_id="evidence-bundle-1"):
    return collect_evidence_from_session(
        result or make_result(), bundle_id=bundle_id
    )


def reseal(bundle):
    return seal_evidence_bundle(bundle)


class R35AttestationEvidenceTests(unittest.TestCase):
    def test_valid_collection_digest_validation_and_serialization(self):
        result = make_result()
        bundle = make_bundle(result)
        self.assertEqual(bundle.bundle_id, "evidence-bundle-1")
        self.assertEqual(bundle.session_id, result.session_id)
        self.assertEqual(len(bundle.records), 1)
        self.assertEqual(bundle.records[0].provenance, "synthetic")
        self.assertEqual(bundle.expected_record_count, 1)
        self.assertEqual(bundle.expected_record_ids, ("evidence-1",))
        self.assertIsNotNone(bundle.digest)
        self.assertEqual(bundle.digest, compute_evidence_digest(bundle))
        self.assertEqual(len(bundle.digest), 64)
        self.assertFalse(bundle.authenticity_verified)
        self.assertFalse(bundle.hardware_attestation_available)

        validation = validate_evidence_bundle(bundle)
        self.assertTrue(validation.valid)
        self.assertEqual(validation.classification, EVIDENCE_VALID_SYNTHETIC)
        self.assertTrue(validation.integrity_verified)
        self.assertFalse(validation.authenticity_verified)
        self.assertFalse(validation.hardware_attestation_available)
        self.assertEqual(validation.actual_digest, bundle.digest)
        self.assertEqual(validation.claim_traces[0].claim_type, "synthetic_measurement")
        self.assertTrue(all(trace.complete for trace in validation.claim_traces))
        self.assertIn("evidence.valid_synthetic", validation.reason_codes)
        self.assertFalse(validation.hardware_observed)
        self.assertFalse(validation.trusted_host_observation)
        self.assertTrue(validation.simulated)
        self.assertTrue(validation.offline_only)

        for model in (bundle, bundle.records[0], bundle.claims[0], validation):
            for name, expected in (
                ("hardware_observed", False),
                ("hardware_validated", False),
                ("host_access_performed", False),
                ("trusted_host_observation", False),
                ("read_only", True),
                ("advisory_only", True),
                ("execution_performed", False),
            ):
                self.assertIs(getattr(model, name), expected, name)
                self.assertIs(model.to_dict()[name], expected, name)

        repeated = make_bundle(make_result())
        self.assertEqual(repeated.to_dict(), bundle.to_dict())
        bundle_json = evidence_bundle_to_json(bundle)
        self.assertEqual(bundle_json, evidence_bundle_to_json(bundle))
        self.assertTrue(bundle_json.endswith("\n"))
        loaded = evidence_bundle_from_json(bundle_json)
        self.assertTrue(loaded.valid)
        self.assertEqual(loaded.classification, EVIDENCE_VALID_SYNTHETIC)
        self.assertEqual(loaded.actual_digest, bundle.digest)
        parsed = json.loads(bundle_json)
        self.assertEqual(parsed["digest"], bundle.digest)
        self.assertFalse(parsed["authenticity_verified"])
        self.assertFalse(parsed["hardware_observed"])
        record_text = evidence_record_to_json(bundle.records[0])
        self.assertEqual(
            json.loads(record_text)["evidence_id"], bundle.records[0].evidence_id
        )
        claim_text = evidence_claim_to_json(bundle.claims[0])
        self.assertEqual(
            json.loads(claim_text)["claim_id"], bundle.claims[0].claim_id
        )
        result_text = evidence_validation_result_to_json(validation)
        self.assertEqual(
            json.loads(result_text)["classification"], EVIDENCE_VALID_SYNTHETIC
        )
        self.assertEqual(validation.claim_traces[0].to_dict()["claim_id"], "claim-1")

    def test_incomplete_failed_empty_cancelled_and_r31_session_collection(self):
        partial = make_result(
            [make_request(request_id="request-good"), health_request()]
        )
        self.assertEqual(partial.status, "partial")
        partial_bundle = make_bundle(partial)
        self.assertEqual(len(partial_bundle.records), 1)
        partial_validation = validate_evidence_bundle(partial_bundle)
        self.assertEqual(partial_validation.classification, EVIDENCE_INCOMPLETE)
        self.assertFalse(partial_validation.valid)
        self.assertIn("evidence.incomplete_session", partial_validation.reason_codes)

        failed = make_result([health_request()])
        failed_bundle = make_bundle(failed)
        self.assertEqual(failed_bundle.records, ())
        failed_validation = validate_evidence_bundle(failed_bundle)
        self.assertEqual(failed_validation.classification, EVIDENCE_INVALID_MALFORMED)
        self.assertIn("evidence.failed_session_outcome", failed_validation.reason_codes)
        self.assertFalse(failed_validation.valid)

        empty = make_result([])
        empty_bundle = make_bundle(empty)
        empty_validation = validate_evidence_bundle(empty_bundle)
        self.assertEqual(empty_validation.classification, EVIDENCE_INCOMPLETE)
        self.assertIn("evidence.no_records", empty_validation.reason_codes)

        cancelled = make_result(
            [
                make_request(request_id="request-a", request_timestamp=NOW),
                make_request(request_id="request-b", request_timestamp=NEXT),
            ],
            {"cancel_after_requests": 1},
        )
        self.assertEqual(cancelled.status, "cancelled")
        cancelled_bundle = make_bundle(cancelled)
        cancelled_validation = validate_evidence_bundle(cancelled_bundle)
        self.assertEqual(cancelled_validation.classification, EVIDENCE_INCOMPLETE)
        self.assertEqual(len(cancelled_bundle.records), 1)

        valid_result = make_result()
        contract_session = valid_result.acquisition_session
        self.assertIsNotNone(contract_session)
        from_session = collect_evidence_from_session(
            contract_session, bundle_id="session-bundle-1"
        )
        from_session_validation = validate_evidence_bundle(from_session)
        self.assertTrue(from_session_validation.valid)
        self.assertEqual(
            from_session_validation.classification, EVIDENCE_VALID_SYNTHETIC
        )
        self.assertEqual(from_session.source_kind, "acquisition_session")
        self.assertEqual(len(from_session.records), 1)

        non_synthetic = dataclasses.replace(contract_session, capture_origin="fixture")
        non_synthetic_bundle = collect_evidence_from_session(
            non_synthetic, bundle_id="non-synthetic-bundle"
        )
        self.assertEqual(non_synthetic_bundle.records, ())
        non_synthetic_validation = validate_evidence_bundle(non_synthetic_bundle)
        self.assertEqual(
            non_synthetic_validation.classification, EVIDENCE_INVALID_PROVENANCE
        )
        self.assertIn("evidence.source_not_simulated", non_synthetic_validation.reason_codes)

        from batteryos.acquisition_contract.models import AcquisitionSession

        invalid_session = AcquisitionSession(
            session_id="invalid-session", capture_origin="synthetic", status="complete"
        )
        invalid_bundle = collect_evidence_from_session(
            invalid_session, bundle_id="invalid-session-bundle"
        )
        invalid_validation = validate_evidence_bundle(invalid_bundle)
        self.assertEqual(invalid_validation.classification, EVIDENCE_INVALID_MALFORMED)
        self.assertIn("evidence.source_session_invalid", invalid_validation.reason_codes)
        self.assertFalse(invalid_validation.valid)

    def test_tampering_digest_mismatch_missing_digest_and_future_authenticity(self):
        bundle = make_bundle()
        record = bundle.records[0]
        tampered_record = dataclasses.replace(record, value=99.0)
        tampered = dataclasses.replace(bundle, records=(tampered_record,))
        validation = validate_evidence_bundle(tampered)
        self.assertFalse(validation.valid)
        self.assertEqual(validation.classification, EVIDENCE_DIGEST_MISMATCH)
        self.assertFalse(validation.integrity_verified)
        self.assertFalse(validation.authenticity_verified)
        self.assertIn("evidence.digest_mismatch", validation.reason_codes)

        bad_digest = dataclasses.replace(bundle, digest="0" * 64)
        validation = validate_evidence_bundle(bad_digest)
        self.assertEqual(validation.classification, EVIDENCE_DIGEST_MISMATCH)
        self.assertFalse(validation.integrity_verified)

        missing_digest = dataclasses.replace(bundle, digest=None)
        validation = validate_evidence_bundle(missing_digest)
        self.assertEqual(validation.classification, EVIDENCE_UNVERIFIABLE)
        self.assertFalse(validation.integrity_verified)
        self.assertIn("evidence.digest_missing", validation.reason_codes)

        expected_wrong = validate_evidence_bundle(bundle, expected_digest="1" * 64)
        self.assertEqual(expected_wrong.classification, EVIDENCE_DIGEST_MISMATCH)
        self.assertFalse(expected_wrong.integrity_verified)
        self.assertIn("evidence.expected_digest_mismatch", expected_wrong.reason_codes)

        expected_invalid = validate_evidence_bundle(bundle, expected_digest="not-a-digest")
        self.assertEqual(expected_invalid.classification, EVIDENCE_INVALID_MALFORMED)

        future = validate_evidence_bundle(bundle, require_authenticity=True)
        self.assertFalse(future.valid)
        self.assertEqual(
            future.classification, EVIDENCE_FUTURE_HARDWARE_ATTESTATION_REQUIRED
        )
        self.assertTrue(future.integrity_verified)
        self.assertFalse(future.authenticity_verified)
        self.assertFalse(future.hardware_attestation_available)
        self.assertIn(
            "evidence.future_hardware_attestation_required", future.reason_codes
        )

        resealed = seal_evidence_bundle(tampered)
        resealed_validation = validate_evidence_bundle(resealed)
        self.assertTrue(resealed_validation.valid)
        self.assertEqual(
            resealed_validation.classification, EVIDENCE_VALID_SYNTHETIC
        )
        self.assertTrue(resealed_validation.integrity_verified)
        self.assertFalse(resealed_validation.authenticity_verified)
        self.assertNotEqual(resealed_validation.actual_digest, bundle.digest)

    def test_missing_duplicated_records_claims_and_unknown_fields(self):
        bundle = make_bundle()
        missing = seal_evidence_bundle(
            dataclasses.replace(bundle, records=(), claims=())
        )
        validation = validate_evidence_bundle(missing)
        self.assertEqual(validation.classification, EVIDENCE_MISSING_RECORD)
        self.assertIn("evidence.missing_record", validation.reason_codes)
        self.assertFalse(validation.valid)

        duplicate = seal_evidence_bundle(
            dataclasses.replace(
                bundle,
                records=(bundle.records[0], bundle.records[0]),
            )
        )
        validation = validate_evidence_bundle(duplicate)
        self.assertEqual(validation.classification, EVIDENCE_DUPLICATE_RECORD)
        self.assertIn("evidence.duplicate_record", validation.reason_codes)

        missing_claim_bundle = seal_evidence_bundle(
            dataclasses.replace(
                bundle,
                claims=(
                    dataclasses.replace(
                        bundle.claims[0], evidence_ids=("missing-evidence",)
                    ),
                    *bundle.claims[1:],
                ),
            )
        )
        validation = validate_evidence_bundle(missing_claim_bundle)
        self.assertEqual(validation.classification, EVIDENCE_MISSING_RECORD)
        self.assertFalse(validation.claim_traces[0].complete)
        self.assertIn("evidence.missing_claim_evidence", validation.reason_codes)

        duplicate_claim_bundle = seal_evidence_bundle(
            dataclasses.replace(
                bundle, claims=(bundle.claims[0], bundle.claims[0])
            )
        )
        validation = validate_evidence_bundle(duplicate_claim_bundle)
        self.assertEqual(validation.classification, EVIDENCE_DUPLICATE_RECORD)
        self.assertIn("evidence.duplicate_claim", validation.reason_codes)

        bad_claim_type = seal_evidence_bundle(
            dataclasses.replace(
                bundle,
                claims=(
                    dataclasses.replace(
                        bundle.claims[0], claim_type="trusted_claim"
                    ),
                    *bundle.claims[1:],
                ),
            )
        )
        validation = validate_evidence_bundle(bad_claim_type)
        self.assertEqual(validation.classification, EVIDENCE_INVALID_MALFORMED)
        self.assertIn("evidence.claim_type_invalid", validation.reason_codes)

        extra_record = dataclasses.replace(
            bundle.records[0],
            evidence_id="evidence-extra",
            metric="battery_extra",
            timestamp=NEXT,
        )
        unexpected = seal_evidence_bundle(
            dataclasses.replace(
                bundle, records=(*bundle.records, extra_record)
            )
        )
        validation = validate_evidence_bundle(unexpected)
        self.assertEqual(validation.classification, EVIDENCE_STALE_OR_INCONSISTENT)
        self.assertIn("evidence.unexpected_record", validation.reason_codes)

        payload = bundle.to_dict()
        payload["unknown_field"] = True
        validation = validate_evidence_bundle(payload)
        self.assertEqual(validation.classification, EVIDENCE_INVALID_MALFORMED)

        record_payload = bundle.to_dict()
        record_payload["records"][0]["unknown_record_field"] = True
        validation = validate_evidence_bundle(record_payload)
        self.assertEqual(validation.classification, EVIDENCE_INVALID_MALFORMED)

        claim_payload = bundle.to_dict()
        claim_payload["claims"][0]["unknown_claim_field"] = True
        validation = validate_evidence_bundle(claim_payload)
        self.assertEqual(validation.classification, EVIDENCE_INVALID_MALFORMED)

    def test_conflicting_identities_stale_records_invalid_provenance_and_forged_claims(self):
        bundle = make_bundle()
        record = bundle.records[0]
        second_id = dataclasses.replace(record, evidence_id="evidence-2")
        two_record_base = dataclasses.replace(
            bundle,
            expected_record_count=2,
            expected_record_ids=("evidence-1", "evidence-2"),
        )

        conflicting_source = seal_evidence_bundle(
            dataclasses.replace(
                two_record_base,
                records=(
                    record,
                    dataclasses.replace(second_id, device_id="other-device"),
                ),
            )
        )
        validation = validate_evidence_bundle(conflicting_source)
        self.assertEqual(validation.classification, EVIDENCE_CONFLICTING_IDENTITY)
        self.assertIn("evidence.conflicting_source_identity", validation.reason_codes)

        conflicting_value = seal_evidence_bundle(
            dataclasses.replace(
                two_record_base,
                records=(record, dataclasses.replace(second_id, value=99.0)),
            )
        )
        validation = validate_evidence_bundle(conflicting_value)
        self.assertEqual(validation.classification, EVIDENCE_CONFLICTING_IDENTITY)
        self.assertIn(
            "evidence.conflicting_measurement_identity", validation.reason_codes
        )

        duplicate_value = seal_evidence_bundle(
            dataclasses.replace(
                two_record_base, records=(record, second_id)
            )
        )
        validation = validate_evidence_bundle(duplicate_value)
        self.assertEqual(validation.classification, EVIDENCE_DUPLICATE_RECORD)
        self.assertIn("evidence.duplicate_measurement", validation.reason_codes)

        stale_record = seal_evidence_bundle(
            dataclasses.replace(
                bundle,
                records=(
                    dataclasses.replace(
                        record, timestamp="2026-10-22T16:00:00Z"
                    ),
                ),
            )
        )
        validation = validate_evidence_bundle(stale_record)
        self.assertEqual(validation.classification, EVIDENCE_STALE_OR_INCONSISTENT)
        self.assertIn(
            "evidence.timestamp_out_of_session_bounds", validation.reason_codes
        )

        bad_bounds = seal_evidence_bundle(
            dataclasses.replace(
                bundle,
                session_start_timestamp=NEXT,
                session_end_timestamp=NOW,
            )
        )
        validation = validate_evidence_bundle(bad_bounds)
        self.assertEqual(validation.classification, EVIDENCE_STALE_OR_INCONSISTENT)
        self.assertIn("evidence.session_bounds_invalid", validation.reason_codes)

        bad_success = seal_evidence_bundle(
            dataclasses.replace(bundle, source_session_success=False)
        )
        validation = validate_evidence_bundle(bad_success)
        self.assertEqual(validation.classification, EVIDENCE_STALE_OR_INCONSISTENT)
        self.assertIn("evidence.source_success_inconsistent", validation.reason_codes)

        bad_provenance = seal_evidence_bundle(
            dataclasses.replace(
                bundle,
                records=(
                    dataclasses.replace(record, provenance="kernel_reported"),
                ),
            )
        )
        validation = validate_evidence_bundle(bad_provenance)
        self.assertEqual(validation.classification, EVIDENCE_INVALID_PROVENANCE)
        self.assertIn("evidence.invalid_provenance", validation.reason_codes)
        self.assertFalse(validation.valid)

        forged_bundle = seal_evidence_bundle(
            dataclasses.replace(bundle, metadata={"trusted": True})
        )
        validation = validate_evidence_bundle(forged_bundle)
        self.assertEqual(validation.classification, EVIDENCE_FORGED_TRUST_CLAIM)
        self.assertIn("evidence.forged_trust_claim", validation.reason_codes)
        self.assertFalse(validation.authenticity_verified)
        self.assertFalse(validation.hardware_observed)

        forged_record = seal_evidence_bundle(
            dataclasses.replace(
                bundle,
                records=(
                    dataclasses.replace(
                        record, metadata={"hardware_observed": True}
                    ),
                ),
            )
        )
        validation = validate_evidence_bundle(forged_record)
        self.assertEqual(validation.classification, EVIDENCE_FORGED_TRUST_CLAIM)

        forged_flags = bundle.to_dict()
        forged_flags["hardware_observed"] = True
        validation = validate_evidence_bundle(forged_flags)
        self.assertEqual(validation.classification, EVIDENCE_FORGED_TRUST_CLAIM)
        self.assertFalse(validation.hardware_observed)
        self.assertFalse(validation.valid)

    def test_malformed_serialization_limits_and_collection_promotion_guards(self):
        for malformed in ("{bad json", "", '{"digest": NaN}'):
            with self.subTest(malformed=malformed):
                result = evidence_bundle_from_json(malformed)
                self.assertFalse(result.valid)
                self.assertEqual(result.classification, EVIDENCE_INVALID_MALFORMED)

        bundle = make_bundle()
        payload = bundle.to_dict()
        payload["digest_algorithm"] = "sha512"
        validation = validate_evidence_bundle(payload)
        self.assertEqual(validation.classification, EVIDENCE_INVALID_MALFORMED)
        self.assertIn("evidence.digest_algorithm_invalid", validation.reason_codes)

        payload = bundle.to_dict()
        payload["read_only"] = False
        validation = validate_evidence_bundle(payload)
        self.assertEqual(validation.classification, EVIDENCE_INVALID_MALFORMED)
        self.assertIn("safety.flag_invalid", validation.reason_codes)

        payload = bundle.to_dict()
        payload["claims"] = "bad"
        validation = validate_evidence_bundle(payload)
        self.assertEqual(validation.classification, EVIDENCE_INVALID_MALFORMED)

        resource = validate_evidence_bundle(
            bundle, limits=EvidenceLimits(max_records=0)
        )
        self.assertEqual(resource.classification, EVIDENCE_RESOURCE_LIMIT_EXCEEDED)
        self.assertFalse(resource.valid)
        self.assertIn("evidence.record_limit_exceeded", resource.reason_codes)

        resource_bytes = validate_evidence_bundle(
            bundle, limits=EvidenceLimits(max_bundle_bytes=10)
        )
        self.assertEqual(
            resource_bytes.classification, EVIDENCE_RESOURCE_LIMIT_EXCEEDED
        )
        self.assertIn("evidence.bundle_limit_exceeded", resource_bytes.reason_codes)

        resource_metadata = validate_evidence_bundle(
            bundle, limits=EvidenceLimits(max_metadata_size=1)
        )
        self.assertEqual(
            resource_metadata.classification, EVIDENCE_RESOURCE_LIMIT_EXCEEDED
        )

        with self.assertRaises(EvidenceLimitError):
            build_evidence_bundle(
                bundle.records,
                bundle.claims,
                limits=EvidenceLimits(max_records=0),
            )
        with self.assertRaises(EvidenceLimitError):
            build_evidence_bundle(
                bundle.records,
                bundle.claims,
                limits=EvidenceLimits(max_bundle_bytes=10),
            )

        result = make_result()
        failed_outcome = dataclasses.replace(result.outcomes[0], success=False)
        tampered_result = dataclasses.replace(
            result, outcomes=(failed_outcome,)
        )
        tampered_bundle = collect_evidence_from_session(
            tampered_result, bundle_id="tampered-result-bundle"
        )
        self.assertEqual(tampered_bundle.records, ())
        self.assertFalse(tampered_bundle.source_collection_valid)
        self.assertIn(
            "evidence.failed_read_measurement_rejected",
            tampered_bundle.collection_issue_codes,
        )
        tampered_validation = validate_evidence_bundle(tampered_bundle)
        self.assertFalse(tampered_validation.valid)
        self.assertEqual(
            tampered_validation.classification, EVIDENCE_INVALID_MALFORMED
        )
        self.assertIn(
            "evidence.failed_read_measurement_rejected",
            tampered_validation.reason_codes,
        )

        unsimulated_result = dataclasses.replace(result)
        object.__setattr__(unsimulated_result, "simulated", False)
        unsimulated_bundle = collect_evidence_from_session(
            unsimulated_result, bundle_id="unsimulated-bundle"
        )
        self.assertEqual(unsimulated_bundle.records, ())
        self.assertFalse(unsimulated_bundle.source_simulated)
        unsimulated_validation = validate_evidence_bundle(unsimulated_bundle)
        self.assertEqual(
            unsimulated_validation.classification, EVIDENCE_INVALID_PROVENANCE
        )
        self.assertFalse(unsimulated_validation.valid)

    def test_integrity_only_attestation_validation_and_limitations(self):
        bundle = make_bundle()
        attestation = create_evidence_attestation(
            bundle, attestation_id="attestation-1", issuer_label="synthetic-label"
        )
        self.assertEqual(attestation.scope, EVIDENCE_ATTESTATION_SCOPE)
        self.assertEqual(attestation.evidence_digest, bundle.digest)
        self.assertTrue(attestation.integrity_only)
        self.assertFalse(attestation.authenticity_verified)
        self.assertFalse(attestation.hardware_attestation_available)
        validation = validate_evidence_attestation(attestation, bundle)
        self.assertTrue(validation.valid)
        self.assertEqual(validation.classification, EVIDENCE_VALID_SYNTHETIC)
        self.assertTrue(validation.integrity_verified)
        self.assertFalse(validation.authenticity_verified)
        self.assertFalse(validation.hardware_attestation_available)
        self.assertEqual(validation.attestation_id, "attestation-1")
        self.assertIn("evidence.valid_synthetic", validation.reason_codes)

        for model in (attestation, validation):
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
            ):
                self.assertIs(getattr(model, name), expected, name)
        att_text = evidence_attestation_to_json(attestation)
        self.assertTrue(att_text.endswith("\n"))
        self.assertEqual(
            json.loads(att_text)["evidence_digest"], bundle.digest
        )

        tampered_record = dataclasses.replace(bundle.records[0], value=99.0)
        tampered_bundle = seal_evidence_bundle(
            dataclasses.replace(bundle, records=(tampered_record,))
        )
        tampered_validation = validate_evidence_attestation(
            attestation, tampered_bundle
        )
        self.assertEqual(
            tampered_validation.classification, EVIDENCE_DIGEST_MISMATCH
        )
        self.assertFalse(tampered_validation.valid)
        self.assertFalse(tampered_validation.integrity_verified)

        wrong_bundle = validate_evidence_attestation(
            dataclasses.replace(attestation, bundle_id="other-bundle"),
            bundle,
        )
        self.assertEqual(
            wrong_bundle.classification, EVIDENCE_CONFLICTING_IDENTITY
        )
        self.assertFalse(wrong_bundle.valid)

        wrong_digest = validate_evidence_attestation(
            dataclasses.replace(attestation, evidence_digest="2" * 64),
            bundle,
        )
        self.assertEqual(wrong_digest.classification, EVIDENCE_DIGEST_MISMATCH)

        wrong_scope = validate_evidence_attestation(
            dataclasses.replace(attestation, scope="hardware_authenticity"),
            bundle,
        )
        self.assertEqual(wrong_scope.classification, EVIDENCE_INVALID_MALFORMED)
        self.assertFalse(wrong_scope.valid)

        forged_attestation = validate_evidence_attestation(
            dataclasses.replace(attestation, metadata={"trusted": True}),
            bundle,
        )
        self.assertEqual(
            forged_attestation.classification, EVIDENCE_FORGED_TRUST_CLAIM
        )
        self.assertFalse(forged_attestation.valid)
        self.assertFalse(forged_attestation.authenticity_verified)

        future = validate_evidence_attestation(
            attestation, bundle, require_authenticity=True
        )
        self.assertEqual(
            future.classification, EVIDENCE_FUTURE_HARDWARE_ATTESTATION_REQUIRED
        )
        self.assertFalse(future.valid)
        self.assertTrue(future.integrity_verified)
        self.assertFalse(future.authenticity_verified)
        self.assertFalse(future.hardware_attestation_available)

        att_payload = attestation.to_dict()
        att_payload["hardware_observed"] = True
        forged_flags = validate_evidence_attestation(att_payload, bundle)
        self.assertEqual(
            forged_flags.classification, EVIDENCE_FORGED_TRUST_CLAIM
        )
        self.assertFalse(forged_flags.hardware_observed)

        invalid_digest = validate_evidence_attestation(
            dataclasses.replace(attestation, evidence_digest="not-a-digest"),
            bundle,
        )
        self.assertEqual(
            invalid_digest.classification, EVIDENCE_INVALID_MALFORMED
        )

    def test_claim_traceability_immutability_strict_serialization_and_flags(self):
        bundle = make_bundle()
        validation = validate_evidence_bundle(bundle)
        self.assertEqual(
            [trace.claim_id for trace in validation.claim_traces],
            ["claim-1", "claim-completeness-1"],
        )
        self.assertTrue(all(trace.complete for trace in validation.claim_traces))
        self.assertEqual(
            validation.claim_traces[1].evidence_ids, ("evidence-1",)
        )
        self.assertEqual(
            validation.claim_traces[1].claim_type, "synthetic_completeness"
        )

        canonical = canonical_json_text(bundle)
        self.assertTrue(canonical.startswith("{"))
        self.assertNotIn(str(bundle.digest), canonical)
        self.assertEqual(canonical, canonical_json_text(bundle))
        self.assertEqual(compute_evidence_digest(bundle), bundle.digest)
        changed = dataclasses.replace(bundle, metadata={"simulated": True, "x": 1})
        self.assertNotEqual(compute_evidence_digest(changed), bundle.digest)

        with self.assertRaises(TypeError):
            bundle.metadata["x"] = True
        record = bundle.records[0]
        with self.assertRaises(TypeError):
            record.metadata["x"] = True
        with self.assertRaises(TypeError):
            bundle.claims[0].metadata["x"] = True
        attestation = create_evidence_attestation(bundle, attestation_id="att-immutable")
        with self.assertRaises(TypeError):
            attestation.metadata["x"] = True
        with self.assertRaises(TypeError):
            validation.metadata["x"] = True

        exported = bundle.to_dict()
        exported["metadata"]["x"] = True
        exported["records"][0]["metadata"]["x"] = True
        self.assertNotIn("x", bundle.metadata)
        self.assertNotIn("x", record.metadata)
        defensive = copy.deepcopy(validation.to_dict())
        defensive["metadata"]["x"] = True
        self.assertNotIn("x", validation.metadata)
        self.assertEqual(
            evidence_bundle_to_json(bundle),
            evidence_bundle_to_json(bundle),
        )
        self.assertEqual(
            evidence_validation_result_to_json(validation),
            evidence_validation_result_to_json(validation),
        )
        self.assertTrue(
            evidence_validation_result_to_json(validation).endswith("\n")
        )
        self.assertFalse(json.loads(evidence_validation_result_to_json(validation))["valid"] is None)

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
                lambda **kw: EvidenceBundle(bundle_id="bad", **kw),
                lambda **kw: SyntheticEvidenceRecord(
                    evidence_id="bad",
                    session_id="bad",
                    device_id="bad",
                    source_id="bad",
                    metric="m",
                    timestamp=NOW,
                    **kw,
                ),
                lambda **kw: EvidenceClaim(
                    claim_id="bad",
                    claim_type="synthetic_measurement",
                    subject_id="bad",
                    **kw,
                ),
                lambda **kw: EvidenceAttestation(
                    attestation_id="bad",
                    bundle_id="bad",
                    evidence_digest="0" * 64,
                    **kw,
                ),
                lambda **kw: EvidenceValidationResult(
                    valid=False,
                    classification=EVIDENCE_INVALID_MALFORMED,
                    **kw,
                ),
            ):
                with self.assertRaises(TypeError):
                    factory(**{flag: True})

        malformed = validate_evidence_bundle(None)
        self.assertEqual(malformed.classification, EVIDENCE_INVALID_MALFORMED)
        malformed_attestation = validate_evidence_attestation(None, bundle)
        self.assertEqual(
            malformed_attestation.classification, EVIDENCE_INVALID_MALFORMED
        )
        with self.assertRaises(TypeError):
            collect_evidence_from_session(object())
        with self.assertRaises(TypeError):
            create_evidence_attestation(object())
        with self.assertRaises(TypeError):
            build_evidence_bundle([object()])
