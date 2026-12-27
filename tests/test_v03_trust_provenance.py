"""V0.3 authenticated provenance and signature-boundary tests."""

import dataclasses
import json
import unittest

from batteryos.attestation import validate_evidence_bundle
from batteryos.trust import (
    TRUST_REASON_ARTIFACT_MODIFIED,
    TRUST_REASON_CONFIGURATION_INVALID,
    TRUST_REASON_CONFIGURATION_MISSING,
    TRUST_REASON_IDENTITY_MISMATCH,
    TRUST_REASON_KEY_REVOKED,
    TRUST_REASON_KEY_UNKNOWN,
    TRUST_REASON_SIGNATURE_INVALID,
    TRUST_REASON_SIGNATURE_MALFORMED,
    TRUST_REASON_TRUSTED_TIME_INVALID,
    TRUST_REASON_TRUSTED_TIME_MISMATCH,
    TRUST_REASON_TRUSTED_TIME_MISSING,
    TrustedKeyStore,
    verify_evidence_bundle_provenance,
    verify_trusted_time,
)
from tests.test_acquisition_simulator_session import LATER, NOW
from tests.test_validation_readiness import build_readiness_case
from tests.v03_trust_support import (
    SYNTHETIC_TEST_KEY_ID,
    SYNTHETIC_TEST_KEY_MATERIAL,
    SYNTHETIC_TEST_SIGNER_IDENTITY,
    sign_test_evidence,
    sign_test_trusted_time,
    synthetic_test_key,
    synthetic_test_signer,
    synthetic_test_store,
)


class ProvenanceSignatureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.built = build_readiness_case()
        self.bundle = self.built["bundle"]
        self.key = synthetic_test_key()
        self.signer = synthetic_test_signer(self.key)
        self.store = synthetic_test_store((self.key,))
        self.envelope = sign_test_evidence(
            self.bundle,
            signer=self.signer,
            issued_at=NOW,
            expires_at=LATER,
        )

    def test_signed_evidence_separates_integrity_authenticity_and_authorization(self) -> None:
        result = verify_evidence_bundle_provenance(
            self.envelope,
            self.bundle,
            trust_store=self.store,
            evaluation_time=NOW,
            trusted_time_source="synthetic_test_clock",
        )

        self.assertTrue(result.valid)
        self.assertTrue(result.integrity_verified)
        self.assertTrue(result.signature_verified)
        self.assertTrue(result.authenticity_verified)
        self.assertFalse(result.authorization_granted)
        self.assertFalse(result.hardware_attestation_available)
        self.assertFalse(result.grants_hardware_access)
        self.assertFalse(result.real_execution_available)
        self.assertEqual(result.reason_codes, ())
        self.assertEqual(result.key_id, SYNTHETIC_TEST_KEY_ID)
        self.assertEqual(result.signer_identity, SYNTHETIC_TEST_SIGNER_IDENTITY)

        evidence_validation = validate_evidence_bundle(self.bundle)
        self.assertTrue(evidence_validation.valid)
        self.assertFalse(evidence_validation.authenticity_verified)

    def test_forged_signature_is_rejected(self) -> None:
        forged = dataclasses.replace(self.envelope, signature="0" * 64)

        result = verify_evidence_bundle_provenance(
            forged,
            self.bundle,
            trust_store=self.store,
            evaluation_time=NOW,
        )

        self.assertFalse(result.valid)
        self.assertFalse(result.authenticity_verified)
        self.assertIn(TRUST_REASON_SIGNATURE_INVALID, result.reason_codes)

    def test_unknown_key_is_rejected(self) -> None:
        unknown_key = synthetic_test_key(
            key_id="v03-unknown-key", signer_identity="unknown-signer"
        )
        envelope = sign_test_evidence(
            self.bundle,
            signer=synthetic_test_signer(unknown_key),
            issued_at=NOW,
        )

        result = verify_evidence_bundle_provenance(
            envelope,
            self.bundle,
            trust_store=self.store,
            evaluation_time=NOW,
        )

        self.assertFalse(result.valid)
        self.assertIn(TRUST_REASON_KEY_UNKNOWN, result.reason_codes)
        self.assertFalse(result.authenticity_verified)

    def test_revoked_key_and_identity_mismatch_are_rejected(self) -> None:
        revoked_key = synthetic_test_key(status="revoked")
        envelope = sign_test_evidence(
            self.bundle,
            signer=synthetic_test_signer(revoked_key),
            issued_at=NOW,
        )
        revoked_result = verify_evidence_bundle_provenance(
            envelope,
            self.bundle,
            trust_store=synthetic_test_store((revoked_key,)),
            evaluation_time=NOW,
        )
        self.assertFalse(revoked_result.valid)
        self.assertIn(TRUST_REASON_KEY_REVOKED, revoked_result.reason_codes)

        mismatched = dataclasses.replace(
            self.envelope, signer_identity="untrusted-identity"
        )
        mismatch_result = verify_evidence_bundle_provenance(
            mismatched,
            self.bundle,
            trust_store=self.store,
            evaluation_time=NOW,
        )
        self.assertFalse(mismatch_result.valid)
        self.assertIn(TRUST_REASON_IDENTITY_MISMATCH, mismatch_result.reason_codes)

    def test_missing_and_invalid_trust_store_fail_closed(self) -> None:
        missing = verify_evidence_bundle_provenance(
            self.envelope,
            self.bundle,
            trust_store=None,
            evaluation_time=NOW,
        )
        self.assertFalse(missing.valid)
        self.assertIn(TRUST_REASON_CONFIGURATION_MISSING, missing.reason_codes)

        duplicate_store = TrustedKeyStore((self.key, self.key))
        invalid = verify_evidence_bundle_provenance(
            self.envelope,
            self.bundle,
            trust_store=duplicate_store,
            evaluation_time=NOW,
        )
        self.assertFalse(invalid.valid)
        self.assertIn(TRUST_REASON_CONFIGURATION_INVALID, invalid.reason_codes)

    def test_modified_artifact_cannot_retain_valid_authentication(self) -> None:
        tampered_record = dataclasses.replace(
            self.bundle.records[0], value=99.0
        )
        tampered_bundle = dataclasses.replace(
            self.bundle, records=(tampered_record,)
        )

        result = verify_evidence_bundle_provenance(
            self.envelope,
            tampered_bundle,
            trust_store=self.store,
            evaluation_time=NOW,
        )

        self.assertFalse(result.valid)
        self.assertFalse(result.integrity_verified)
        self.assertFalse(result.authenticity_verified)
        self.assertIn(TRUST_REASON_ARTIFACT_MODIFIED, result.reason_codes)

    def test_malformed_signature_envelope_is_rejected(self) -> None:
        malformed = {
            "key_id": SYNTHETIC_TEST_KEY_ID,
            "artifact_kind": "evidence_bundle",
        }
        result = verify_evidence_bundle_provenance(
            malformed,
            self.bundle,
            trust_store=self.store,
            evaluation_time=NOW,
        )
        self.assertFalse(result.valid)
        self.assertIn(TRUST_REASON_SIGNATURE_MALFORMED, result.reason_codes)

        extra = self.envelope.to_dict()
        extra["unexpected"] = True
        result = verify_evidence_bundle_provenance(
            extra,
            self.bundle,
            trust_store=self.store,
            evaluation_time=NOW,
        )
        self.assertFalse(result.valid)
        self.assertIn(TRUST_REASON_SIGNATURE_MALFORMED, result.reason_codes)

    def test_key_material_is_not_carried_by_envelope_or_public_key_view(self) -> None:
        serialized = json.dumps(self.envelope.to_dict(), sort_keys=True)
        key_view = json.dumps(self.key.to_public_dict(), sort_keys=True)

        self.assertNotIn(SYNTHETIC_TEST_KEY_MATERIAL.decode("utf-8"), serialized)
        self.assertNotIn("secret", serialized)
        self.assertNotIn(SYNTHETIC_TEST_KEY_MATERIAL.decode("utf-8"), key_view)
        self.assertNotIn("secret", key_view)
        self.assertNotIn("secret", repr(self.key))

    def test_trusted_time_requires_signature_and_explicit_source(self) -> None:
        trusted_time = sign_test_trusted_time(NOW, signer=self.signer)
        valid = verify_trusted_time(
            trusted_time,
            trust_store=self.store,
            expected_evaluation_time=NOW,
        )
        self.assertTrue(valid.valid)
        self.assertTrue(valid.signature_verified)
        self.assertTrue(valid.authenticity_verified)
        self.assertFalse(valid.authorization_granted)
        self.assertEqual(valid.trusted_time_source, "synthetic_test_clock")

        missing = verify_trusted_time(
            None,
            trust_store=self.store,
            expected_evaluation_time=NOW,
        )
        self.assertFalse(missing.valid)
        self.assertIn(TRUST_REASON_TRUSTED_TIME_MISSING, missing.reason_codes)

        tampered = dataclasses.replace(trusted_time, timestamp=LATER)
        invalid = verify_trusted_time(
            tampered,
            trust_store=self.store,
            expected_evaluation_time=LATER,
        )
        self.assertFalse(invalid.valid)
        self.assertIn(TRUST_REASON_ARTIFACT_MODIFIED, invalid.reason_codes)

        mismatched = verify_trusted_time(
            trusted_time,
            trust_store=self.store,
            expected_evaluation_time=LATER,
        )
        self.assertFalse(mismatched.valid)
        self.assertIn(TRUST_REASON_TRUSTED_TIME_MISMATCH, mismatched.reason_codes)

        unsigned = dataclasses.replace(trusted_time, provenance=None)
        unsigned_result = verify_trusted_time(
            unsigned,
            trust_store=self.store,
            expected_evaluation_time=NOW,
        )
        self.assertFalse(unsigned_result.valid)
        self.assertIn(
            TRUST_REASON_TRUSTED_TIME_INVALID, unsigned_result.reason_codes
        )

    def test_signature_verification_is_deterministic(self) -> None:
        first = verify_evidence_bundle_provenance(
            self.envelope,
            self.bundle,
            trust_store=self.store,
            evaluation_time=NOW,
        )
        second = verify_evidence_bundle_provenance(
            self.envelope,
            self.bundle,
            trust_store=self.store,
            evaluation_time=NOW,
        )
        self.assertEqual(first.to_dict(), second.to_dict())


if __name__ == "__main__":
    unittest.main()
