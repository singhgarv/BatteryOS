"""V0.4 trust-store versioning, rotation and compromised-key tests."""

import unittest

from batteryos.trust import (
    TRUST_REASON_CONFIGURATION_INVALID,
    TRUST_REASON_KEY_EXPIRED,
    TRUST_REASON_KEY_REVOKED,
    TRUST_REASON_KEY_UNKNOWN,
    TRUST_REASON_KEY_UNTRUSTED,
    TrustedKey,
    TrustedKeyStore,
    verify_evidence_bundle_provenance,
)
from tests.test_acquisition_simulator_session import LATER, NEXT, NOW
from tests.test_validation_readiness import build_readiness_case
from tests.v03_trust_support import (
    SYNTHETIC_TEST_KEY_MATERIAL,
    sign_test_evidence,
    synthetic_test_key,
    synthetic_test_signer,
    synthetic_test_store,
)

EXPIRES = "2026-10-22T14:00:00Z"


class TrustAnchorManagementTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bundle = build_readiness_case()["bundle"]
        self.key = synthetic_test_key()
        self.signer = synthetic_test_signer(self.key)
        self.envelope = sign_test_evidence(
            self.bundle, signer=self.signer, issued_at=NOW, expires_at=LATER
        )

    def test_trust_store_version_changes_are_auditable_and_validated(self) -> None:
        v1 = TrustedKeyStore((self.key,), store_id="synthetic-store", version=1)
        v2 = TrustedKeyStore((self.key,), store_id="synthetic-store", version=2)

        self.assertEqual(v1.version, 1)
        self.assertEqual(v2.version, 2)
        self.assertNotEqual(v1.configuration_digest, v2.configuration_digest)
        self.assertEqual(v1.to_public_dict()["version"], 1)
        self.assertEqual(v2.to_public_dict()["version"], 2)
        self.assertNotIn(SYNTHETIC_TEST_KEY_MATERIAL.decode("utf-8"), str(v1.to_public_dict()))

        first = verify_evidence_bundle_provenance(
            self.envelope, self.bundle, trust_store=v1, evaluation_time=NOW
        )
        second = verify_evidence_bundle_provenance(
            self.envelope, self.bundle, trust_store=v2, evaluation_time=NOW
        )
        self.assertTrue(first.valid)
        self.assertTrue(second.valid)
        self.assertEqual(first.metadata["trust_store"]["version"], 1)
        self.assertEqual(second.metadata["trust_store"]["version"], 2)

        invalid = TrustedKeyStore((self.key,), store_id="synthetic-store", version=0)
        self.assertTrue(invalid.configuration_issues)
        invalid_result = verify_evidence_bundle_provenance(
            self.envelope, self.bundle, trust_store=invalid, evaluation_time=NOW
        )
        self.assertFalse(invalid_result.valid)
        self.assertIn(TRUST_REASON_CONFIGURATION_INVALID, invalid_result.reason_codes)

    def test_key_rotation_expiry_and_new_key_success(self) -> None:
        old_key = TrustedKey(
            key_id="v03-rotation-old-key",
            signer_identity="rotation-old-signer",
            secret=SYNTHETIC_TEST_KEY_MATERIAL,
            valid_from=NOW,
            expires_at=NEXT,
        )
        new_key = TrustedKey(
            key_id="v03-rotation-new-key",
            signer_identity="rotation-new-signer",
            secret=SYNTHETIC_TEST_KEY_MATERIAL,
            valid_from=NOW,
            expires_at=EXPIRES,
        )
        store = TrustedKeyStore((old_key, new_key))
        old_envelope = sign_test_evidence(
            self.bundle,
            signer=synthetic_test_signer(old_key),
            issued_at=NOW,
            expires_at=LATER,
        )
        valid_before_rotation = verify_evidence_bundle_provenance(
            old_envelope, self.bundle, trust_store=store, evaluation_time=NOW
        )
        self.assertTrue(valid_before_rotation.valid)

        expired_old = verify_evidence_bundle_provenance(
            old_envelope, self.bundle, trust_store=store, evaluation_time=LATER
        )
        self.assertFalse(expired_old.valid)
        self.assertIn(TRUST_REASON_KEY_EXPIRED, expired_old.reason_codes)

        new_envelope = sign_test_evidence(
            self.bundle,
            signer=synthetic_test_signer(new_key),
            issued_at=LATER,
            expires_at=EXPIRES,
        )
        new_result = verify_evidence_bundle_provenance(
            new_envelope, self.bundle, trust_store=store, evaluation_time=LATER
        )
        self.assertTrue(new_result.valid)
        self.assertEqual(new_result.key_id, "v03-rotation-new-key")

    def test_unknown_disabled_and_compromised_keys_are_rejected(self) -> None:
        unknown = verify_evidence_bundle_provenance(
            self.envelope,
            self.bundle,
            trust_store=synthetic_test_store(()),
            evaluation_time=NOW,
        )
        self.assertFalse(unknown.valid)
        self.assertIn(TRUST_REASON_KEY_UNKNOWN, unknown.reason_codes)

        disabled_key = TrustedKey(
            key_id=self.key.key_id,
            signer_identity=self.key.signer_identity,
            secret=self.key.secret,
            status="disabled",
        )
        disabled = verify_evidence_bundle_provenance(
            self.envelope,
            self.bundle,
            trust_store=synthetic_test_store((disabled_key,)),
            evaluation_time=NOW,
        )
        self.assertFalse(disabled.valid)
        self.assertIn(TRUST_REASON_KEY_UNTRUSTED, disabled.reason_codes)

        revoked_key = TrustedKey(
            key_id=self.key.key_id,
            signer_identity=self.key.signer_identity,
            secret=self.key.secret,
            status="revoked",
        )
        revoked = verify_evidence_bundle_provenance(
            self.envelope,
            self.bundle,
            trust_store=synthetic_test_store((revoked_key,)),
            evaluation_time=NOW,
        )
        self.assertFalse(revoked.valid)
        self.assertIn(TRUST_REASON_KEY_REVOKED, revoked.reason_codes)


if __name__ == "__main__":
    unittest.main()
