"""V0.5 trust-provider, trust-store integrity and anchor-lifecycle tests."""

import dataclasses
import json
import unittest

from batteryos.attestation.canonicalization import compute_evidence_digest
from batteryos.trust import (
    ALGORITHM_ED25519,
    KEY_STATUS_ACTIVE,
    KEY_STATUS_COMPROMISED,
    KEY_STATUS_DISABLED,
    KEY_STATUS_EXPIRED,
    KEY_STATUS_RETIRED,
    KEY_STATUS_REVOKED,
    PROVIDER_ROLE_SIGN,
    PROVIDER_ROLE_VERIFY,
    TRUST_ENV_PRODUCTION,
    TRUST_ENV_SYNTHETIC_TEST,
    TRUST_REASON_ALGORITHM_POLICY_VIOLATION,
    TRUST_REASON_ALGORITHM_UNSUPPORTED,
    TRUST_REASON_ARTIFACT_MODIFIED,
    TRUST_REASON_CONFIGURATION_INVALID,
    TRUST_REASON_CONFIGURATION_MISSING,
    TRUST_REASON_KEY_COMPROMISED,
    TRUST_REASON_KEY_EXPIRED,
    TRUST_REASON_KEY_REVOKED,
    TRUST_REASON_KEY_UNKNOWN,
    TRUST_REASON_KEY_UNTRUSTED,
    TRUST_REASON_LIFECYCLE_TRANSITION_INVALID,
    TRUST_REASON_PROVIDER_MISSING,
    TRUST_REASON_PROVIDER_MISMATCH,
    TRUST_REASON_PRODUCTION_ALGORITHM_FORBIDDEN,
    TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE,
    TRUST_REASON_SIGNATURE_INVALID,
    TRUST_REASON_SIGNATURE_MALFORMED,
    TRUST_REASON_STORE_CHAIN_MISMATCH,
    TRUST_REASON_STORE_CONFIGURATION_MODIFIED,
    TRUST_REASON_STORE_INTEGRITY_FAILED,
    TRUST_REASON_STORE_ROLLBACK,
    TRUST_REASON_STORE_VERSION_NOT_ADVANCED,
    TRUST_REASON_STORE_VERSION_REGRESSION,
    SyntheticHmacVerificationProvider,
    TrustProviderUnavailableError,
    TrustedKey,
    TrustedKeyStore,
    activate_anchor,
    deactivate_anchor,
    evaluate_trust_provider_configuration,
    expire_anchor,
    register_anchor,
    report_compromise,
    revoke_anchor,
    rotate_anchor,
    select_trust_provider,
    sign_artifact_with_provider,
    unavailable_production_provider,
    verify_envelope_with_provider,
    verify_evidence_bundle_provenance,
    verify_historical_artifact_provenance,
    verify_store_update,
    verify_trust_store_integrity,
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


class TrustProviderArchitectureTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bundle = build_readiness_case()["bundle"]
        self.digest = compute_evidence_digest(self.bundle)
        self.key = synthetic_test_key()
        self.signer = synthetic_test_signer(self.key)
        self.store = synthetic_test_store((self.key,))
        self.verifier = SyntheticHmacVerificationProvider(
            key_id=self.key.key_id,
            signer_identity=self.key.signer_identity,
            secret=self.key.secret,
        )
        self.envelope = sign_test_evidence(
            self.bundle,
            signer=self.signer,
            issued_at=NOW,
            expires_at=LATER,
        )

    def test_provider_selection_separates_synthetic_and_production_configs(self) -> None:
        selection = select_trust_provider(
            TRUST_ENV_SYNTHETIC_TEST,
            role=PROVIDER_ROLE_SIGN,
            candidates=(self.signer,),
            trust_store=self.store,
        )
        self.assertTrue(selection.valid)
        self.assertEqual(selection.descriptor.algorithm, "hmac-sha256")
        self.assertEqual(selection.audit_event.decision, "allow")

        signed = sign_artifact_with_provider(
            provider=self.signer,
            environment=TRUST_ENV_SYNTHETIC_TEST,
            artifact_kind="evidence_bundle",
            artifact_id=self.bundle.bundle_id,
            artifact_digest=self.digest,
            issued_at=NOW,
            expires_at=LATER,
            trust_store=self.store,
        )
        self.assertTrue(signed.valid)
        self.assertIsNotNone(signed.envelope)

        production = select_trust_provider(
            TRUST_ENV_PRODUCTION,
            role=PROVIDER_ROLE_VERIFY,
            candidates=(self.signer,),
            trust_store=self.store,
        )
        self.assertFalse(production.valid)
        self.assertIn(TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE, production.reason_codes)
        self.assertIn(TRUST_REASON_PRODUCTION_ALGORITHM_FORBIDDEN, production.reason_codes)

        planned = unavailable_production_provider(
            role=PROVIDER_ROLE_VERIFY,
            algorithm=ALGORITHM_ED25519,
            key_id="production-key",
            signer_identity="production-signer",
        )
        self.assertFalse(planned.descriptor.available)
        planned_selection = select_trust_provider(
            TRUST_ENV_PRODUCTION,
            role=PROVIDER_ROLE_VERIFY,
            candidates=(planned,),
            trust_store=self.store,
        )
        self.assertFalse(planned_selection.valid)
        self.assertIn(TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE, planned_selection.reason_codes)
        self.assertFalse(planned.verify(b"payload", "00"))
        with self.assertRaises(TrustProviderUnavailableError):
            planned.sign(b"payload")

        missing_store = evaluate_trust_provider_configuration(
            TRUST_ENV_SYNTHETIC_TEST,
            trust_store=None,
            candidates=(self.verifier,),
        )
        self.assertFalse(missing_store.valid)
        self.assertIn(TRUST_REASON_CONFIGURATION_MISSING, missing_store.reason_codes)

        no_provider = select_trust_provider(
            TRUST_ENV_SYNTHETIC_TEST,
            role=PROVIDER_ROLE_VERIFY,
            candidates=(),
            trust_store=self.store,
        )
        self.assertFalse(no_provider.valid)
        self.assertIn(TRUST_REASON_PROVIDER_MISSING, no_provider.reason_codes)

    def test_provider_verification_algorithm_mismatch_and_audit(self) -> None:
        valid = verify_envelope_with_provider(
            self.envelope,
            artifact_digest=self.digest,
            trust_store=self.store,
            evaluation_time=NOW,
            environment=TRUST_ENV_SYNTHETIC_TEST,
            verification_provider=self.verifier,
            expected_artifact_kind="evidence_bundle",
            expected_artifact_id=self.bundle.bundle_id,
        )
        self.assertTrue(valid.valid)
        self.assertTrue(valid.signature_verified)
        self.assertTrue(valid.authenticity_verified)
        self.assertFalse(valid.authorization_granted)
        self.assertTrue(valid.metadata["provider_verified"])
        self.assertEqual(valid.metadata["audit_event"]["decision"], "allow")

        forged = dataclasses.replace(self.envelope, signature="0" * 64)
        invalid = verify_envelope_with_provider(
            forged,
            artifact_digest=self.digest,
            trust_store=self.store,
            evaluation_time=NOW,
            environment=TRUST_ENV_SYNTHETIC_TEST,
            verification_provider=self.verifier,
            expected_artifact_kind="evidence_bundle",
            expected_artifact_id=self.bundle.bundle_id,
        )
        self.assertFalse(invalid.valid)
        self.assertFalse(invalid.signature_verified)
        self.assertIn(TRUST_REASON_SIGNATURE_INVALID, invalid.reason_codes)
        self.assertEqual(invalid.metadata["audit_event"]["decision"], "deny")

        algorithm_mismatch = dataclasses.replace(
            self.envelope, algorithm=ALGORITHM_ED25519
        )
        mismatch = verify_envelope_with_provider(
            algorithm_mismatch,
            artifact_digest=self.digest,
            trust_store=self.store,
            evaluation_time=NOW,
            environment=TRUST_ENV_SYNTHETIC_TEST,
            verification_provider=self.verifier,
        )
        self.assertFalse(mismatch.valid)
        self.assertTrue(
            {TRUST_REASON_ALGORITHM_POLICY_VIOLATION, TRUST_REASON_PROVIDER_MISMATCH}
            & set(mismatch.reason_codes)
        )

        modified = dataclasses.replace(
            self.envelope, artifact_digest="0" * 64
        )
        modified_result = verify_envelope_with_provider(
            modified,
            artifact_digest=self.digest,
            trust_store=self.store,
            evaluation_time=NOW,
            environment=TRUST_ENV_SYNTHETIC_TEST,
            verification_provider=self.verifier,
        )
        self.assertFalse(modified_result.valid)
        self.assertIn(TRUST_REASON_ARTIFACT_MODIFIED, modified_result.reason_codes)

        missing = verify_envelope_with_provider(
            self.envelope,
            artifact_digest=self.digest,
            trust_store=None,
            evaluation_time=NOW,
            environment=TRUST_ENV_SYNTHETIC_TEST,
            verification_provider=self.verifier,
        )
        self.assertFalse(missing.valid)
        self.assertIn(TRUST_REASON_CONFIGURATION_MISSING, missing.reason_codes)

    def test_artifact_key_material_or_extra_fields_never_establish_trust(self) -> None:
        forged = dataclasses.replace(
            self.envelope,
            key_id="attacker-controlled-key",
            metadata={"embedded_secret": SYNTHETIC_TEST_KEY_MATERIAL.decode("utf-8")},
        )
        result = verify_evidence_bundle_provenance(
            forged,
            self.bundle,
            trust_store=self.store,
            evaluation_time=NOW,
        )
        self.assertFalse(result.valid)
        self.assertIn(TRUST_REASON_KEY_UNKNOWN, result.reason_codes)
        self.assertNotIn(
            SYNTHETIC_TEST_KEY_MATERIAL.decode("utf-8"),
            json.dumps(self.store.to_public_dict(), sort_keys=True),
        )

        extra = self.envelope.to_dict()
        extra["trusted_public_key"] = "attacker-supplied"
        malformed = verify_evidence_bundle_provenance(
            extra,
            self.bundle,
            trust_store=self.store,
            evaluation_time=NOW,
        )
        self.assertFalse(malformed.valid)
        self.assertIn(TRUST_REASON_SIGNATURE_MALFORMED, malformed.reason_codes)


class TrustAnchorLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.bundle = build_readiness_case()["bundle"]
        self.digest = compute_evidence_digest(self.bundle)
        self.key = synthetic_test_key()
        self.store = synthetic_test_store((self.key,))
        self.old_envelope = sign_test_evidence(
            self.bundle,
            signer=synthetic_test_signer(self.key),
            issued_at=NOW,
            expires_at=LATER,
        )
        self.new_key = TrustedKey(
            key_id="v05-anchor-key-002",
            signer_identity="v05-anchor-signer-002",
            secret=SYNTHETIC_TEST_KEY_MATERIAL,
        )

    def _verify(self, envelope, store, *, evaluation_time=NOW):
        return verify_evidence_bundle_provenance(
            envelope,
            self.bundle,
            trust_store=store,
            evaluation_time=evaluation_time,
        )

    def test_register_activate_deactivate_and_store_integrity(self) -> None:
        disabled_key = dataclasses.replace(self.new_key, status=KEY_STATUS_DISABLED)
        registered = register_anchor(self.store, disabled_key, at_time=NOW)
        self.assertTrue(registered.valid)
        self.assertEqual(registered.snapshot.version, 2)
        self.assertTrue(verify_store_update(self.store, registered.store).valid)
        self.assertEqual(registered.store.lookup(self.new_key.key_id).status, KEY_STATUS_DISABLED)

        integrity = verify_trust_store_integrity(
            registered.store,
            expected_configuration_digest=registered.snapshot.configuration_digest,
            expected_chain_digest=registered.snapshot.chain_digest,
        )
        self.assertTrue(integrity.valid)
        self.assertEqual(integrity.audit_event.decision, "allow")
        tampered_expectation = verify_trust_store_integrity(
            registered.store,
            expected_configuration_digest="0" * 64,
        )
        self.assertFalse(tampered_expectation.valid)
        self.assertIn(TRUST_REASON_STORE_INTEGRITY_FAILED, tampered_expectation.reason_codes)

        activated = activate_anchor(
            registered.store,
            self.new_key.key_id,
            expected_previous_snapshot=registered.snapshot,
            at_time=NOW,
        )
        self.assertTrue(activated.valid)
        new_envelope = sign_test_evidence(
            self.bundle,
            signer=synthetic_test_signer(self.new_key),
            issued_at=NOW,
            expires_at=LATER,
        )
        self.assertTrue(self._verify(new_envelope, activated.store).valid)

        deactivated = deactivate_anchor(
            activated.store,
            self.new_key.key_id,
            expected_previous_snapshot=activated.snapshot,
            at_time=NEXT,
        )
        self.assertTrue(deactivated.valid)
        denied = self._verify(new_envelope, deactivated.store)
        self.assertFalse(denied.valid)
        self.assertIn(TRUST_REASON_KEY_UNTRUSTED, denied.reason_codes)

        invalid_transition = activate_anchor(activated.store, self.new_key.key_id)
        self.assertFalse(invalid_transition.valid)
        self.assertIn(
            TRUST_REASON_LIFECYCLE_TRANSITION_INVALID,
            invalid_transition.reason_codes,
        )
        unknown = activate_anchor(self.store, "missing-anchor")
        self.assertFalse(unknown.valid)
        self.assertIn(TRUST_REASON_KEY_UNKNOWN, unknown.reason_codes)

    def test_rotation_revocation_compromise_expiration_and_historical(self) -> None:
        rotated = rotate_anchor(
            self.store,
            self.key.key_id,
            self.new_key,
            at_time=NOW,
        )
        self.assertTrue(rotated.valid)
        self.assertEqual(rotated.store.lookup(self.key.key_id).status, KEY_STATUS_RETIRED)
        self.assertEqual(
            rotated.store.lookup(self.key.key_id).replaced_by_key_id,
            self.new_key.key_id,
        )
        self.assertEqual(
            rotated.store.lookup(self.new_key.key_id).rotated_from_key_id,
            self.key.key_id,
        )
        self.assertEqual(rotated.store.lookup(self.new_key.key_id).key_version, 2)

        new_envelope = sign_test_evidence(
            self.bundle,
            signer=synthetic_test_signer(self.new_key),
            issued_at=NOW,
            expires_at=LATER,
        )
        self.assertTrue(self._verify(new_envelope, rotated.store).valid)
        retired = self._verify(self.old_envelope, rotated.store)
        self.assertFalse(retired.valid)
        self.assertIn(TRUST_REASON_KEY_UNTRUSTED, retired.reason_codes)

        historical = verify_historical_artifact_provenance(
            self.old_envelope,
            artifact_kind="evidence_bundle",
            artifact_id=self.bundle.bundle_id,
            artifact_digest=self.digest,
            historical_store=self.store,
            current_store=rotated.store,
            evaluation_time=NOW,
        )
        self.assertTrue(historical.valid)
        self.assertTrue(historical.metadata["historical_verification"])
        self.assertTrue(historical.metadata["history_chain_verified"])
        self.assertEqual(historical.metadata["current_key_status"], KEY_STATUS_RETIRED)

        revoked = revoke_anchor(
            rotated.store,
            self.new_key.key_id,
            at_time=NEXT,
        )
        self.assertTrue(revoked.valid)
        denied = self._verify(new_envelope, revoked.store, evaluation_time=NEXT)
        self.assertFalse(denied.valid)
        self.assertIn(TRUST_REASON_KEY_REVOKED, denied.reason_codes)
        historical_revoked = verify_historical_artifact_provenance(
            new_envelope,
            artifact_kind="evidence_bundle",
            artifact_id=self.bundle.bundle_id,
            artifact_digest=self.digest,
            historical_store=rotated.store,
            current_store=revoked.store,
            evaluation_time=NEXT,
        )
        self.assertTrue(historical_revoked.valid)
        self.assertEqual(historical_revoked.metadata["current_key_status"], KEY_STATUS_REVOKED)

        compromised = report_compromise(
            self.store,
            self.key.key_id,
            compromise_reason="synthetic key-exposure exercise",
            at_time=NEXT,
        )
        self.assertTrue(compromised.valid)
        compromised_result = self._verify(
            self.old_envelope, compromised.store, evaluation_time=NEXT
        )
        self.assertFalse(compromised_result.valid)
        self.assertIn(TRUST_REASON_KEY_COMPROMISED, compromised_result.reason_codes)
        again = report_compromise(compromised.store, self.key.key_id)
        self.assertFalse(again.valid)
        self.assertIn(TRUST_REASON_KEY_COMPROMISED, again.reason_codes)

        expired = expire_anchor(self.store, self.key.key_id, at_time=NEXT)
        self.assertTrue(expired.valid)
        self.assertEqual(expired.store.lookup(self.key.key_id).status, KEY_STATUS_EXPIRED)
        expired_result = self._verify(
            self.old_envelope, expired.store, evaluation_time=NEXT
        )
        self.assertFalse(expired_result.valid)
        self.assertIn(TRUST_REASON_KEY_EXPIRED, expired_result.reason_codes)

    def test_store_rollback_modified_config_and_chain_rejection(self) -> None:
        registered = register_anchor(self.store, self.new_key)
        self.assertTrue(registered.valid)
        v2 = registered.store

        rollback = verify_store_update(v2, self.store)
        self.assertFalse(rollback.valid)
        self.assertIn(TRUST_REASON_STORE_ROLLBACK, rollback.reason_codes)
        self.assertIn(TRUST_REASON_STORE_VERSION_REGRESSION, rollback.reason_codes)

        modified_store = TrustedKeyStore(
            (dataclasses.replace(self.key, status=KEY_STATUS_DISABLED),),
            store_id=self.store.store_id,
            version=1,
        )
        modified = verify_store_update(self.store, modified_store)
        self.assertFalse(modified.valid)
        self.assertIn(TRUST_REASON_STORE_CONFIGURATION_MODIFIED, modified.reason_codes)

        unlinked_store = TrustedKeyStore(
            (self.key, self.new_key),
            store_id=self.store.store_id,
            version=2,
        )
        unlinked = verify_store_update(self.store, unlinked_store)
        self.assertFalse(unlinked.valid)
        self.assertIn(TRUST_REASON_STORE_CHAIN_MISMATCH, unlinked.reason_codes)

        unchanged = verify_store_update(self.store, self.store)
        self.assertFalse(unchanged.valid)
        self.assertIn(TRUST_REASON_STORE_VERSION_NOT_ADVANCED, unchanged.reason_codes)

        stale_expected = register_anchor(
            self.store,
            TrustedKey(
                key_id="v05-anchor-key-003",
                signer_identity="v05-anchor-signer-003",
                secret=SYNTHETIC_TEST_KEY_MATERIAL,
            ),
            expected_previous_snapshot=registered.snapshot,
        )
        self.assertFalse(stale_expected.valid)
        self.assertIn(TRUST_REASON_STORE_ROLLBACK, stale_expected.reason_codes)

        other_v1 = TrustedKeyStore(
            (dataclasses.replace(self.key, status=KEY_STATUS_DISABLED),),
            store_id=self.store.store_id,
            version=1,
        )
        modified_expected_snapshot = verify_trust_store_integrity(other_v1).snapshot
        modified_expected = register_anchor(
            self.store,
            TrustedKey(
                key_id="v05-anchor-key-004",
                signer_identity="v05-anchor-signer-004",
                secret=SYNTHETIC_TEST_KEY_MATERIAL,
            ),
            expected_previous_snapshot=modified_expected_snapshot,
        )
        self.assertFalse(modified_expected.valid)
        self.assertIn(
            TRUST_REASON_STORE_CONFIGURATION_MODIFIED,
            modified_expected.reason_codes,
        )

        unknown = verify_evidence_bundle_provenance(
            self.old_envelope,
            self.bundle,
            trust_store=synthetic_test_store(()),
            evaluation_time=NOW,
        )
        self.assertFalse(unknown.valid)
        self.assertIn(TRUST_REASON_KEY_UNKNOWN, unknown.reason_codes)

        unsupported_algorithm = dataclasses.replace(
            self.old_envelope, algorithm=ALGORITHM_ED25519
        )
        algorithm_result = verify_evidence_bundle_provenance(
            unsupported_algorithm,
            self.bundle,
            trust_store=self.store,
            evaluation_time=NOW,
        )
        self.assertFalse(algorithm_result.valid)
        self.assertTrue(
            {TRUST_REASON_ALGORITHM_UNSUPPORTED, TRUST_REASON_SIGNATURE_INVALID}
            & set(algorithm_result.reason_codes)
        )

        invalid_store = TrustedKeyStore((self.key, self.key))
        invalid = verify_trust_store_integrity(invalid_store)
        self.assertFalse(invalid.valid)
        self.assertIn(TRUST_REASON_CONFIGURATION_INVALID, invalid.reason_codes)


if __name__ == "__main__":
    unittest.main()
