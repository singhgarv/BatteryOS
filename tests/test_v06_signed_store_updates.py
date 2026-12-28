"""V0.6 cryptographically bound trust-store update tests."""

import dataclasses
import unittest

from batteryos.trust import (
    BootstrapTrustPolicy,
    InMemoryReplayStateBackend,
    KEY_STATUS_COMPROMISED,
    KEY_STATUS_DISABLED,
    KEY_STATUS_REVOKED,
    SignedTrustStoreUpdate,
    TRUST_REASON_ALGORITHM_POLICY_VIOLATION,
    TRUST_REASON_AUDIT_AUTH_INVALID,
    TRUST_REASON_KEY_COMPROMISED,
    TRUST_REASON_KEY_REVOKED,
    TRUST_REASON_STORE_CHAIN_MISMATCH,
    TRUST_REASON_STORE_CONFIGURATION_MODIFIED,
    TRUST_REASON_STORE_ROLLBACK,
    TRUST_REASON_STORE_UPDATE_BOOTSTRAP_REQUIRED,
    TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH,
    TRUST_REASON_STORE_UPDATE_KEY_VERSION_MISMATCH,
    TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH,
    TRUST_REASON_STORE_UPDATE_REPLAYED,
    TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED,
    TRUST_REASON_STORE_UPDATE_SELF_SIGNED,
    TRUST_REASON_STORE_UPDATE_SIGNATURE_INVALID,
    TRUST_REASON_STORE_UPDATE_UNSIGNED,
    TrustStoreUpdatePolicy,
    TrustedKey,
    TrustedKeyStore,
    register_anchor,
    report_compromise,
    revoke_anchor,
    sign_trust_store_update,
    verify_signed_trust_store_update,
)
from tests.test_acquisition_simulator_session import LATER, NEXT, NOW
from tests.v03_trust_support import (
    SYNTHETIC_TEST_KEY_MATERIAL,
    synthetic_test_signer,
)


class SignedTrustStoreUpdateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root_key = TrustedKey(
            key_id="v06-root-key",
            signer_identity="v06-root-signer",
            secret=SYNTHETIC_TEST_KEY_MATERIAL,
        )
        self.key1 = TrustedKey(
            key_id="v06-store-key-1",
            signer_identity="v06-store-signer-1",
            secret=SYNTHETIC_TEST_KEY_MATERIAL,
        )
        self.key2 = TrustedKey(
            key_id="v06-store-key-2",
            signer_identity="v06-store-signer-2",
            secret=SYNTHETIC_TEST_KEY_MATERIAL,
        )
        self.root_store = TrustedKeyStore(
            (self.root_key,), store_id="v06-root-authority", version=1
        )
        self.store1 = TrustedKeyStore(
            (self.key1,), store_id="v06-trust-store", version=1
        )
        registered = register_anchor(self.store1, self.key2)
        self.assertTrue(registered.valid)
        self.store2 = registered.store
        revoked = revoke_anchor(self.store2, self.key1.key_id, at_time=NEXT)
        self.assertTrue(revoked.valid)
        self.store3 = revoked.store
        self.signer1 = synthetic_test_signer(self.key1)
        self.signer2 = synthetic_test_signer(self.key2)
        self.root_signer = synthetic_test_signer(self.root_key)
        self.policy = TrustStoreUpdatePolicy(
            policy_id="v06-store-update-policy", policy_version=1
        )
        self.bootstrap_policy = BootstrapTrustPolicy(
            store_id="v06-trust-store",
            policy_id="v06-store-update-policy",
            policy_version=1,
            allowed_root_key_ids=("v06-root-key",),
            allowed_root_signer_identities=("v06-root-signer",),
        )
        created = sign_trust_store_update(
            update_id="v06-update-1",
            nonce="v06-update-nonce-1",
            policy=self.policy,
            candidate_store=self.store2,
            signer=self.signer1,
            previous_store=self.store1,
            issued_at=NOW,
            expires_at=LATER,
        )
        self.assertTrue(created.valid, [issue.to_dict() for issue in created.issues])
        self.update1 = created.update

    def _resign(self, update, signer, **changes):
        values = dict(update.payload_dict())
        values.update(changes)
        base = SignedTrustStoreUpdate(**values)
        signature = signer.sign(base.statement_digest.encode("ascii"))
        return dataclasses.replace(base, signature=signature)

    def _verify(self, update, *, candidate_store, previous_store, **overrides):
        values = {
            "candidate_store": candidate_store,
            "previous_store": previous_store,
            "expected_policy_id": self.policy.policy_id,
            "expected_policy_version": self.policy.policy_version,
            "evaluation_time": NOW,
        }
        values.update(overrides)
        return verify_signed_trust_store_update(update, **values)

    def test_signed_update_binds_store_version_configuration_and_key_identity(self) -> None:
        update = self.update1
        self.assertEqual(update.store_id, "v06-trust-store")
        self.assertEqual(update.previous_version, 1)
        self.assertEqual(update.new_version, 2)
        self.assertEqual(update.signing_key_id, self.key1.key_id)
        self.assertEqual(update.signing_key_version, 1)
        self.assertEqual(update.envelope_schema_version, 1)
        self.assertEqual(len(update.statement_digest), 64)
        self.assertEqual(update.artifact_canonical_digest, update.statement_digest)
        self.assertEqual(
            update.signature,
            self.signer1.sign(update.statement_digest.encode("ascii")),
        )

        result = self._verify(
            update, candidate_store=self.store2, previous_store=self.store1
        )
        self.assertTrue(result.valid, [issue.to_dict() for issue in result.issues])
        self.assertTrue(result.signature_verified)
        self.assertFalse(result.bootstrap)
        self.assertEqual(result.audit_event.decision, "allow")
        self.assertIsNone(result.metadata["current_signer_status"])

        tampered = dataclasses.replace(update, new_configuration_digest="0" * 64)
        tampered_result = self._verify(
            tampered, candidate_store=self.store2, previous_store=self.store1
        )
        self.assertFalse(tampered_result.valid)
        self.assertIn(
            TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH,
            tampered_result.reason_codes,
        )

        bad_signature = dataclasses.replace(update, signature="0" * 64)
        signature_result = self._verify(
            bad_signature, candidate_store=self.store2, previous_store=self.store1
        )
        self.assertFalse(signature_result.valid)
        self.assertIn(
            TRUST_REASON_STORE_UPDATE_SIGNATURE_INVALID,
            signature_result.reason_codes,
        )

        unsigned = dataclasses.replace(update, signature="")
        unsigned_result = self._verify(
            unsigned, candidate_store=self.store2, previous_store=self.store1
        )
        self.assertFalse(unsigned_result.valid)
        self.assertIn(
            TRUST_REASON_STORE_UPDATE_UNSIGNED,
            unsigned_result.reason_codes,
        )

        wrong_policy = self._verify(
            update,
            candidate_store=self.store2,
            previous_store=self.store1,
            expected_policy_id="other-policy",
        )
        self.assertFalse(wrong_policy.valid)
        self.assertIn(
            TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH,
            wrong_policy.reason_codes,
        )

        wrong_version = self._resign(update, self.signer1, signing_key_version=2)
        version_result = self._verify(
            wrong_version, candidate_store=self.store2, previous_store=self.store1
        )
        self.assertFalse(version_result.valid)
        self.assertIn(
            TRUST_REASON_STORE_UPDATE_KEY_VERSION_MISMATCH,
            version_result.reason_codes,
        )

        wrong_candidate = self._verify(
            update, candidate_store=self.store1, previous_store=self.store1
        )
        self.assertFalse(wrong_candidate.valid)
        self.assertIn(
            TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH,
            wrong_candidate.reason_codes,
        )

        statement_tamper = dataclasses.replace(update, statement_digest="0" * 64)
        statement_result = self._verify(
            statement_tamper, candidate_store=self.store2, previous_store=self.store1
        )
        self.assertFalse(statement_result.valid)
        self.assertIn(
            TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH,
            statement_result.reason_codes,
        )

        schema_result = self._verify(
            dataclasses.replace(update, envelope_schema_version=99),
            candidate_store=self.store2,
            previous_store=self.store1,
        )
        self.assertFalse(schema_result.valid)
        self.assertIn(
            TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED,
            schema_result.reason_codes,
        )

    def test_bootstrap_rotation_and_historical_verification(self) -> None:
        boot = sign_trust_store_update(
            update_id="v06-bootstrap-1",
            nonce="v06-bootstrap-nonce",
            policy=self.policy,
            candidate_store=self.store1,
            signer=self.root_signer,
            authority_store=self.root_store,
            bootstrap_policy=self.bootstrap_policy,
            issued_at=NOW,
            expires_at=LATER,
        )
        self.assertTrue(boot.valid, [issue.to_dict() for issue in boot.issues])
        boot_result = verify_signed_trust_store_update(
            boot.update,
            candidate_store=self.store1,
            authority_store=self.root_store,
            bootstrap_policy=self.bootstrap_policy,
            expected_policy_id=self.policy.policy_id,
            expected_policy_version=self.policy.policy_version,
            evaluation_time=NOW,
        )
        self.assertTrue(boot_result.valid)
        self.assertTrue(boot_result.bootstrap)
        self.assertTrue(boot_result.signature_verified)

        no_bootstrap_policy = verify_signed_trust_store_update(
            boot.update,
            candidate_store=self.store1,
            authority_store=self.root_store,
            evaluation_time=NOW,
        )
        self.assertFalse(no_bootstrap_policy.valid)
        self.assertIn(
            TRUST_REASON_STORE_UPDATE_BOOTSTRAP_REQUIRED,
            no_bootstrap_policy.reason_codes,
        )

        self_signed = sign_trust_store_update(
            update_id="v06-self-signed",
            nonce="v06-self-signed-nonce",
            policy=self.policy,
            candidate_store=self.store1,
            signer=self.signer1,
            authority_store=self.root_store,
            bootstrap_policy=self.bootstrap_policy,
            issued_at=NOW,
        )
        self.assertFalse(self_signed.valid)
        self.assertIn(
            TRUST_REASON_STORE_UPDATE_SELF_SIGNED,
            self_signed.reason_codes,
        )

        rotated = sign_trust_store_update(
            update_id="v06-update-2",
            nonce="v06-update-nonce-2",
            policy=self.policy,
            candidate_store=self.store3,
            signer=self.signer2,
            previous_store=self.store2,
            issued_at=NEXT,
            expires_at=LATER,
        )
        self.assertTrue(rotated.valid, [issue.to_dict() for issue in rotated.issues])
        rotated_result = verify_signed_trust_store_update(
            rotated.update,
            candidate_store=self.store3,
            previous_store=self.store2,
            expected_policy_id=self.policy.policy_id,
            expected_policy_version=self.policy.policy_version,
            evaluation_time=NEXT,
        )
        self.assertTrue(rotated_result.valid)
        self.assertTrue(rotated_result.signature_verified)

        historical = verify_signed_trust_store_update(
            self.update1,
            candidate_store=self.store2,
            previous_store=self.store1,
            expected_policy_id=self.policy.policy_id,
            expected_policy_version=self.policy.policy_version,
            evaluation_time=NOW,
            current_store=self.store3,
        )
        self.assertTrue(historical.valid)
        self.assertEqual(
            historical.metadata["current_signer_status"], KEY_STATUS_REVOKED
        )
        current_required = verify_signed_trust_store_update(
            self.update1,
            candidate_store=self.store2,
            previous_store=self.store1,
            expected_policy_id=self.policy.policy_id,
            expected_policy_version=self.policy.policy_version,
            evaluation_time=NOW,
            current_store=self.store3,
            require_current_trust=True,
        )
        self.assertFalse(current_required.valid)
        self.assertIn(TRUST_REASON_KEY_REVOKED, current_required.reason_codes)

    def test_replayed_rolled_back_forked_and_modified_updates_are_rejected(self) -> None:
        backend = InMemoryReplayStateBackend(namespace="trust-store:v06-trust-store")
        first = self._verify(
            self.update1,
            candidate_store=self.store2,
            previous_store=self.store1,
            replay_backend=backend,
        )
        self.assertTrue(first.valid)
        self.assertEqual(first.metadata["replay_status"], "committed")
        replay = self._verify(
            self.update1,
            candidate_store=self.store2,
            previous_store=self.store1,
            replay_backend=backend,
        )
        self.assertFalse(replay.valid)
        self.assertIn(TRUST_REASON_STORE_UPDATE_REPLAYED, replay.reason_codes)

        rollback = sign_trust_store_update(
            update_id="v06-rollback",
            nonce="v06-rollback-nonce",
            policy=self.policy,
            candidate_store=self.store1,
            signer=self.signer2,
            previous_store=self.store2,
            issued_at=NEXT,
        )
        self.assertFalse(rollback.valid)
        self.assertIn(TRUST_REASON_STORE_ROLLBACK, rollback.reason_codes)

        fork_store = TrustedKeyStore(
            (self.key1, self.key2),
            store_id="v06-trust-store",
            version=2,
            previous_version=1,
            previous_configuration_digest="0" * 64,
        )
        fork = sign_trust_store_update(
            update_id="v06-fork",
            nonce="v06-fork-nonce",
            policy=self.policy,
            candidate_store=fork_store,
            signer=self.signer1,
            previous_store=self.store1,
            issued_at=NEXT,
        )
        self.assertFalse(fork.valid)
        self.assertIn(TRUST_REASON_STORE_CHAIN_MISMATCH, fork.reason_codes)

        modified_same = TrustedKeyStore(
            (dataclasses.replace(self.key1, status=KEY_STATUS_DISABLED),),
            store_id="v06-trust-store",
            version=1,
        )
        modified = sign_trust_store_update(
            update_id="v06-same-version",
            nonce="v06-same-version-nonce",
            policy=self.policy,
            candidate_store=modified_same,
            signer=self.signer1,
            previous_store=self.store1,
            issued_at=NEXT,
        )
        self.assertFalse(modified.valid)
        self.assertIn(TRUST_REASON_STORE_CONFIGURATION_MODIFIED, modified.reason_codes)

        wrong_chain = self._resign(
            self.update1, self.signer1, new_chain_digest="0" * 64
        )
        wrong_chain_result = self._verify(
            wrong_chain, candidate_store=self.store2, previous_store=self.store1
        )
        self.assertFalse(wrong_chain_result.valid)
        self.assertIn(
            TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH,
            wrong_chain_result.reason_codes,
        )

    def test_untrusted_self_introduced_revoked_and_compromised_authorities(self) -> None:
        self_signed_new_anchor = sign_trust_store_update(
            update_id="v06-new-anchor",
            nonce="v06-new-anchor-nonce",
            policy=self.policy,
            candidate_store=self.store2,
            signer=self.signer2,
            previous_store=self.store1,
            issued_at=NEXT,
        )
        self.assertFalse(self_signed_new_anchor.valid)
        self.assertIn(
            TRUST_REASON_STORE_UPDATE_SELF_SIGNED,
            self_signed_new_anchor.reason_codes,
        )

        untrusted_store = TrustedKeyStore(
            (
                dataclasses.replace(
                    self.key1, signer_identity="untrusted-signer-identity"
                ),
            ),
            store_id="v06-trust-store",
            version=1,
        )
        untrusted = self._verify(
            self.update1,
            candidate_store=self.store2,
            previous_store=self.store1,
            authority_store=untrusted_store,
        )
        self.assertFalse(untrusted.valid)
        self.assertIn(TRUST_REASON_AUDIT_AUTH_INVALID, untrusted.reason_codes)

        boot = sign_trust_store_update(
            update_id="v06-bootstrap-auth",
            nonce="v06-bootstrap-auth-nonce",
            policy=self.policy,
            candidate_store=self.store1,
            signer=self.root_signer,
            authority_store=self.root_store,
            bootstrap_policy=self.bootstrap_policy,
            issued_at=NOW,
        )
        self.assertTrue(boot.valid)
        for status, expected_reason in (
            (KEY_STATUS_REVOKED, TRUST_REASON_KEY_REVOKED),
            (KEY_STATUS_COMPROMISED, TRUST_REASON_KEY_COMPROMISED),
        ):
            authority = TrustedKeyStore(
                (dataclasses.replace(self.root_key, status=status),),
                store_id="v06-root-authority",
                version=1,
            )
            result = verify_signed_trust_store_update(
                boot.update,
                candidate_store=self.store1,
                authority_store=authority,
                bootstrap_policy=self.bootstrap_policy,
                expected_policy_id=self.policy.policy_id,
                expected_policy_version=self.policy.policy_version,
                evaluation_time=NOW,
            )
            self.assertFalse(result.valid)
            self.assertIn(expected_reason, result.reason_codes)

        bad_algorithm = self._resign(
            self.update1, self.signer1, algorithm="ed25519"
        )
        algorithm_result = self._verify(
            bad_algorithm,
            candidate_store=self.store2,
            previous_store=self.store1,
        )
        self.assertFalse(algorithm_result.valid)
        self.assertIn(
            TRUST_REASON_ALGORITHM_POLICY_VIOLATION,
            algorithm_result.reason_codes,
        )

        expired = sign_trust_store_update(
            update_id="v06-expiring",
            nonce="v06-expiring-nonce",
            policy=self.policy,
            candidate_store=self.store2,
            signer=self.signer1,
            previous_store=self.store1,
            issued_at=NOW,
            expires_at=NEXT,
        )
        self.assertTrue(expired.valid)
        expired_result = self._verify(
            expired.update,
            candidate_store=self.store2,
            previous_store=self.store1,
            evaluation_time=LATER,
        )
        self.assertFalse(expired_result.valid)
        self.assertIn("v03.provenance.time_inconsistent", expired_result.reason_codes)


if __name__ == "__main__":
    unittest.main()
