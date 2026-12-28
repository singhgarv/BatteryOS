"""V0.5 trusted-time authority, freshness, replay and clock-anomaly tests."""

import dataclasses
import unittest

from batteryos.trust import (
    TIME_AUTHORITY_STATUS_COMPROMISED,
    TIME_SOURCE_PRODUCTION,
    TRUST_ENV_PRODUCTION,
    TRUST_REASON_ARTIFACT_MODIFIED,
    TRUST_REASON_CONFIGURATION_MISSING,
    TRUST_REASON_PROVIDER_MISMATCH,
    TRUST_REASON_STORE_ROLLBACK,
    TRUST_REASON_TIME_ASSERTION_EXPIRED,
    TRUST_REASON_TIME_ASSERTION_INVALID,
    TRUST_REASON_TIME_ASSERTION_MISSING,
    TRUST_REASON_TIME_AUTHORITY_COMPROMISED,
    TRUST_REASON_TIME_AUTHORITY_EXPIRED,
    TRUST_REASON_TIME_AUTHORITY_REVOKED,
    TRUST_REASON_TIME_AUTHORITY_UNAVAILABLE,
    TRUST_REASON_TIME_AUTHORITY_UNKNOWN,
    TRUST_REASON_TIME_CLOCK_DRIFT,
    TRUST_REASON_TIME_CLOCK_ROLLBACK,
    TRUST_REASON_TIME_FRESHNESS_MISSING,
    TRUST_REASON_TIME_PRODUCTION_UNAVAILABLE,
    TRUST_REASON_TIME_REPLAYED,
    TRUST_REASON_TIME_SEQUENCE_REPLAY,
    TRUST_REASON_TIME_SUBJECT_MISMATCH,
    TimeProviderRequest,
    TimeVerificationPolicy,
    TrustedKey,
    TrustedKeyStore,
    TrustedTimeAuthority,
    TrustedTimeAuthorityStore,
    TrustedTimeState,
    UnavailableTrustedTimeProvider,
    register_time_authority,
    report_time_authority_compromise,
    revoke_time_authority,
    rotate_time_authority,
    sign_time_assertion,
    verify_time_assertion,
    verify_time_authority_store_update,
)
from tests.test_acquisition_simulator_session import LATER, NEXT, NOW
from tests.v03_trust_support import (
    SYNTHETIC_TEST_KEY_MATERIAL,
    synthetic_test_key,
    synthetic_test_signer,
    synthetic_test_store,
)

VALID_FROM = "2026-10-22T11:00:00Z"
T_PLUS_10 = "2026-10-22T12:00:10Z"
T_PLUS_20 = "2026-10-22T12:00:20Z"
T_PLUS_30 = "2026-10-22T12:00:30Z"
T_MINUS_1 = "2026-10-22T11:59:59Z"
SUBJECT_DIGEST = "b" * 64


class TrustedTimeAuthorityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key = synthetic_test_key()
        self.signer = synthetic_test_signer(self.key)
        self.trust_store = synthetic_test_store((self.key,))
        self.authority = TrustedTimeAuthority(
            authority_id="v05-time-authority-1",
            signer_identity=self.key.signer_identity,
            key_id=self.key.key_id,
            valid_from=VALID_FROM,
            expires_at=LATER,
        )
        self.authority_store = TrustedTimeAuthorityStore((self.authority,))

    def sign(
        self,
        *,
        assertion_id: str = "v05-time-assertion-1",
        sequence: int = 1,
        nonce: str = "v05-time-nonce-1",
        timestamp: str = NOW,
        valid_from: str = VALID_FROM,
        valid_until: str = LATER,
        provider=None,
        authority_id: str = "v05-time-authority-1",
    ):
        return sign_time_assertion(
            assertion_id=assertion_id,
            authority_id=authority_id,
            sequence=sequence,
            nonce=nonce,
            timestamp=timestamp,
            valid_from=valid_from,
            valid_until=valid_until,
            provider=provider or self.signer,
            subject_kind="evidence_bundle",
            subject_id="bundle-001",
            subject_digest=SUBJECT_DIGEST,
        )

    def verify(self, assertion, *, state=None, policy=None, authority_store=None, trust_store=None, **kwargs):
        return verify_time_assertion(
            assertion,
            authority_store=authority_store or self.authority_store,
            trust_store=self.trust_store if trust_store is None else trust_store,
            state=state,
            policy=policy,
            expected_subject_kind="evidence_bundle",
            expected_subject_id="bundle-001",
            expected_subject_digest=SUBJECT_DIGEST,
            **kwargs,
        )

    def test_signed_assertion_verifies_and_tracks_freshness_and_replay_state(self) -> None:
        first = self.sign()
        result = self.verify(first)
        self.assertTrue(result.valid)
        self.assertTrue(result.signature_verified)
        self.assertFalse(result.audit_event.decision == "deny")
        self.assertEqual(result.audit_event.decision, "allow")
        self.assertEqual(result.updated_state.accepted_count, 1)
        self.assertEqual(result.updated_state.last_trusted_timestamp, NOW)
        self.assertFalse(result.freshness_checked)
        self.assertTrue(result.simulated)
        self.assertTrue(result.offline_only)
        self.assertFalse(result.real_time_source_accessed)
        self.assertFalse(result.host_access_performed)
        self.assertFalse(result.grants_hardware_access)
        self.assertEqual(
            result.metadata["clock_trust_scope"],
            "signed_independent_offline_time_assertion",
        )

        second = self.sign(
            assertion_id="v05-time-assertion-2",
            sequence=2,
            nonce="v05-time-nonce-2",
            timestamp=T_PLUS_30,
        )
        second_result = self.verify(second, state=result.updated_state)
        self.assertTrue(second_result.valid)
        self.assertTrue(second_result.freshness_checked)
        self.assertEqual(second_result.freshness_reference, NOW)
        self.assertEqual(second_result.updated_state.accepted_count, 2)
        self.assertEqual(second_result.updated_state.last_trusted_timestamp, T_PLUS_30)

    def test_missing_unsigned_tampered_and_unconfigured_time_fail_closed(self) -> None:
        first = self.sign()
        missing = self.verify(None)
        self.assertFalse(missing.valid)
        self.assertIn(TRUST_REASON_TIME_ASSERTION_MISSING, missing.reason_codes)

        unsigned = dataclasses.replace(first, provenance=None)
        unsigned_result = self.verify(unsigned)
        self.assertFalse(unsigned_result.valid)
        self.assertIn(TRUST_REASON_TIME_ASSERTION_INVALID, unsigned_result.reason_codes)

        tampered = dataclasses.replace(first, timestamp=T_PLUS_30)
        tampered_result = self.verify(tampered)
        self.assertFalse(tampered_result.valid)
        self.assertTrue(
            {TRUST_REASON_ARTIFACT_MODIFIED, TRUST_REASON_TIME_ASSERTION_INVALID}
            & set(tampered_result.reason_codes)
        )

        missing_store = verify_time_assertion(
            first,
            authority_store=None,
            trust_store=self.trust_store,
        )
        self.assertFalse(missing_store.valid)
        self.assertIn(TRUST_REASON_CONFIGURATION_MISSING, missing_store.reason_codes)

        missing_trust_store = verify_time_assertion(
            first,
            authority_store=self.authority_store,
            trust_store=None,
        )
        self.assertFalse(missing_trust_store.valid)
        self.assertIn(TRUST_REASON_CONFIGURATION_MISSING, missing_trust_store.reason_codes)

        unknown_assertion = self.sign(authority_id="unknown-authority")
        unknown = self.verify(unknown_assertion)
        self.assertFalse(unknown.valid)
        self.assertIn(TRUST_REASON_TIME_AUTHORITY_UNKNOWN, unknown.reason_codes)

        mismatch = verify_time_assertion(
            first,
            authority_store=self.authority_store,
            trust_store=self.trust_store,
            expected_subject_kind="evidence_bundle",
            expected_subject_id="different-bundle",
            expected_subject_digest=SUBJECT_DIGEST,
        )
        self.assertFalse(mismatch.valid)
        self.assertIn(TRUST_REASON_TIME_SUBJECT_MISMATCH, mismatch.reason_codes)

        no_reference = self.verify(
            first,
            policy=TimeVerificationPolicy(require_freshness_reference=True),
        )
        self.assertFalse(no_reference.valid)
        self.assertIn(TRUST_REASON_TIME_FRESHNESS_MISSING, no_reference.reason_codes)

    def test_replay_sequence_reuse_and_expired_assertion_are_rejected(self) -> None:
        first = self.sign()
        accepted = self.verify(first)
        self.assertTrue(accepted.valid)

        replay = self.verify(first, state=accepted.updated_state)
        self.assertFalse(replay.valid)
        self.assertIn(TRUST_REASON_TIME_REPLAYED, replay.reason_codes)
        self.assertIn(TRUST_REASON_TIME_SEQUENCE_REPLAY, replay.reason_codes)
        self.assertEqual(replay.updated_state.accepted_count, 1)

        reused_sequence = self.sign(
            assertion_id="v05-time-assertion-seq-reuse",
            sequence=1,
            nonce="v05-time-nonce-new",
            timestamp=T_PLUS_10,
        )
        sequence_replay = self.verify(reused_sequence, state=accepted.updated_state)
        self.assertFalse(sequence_replay.valid)
        self.assertIn(TRUST_REASON_TIME_SEQUENCE_REPLAY, sequence_replay.reason_codes)

        advanced = self.sign(
            assertion_id="v05-time-assertion-advanced",
            sequence=2,
            nonce="v05-time-nonce-advanced",
            timestamp=T_PLUS_30,
        )
        advanced_result = self.verify(advanced, state=accepted.updated_state)
        self.assertTrue(advanced_result.valid)
        self.assertEqual(advanced_result.updated_state.last_trusted_timestamp, T_PLUS_30)

        stale = self.sign(
            assertion_id="v05-time-assertion-stale",
            sequence=3,
            nonce="v05-time-nonce-stale",
            timestamp=T_PLUS_10,
            valid_from=VALID_FROM,
            valid_until=T_PLUS_20,
        )
        stale_result = self.verify(stale, state=advanced_result.updated_state)
        self.assertFalse(stale_result.valid)
        self.assertIn(TRUST_REASON_TIME_ASSERTION_EXPIRED, stale_result.reason_codes)
        self.assertIn(TRUST_REASON_TIME_CLOCK_ROLLBACK, stale_result.reason_codes)

    def test_clock_rollback_drift_and_tolerance_are_deterministic(self) -> None:
        strict = TimeVerificationPolicy(
            max_freshness_seconds=10,
            max_forward_drift_seconds=10,
            max_backward_drift_seconds=0,
        )
        first = self.sign()
        baseline = self.verify(first, policy=strict)
        self.assertTrue(baseline.valid)

        backwards = self.sign(
            assertion_id="v05-time-assertion-back",
            sequence=2,
            nonce="v05-time-nonce-back",
            timestamp=T_MINUS_1,
        )
        rollback = self.verify(backwards, state=baseline.updated_state, policy=strict)
        self.assertFalse(rollback.valid)
        self.assertIn(TRUST_REASON_TIME_CLOCK_ROLLBACK, rollback.reason_codes)
        self.assertEqual(rollback.updated_state.accepted_count, 1)

        forward = self.sign(
            assertion_id="v05-time-assertion-forward",
            sequence=2,
            nonce="v05-time-nonce-forward",
            timestamp=T_PLUS_20,
        )
        drift = self.verify(forward, state=baseline.updated_state, policy=strict)
        self.assertFalse(drift.valid)
        self.assertIn(TRUST_REASON_TIME_CLOCK_DRIFT, drift.reason_codes)

        tolerant = TimeVerificationPolicy(
            max_freshness_seconds=300,
            max_forward_drift_seconds=60,
            max_backward_drift_seconds=2,
        )
        tolerated = self.verify(backwards, state=baseline.updated_state, policy=tolerant)
        self.assertTrue(tolerated.valid)
        self.assertTrue(tolerated.freshness_checked)
        self.assertEqual(tolerated.updated_state.last_trusted_timestamp, NOW)
        self.assertEqual(tolerated.updated_state.accepted_count, 2)

    def test_authority_rotation_revocation_compromise_and_rollback(self) -> None:
        new_key = TrustedKey(
            key_id="v05-time-key-2",
            signer_identity="v05-time-signer-2",
            secret=SYNTHETIC_TEST_KEY_MATERIAL,
        )
        both_keys = TrustedKeyStore((self.key, new_key))
        old_assertion = self.sign()

        rotated = rotate_time_authority(
            self.authority_store,
            "v05-time-authority-1",
            new_key_id=new_key.key_id,
            new_signer_identity=new_key.signer_identity,
            at_time=NOW,
        )
        self.assertTrue(rotated.valid)
        self.assertEqual(rotated.store.version, 2)
        self.assertEqual(
            rotated.store.lookup("v05-time-authority-1").key_id,
            new_key.key_id,
        )
        self.assertEqual(
            rotated.store.lookup("v05-time-authority-1").authority_version,
            2,
        )

        old_result = verify_time_assertion(
            old_assertion,
            authority_store=self.authority_store,
            trust_store=both_keys,
            expected_subject_kind="evidence_bundle",
            expected_subject_id="bundle-001",
            expected_subject_digest=SUBJECT_DIGEST,
        )
        self.assertTrue(old_result.valid)
        old_on_new = verify_time_assertion(
            old_assertion,
            authority_store=rotated.store,
            trust_store=both_keys,
            expected_subject_kind="evidence_bundle",
            expected_subject_id="bundle-001",
            expected_subject_digest=SUBJECT_DIGEST,
        )
        self.assertFalse(old_on_new.valid)
        self.assertIn(TRUST_REASON_PROVIDER_MISMATCH, old_on_new.reason_codes)

        new_assertion = self.sign(
            assertion_id="v05-time-assertion-rotated",
            sequence=2,
            nonce="v05-time-nonce-rotated",
            timestamp=T_PLUS_30,
            provider=synthetic_test_signer(new_key),
        )
        new_result = verify_time_assertion(
            new_assertion,
            authority_store=rotated.store,
            trust_store=both_keys,
            expected_subject_kind="evidence_bundle",
            expected_subject_id="bundle-001",
            expected_subject_digest=SUBJECT_DIGEST,
        )
        self.assertTrue(new_result.valid)

        revoked = revoke_time_authority(rotated.store, "v05-time-authority-1")
        self.assertTrue(revoked.valid)
        revoked_result = verify_time_assertion(
            new_assertion,
            authority_store=revoked.store,
            trust_store=both_keys,
        )
        self.assertFalse(revoked_result.valid)
        self.assertIn(TRUST_REASON_TIME_AUTHORITY_REVOKED, revoked_result.reason_codes)

        rollback = verify_time_authority_store_update(
            revoked.store, self.authority_store
        )
        self.assertFalse(rollback.valid)
        self.assertIn(TRUST_REASON_STORE_ROLLBACK, rollback.reason_codes)

        compromised = report_time_authority_compromise(
            self.authority_store, "v05-time-authority-1"
        )
        self.assertTrue(compromised.valid)
        self.assertEqual(
            compromised.store.lookup("v05-time-authority-1").status,
            TIME_AUTHORITY_STATUS_COMPROMISED,
        )
        compromised_result = verify_time_assertion(
            old_assertion,
            authority_store=compromised.store,
            trust_store=both_keys,
        )
        self.assertFalse(compromised_result.valid)
        self.assertIn(
            TRUST_REASON_TIME_AUTHORITY_COMPROMISED,
            compromised_result.reason_codes,
        )

    def test_production_time_is_unavailable_and_provider_fails_closed(self) -> None:
        provider = UnavailableTrustedTimeProvider()
        provider_result = provider.obtain(
            TimeProviderRequest(
                subject_kind="evidence_bundle",
                subject_id="bundle-001",
                subject_digest=SUBJECT_DIGEST,
            )
        )
        self.assertFalse(provider_result.available)
        self.assertIn(
            TRUST_REASON_TIME_AUTHORITY_UNAVAILABLE,
            provider_result.reason_codes,
        )
        self.assertIn(
            TRUST_REASON_TIME_PRODUCTION_UNAVAILABLE,
            provider_result.reason_codes,
        )
        self.assertFalse(provider_result.real_time_source_accessed)
        self.assertFalse(provider_result.host_access_performed)
        self.assertEqual(provider_result.audit_event.decision, "deny")

        with self.assertRaises(ValueError):
            sign_time_assertion(
                assertion_id="v05-production-time-1",
                authority_id="v05-time-authority-1",
                sequence=1,
                nonce="v05-production-time-nonce",
                timestamp=NOW,
                valid_from=VALID_FROM,
                valid_until=LATER,
                provider=self.signer,
                source_kind=TIME_SOURCE_PRODUCTION,
            )

        first = self.sign()
        production_store = TrustedTimeAuthorityStore(
            (self.authority,), environment=TRUST_ENV_PRODUCTION
        )
        production_result = verify_time_assertion(
            first,
            authority_store=production_store,
            trust_store=self.trust_store,
        )
        self.assertFalse(production_result.valid)
        self.assertIn(
            TRUST_REASON_TIME_PRODUCTION_UNAVAILABLE,
            production_result.reason_codes,
        )

        expired_authority = dataclasses.replace(self.authority, expires_at=T_PLUS_10)
        expired_store = TrustedTimeAuthorityStore((expired_authority,))
        expired_assertion = self.sign(timestamp=T_PLUS_30)
        expired_result = verify_time_assertion(
            expired_assertion,
            authority_store=expired_store,
            trust_store=self.trust_store,
        )
        self.assertFalse(expired_result.valid)
        self.assertIn(
            TRUST_REASON_TIME_AUTHORITY_EXPIRED,
            expired_result.reason_codes,
        )

    def test_authority_registration_is_versioned_and_rejects_duplicates(self) -> None:
        empty = TrustedTimeAuthorityStore()
        registered = register_time_authority(empty, self.authority)
        self.assertTrue(registered.valid)
        self.assertEqual(registered.store.version, 2)
        self.assertEqual(
            registered.store.lookup("v05-time-authority-1").authority_version,
            1,
        )
        duplicate = register_time_authority(registered.store, self.authority)
        self.assertFalse(duplicate.valid)
        self.assertIn(
            "v05.trusted_time.authority_untrusted",
            duplicate.reason_codes,
        )


if __name__ == "__main__":
    unittest.main()
