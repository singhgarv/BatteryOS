"""V0.6 durable replay-state and trusted-time state tests."""

import dataclasses
import unittest

from batteryos.trust import (
    REPLAY_STATE_SCHEMA_VERSION,
    InMemoryReplayStateBackend,
    ReplayState,
    ReplayTransition,
    TRUST_REASON_REPLAY_STATE_CORRUPTED,
    TRUST_REASON_REPLAY_STATE_EVENT_REPLAYED,
    TRUST_REASON_REPLAY_STATE_INVALID,
    TRUST_REASON_REPLAY_STATE_MIGRATION_UNSUPPORTED,
    TRUST_REASON_REPLAY_STATE_NONCE_REPLAYED,
    TRUST_REASON_REPLAY_STATE_SEQUENCE_REPLAYED,
    TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT,
    TRUST_REASON_REPLAY_STATE_WATERMARK_ROLLBACK,
    TimeVerificationPolicy,
    TrustedTimeAuthority,
    TrustedTimeAuthorityStore,
    TrustedTimeState,
    migrate_legacy_trusted_time_state,
    migrate_replay_state_snapshot,
    restore_replay_state,
    sign_time_assertion,
    verify_replay_state_integrity,
    verify_time_assertion_with_durable_replay,
)
from tests.test_acquisition_simulator_session import LATER, NEXT, NOW
from tests.v03_trust_support import (
    synthetic_test_key,
    synthetic_test_signer,
    synthetic_test_store,
)

BEFORE_NOW = "2026-10-22T11:59:59Z"
SUBJECT_DIGEST = "b" * 64


class ReplayStateTests(unittest.TestCase):
    def test_monotonic_sequence_and_watermark_enforcement(self) -> None:
        backend = InMemoryReplayStateBackend(namespace="v06-replay")
        first = backend.apply_transition(
            ReplayTransition(
                namespace="v06-replay",
                actor_id="authority-1",
                sequence=1,
                nonce="nonce-1",
                event_id="event-1",
                watermark=NOW,
            )
        )
        self.assertTrue(first.valid and first.committed)
        self.assertEqual(first.state.state_version, 2)
        self.assertEqual(first.state.last_sequence("authority-1"), 1)
        self.assertEqual(first.state.last_watermark, NOW)
        self.assertEqual(first.state.accepted_count, 1)

        sequence_reuse = backend.apply_transition(
            ReplayTransition(
                namespace="v06-replay",
                actor_id="authority-1",
                sequence=1,
                nonce="nonce-new",
                event_id="event-new",
                watermark=NEXT,
            )
        )
        self.assertFalse(sequence_reuse.valid)
        self.assertIn(
            TRUST_REASON_REPLAY_STATE_SEQUENCE_REPLAYED,
            sequence_reuse.reason_codes,
        )
        self.assertEqual(backend.snapshot().state_version, 2)

        second = backend.apply_transition(
            ReplayTransition(
                namespace="v06-replay",
                actor_id="authority-1",
                sequence=2,
                nonce="nonce-2",
                event_id="event-2",
                watermark=NEXT,
            )
        )
        self.assertTrue(second.valid and second.committed)
        self.assertEqual(second.state.last_watermark, NEXT)

        rollback = backend.apply_transition(
            ReplayTransition(
                namespace="v06-replay",
                actor_id="authority-1",
                sequence=3,
                nonce="nonce-3",
                event_id="event-3",
                watermark=BEFORE_NOW,
            )
        )
        self.assertFalse(rollback.valid)
        self.assertIn(
            TRUST_REASON_REPLAY_STATE_WATERMARK_ROLLBACK,
            rollback.reason_codes,
        )
        self.assertEqual(backend.snapshot().state_version, 3)

    def test_duplicate_nonce_and_event_identity_are_rejected(self) -> None:
        backend = InMemoryReplayStateBackend(namespace="v06-replay")
        accepted = backend.apply_transition(
            ReplayTransition(
                namespace="v06-replay",
                actor_id="authority-1",
                sequence=1,
                nonce="nonce-1",
                event_id="event-1",
                watermark=NOW,
            )
        )
        self.assertTrue(accepted.valid)

        duplicate_nonce = backend.apply_transition(
            ReplayTransition(
                namespace="v06-replay",
                actor_id="authority-1",
                sequence=2,
                nonce="nonce-1",
                event_id="event-2",
                watermark=NOW,
            )
        )
        self.assertFalse(duplicate_nonce.valid)
        self.assertIn(
            TRUST_REASON_REPLAY_STATE_NONCE_REPLAYED,
            duplicate_nonce.reason_codes,
        )

        duplicate_event = backend.apply_transition(
            ReplayTransition(
                namespace="v06-replay",
                actor_id="authority-1",
                sequence=2,
                nonce="nonce-2",
                event_id="event-1",
                watermark=NOW,
            )
        )
        self.assertFalse(duplicate_event.valid)
        self.assertIn(
            TRUST_REASON_REPLAY_STATE_EVENT_REPLAYED,
            duplicate_event.reason_codes,
        )
        self.assertEqual(backend.snapshot().accepted_count, 1)

    def test_crash_before_commit_response_loss_and_version_conflict(self) -> None:
        backend = InMemoryReplayStateBackend(namespace="v06-crash")
        first = ReplayTransition(
            namespace="v06-crash",
            actor_id="authority-1",
            sequence=1,
            nonce="nonce-1",
            event_id="event-1",
            watermark=NOW,
        )
        crashed = backend.apply_transition(first, simulate_crash_before_commit=True)
        self.assertTrue(crashed.valid)
        self.assertFalse(crashed.committed)
        self.assertEqual(crashed.status, "crashed_before_commit")
        self.assertEqual(backend.snapshot().state_version, 1)
        self.assertEqual(backend.snapshot().accepted_count, 0)

        retried = backend.apply_transition(first)
        self.assertTrue(retried.valid and retried.committed)
        self.assertEqual(retried.state.state_version, 2)
        self.assertEqual(retried.state.accepted_count, 1)

        second = ReplayTransition(
            namespace="v06-crash",
            actor_id="authority-1",
            sequence=2,
            nonce="nonce-2",
            event_id="event-2",
            watermark=NEXT,
        )
        lost = backend.apply_transition(second, simulate_response_lost=True)
        self.assertTrue(lost.valid and lost.committed)
        self.assertEqual(lost.status, "response_lost")
        self.assertEqual(backend.snapshot().state_version, 3)
        self.assertEqual(backend.snapshot().accepted_count, 2)

        retry_lost = backend.apply_transition(second)
        self.assertFalse(retry_lost.valid)
        self.assertIn(
            TRUST_REASON_REPLAY_STATE_NONCE_REPLAYED,
            retry_lost.reason_codes,
        )
        self.assertEqual(backend.snapshot().state_version, 3)
        self.assertEqual(backend.snapshot().accepted_count, 2)

        third = ReplayTransition(
            namespace="v06-crash",
            actor_id="authority-1",
            sequence=3,
            nonce="nonce-3",
            event_id="event-3",
            watermark=LATER,
        )
        conflict = backend.apply_transition(third, expected_version=2)
        self.assertFalse(conflict.valid)
        self.assertFalse(conflict.committed)
        self.assertEqual(conflict.status, "conflict")
        self.assertIn(
            TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT,
            conflict.reason_codes,
        )
        self.assertEqual(backend.snapshot().state_version, 3)

    def test_corrupted_state_and_restore_rollback_are_rejected(self) -> None:
        state = ReplayState(namespace="v06-corrupt")
        self.assertTrue(verify_replay_state_integrity(state).valid)

        tampered = dataclasses.replace(state, last_watermark=NOW)
        tampered_result = verify_replay_state_integrity(tampered)
        self.assertFalse(tampered_result.valid)
        self.assertIn(
            TRUST_REASON_REPLAY_STATE_CORRUPTED,
            tampered_result.reason_codes,
        )

        payload = state.to_dict()
        payload["seen_nonces"] = ["injected-nonce"]
        restored = restore_replay_state(payload)
        self.assertFalse(restored.valid)
        self.assertIn(
            TRUST_REASON_REPLAY_STATE_CORRUPTED,
            restored.reason_codes,
        )

        backend = InMemoryReplayStateBackend(
            namespace="v06-corrupt", initial_state=state
        )
        corrupted_restore = backend.restore_snapshot(payload)
        self.assertFalse(corrupted_restore.valid)
        self.assertFalse(corrupted_restore.committed)
        self.assertEqual(corrupted_restore.status, "corrupted")
        self.assertEqual(backend.snapshot().state_version, 1)

        for sequence in (1, 2):
            result = backend.apply_transition(
                ReplayTransition(
                    namespace="v06-corrupt",
                    actor_id="authority-1",
                    sequence=sequence,
                    nonce=f"nonce-{sequence}",
                    event_id=f"event-{sequence}",
                    watermark=NOW,
                )
            )
            self.assertTrue(result.committed)
        rollback_restore = backend.restore_snapshot(state.to_dict())
        self.assertFalse(rollback_restore.valid)
        self.assertIn(
            TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT,
            rollback_restore.reason_codes,
        )
        self.assertEqual(backend.snapshot().state_version, 3)

    def test_legacy_time_state_and_schema_migration(self) -> None:
        legacy = TrustedTimeState(
            last_trusted_timestamp=NOW,
            last_sequence_by_authority=(("authority-1", 2),),
            seen_nonces=frozenset({"nonce-1", "nonce-2"}),
            seen_assertion_ids=frozenset({"assertion-1", "assertion-2"}),
            accepted_count=2,
        )
        migrated = migrate_legacy_trusted_time_state(
            legacy, namespace="v06-legacy-time"
        )
        self.assertTrue(migrated.valid)
        self.assertIsNotNone(migrated.state)
        self.assertEqual(migrated.state.namespace, "v06-legacy-time")
        self.assertEqual(migrated.state.last_watermark, NOW)
        self.assertEqual(migrated.state.last_sequence("authority-1"), 2)
        self.assertEqual(migrated.state.seen_nonces, legacy.seen_nonces)
        self.assertEqual(migrated.state.seen_event_ids, legacy.seen_assertion_ids)

        current = migrate_replay_state_snapshot(migrated.state.to_dict())
        self.assertTrue(current.valid)
        unsupported_target = migrate_replay_state_snapshot(
            migrated.state.to_dict(), target_schema_version=99
        )
        self.assertFalse(unsupported_target.valid)
        self.assertIn(
            TRUST_REASON_REPLAY_STATE_MIGRATION_UNSUPPORTED,
            unsupported_target.reason_codes,
        )
        old_schema = migrated.state.to_dict()
        old_schema["schema_version"] = REPLAY_STATE_SCHEMA_VERSION + 1
        unsupported_source = migrate_replay_state_snapshot(old_schema)
        self.assertFalse(unsupported_source.valid)
        self.assertIn(
            TRUST_REASON_REPLAY_STATE_MIGRATION_UNSUPPORTED,
            unsupported_source.reason_codes,
        )
        self.assertIn(
            TRUST_REASON_REPLAY_STATE_INVALID,
            restore_replay_state({"kind": "invalid"}).reason_codes,
        )

    def test_durable_trusted_time_verification_commits_and_rejects_replay(self) -> None:
        key = synthetic_test_key()
        signer = synthetic_test_signer(key)
        trust_store = synthetic_test_store((key,))
        authority = TrustedTimeAuthority(
            authority_id="v06-time-authority",
            signer_identity=key.signer_identity,
            key_id=key.key_id,
            valid_from=NOW,
            expires_at=LATER,
        )
        authority_store = TrustedTimeAuthorityStore((authority,))
        assertion = sign_time_assertion(
            assertion_id="v06-time-assertion-1",
            authority_id="v06-time-authority",
            sequence=1,
            nonce="v06-time-nonce-1",
            timestamp=NOW,
            valid_from=NOW,
            valid_until=LATER,
            provider=signer,
            subject_kind="evidence_bundle",
            subject_id="bundle-001",
            subject_digest=SUBJECT_DIGEST,
        )
        backend = InMemoryReplayStateBackend(
            namespace="trusted-time:v06-time-authority"
        )
        verified = verify_time_assertion_with_durable_replay(
            assertion,
            authority_store=authority_store,
            trust_store=trust_store,
            replay_backend=backend,
            policy=TimeVerificationPolicy(),
            expected_subject_kind="evidence_bundle",
            expected_subject_id="bundle-001",
            expected_subject_digest=SUBJECT_DIGEST,
        )
        self.assertTrue(verified.valid)
        self.assertTrue(verified.metadata["replay_state_committed"])
        self.assertEqual(verified.metadata["replay_state_version"], 2)
        self.assertEqual(backend.snapshot().accepted_count, 1)
        self.assertEqual(backend.snapshot().last_watermark, NOW)

        replayed = verify_time_assertion_with_durable_replay(
            assertion,
            authority_store=authority_store,
            trust_store=trust_store,
            replay_backend=backend,
            policy=TimeVerificationPolicy(),
            expected_subject_kind="evidence_bundle",
            expected_subject_id="bundle-001",
            expected_subject_digest=SUBJECT_DIGEST,
        )
        self.assertFalse(replayed.valid)
        self.assertFalse(replayed.metadata["replay_state_committed"])
        self.assertEqual(backend.snapshot().state_version, 2)
        self.assertEqual(backend.snapshot().accepted_count, 1)


if __name__ == "__main__":
    unittest.main()
