"""V0.6 authenticated append-only audit-chain tests."""

import dataclasses
import unittest

from batteryos.trust import (
    AUDIT_GENESIS_DIGEST,
    AuditChain,
    InMemoryAuditBackend,
    KEY_STATUS_REVOKED,
    TRUST_REASON_AUDIT_AUTH_INVALID,
    TRUST_REASON_AUDIT_CHAIN_TRUNCATED,
    TRUST_REASON_AUDIT_CHECKPOINT_INVALID,
    TRUST_REASON_AUDIT_CHECKPOINT_MISMATCH,
    TRUST_REASON_AUDIT_EVENT_MISSING,
    TRUST_REASON_AUDIT_EVENT_MODIFIED,
    TRUST_REASON_AUDIT_EVENT_REORDERED,
    TRUST_REASON_AUDIT_STORE_VERSION_MISSING,
    TrustedKey,
    TrustedKeyStore,
    append_authenticated_audit_event,
    create_audit_checkpoint,
    register_anchor,
    revoke_anchor,
    verify_audit_chain,
    verify_audit_checkpoint,
)
from tests.test_acquisition_simulator_session import NEXT, NOW
from tests.v03_trust_support import (
    SYNTHETIC_TEST_KEY_MATERIAL,
    synthetic_test_signer,
)


class AuditChainTests(unittest.TestCase):
    def setUp(self) -> None:
        self.key1 = TrustedKey(
            key_id="v06-audit-key-1",
            signer_identity="v06-audit-signer-1",
            secret=SYNTHETIC_TEST_KEY_MATERIAL,
        )
        self.key2 = TrustedKey(
            key_id="v06-audit-key-2",
            signer_identity="v06-audit-signer-2",
            secret=SYNTHETIC_TEST_KEY_MATERIAL,
        )
        self.signer1 = synthetic_test_signer(self.key1)
        self.signer2 = synthetic_test_signer(self.key2)
        self.store1 = TrustedKeyStore(
            (self.key1,), store_id="v06-audit-store", version=1
        )
        registered = register_anchor(self.store1, self.key2)
        self.assertTrue(registered.valid)
        self.store2 = registered.store
        revoked = revoke_anchor(self.store2, self.key1.key_id, at_time=NEXT)
        self.assertTrue(revoked.valid)
        self.store3 = revoked.store
        self.chain_id = "v06-audit-chain"

    def _append(
        self,
        chain,
        *,
        event_type,
        signer,
        trust_store,
        request_byte="a",
        artifact_byte="b",
    ):
        result = append_authenticated_audit_event(
            chain,
            event_type=event_type,
            signer=signer,
            trust_store=trust_store,
            timestamp_evidence_ref="v06-time-assertion-1",
            request_digest=request_byte * 64,
            artifact_digest=artifact_byte * 64,
            metadata={"decision": "allow"},
        )
        self.assertTrue(result.valid, [issue.to_dict() for issue in result.issues])
        return result

    def _three_event_chain(self):
        chain = AuditChain(chain_id=self.chain_id)
        chain = self._append(
            chain,
            event_type="trust_decision",
            signer=self.signer1,
            trust_store=self.store1,
            request_byte="a",
            artifact_byte="1",
        ).chain
        chain = self._append(
            chain,
            event_type="authorization_checked",
            signer=self.signer1,
            trust_store=self.store1,
            request_byte="b",
            artifact_byte="2",
        ).chain
        chain = self._append(
            chain,
            event_type="execution_requested",
            signer=self.signer1,
            trust_store=self.store1,
            request_byte="c",
            artifact_byte="3",
        ).chain
        return chain

    def test_chain_integrity_fields_modification_and_backend_append(self) -> None:
        chain = self._three_event_chain()
        first = chain.events[0]
        second = chain.events[1]
        self.assertEqual(chain.length, 3)
        self.assertEqual(first.sequence, 1)
        self.assertEqual(first.previous_event_digest, AUDIT_GENESIS_DIGEST)
        self.assertEqual(second.previous_event_digest, first.event_digest)
        self.assertEqual(first.actor_key_id, self.key1.key_id)
        self.assertEqual(first.trust_store_id, self.store1.store_id)
        self.assertEqual(first.trust_store_version, 1)
        self.assertEqual(
            first.trust_store_configuration_digest,
            self.store1.configuration_digest,
        )
        self.assertEqual(first.timestamp_evidence_ref, "v06-time-assertion-1")
        self.assertEqual(first.request_digest, "a" * 64)
        self.assertEqual(first.artifact_digest, "1" * 64)
        self.assertEqual(len(first.event_id), 64)
        self.assertEqual(len(first.event_digest), 64)
        self.assertEqual(len(first.signature), 64)

        verified = verify_audit_chain(
            chain,
            trust_store=self.store1,
            current_store=self.store1,
        )
        self.assertTrue(verified.valid, [issue.to_dict() for issue in verified.issues])
        self.assertEqual(verified.verified_count, 3)
        self.assertEqual(
            verified.current_key_states,
            ((self.key1.key_id, "active"),),
        )

        modified_event = dataclasses.replace(
            chain.events[1], metadata={"decision": "deny"}
        )
        modified_chain = AuditChain(
            chain_id=chain.chain_id,
            events=(chain.events[0], modified_event, chain.events[2]),
        )
        modified = verify_audit_chain(modified_chain, trust_store=self.store1)
        self.assertFalse(modified.valid)
        self.assertIn(TRUST_REASON_AUDIT_EVENT_MODIFIED, modified.reason_codes)

        bad_signature_event = dataclasses.replace(chain.events[1], signature="0" * 64)
        bad_signature_chain = AuditChain(
            chain_id=chain.chain_id,
            events=(chain.events[0], bad_signature_event, chain.events[2]),
        )
        bad_signature = verify_audit_chain(
            bad_signature_chain, trust_store=self.store1
        )
        self.assertFalse(bad_signature.valid)
        self.assertIn(TRUST_REASON_AUDIT_AUTH_INVALID, bad_signature.reason_codes)

        backend = InMemoryAuditBackend(self.chain_id)
        for event in chain.events:
            appended = backend.append_event(event)
            self.assertTrue(appended.valid)
        self.assertEqual(backend.chain.length, 3)
        self.assertFalse(backend.append_event(chain.events[0]).valid)
        self.assertFalse(
            backend.append_event(
                dataclasses.replace(chain.events[1], metadata={"tampered": True})
            ).valid
        )

    def test_missing_reordered_truncated_and_checkpoint_verification(self) -> None:
        chain = self._three_event_chain()
        checkpoint_result = create_audit_checkpoint(
            chain,
            checkpoint_id="v06-checkpoint-1",
            signer=self.signer1,
            trust_store=self.store1,
            timestamp_evidence_ref="v06-time-assertion-1",
        )
        self.assertTrue(checkpoint_result.valid)
        checkpoint = checkpoint_result.checkpoint
        self.assertEqual(checkpoint.sequence, 3)
        self.assertEqual(checkpoint.event_count, 3)
        self.assertEqual(checkpoint.event_digest, chain.events[-1].event_digest)

        checkpoint_verify = verify_audit_checkpoint(
            checkpoint,
            chain=chain,
            trust_store=self.store1,
        )
        self.assertTrue(checkpoint_verify.valid)

        chain_with_checkpoint = verify_audit_chain(
            chain,
            trust_store=self.store1,
            expected_checkpoint=checkpoint,
        )
        self.assertTrue(chain_with_checkpoint.valid)

        tampered_checkpoint = dataclasses.replace(
            checkpoint, metadata={"tampered": True}
        )
        tampered_result = verify_audit_checkpoint(
            tampered_checkpoint,
            chain=chain,
            trust_store=self.store1,
        )
        self.assertFalse(tampered_result.valid)
        self.assertIn(
            TRUST_REASON_AUDIT_CHECKPOINT_INVALID,
            tampered_result.reason_codes,
        )

        wrong_digest_checkpoint = dataclasses.replace(
            checkpoint,
            event_digest=chain.events[0].event_digest,
            checkpoint_digest="",
            signature="",
        )
        wrong_digest_result = verify_audit_checkpoint(
            wrong_digest_checkpoint,
            chain=chain,
            trust_store=self.store1,
        )
        self.assertFalse(wrong_digest_result.valid)
        self.assertIn(
            TRUST_REASON_AUDIT_CHECKPOINT_MISMATCH,
            wrong_digest_result.reason_codes,
        )

        missing_chain = AuditChain(
            chain_id=self.chain_id,
            events=(chain.events[0], chain.events[2]),
        )
        missing = verify_audit_chain(missing_chain, trust_store=self.store1)
        self.assertFalse(missing.valid)
        self.assertIn(TRUST_REASON_AUDIT_EVENT_MISSING, missing.reason_codes)
        self.assertIn(TRUST_REASON_AUDIT_EVENT_REORDERED, missing.reason_codes)

        reordered_chain = AuditChain(
            chain_id=self.chain_id,
            events=(chain.events[0], chain.events[2], chain.events[1]),
        )
        reordered = verify_audit_chain(reordered_chain, trust_store=self.store1)
        self.assertFalse(reordered.valid)
        self.assertIn(
            TRUST_REASON_AUDIT_EVENT_REORDERED,
            reordered.reason_codes,
        )

        truncated_chain = AuditChain(
            chain_id=self.chain_id,
            events=(chain.events[0], chain.events[1]),
        )
        truncated = verify_audit_chain(
            truncated_chain,
            trust_store=self.store1,
            expected_checkpoint=checkpoint,
        )
        self.assertFalse(truncated.valid)
        self.assertIn(TRUST_REASON_AUDIT_CHAIN_TRUNCATED, truncated.reason_codes)
        truncated_minimum = verify_audit_chain(
            truncated_chain,
            trust_store=self.store1,
            minimum_length=3,
        )
        self.assertFalse(truncated_minimum.valid)
        self.assertIn(
            TRUST_REASON_AUDIT_CHAIN_TRUNCATED,
            truncated_minimum.reason_codes,
        )

        backend = InMemoryAuditBackend(self.chain_id, events=chain.events)
        self.assertTrue(backend.store_checkpoint(checkpoint))
        self.assertFalse(
            backend.store_checkpoint(
                dataclasses.replace(checkpoint, checkpoint_id="bad", chain_id="other")
            )
        )

    def test_key_rotation_historical_store_verification_and_current_status(self) -> None:
        chain = AuditChain(chain_id=self.chain_id)
        chain = self._append(
            chain,
            event_type="trust_decision",
            signer=self.signer1,
            trust_store=self.store1,
            request_byte="a",
            artifact_byte="1",
        ).chain
        chain = self._append(
            chain,
            event_type="authorization_checked",
            signer=self.signer2,
            trust_store=self.store2,
            request_byte="b",
            artifact_byte="2",
        ).chain
        self.assertEqual(chain.events[0].trust_store_version, 1)
        self.assertEqual(chain.events[1].trust_store_version, 2)

        historical = verify_audit_chain(
            chain,
            trust_stores=(self.store1, self.store2),
            current_store=self.store3,
        )
        self.assertTrue(historical.valid, [issue.to_dict() for issue in historical.issues])
        states = dict(historical.current_key_states)
        self.assertEqual(states[self.key1.key_id], KEY_STATUS_REVOKED)
        self.assertEqual(states[self.key2.key_id], "active")

        current_required = verify_audit_chain(
            chain,
            trust_stores=(self.store1, self.store2),
            current_store=self.store3,
            require_current_trust=True,
        )
        self.assertFalse(current_required.valid)
        self.assertIn(TRUST_REASON_AUDIT_AUTH_INVALID, current_required.reason_codes)

        missing_version = verify_audit_chain(
            chain,
            trust_store=self.store2,
        )
        self.assertFalse(missing_version.valid)
        self.assertIn(
            TRUST_REASON_AUDIT_STORE_VERSION_MISSING,
            missing_version.reason_codes,
        )


if __name__ == "__main__":
    unittest.main()
