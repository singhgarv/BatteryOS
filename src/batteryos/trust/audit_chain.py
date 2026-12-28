"""V0.6 offline authenticated append-only audit-chain contracts.

The in-memory implementation is deterministic test architecture only. It does
not claim tamper resistance against a privileged attacker who controls the
entire process/state, and it writes no host files.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from batteryos.immutability import freeze_value
from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.trust.canonical import (
    bounded_text,
    hmac_sha256_hex,
    sha256_canonical,
    valid_digest,
    valid_signature_text,
    verify_hmac_sha256,
)
from batteryos.trust.models import (
    KEY_STATUS_ACTIVE,
    KEY_STATUS_COMPROMISED,
    KEY_STATUS_REVOKED,
    SIGNATURE_ALGORITHM_HMAC_SHA256,
    TRUST_REASON_ALGORITHM_POLICY_VIOLATION,
    TRUST_REASON_AUDIT_AUTH_INVALID,
    TRUST_REASON_AUDIT_CHAIN_TRUNCATED,
    TRUST_REASON_AUDIT_CHECKPOINT_INVALID,
    TRUST_REASON_AUDIT_CHECKPOINT_MISMATCH,
    TRUST_REASON_AUDIT_EVENT_INVALID,
    TRUST_REASON_AUDIT_EVENT_MISSING,
    TRUST_REASON_AUDIT_EVENT_MODIFIED,
    TRUST_REASON_AUDIT_EVENT_REORDERED,
    TRUST_REASON_AUDIT_STORE_VERSION_MISSING,
    TRUST_REASON_CONFIGURATION_INVALID,
    TRUST_REASON_KEY_COMPROMISED,
    TRUST_REASON_KEY_REVOKED,
    TRUST_REASON_KEY_UNKNOWN,
    TRUST_REASON_KEY_UNTRUSTED,
)
from batteryos.trust.signing import TrustedKeyStore

AUDIT_CHAIN_KIND = "batteryos_authenticated_audit_chain"
AUDIT_EVENT_KIND = "batteryos_authenticated_audit_event"
AUDIT_CHECKPOINT_KIND = "batteryos_audit_checkpoint"
AUDIT_CHAIN_SCHEMA_VERSION = 1
AUDIT_GENESIS_DIGEST = "0" * 64


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


@dataclass(frozen=True)
class AuditChainEvent:
    chain_id: str
    sequence: int
    event_type: str
    timestamp_evidence_ref: str | None
    actor_key_id: str
    actor_signer_identity: str
    algorithm: str
    trust_store_id: str
    trust_store_version: int
    trust_store_configuration_digest: str
    request_digest: str | None = None
    artifact_digest: str | None = None
    previous_event_digest: str = AUDIT_GENESIS_DIGEST
    metadata: dict[str, Any] = field(default_factory=dict)
    signature: str = ""
    event_id: str = ""
    event_digest: str = ""
    kind: str = AUDIT_EVENT_KIND
    schema_version: int = AUDIT_CHAIN_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", freeze_value(self.metadata))
        if not self.event_digest:
            object.__setattr__(self, "event_digest", sha256_canonical(self.payload_dict()))
        if not self.event_id:
            object.__setattr__(
                self,
                "event_id",
                sha256_canonical(
                    {
                        "kind": self.kind,
                        "chain_id": self.chain_id,
                        "sequence": self.sequence,
                        "event_type": self.event_type,
                        "previous_event_digest": self.previous_event_digest,
                        "actor_key_id": self.actor_key_id,
                        "request_digest": self.request_digest,
                        "artifact_digest": self.artifact_digest,
                    }
                ),
            )

    def payload_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "chain_id": self.chain_id,
            "sequence": self.sequence,
            "event_type": self.event_type,
            "timestamp_evidence_ref": self.timestamp_evidence_ref,
            "actor_key_id": self.actor_key_id,
            "actor_signer_identity": self.actor_signer_identity,
            "algorithm": self.algorithm,
            "trust_store_id": self.trust_store_id,
            "trust_store_version": self.trust_store_version,
            "trust_store_configuration_digest": self.trust_store_configuration_digest,
            "request_digest": self.request_digest,
            "artifact_digest": self.artifact_digest,
            "previous_event_digest": self.previous_event_digest,
            "metadata": dict(self.metadata),
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.payload_dict()
        payload.update(
            {
                "event_id": self.event_id,
                "event_digest": self.event_digest,
                "signature": self.signature,
            }
        )
        return payload


@dataclass(frozen=True)
class AuditChain:
    chain_id: str
    events: tuple[AuditChainEvent, ...] = ()
    kind: str = AUDIT_CHAIN_KIND
    schema_version: int = AUDIT_CHAIN_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "events", tuple(self.events))

    @property
    def length(self) -> int:
        return len(self.events)

    @property
    def last_event(self) -> AuditChainEvent | None:
        return self.events[-1] if self.events else None

    @property
    def last_event_digest(self) -> str:
        last = self.last_event
        return last.event_digest if last is not None else AUDIT_GENESIS_DIGEST

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "chain_id": self.chain_id,
            "events": [event.to_dict() for event in self.events],
        }


@dataclass(frozen=True)
class AuditCheckpoint:
    checkpoint_id: str
    chain_id: str
    sequence: int
    event_digest: str
    event_count: int
    actor_key_id: str
    actor_signer_identity: str
    algorithm: str
    trust_store_id: str
    trust_store_version: int
    trust_store_configuration_digest: str
    timestamp_evidence_ref: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    signature: str = ""
    checkpoint_digest: str = ""
    kind: str = AUDIT_CHECKPOINT_KIND
    schema_version: int = AUDIT_CHAIN_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", freeze_value(self.metadata))
        if not self.checkpoint_digest:
            object.__setattr__(self, "checkpoint_digest", sha256_canonical(self.payload_dict()))

    def payload_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "checkpoint_id": self.checkpoint_id,
            "chain_id": self.chain_id,
            "sequence": self.sequence,
            "event_digest": self.event_digest,
            "event_count": self.event_count,
            "actor_key_id": self.actor_key_id,
            "actor_signer_identity": self.actor_signer_identity,
            "algorithm": self.algorithm,
            "trust_store_id": self.trust_store_id,
            "trust_store_version": self.trust_store_version,
            "trust_store_configuration_digest": self.trust_store_configuration_digest,
            "timestamp_evidence_ref": self.timestamp_evidence_ref,
            "metadata": dict(self.metadata),
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.payload_dict()
        payload.update(
            {
                "checkpoint_digest": self.checkpoint_digest,
                "signature": self.signature,
            }
        )
        return payload


@dataclass(frozen=True)
class AuditAppendResult:
    valid: bool
    chain: AuditChain
    event: AuditChainEvent | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))


@dataclass(frozen=True)
class AuditVerificationResult:
    valid: bool
    chain_id: str | None = None
    verified_count: int = 0
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    current_key_states: tuple[tuple[str, str], ...] = ()
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))
        object.__setattr__(self, "current_key_states", tuple(self.current_key_states))
        object.__setattr__(self, "metadata", freeze_value(self.metadata))


@dataclass(frozen=True)
class AuditCheckpointVerificationResult:
    valid: bool
    checkpoint_id: str | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    current_key_status: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))
        object.__setattr__(self, "metadata", freeze_value(self.metadata))


@dataclass(frozen=True)
class AuditCheckpointCreationResult:
    valid: bool
    checkpoint: AuditCheckpoint | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))


def _status_reason(status: str) -> str:
    if status == KEY_STATUS_REVOKED:
        return TRUST_REASON_KEY_REVOKED
    if status == KEY_STATUS_COMPROMISED:
        return TRUST_REASON_KEY_COMPROMISED
    return TRUST_REASON_KEY_UNTRUSTED


def _validated_signing_key(
    trust_store: Any,
    signer: Any,
    *,
    path: str,
    reasons: list[str],
    issues: list[TelemetryIssue],
):
    if trust_store is None or not isinstance(trust_store, TrustedKeyStore):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, path, "a TrustedKeyStore is required"))
        return None
    if trust_store.configuration_issues:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.extend(trust_store.configuration_issues)
    signer_key_id = getattr(signer, "key_id", None)
    signer_identity = getattr(signer, "signer_identity", None)
    signer_algorithm = getattr(signer, "algorithm", None)
    key = trust_store.lookup(signer_key_id)
    if key is None:
        reasons.append(TRUST_REASON_KEY_UNKNOWN)
        issues.append(_issue(TRUST_REASON_KEY_UNKNOWN, path, "signing key_id is not present in the trust store"))
        return None
    if key.signer_identity != signer_identity or key.algorithm != signer_algorithm:
        reasons.append(TRUST_REASON_AUDIT_AUTH_INVALID)
        issues.append(_issue(TRUST_REASON_AUDIT_AUTH_INVALID, path, "signer identity or algorithm does not match trusted key"))
    if signer_algorithm != SIGNATURE_ALGORITHM_HMAC_SHA256:
        reasons.append(TRUST_REASON_ALGORITHM_POLICY_VIOLATION)
        issues.append(_issue(TRUST_REASON_ALGORITHM_POLICY_VIOLATION, path, "only synthetic hmac-sha256 audit signing is implemented"))
    if key.status != KEY_STATUS_ACTIVE:
        code = _status_reason(key.status)
        reasons.append(code)
        issues.append(_issue(code, path, "audit signing key is not active"))
    return key


def append_authenticated_audit_event(
    chain: AuditChain,
    *,
    event_type: str,
    signer: Any,
    trust_store: Any,
    timestamp_evidence_ref: str | None = None,
    request_digest: str | None = None,
    artifact_digest: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> AuditAppendResult:
    """Create and append one signed event bound to the previous event digest."""
    if not isinstance(chain, AuditChain) or not bounded_text(chain.chain_id, maximum=128):
        reason = TRUST_REASON_AUDIT_EVENT_INVALID
        fallback = chain if isinstance(chain, AuditChain) else AuditChain(chain_id="invalid")
        return AuditAppendResult(
            valid=False,
            chain=fallback,
            reason_codes=(reason,),
            issues=(_issue(reason, "chain", "a valid AuditChain is required"),),
        )
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if not bounded_text(event_type, maximum=128):
        reasons.append(TRUST_REASON_AUDIT_EVENT_INVALID)
        issues.append(_issue(TRUST_REASON_AUDIT_EVENT_INVALID, "event_type", "event_type must be a bounded identifier"))
    if timestamp_evidence_ref is not None and not bounded_text(timestamp_evidence_ref, maximum=256):
        reasons.append(TRUST_REASON_AUDIT_EVENT_INVALID)
        issues.append(_issue(TRUST_REASON_AUDIT_EVENT_INVALID, "timestamp_evidence_ref", "timestamp_evidence_ref must be bounded text"))
    for name, value in (("request_digest", request_digest), ("artifact_digest", artifact_digest)):
        if value is not None and not valid_digest(value):
            reasons.append(TRUST_REASON_AUDIT_EVENT_INVALID)
            issues.append(_issue(TRUST_REASON_AUDIT_EVENT_INVALID, name, f"{name} must be a lowercase SHA-256 digest"))
    if chain.last_event is not None and chain.last_event.sequence != chain.length:
        reasons.append(TRUST_REASON_AUDIT_EVENT_INVALID)
        issues.append(_issue(TRUST_REASON_AUDIT_EVENT_INVALID, "chain.events", "existing chain sequence is inconsistent"))
    _validated_signing_key(trust_store, signer, path="signer", reasons=reasons, issues=issues)
    if reasons:
        clean = tuple(dict.fromkeys(reasons))
        return AuditAppendResult(valid=False, chain=chain, reason_codes=clean, issues=tuple(issues))
    sequence = chain.length + 1
    event = AuditChainEvent(
        chain_id=chain.chain_id,
        sequence=sequence,
        event_type=event_type,
        timestamp_evidence_ref=timestamp_evidence_ref,
        actor_key_id=signer.key_id,
        actor_signer_identity=signer.signer_identity,
        algorithm=signer.algorithm,
        trust_store_id=trust_store.store_id,
        trust_store_version=trust_store.version,
        trust_store_configuration_digest=trust_store.configuration_digest,
        request_digest=request_digest,
        artifact_digest=artifact_digest,
        previous_event_digest=chain.last_event_digest,
        metadata=dict(metadata or {}),
    )
    try:
        signature = signer.sign(event.event_digest.encode("ascii"))
    except Exception:
        reason = TRUST_REASON_AUDIT_AUTH_INVALID
        return AuditAppendResult(
            valid=False,
            chain=chain,
            reason_codes=(reason,),
            issues=(_issue(reason, "signature", "audit signer failed"),),
        )
    if not valid_signature_text(signature):
        reason = TRUST_REASON_AUDIT_AUTH_INVALID
        return AuditAppendResult(
            valid=False,
            chain=chain,
            reason_codes=(reason,),
            issues=(_issue(reason, "signature", "audit signature encoding is invalid"),),
        )
    signed_event = AuditChainEvent(**{**event.to_dict(), "signature": signature})
    return AuditAppendResult(
        valid=True,
        chain=AuditChain(chain_id=chain.chain_id, events=(*chain.events, signed_event)),
        event=signed_event,
    )


def create_audit_checkpoint(
    chain: AuditChain,
    *,
    checkpoint_id: str,
    signer: Any,
    trust_store: Any,
    timestamp_evidence_ref: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> AuditCheckpointCreationResult:
    """Create a signed checkpoint over the current chain head."""
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if not isinstance(chain, AuditChain) or not bounded_text(chain.chain_id, maximum=128):
        reason = TRUST_REASON_AUDIT_CHECKPOINT_INVALID
        return AuditCheckpointCreationResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "chain", "a valid AuditChain is required"),),
        )
    if chain.length == 0 or chain.last_event is None or chain.last_event.sequence != chain.length:
        reason = TRUST_REASON_AUDIT_CHECKPOINT_INVALID
        return AuditCheckpointCreationResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "chain.events", "checkpoint requires a non-empty consistent chain"),),
        )
    if not bounded_text(checkpoint_id, maximum=128):
        reasons.append(TRUST_REASON_AUDIT_CHECKPOINT_INVALID)
        issues.append(_issue(TRUST_REASON_AUDIT_CHECKPOINT_INVALID, "checkpoint_id", "checkpoint_id must be a bounded identifier"))
    if timestamp_evidence_ref is not None and not bounded_text(timestamp_evidence_ref, maximum=256):
        reasons.append(TRUST_REASON_AUDIT_CHECKPOINT_INVALID)
        issues.append(_issue(TRUST_REASON_AUDIT_CHECKPOINT_INVALID, "timestamp_evidence_ref", "timestamp_evidence_ref must be bounded text"))
    _validated_signing_key(trust_store, signer, path="signer", reasons=reasons, issues=issues)
    if reasons:
        clean = tuple(dict.fromkeys(reasons))
        return AuditCheckpointCreationResult(valid=False, reason_codes=clean, issues=tuple(issues))
    checkpoint = AuditCheckpoint(
        checkpoint_id=checkpoint_id,
        chain_id=chain.chain_id,
        sequence=chain.length,
        event_digest=chain.last_event_digest,
        event_count=chain.length,
        actor_key_id=signer.key_id,
        actor_signer_identity=signer.signer_identity,
        algorithm=signer.algorithm,
        trust_store_id=trust_store.store_id,
        trust_store_version=trust_store.version,
        trust_store_configuration_digest=trust_store.configuration_digest,
        timestamp_evidence_ref=timestamp_evidence_ref,
        metadata=dict(metadata or {}),
        signature="",
        checkpoint_digest="",
    )
    try:
        signature = signer.sign(checkpoint.checkpoint_digest.encode("ascii"))
    except Exception:
        reason = TRUST_REASON_AUDIT_AUTH_INVALID
        return AuditCheckpointCreationResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "signature", "checkpoint signer failed"),),
        )
    if not valid_signature_text(signature):
        reason = TRUST_REASON_AUDIT_AUTH_INVALID
        return AuditCheckpointCreationResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "signature", "checkpoint signature encoding is invalid"),),
        )
    signed = AuditCheckpoint(**{**checkpoint.to_dict(), "signature": signature})
    return AuditCheckpointCreationResult(valid=True, checkpoint=signed)


def _normalize_stores(
    trust_store: Any = None,
    trust_stores: tuple[TrustedKeyStore, ...] | list[TrustedKeyStore] = (),
) -> tuple[TrustedKeyStore, ...]:
    candidates: list[Any] = []
    if trust_store is not None:
        candidates.append(trust_store)
    if isinstance(trust_stores, (list, tuple)):
        candidates.extend(trust_stores)
    return tuple(store for store in candidates if isinstance(store, TrustedKeyStore))


def _resolve_event_store(
    *,
    store_id: str,
    version: int,
    configuration_digest: str,
    stores: tuple[TrustedKeyStore, ...],
) -> TrustedKeyStore | None:
    for store in stores:
        if store.configuration_issues:
            continue
        if (
            store.store_id == store_id
            and store.version == version
            and store.configuration_digest == configuration_digest
        ):
            return store
    return None


def verify_audit_checkpoint(
    checkpoint: Any,
    *,
    chain: AuditChain,
    trust_store: Any = None,
    trust_stores: tuple[TrustedKeyStore, ...] | list[TrustedKeyStore] = (),
    current_store: Any = None,
    require_current_trust: bool = False,
) -> AuditCheckpointVerificationResult:
    """Verify a signed checkpoint against a chain head/prefix."""
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []

    def fail(code: str, path: str, message: str) -> None:
        reasons.append(code)
        issues.append(_issue(code, path, message))

    if not isinstance(checkpoint, AuditCheckpoint):
        fail(TRUST_REASON_AUDIT_CHECKPOINT_INVALID, "checkpoint", "an AuditCheckpoint is required")
        return AuditCheckpointVerificationResult(valid=False, reason_codes=tuple(dict.fromkeys(reasons)), issues=tuple(issues))
    if checkpoint.kind != AUDIT_CHECKPOINT_KIND or checkpoint.schema_version != AUDIT_CHAIN_SCHEMA_VERSION:
        fail(TRUST_REASON_AUDIT_CHECKPOINT_INVALID, "checkpoint.kind", "invalid checkpoint kind or schema")
    if not bounded_text(checkpoint.checkpoint_id, maximum=128):
        fail(TRUST_REASON_AUDIT_CHECKPOINT_INVALID, "checkpoint.checkpoint_id", "checkpoint_id must be bounded text")
    if checkpoint.checkpoint_digest != sha256_canonical(checkpoint.payload_dict()):
        fail(TRUST_REASON_AUDIT_CHECKPOINT_INVALID, "checkpoint.checkpoint_digest", "checkpoint digest does not match content")
    if not isinstance(chain, AuditChain):
        fail(TRUST_REASON_AUDIT_CHECKPOINT_INVALID, "chain", "an AuditChain is required")
        return AuditCheckpointVerificationResult(valid=False, checkpoint_id=checkpoint.checkpoint_id, reason_codes=tuple(dict.fromkeys(reasons)), issues=tuple(issues))
    if checkpoint.chain_id != chain.chain_id:
        fail(TRUST_REASON_AUDIT_CHECKPOINT_MISMATCH, "checkpoint.chain_id", "checkpoint chain_id does not match chain")
    if checkpoint.sequence < 1 or checkpoint.event_count < 1 or checkpoint.sequence != checkpoint.event_count:
        fail(TRUST_REASON_AUDIT_CHECKPOINT_INVALID, "checkpoint.sequence", "checkpoint sequence/count must be a positive match")
    if chain.length < checkpoint.sequence or chain.length < checkpoint.event_count:
        fail(TRUST_REASON_AUDIT_CHAIN_TRUNCATED, "chain.events", "audit chain is shorter than checkpoint event count")
    else:
        event = chain.events[checkpoint.sequence - 1]
        if event.event_digest != checkpoint.event_digest:
            fail(TRUST_REASON_AUDIT_CHECKPOINT_MISMATCH, "checkpoint.event_digest", "checkpoint event digest does not match chain event")
    stores = _normalize_stores(trust_store=trust_store, trust_stores=trust_stores)
    selected_store = _resolve_event_store(
        store_id=checkpoint.trust_store_id,
        version=checkpoint.trust_store_version,
        configuration_digest=checkpoint.trust_store_configuration_digest,
        stores=stores,
    )
    if selected_store is None:
        fail(TRUST_REASON_AUDIT_STORE_VERSION_MISSING, "checkpoint.trust_store_version", "checkpoint trust-store version/configuration is unavailable")
    else:
        key = selected_store.lookup(checkpoint.actor_key_id)
        if key is None:
            fail(TRUST_REASON_AUDIT_AUTH_INVALID, "checkpoint.actor_key_id", "checkpoint actor key is not in the selected trust store")
        else:
            if key.signer_identity != checkpoint.actor_signer_identity or key.algorithm != checkpoint.algorithm:
                fail(TRUST_REASON_AUDIT_AUTH_INVALID, "checkpoint.actor_key", "checkpoint signer identity or algorithm mismatch")
            if key.status != KEY_STATUS_ACTIVE:
                fail(TRUST_REASON_AUDIT_AUTH_INVALID, "checkpoint.actor_key", "checkpoint signing key was not active")
                fail(_status_reason(key.status), "checkpoint.actor_key", "checkpoint signing key status is not active")
            if checkpoint.algorithm != SIGNATURE_ALGORITHM_HMAC_SHA256:
                fail(TRUST_REASON_ALGORITHM_POLICY_VIOLATION, "checkpoint.algorithm", "only synthetic hmac-sha256 checkpoints are implemented")
            elif not verify_hmac_sha256(
                key.secret,
                checkpoint.checkpoint_digest.encode("ascii"),
                checkpoint.signature,
            ):
                fail(TRUST_REASON_AUDIT_AUTH_INVALID, "checkpoint.signature", "checkpoint signature is invalid")
    current_status = None
    if isinstance(current_store, TrustedKeyStore):
        current_key = current_store.lookup(checkpoint.actor_key_id)
        current_status = getattr(current_key, "status", None)
        if require_current_trust:
            if current_key is None:
                fail(TRUST_REASON_AUDIT_AUTH_INVALID, "current_store", "checkpoint actor key is absent from current trust store")
            elif current_status != KEY_STATUS_ACTIVE:
                fail(TRUST_REASON_AUDIT_AUTH_INVALID, "current_store", "checkpoint actor key is not active in current trust store")
                fail(_status_reason(current_status), "current_store", "checkpoint actor key current status is not active")
    valid = not reasons
    return AuditCheckpointVerificationResult(
        valid=valid,
        checkpoint_id=checkpoint.checkpoint_id,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        current_key_status=current_status,
        metadata={
            "sequence": checkpoint.sequence,
            "event_count": checkpoint.event_count,
            "chain_length": chain.length,
            "checkpoint_digest": checkpoint.checkpoint_digest,
        },
    )


def _verify_audit_event(
    event: Any,
    *,
    index: int,
    chain: AuditChain,
    expected_previous_digest: str,
    stores: tuple[TrustedKeyStore, ...],
    current_store: Any,
    require_current_trust: bool,
    current_key_states: dict[str, str],
) -> tuple[list[str], list[TelemetryIssue]]:
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []

    def fail(code: str, path: str, message: str) -> None:
        reasons.append(code)
        issues.append(_issue(code, path, message))

    path = f"events[{index}]"
    if not isinstance(event, AuditChainEvent):
        fail(TRUST_REASON_AUDIT_EVENT_INVALID, path, "event must be an AuditChainEvent")
        return reasons, issues
    expected_sequence = index + 1
    if event.kind != AUDIT_EVENT_KIND or event.schema_version != AUDIT_CHAIN_SCHEMA_VERSION:
        fail(TRUST_REASON_AUDIT_EVENT_INVALID, f"{path}.kind", "invalid event kind or schema")
    for name, value, maximum in (
        ("chain_id", event.chain_id, 128),
        ("event_type", event.event_type, 128),
        ("actor_key_id", event.actor_key_id, 128),
        ("actor_signer_identity", event.actor_signer_identity, 256),
        ("trust_store_id", event.trust_store_id, 128),
    ):
        if not bounded_text(value, maximum=maximum):
            fail(TRUST_REASON_AUDIT_EVENT_INVALID, f"{path}.{name}", f"{name} must be bounded text")
    if event.timestamp_evidence_ref is not None and not bounded_text(event.timestamp_evidence_ref, maximum=256):
        fail(TRUST_REASON_AUDIT_EVENT_INVALID, f"{path}.timestamp_evidence_ref", "timestamp_evidence_ref must be bounded text")
    if isinstance(event.sequence, bool) or not isinstance(event.sequence, int) or event.sequence < 1:
        fail(TRUST_REASON_AUDIT_EVENT_INVALID, f"{path}.sequence", "sequence must be an integer >= 1")
    elif event.sequence > expected_sequence:
        fail(TRUST_REASON_AUDIT_EVENT_MISSING, f"{path}.sequence", "event sequence has a gap")
    elif event.sequence < expected_sequence:
        fail(TRUST_REASON_AUDIT_EVENT_REORDERED, f"{path}.sequence", "event sequence is out of order")
    if event.chain_id != chain.chain_id:
        fail(TRUST_REASON_AUDIT_EVENT_REORDERED, f"{path}.chain_id", "event chain_id does not match chain")
    if event.previous_event_digest != expected_previous_digest:
        fail(TRUST_REASON_AUDIT_EVENT_REORDERED, f"{path}.previous_event_digest", "event previous digest does not link to prior event")
        fail(TRUST_REASON_AUDIT_EVENT_MODIFIED, f"{path}.previous_event_digest", "event linkage was modified or reordered")
    recomputed_digest = sha256_canonical(event.payload_dict())
    if not valid_digest(event.event_digest) or event.event_digest != recomputed_digest:
        fail(TRUST_REASON_AUDIT_EVENT_MODIFIED, f"{path}.event_digest", "event content digest does not match event payload")
    expected_event_id = sha256_canonical(
        {
            "kind": event.kind,
            "chain_id": event.chain_id,
            "sequence": event.sequence,
            "event_type": event.event_type,
            "previous_event_digest": event.previous_event_digest,
            "actor_key_id": event.actor_key_id,
            "request_digest": event.request_digest,
            "artifact_digest": event.artifact_digest,
        }
    )
    if event.event_id != expected_event_id:
        fail(TRUST_REASON_AUDIT_EVENT_MODIFIED, f"{path}.event_id", "event identity does not match content")
    if event.request_digest is not None and not valid_digest(event.request_digest):
        fail(TRUST_REASON_AUDIT_EVENT_INVALID, f"{path}.request_digest", "request_digest must be a SHA-256 digest")
    if event.artifact_digest is not None and not valid_digest(event.artifact_digest):
        fail(TRUST_REASON_AUDIT_EVENT_INVALID, f"{path}.artifact_digest", "artifact_digest must be a SHA-256 digest")
    selected_store = _resolve_event_store(
        store_id=event.trust_store_id,
        version=event.trust_store_version,
        configuration_digest=event.trust_store_configuration_digest,
        stores=stores,
    )
    if selected_store is None:
        fail(TRUST_REASON_AUDIT_STORE_VERSION_MISSING, f"{path}.trust_store_version", "event trust-store version/configuration is unavailable")
    else:
        key = selected_store.lookup(event.actor_key_id)
        if key is None:
            fail(TRUST_REASON_AUDIT_AUTH_INVALID, f"{path}.actor_key_id", "event actor key is not in the selected trust store")
            fail(TRUST_REASON_KEY_UNKNOWN, f"{path}.actor_key_id", "event signing key is unknown")
        else:
            if key.signer_identity != event.actor_signer_identity or key.algorithm != event.algorithm:
                fail(TRUST_REASON_AUDIT_AUTH_INVALID, f"{path}.actor_key", "event signer identity or algorithm mismatch")
            if key.status != KEY_STATUS_ACTIVE:
                fail(TRUST_REASON_AUDIT_AUTH_INVALID, f"{path}.actor_key", "event signing key was not active at recorded store version")
                fail(_status_reason(key.status), f"{path}.actor_key", "event signing key status is not active")
            if event.algorithm != SIGNATURE_ALGORITHM_HMAC_SHA256:
                fail(TRUST_REASON_ALGORITHM_POLICY_VIOLATION, f"{path}.algorithm", "only synthetic hmac-sha256 audit signatures are implemented")
            elif not verify_hmac_sha256(
                key.secret,
                event.event_digest.encode("ascii"),
                event.signature,
            ):
                fail(TRUST_REASON_AUDIT_AUTH_INVALID, f"{path}.signature", "event signature is invalid")
    if isinstance(current_store, TrustedKeyStore):
        current_key = current_store.lookup(event.actor_key_id)
        current_status = getattr(current_key, "status", "unknown")
        current_key_states[event.actor_key_id] = current_status
        if require_current_trust and current_status != KEY_STATUS_ACTIVE:
            fail(TRUST_REASON_AUDIT_AUTH_INVALID, f"{path}.current_store", "event actor key is not active in current trust store")
            fail(_status_reason(current_status), f"{path}.current_store", "event actor key current status is not active")
    return reasons, issues


def verify_audit_chain(
    chain: Any,
    *,
    trust_store: Any = None,
    trust_stores: tuple[TrustedKeyStore, ...] | list[TrustedKeyStore] = (),
    current_store: Any = None,
    require_current_trust: bool = False,
    expected_checkpoint: AuditCheckpoint | None = None,
    minimum_length: int | None = None,
) -> AuditVerificationResult:
    """Verify sequence, linkage, digests, signatures, history and checkpoints."""
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if not isinstance(chain, AuditChain):
        reason = TRUST_REASON_AUDIT_EVENT_INVALID
        return AuditVerificationResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "chain", "an AuditChain is required"),),
        )
    if chain.kind != AUDIT_CHAIN_KIND or chain.schema_version != AUDIT_CHAIN_SCHEMA_VERSION:
        reasons.append(TRUST_REASON_AUDIT_EVENT_INVALID)
        issues.append(_issue(TRUST_REASON_AUDIT_EVENT_INVALID, "chain.kind", "invalid audit-chain kind or schema"))
    if not bounded_text(chain.chain_id, maximum=128):
        reasons.append(TRUST_REASON_AUDIT_EVENT_INVALID)
        issues.append(_issue(TRUST_REASON_AUDIT_EVENT_INVALID, "chain.chain_id", "chain_id must be bounded text"))
    stores = _normalize_stores(trust_store=trust_store, trust_stores=trust_stores)
    if not stores:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "trust_stores", "at least one independent trust-store version is required"))
    if minimum_length is not None:
        if isinstance(minimum_length, bool) or not isinstance(minimum_length, int) or minimum_length < 0:
            reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
            issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "minimum_length", "minimum_length must be a non-negative integer"))
        elif chain.length < minimum_length:
            reasons.append(TRUST_REASON_AUDIT_CHAIN_TRUNCATED)
            issues.append(_issue(TRUST_REASON_AUDIT_CHAIN_TRUNCATED, "chain.events", "audit chain is shorter than required length"))
    current_key_states: dict[str, str] = {}
    expected_previous = AUDIT_GENESIS_DIGEST
    verified_count = 0
    for index, event in enumerate(chain.events):
        event_reasons, event_issues = _verify_audit_event(
            event,
            index=index,
            chain=chain,
            expected_previous_digest=expected_previous,
            stores=stores,
            current_store=current_store,
            require_current_trust=require_current_trust,
            current_key_states=current_key_states,
        )
        reasons.extend(event_reasons)
        issues.extend(event_issues)
        if not event_reasons:
            verified_count += 1
        if isinstance(event, AuditChainEvent):
            expected_previous = event.event_digest
    checkpoint_id = None
    if expected_checkpoint is not None:
        checkpoint_result = verify_audit_checkpoint(
            expected_checkpoint,
            chain=chain,
            trust_stores=stores,
            current_store=current_store,
            require_current_trust=require_current_trust,
        )
        checkpoint_id = checkpoint_result.checkpoint_id
        reasons.extend(checkpoint_result.reason_codes)
        issues.extend(checkpoint_result.issues)
    valid = not reasons
    return AuditVerificationResult(
        valid=valid,
        chain_id=chain.chain_id,
        verified_count=verified_count,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        current_key_states=tuple(sorted(current_key_states.items())),
        metadata={
            "chain_length": chain.length,
            "last_event_digest": chain.last_event_digest,
            "trust_store_versions": [
                {
                    "store_id": store.store_id,
                    "version": store.version,
                    "configuration_digest": store.configuration_digest,
                }
                for store in stores
            ],
            "checkpoint_id": checkpoint_id,
        },
    )


class InMemoryAuditBackend:
    """Offline append-only in-memory backend; not tamper-proof against process control."""

    def __init__(
        self,
        chain_id: str,
        *,
        events: tuple[AuditChainEvent, ...] | list[AuditChainEvent] = (),
    ) -> None:
        self._chain = AuditChain(chain_id=chain_id, events=tuple(events))
        self._checkpoints: tuple[AuditCheckpoint, ...] = ()

    @property
    def chain(self) -> AuditChain:
        return self._chain

    @property
    def checkpoints(self) -> tuple[AuditCheckpoint, ...]:
        return self._checkpoints

    def load_chain(self) -> AuditChain:
        return self._chain

    def append_event(self, event: AuditChainEvent) -> AuditAppendResult:
        reasons: list[str] = []
        issues: list[TelemetryIssue] = []
        if not isinstance(event, AuditChainEvent):
            reason = TRUST_REASON_AUDIT_EVENT_INVALID
            return AuditAppendResult(
                valid=False,
                chain=self._chain,
                reason_codes=(reason,),
                issues=(_issue(reason, "event", "event must be an AuditChainEvent"),),
            )
        expected_sequence = self._chain.length + 1
        if event.sequence > expected_sequence:
            reasons.append(TRUST_REASON_AUDIT_EVENT_MISSING)
            issues.append(_issue(TRUST_REASON_AUDIT_EVENT_MISSING, "event.sequence", "event sequence has a gap"))
        elif event.sequence < expected_sequence:
            reasons.append(TRUST_REASON_AUDIT_EVENT_REORDERED)
            issues.append(_issue(TRUST_REASON_AUDIT_EVENT_REORDERED, "event.sequence", "event sequence is out of order"))
        if event.previous_event_digest != self._chain.last_event_digest:
            reasons.append(TRUST_REASON_AUDIT_EVENT_REORDERED)
            issues.append(_issue(TRUST_REASON_AUDIT_EVENT_REORDERED, "event.previous_event_digest", "event does not link to current chain head"))
        if event.event_digest != sha256_canonical(event.payload_dict()):
            reasons.append(TRUST_REASON_AUDIT_EVENT_MODIFIED)
            issues.append(_issue(TRUST_REASON_AUDIT_EVENT_MODIFIED, "event.event_digest", "event digest does not match content"))
        if reasons:
            return AuditAppendResult(
                valid=False,
                chain=self._chain,
                reason_codes=tuple(dict.fromkeys(reasons)),
                issues=tuple(issues),
            )
        self._chain = AuditChain(
            chain_id=self._chain.chain_id,
            events=(*self._chain.events, event),
        )
        return AuditAppendResult(valid=True, chain=self._chain, event=event)

    def store_checkpoint(self, checkpoint: AuditCheckpoint) -> bool:
        if not isinstance(checkpoint, AuditCheckpoint):
            return False
        if checkpoint.chain_id != self._chain.chain_id:
            return False
        if checkpoint.sequence < 1 or checkpoint.sequence > self._chain.length:
            return False
        if checkpoint.checkpoint_digest != sha256_canonical(checkpoint.payload_dict()):
            return False
        if self._chain.events[checkpoint.sequence - 1].event_digest != checkpoint.event_digest:
            return False
        self._checkpoints = (*self._checkpoints, checkpoint)
        return True


@runtime_checkable
class AuditSink(Protocol):
    @property
    def chain(self) -> AuditChain: ...

    def load_chain(self) -> AuditChain: ...

    def append_event(self, event: AuditChainEvent) -> AuditAppendResult: ...

    def store_checkpoint(self, checkpoint: AuditCheckpoint) -> bool: ...
