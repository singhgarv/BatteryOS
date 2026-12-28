"""V0.6 cryptographically bound signed trust-store update contracts."""

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from types import SimpleNamespace
from typing import Any

from batteryos.immutability import freeze_value
from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.trust.audit import (
    AUDIT_DECISION_ALLOW,
    AUDIT_DECISION_DENY,
    TrustAuditEvent,
    create_trust_audit_event,
)
from batteryos.trust.canonical import (
    bounded_text,
    sha256_canonical,
    timestamp_moment,
    valid_digest,
    valid_signature_text,
    verify_hmac_sha256,
)
from batteryos.trust.lifecycle import (
    TrustStoreSnapshot,
    verify_store_update,
)
from batteryos.trust.models import (
    KEY_STATUS_ACTIVE,
    KEY_STATUS_COMPROMISED,
    KEY_STATUS_REVOKED,
    SIGNATURE_ALGORITHM_HMAC_SHA256,
    TRUST_REASON_ALGORITHM_POLICY_VIOLATION,
    TRUST_REASON_AUDIT_AUTH_INVALID,
    TRUST_REASON_CONFIGURATION_INVALID,
    TRUST_REASON_CONFIGURATION_MISSING,
    TRUST_REASON_KEY_COMPROMISED,
    TRUST_REASON_KEY_REVOKED,
    TRUST_REASON_KEY_UNKNOWN,
    TRUST_REASON_KEY_UNTRUSTED,
    TRUST_REASON_REPLAY_STATE_NONCE_REPLAYED,
    TRUST_REASON_REPLAY_STATE_SEQUENCE_REPLAYED,
    TRUST_REASON_STORE_CHAIN_MISMATCH,
    TRUST_REASON_STORE_CONFIGURATION_MODIFIED,
    TRUST_REASON_STORE_ROLLBACK,
    TRUST_REASON_STORE_UPDATE_BOOTSTRAP_REQUIRED,
    TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH,
    TRUST_REASON_STORE_UPDATE_FORKED,
    TRUST_REASON_STORE_UPDATE_KEY_VERSION_MISMATCH,
    TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH,
    TRUST_REASON_STORE_UPDATE_REPLAYED,
    TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED,
    TRUST_REASON_STORE_UPDATE_SELF_SIGNED,
    TRUST_REASON_STORE_UPDATE_SIGNATURE_INVALID,
    TRUST_REASON_STORE_UPDATE_UNSIGNED,
    TRUST_REASON_TIME_INCONSISTENT,
    TRUST_REASON_TIME_MISSING,
)
from batteryos.trust.replay_state import (
    InMemoryReplayStateBackend,
    ReplayStateBackend,
    ReplayTransition,
)
from batteryos.trust.signing import TrustedKeyStore

STORE_UPDATE_KIND = "batteryos_signed_trust_store_update"
STORE_UPDATE_SCHEMA_VERSION = 1
STORE_UPDATE_SCOPE = "batteryos_trust_store_update"
BOOTSTRAP_POLICY_KIND = "batteryos_bootstrap_trust_policy"


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _key_status_reason(status: str) -> str:
    if status == KEY_STATUS_REVOKED:
        return TRUST_REASON_KEY_REVOKED
    if status == KEY_STATUS_COMPROMISED:
        return TRUST_REASON_KEY_COMPROMISED
    return TRUST_REASON_KEY_UNTRUSTED


@dataclass(frozen=True)
class TrustStoreUpdatePolicy:
    policy_id: str
    policy_version: int = 1
    allowed_algorithms: tuple[str, ...] = (SIGNATURE_ALGORITHM_HMAC_SHA256,)
    require_active_signing_key: bool = True

    def __post_init__(self) -> None:
        if not bounded_text(self.policy_id, maximum=128):
            raise ValueError("policy_id must be a bounded identifier")
        if (
            isinstance(self.policy_version, bool)
            or not isinstance(self.policy_version, int)
            or self.policy_version < 1
        ):
            raise ValueError("policy_version must be an integer >= 1")
        object.__setattr__(self, "allowed_algorithms", tuple(self.allowed_algorithms))
        if not self.allowed_algorithms or not all(
            bounded_text(value, maximum=128) for value in self.allowed_algorithms
        ):
            raise ValueError("allowed_algorithms must be non-empty bounded identifiers")

    def to_dict(self) -> dict[str, Any]:
        return {
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "allowed_algorithms": list(self.allowed_algorithms),
            "require_active_signing_key": self.require_active_signing_key,
        }


@dataclass(frozen=True)
class BootstrapTrustPolicy:
    store_id: str
    policy_id: str
    policy_version: int = 1
    allowed_root_key_ids: tuple[str, ...] = ()
    allowed_root_signer_identities: tuple[str, ...] = ()
    allowed_algorithms: tuple[str, ...] = (SIGNATURE_ALGORITHM_HMAC_SHA256,)

    def __post_init__(self) -> None:
        if not bounded_text(self.store_id, maximum=128):
            raise ValueError("store_id must be a bounded identifier")
        if not bounded_text(self.policy_id, maximum=128):
            raise ValueError("policy_id must be a bounded identifier")
        if (
            isinstance(self.policy_version, bool)
            or not isinstance(self.policy_version, int)
            or self.policy_version < 1
        ):
            raise ValueError("policy_version must be an integer >= 1")
        object.__setattr__(
            self, "allowed_root_key_ids", tuple(self.allowed_root_key_ids)
        )
        object.__setattr__(
            self,
            "allowed_root_signer_identities",
            tuple(self.allowed_root_signer_identities),
        )
        object.__setattr__(self, "allowed_algorithms", tuple(self.allowed_algorithms))
        if not self.allowed_root_key_ids:
            raise ValueError("bootstrap policy requires explicit root key IDs")
        if not self.allowed_algorithms:
            raise ValueError("bootstrap policy requires allowed algorithms")

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": BOOTSTRAP_POLICY_KIND,
            "store_id": self.store_id,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "allowed_root_key_ids": list(self.allowed_root_key_ids),
            "allowed_root_signer_identities": list(self.allowed_root_signer_identities),
            "allowed_algorithms": list(self.allowed_algorithms),
        }


@dataclass(frozen=True)
class SignedTrustStoreUpdate:
    update_id: str
    nonce: str
    policy_id: str
    policy_version: int
    store_id: str
    previous_version: int | None
    previous_configuration_digest: str | None
    previous_chain_digest: str | None
    new_version: int
    new_configuration_digest: str
    new_chain_digest: str
    candidate_snapshot_digest: str
    signing_key_id: str
    signing_key_version: int
    signer_identity: str
    algorithm: str
    issued_at: str
    expires_at: str | None = None
    envelope_schema_version: int = STORE_UPDATE_SCHEMA_VERSION
    metadata: dict[str, Any] = field(default_factory=dict)
    signature: str = ""
    statement_digest: str = ""
    kind: str = STORE_UPDATE_KIND

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", freeze_value(self.metadata))
        if not self.statement_digest:
            object.__setattr__(
                self, "statement_digest", sha256_canonical(self.payload_dict())
            )

    def payload_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "envelope_schema_version": self.envelope_schema_version,
            "update_id": self.update_id,
            "nonce": self.nonce,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "store_id": self.store_id,
            "previous_version": self.previous_version,
            "previous_configuration_digest": self.previous_configuration_digest,
            "previous_chain_digest": self.previous_chain_digest,
            "new_version": self.new_version,
            "new_configuration_digest": self.new_configuration_digest,
            "new_chain_digest": self.new_chain_digest,
            "candidate_snapshot_digest": self.candidate_snapshot_digest,
            "signing_key_id": self.signing_key_id,
            "signing_key_version": self.signing_key_version,
            "signer_identity": self.signer_identity,
            "algorithm": self.algorithm,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "metadata": dict(self.metadata),
        }

    @property
    def artifact_canonical_digest(self) -> str:
        """Canonical digest of the signed update artifact."""
        return self.statement_digest

    def to_dict(self) -> dict[str, Any]:
        payload = self.payload_dict()
        payload.update(
            {
                "statement_digest": self.statement_digest,
                "signature": self.signature,
            }
        )
        return payload


@dataclass(frozen=True)
class SignedTrustStoreUpdateCreationResult:
    valid: bool
    update: SignedTrustStoreUpdate | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))


@dataclass(frozen=True)
class SignedTrustStoreUpdateVerificationResult:
    valid: bool
    update_id: str | None = None
    store_id: str | None = None
    previous_version: int | None = None
    new_version: int | None = None
    bootstrap: bool = False
    signature_verified: bool = False
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    audit_event: TrustAuditEvent | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))
        object.__setattr__(self, "metadata", freeze_value(self.metadata))


def _snapshot_digest(snapshot: TrustStoreSnapshot) -> str:
    return sha256_canonical(snapshot.to_dict())


def _snapshot_of(value: Any) -> TrustStoreSnapshot | None:
    if isinstance(value, TrustStoreSnapshot):
        return value
    if isinstance(value, TrustedKeyStore):
        return TrustStoreSnapshot.from_store(value)
    return None


def _validate_update_signer(
    *,
    authority_store: Any,
    candidate_store: TrustedKeyStore,
    signer: Any,
    policy: TrustStoreUpdatePolicy,
    bootstrap_policy: BootstrapTrustPolicy | None,
    reasons: list[str],
    issues: list[TelemetryIssue],
):
    if not isinstance(authority_store, TrustedKeyStore):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "authority_store", "an independent authority TrustedKeyStore is required"))
        return None
    if authority_store.configuration_issues:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.extend(authority_store.configuration_issues)
    key_id = getattr(signer, "key_id", None)
    identity = getattr(signer, "signer_identity", None)
    algorithm = getattr(signer, "algorithm", None)
    if algorithm not in policy.allowed_algorithms:
        reasons.append(TRUST_REASON_ALGORITHM_POLICY_VIOLATION)
        issues.append(_issue(TRUST_REASON_ALGORITHM_POLICY_VIOLATION, "signer.algorithm", "algorithm is not allowed by update policy"))
    if algorithm != SIGNATURE_ALGORITHM_HMAC_SHA256:
        reasons.append(TRUST_REASON_ALGORITHM_POLICY_VIOLATION)
        issues.append(_issue(TRUST_REASON_ALGORITHM_POLICY_VIOLATION, "signer.algorithm", "only synthetic hmac-sha256 update signing is implemented"))
    if bootstrap_policy is not None:
        if key_id not in bootstrap_policy.allowed_root_key_ids:
            reasons.append(TRUST_REASON_STORE_UPDATE_SELF_SIGNED)
            issues.append(_issue(TRUST_REASON_STORE_UPDATE_SELF_SIGNED, "signer.key_id", "bootstrap signer is not an explicitly authorized root key"))
        if bootstrap_policy.allowed_root_signer_identities and identity not in bootstrap_policy.allowed_root_signer_identities:
            reasons.append(TRUST_REASON_STORE_UPDATE_SELF_SIGNED)
            issues.append(_issue(TRUST_REASON_STORE_UPDATE_SELF_SIGNED, "signer.signer_identity", "bootstrap signer identity is not authorized"))
        if algorithm not in bootstrap_policy.allowed_algorithms:
            reasons.append(TRUST_REASON_ALGORITHM_POLICY_VIOLATION)
            issues.append(_issue(TRUST_REASON_ALGORITHM_POLICY_VIOLATION, "signer.algorithm", "bootstrap algorithm is not allowed"))
    key = authority_store.lookup(key_id)
    if key is None:
        if candidate_store.lookup(key_id) is not None:
            reasons.append(TRUST_REASON_STORE_UPDATE_SELF_SIGNED)
            issues.append(_issue(TRUST_REASON_STORE_UPDATE_SELF_SIGNED, "signer.key_id", "candidate store cannot introduce its own signing anchor"))
        else:
            reasons.append(TRUST_REASON_KEY_UNKNOWN)
            issues.append(_issue(TRUST_REASON_KEY_UNKNOWN, "signer.key_id", "update signer is absent from the independent authority store"))
        return None
    if key.signer_identity != identity or key.algorithm != algorithm:
        reasons.append(TRUST_REASON_AUDIT_AUTH_INVALID)
        issues.append(_issue(TRUST_REASON_AUDIT_AUTH_INVALID, "signer", "update signer identity or algorithm does not match trusted key"))
    if policy.require_active_signing_key and key.status != KEY_STATUS_ACTIVE:
        reasons.append(_key_status_reason(key.status))
        issues.append(_issue(_key_status_reason(key.status), "signer.key_id", "update signing key is not active"))
    return key


def sign_trust_store_update(
    *,
    update_id: str,
    nonce: str,
    policy: TrustStoreUpdatePolicy,
    candidate_store: TrustedKeyStore,
    signer: Any,
    previous_store: TrustedKeyStore | None = None,
    previous_snapshot: TrustStoreSnapshot | None = None,
    authority_store: TrustedKeyStore | None = None,
    bootstrap_policy: BootstrapTrustPolicy | None = None,
    issued_at: str,
    expires_at: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> SignedTrustStoreUpdateCreationResult:
    """Create a signed update statement binding previous and candidate store state."""
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if not isinstance(policy, TrustStoreUpdatePolicy):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "policy", "a TrustStoreUpdatePolicy is required"))
    if not isinstance(candidate_store, TrustedKeyStore):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "candidate_store", "a candidate TrustedKeyStore is required"))
        return SignedTrustStoreUpdateCreationResult(valid=False, reason_codes=tuple(dict.fromkeys(reasons)), issues=tuple(issues))
    if candidate_store.configuration_issues:
        reasons.extend(TRUST_REASON_CONFIGURATION_INVALID for _ in candidate_store.configuration_issues)
        issues.extend(candidate_store.configuration_issues)
    if not bounded_text(update_id, maximum=128):
        reasons.append(TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED)
        issues.append(_issue(TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED, "update_id", "update_id must be a bounded identifier"))
    if not bounded_text(nonce, maximum=128):
        reasons.append(TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED)
        issues.append(_issue(TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED, "nonce", "nonce must be a bounded identifier"))
    issued_moment = timestamp_moment(issued_at)
    if issued_moment is None:
        reasons.append(TRUST_REASON_TIME_MISSING)
        issues.append(_issue(TRUST_REASON_TIME_MISSING, "issued_at", "issued_at must be timezone-aware ISO-8601"))
    if expires_at is not None:
        expires_moment = timestamp_moment(expires_at)
        if expires_moment is None or (issued_moment is not None and expires_moment < issued_moment):
            reasons.append(TRUST_REASON_TIME_INCONSISTENT)
            issues.append(_issue(TRUST_REASON_TIME_INCONSISTENT, "expires_at", "expires_at must be valid and not precede issued_at"))
    previous_from_store = _snapshot_of(previous_store) if previous_store is not None else None
    previous_from_arg = _snapshot_of(previous_snapshot) if previous_snapshot is not None else None
    if previous_store is not None and not isinstance(previous_store, TrustedKeyStore):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "previous_store", "previous_store must be a TrustedKeyStore"))
    if previous_store is not None and previous_snapshot is not None:
        if previous_from_store is None or previous_from_arg is None or not previous_from_arg.matches(previous_store):
            reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
            issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "previous_snapshot", "previous_snapshot does not match previous_store"))
    previous = previous_from_store or previous_from_arg
    bootstrap = previous is None
    candidate_snapshot = TrustStoreSnapshot.from_store(candidate_store)
    if bootstrap:
        if bootstrap_policy is None:
            reasons.append(TRUST_REASON_STORE_UPDATE_BOOTSTRAP_REQUIRED)
            issues.append(_issue(TRUST_REASON_STORE_UPDATE_BOOTSTRAP_REQUIRED, "bootstrap_policy", "bootstrap requires an explicit trust-bootstrap policy"))
        elif not isinstance(bootstrap_policy, BootstrapTrustPolicy):
            reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
            issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "bootstrap_policy", "bootstrap_policy must be a BootstrapTrustPolicy"))
        else:
            if bootstrap_policy.store_id != candidate_snapshot.store_id:
                reasons.append(TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH)
                issues.append(_issue(TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH, "bootstrap_policy.store_id", "bootstrap policy store_id does not match candidate"))
            if (
                isinstance(policy, TrustStoreUpdatePolicy)
                and (
                    policy.policy_id != bootstrap_policy.policy_id
                    or policy.policy_version != bootstrap_policy.policy_version
                )
            ):
                reasons.append(TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH)
                issues.append(_issue(TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH, "policy", "update policy identity does not match bootstrap policy"))
        if candidate_snapshot.version != 1 or candidate_snapshot.previous_version is not None or candidate_snapshot.previous_configuration_digest is not None:
            reasons.append(TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED)
            issues.append(_issue(TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED, "candidate_store", "bootstrap candidate must be initial version 1"))
        authority = authority_store
    else:
        structural = verify_store_update(previous, candidate_store)
        reasons.extend(structural.reason_codes)
        issues.extend(structural.issues)
        authority = authority_store if authority_store is not None else previous_store
        if authority is None:
            reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
            issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "authority_store", "normal updates require previous_store or explicit authority_store"))
    if reasons:
        return SignedTrustStoreUpdateCreationResult(valid=False, reason_codes=tuple(dict.fromkeys(reasons)), issues=tuple(issues))
    key = _validate_update_signer(
        authority_store=authority,
        candidate_store=candidate_store,
        signer=signer,
        policy=policy,
        bootstrap_policy=bootstrap_policy if bootstrap else None,
        reasons=reasons,
        issues=issues,
    )
    if reasons or key is None:
        return SignedTrustStoreUpdateCreationResult(valid=False, reason_codes=tuple(dict.fromkeys(reasons)), issues=tuple(issues))
    update = SignedTrustStoreUpdate(
        update_id=update_id,
        nonce=nonce,
        policy_id=policy.policy_id,
        policy_version=policy.policy_version,
        store_id=candidate_snapshot.store_id,
        previous_version=previous.version if previous is not None else None,
        previous_configuration_digest=previous.configuration_digest if previous is not None else None,
        previous_chain_digest=previous.chain_digest if previous is not None else None,
        new_version=candidate_snapshot.version,
        new_configuration_digest=candidate_snapshot.configuration_digest,
        new_chain_digest=candidate_snapshot.chain_digest,
        candidate_snapshot_digest=_snapshot_digest(candidate_snapshot),
        signing_key_id=signer.key_id,
        signing_key_version=key.key_version,
        signer_identity=signer.signer_identity,
        algorithm=signer.algorithm,
        issued_at=issued_at,
        expires_at=expires_at,
        metadata=dict(metadata or {}),
    )
    try:
        signature = signer.sign(update.statement_digest.encode("ascii"))
    except Exception:
        reason = TRUST_REASON_AUDIT_AUTH_INVALID
        return SignedTrustStoreUpdateCreationResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "signature", "update signer failed"),),
        )
    if not valid_signature_text(signature):
        reason = TRUST_REASON_STORE_UPDATE_SIGNATURE_INVALID
        return SignedTrustStoreUpdateCreationResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "signature", "update signature encoding is invalid"),),
        )
    return SignedTrustStoreUpdateCreationResult(
        valid=True,
        update=replace(update, signature=signature),
    )


def verify_signed_trust_store_update(
    update: Any,
    *,
    candidate_store: TrustedKeyStore,
    previous_store: TrustedKeyStore | None = None,
    previous_snapshot: TrustStoreSnapshot | None = None,
    authority_store: TrustedKeyStore | None = None,
    bootstrap_policy: BootstrapTrustPolicy | None = None,
    expected_policy_id: str | None = None,
    expected_policy_version: int | None = None,
    allowed_algorithms: tuple[str, ...] = (SIGNATURE_ALGORITHM_HMAC_SHA256,),
    evaluation_time: str | None = None,
    replay_backend: ReplayStateBackend | None = None,
    current_store: TrustedKeyStore | None = None,
    require_current_trust: bool = False,
) -> SignedTrustStoreUpdateVerificationResult:
    """Verify a signed store update against the currently trusted authority/store."""
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []

    def fail(code: str, path: str, message: str) -> None:
        reasons.append(code)
        issues.append(_issue(code, path, message))

    if not isinstance(update, SignedTrustStoreUpdate):
        fail(TRUST_REASON_STORE_UPDATE_UNSIGNED, "update", "a signed trust-store update is required")
        return SignedTrustStoreUpdateVerificationResult(
            valid=False,
            reason_codes=tuple(dict.fromkeys(reasons)),
            issues=tuple(issues),
        )
    if not isinstance(candidate_store, TrustedKeyStore):
        fail(TRUST_REASON_CONFIGURATION_INVALID, "candidate_store", "candidate_store must be a TrustedKeyStore")
        return SignedTrustStoreUpdateVerificationResult(
            valid=False,
            update_id=update.update_id,
            store_id=update.store_id,
            previous_version=update.previous_version,
            new_version=update.new_version,
            reason_codes=tuple(dict.fromkeys(reasons)),
            issues=tuple(issues),
        )
    if candidate_store.configuration_issues:
        fail(TRUST_REASON_CONFIGURATION_INVALID, "candidate_store", "candidate store configuration is invalid")
        issues.extend(candidate_store.configuration_issues)
    if not update.signature:
        fail(TRUST_REASON_STORE_UPDATE_UNSIGNED, "update.signature", "update has no signature")
    if update.kind != STORE_UPDATE_KIND or update.envelope_schema_version != STORE_UPDATE_SCHEMA_VERSION:
        fail(TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED, "update.kind", "unsupported update kind or envelope schema version")
    if not valid_digest(update.statement_digest):
        fail(TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH, "update.statement_digest", "statement_digest must be a SHA-256 digest")
    elif update.statement_digest != sha256_canonical(update.payload_dict()):
        fail(TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH, "update.statement_digest", "statement digest does not match canonical payload")
    for name, value, maximum in (
        ("update_id", update.update_id, 128),
        ("nonce", update.nonce, 128),
        ("policy_id", update.policy_id, 128),
        ("store_id", update.store_id, 128),
        ("signing_key_id", update.signing_key_id, 128),
        ("signer_identity", update.signer_identity, 256),
    ):
        if not bounded_text(value, maximum=maximum):
            fail(TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED, f"update.{name}", f"{name} must be bounded text")
    if (
        isinstance(update.policy_version, bool)
        or not isinstance(update.policy_version, int)
        or update.policy_version < 1
    ):
        fail(TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED, "update.policy_version", "policy_version must be an integer >= 1")
    if (
        isinstance(update.signing_key_version, bool)
        or not isinstance(update.signing_key_version, int)
        or update.signing_key_version < 1
    ):
        fail(TRUST_REASON_STORE_UPDATE_KEY_VERSION_MISMATCH, "update.signing_key_version", "signing_key_version must be an integer >= 1")
    for name, value in (
        ("new_configuration_digest", update.new_configuration_digest),
        ("new_chain_digest", update.new_chain_digest),
        ("candidate_snapshot_digest", update.candidate_snapshot_digest),
    ):
        if not valid_digest(value):
            fail(TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH, f"update.{name}", f"{name} must be a lowercase SHA-256 digest")
    if (update.previous_configuration_digest is None) != (update.previous_chain_digest is None):
        fail(TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH, "update.previous_configuration_digest", "previous configuration and chain digests must both be present or absent")
    if update.previous_configuration_digest is not None and not valid_digest(update.previous_configuration_digest):
        fail(TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH, "update.previous_configuration_digest", "previous_configuration_digest must be a SHA-256 digest")
    if update.previous_chain_digest is not None and not valid_digest(update.previous_chain_digest):
        fail(TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH, "update.previous_chain_digest", "previous_chain_digest must be a SHA-256 digest")
    issued_moment = timestamp_moment(update.issued_at)
    evaluation_moment = timestamp_moment(evaluation_time)
    if issued_moment is None:
        fail(TRUST_REASON_TIME_MISSING, "update.issued_at", "issued_at must be timezone-aware ISO-8601")
    if evaluation_moment is None:
        fail(TRUST_REASON_TIME_MISSING, "evaluation_time", "verification requires an explicit evaluation time")
    if issued_moment is not None and evaluation_moment is not None and issued_moment > evaluation_moment:
        fail(TRUST_REASON_TIME_INCONSISTENT, "update.issued_at", "update is future-dated")
    if update.expires_at is not None:
        expires_moment = timestamp_moment(update.expires_at)
        if expires_moment is None or (issued_moment is not None and expires_moment < issued_moment):
            fail(TRUST_REASON_TIME_INCONSISTENT, "update.expires_at", "expires_at is invalid or precedes issued_at")
        elif evaluation_moment is not None and evaluation_moment > expires_moment:
            fail(TRUST_REASON_TIME_INCONSISTENT, "update.expires_at", "update is expired at evaluation time")
    if update.algorithm not in allowed_algorithms:
        fail(TRUST_REASON_ALGORITHM_POLICY_VIOLATION, "update.algorithm", "update algorithm is not allowed")
    if update.algorithm != SIGNATURE_ALGORITHM_HMAC_SHA256:
        fail(TRUST_REASON_ALGORITHM_POLICY_VIOLATION, "update.algorithm", "only synthetic hmac-sha256 updates are implemented")
    candidate_snapshot = TrustStoreSnapshot.from_store(candidate_store)
    if (
        update.store_id != candidate_snapshot.store_id
        or update.new_version != candidate_snapshot.version
        or update.new_configuration_digest != candidate_snapshot.configuration_digest
        or update.new_chain_digest != candidate_snapshot.chain_digest
        or update.candidate_snapshot_digest != _snapshot_digest(candidate_snapshot)
    ):
        fail(TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH, "candidate_store", "candidate store identity/version/configuration does not match signed update")
    previous_from_store = _snapshot_of(previous_store) if previous_store is not None else None
    previous_from_arg = _snapshot_of(previous_snapshot) if previous_snapshot is not None else None
    if previous_store is not None and not isinstance(previous_store, TrustedKeyStore):
        fail(TRUST_REASON_CONFIGURATION_INVALID, "previous_store", "previous_store must be a TrustedKeyStore")
    if previous_store is not None and previous_snapshot is not None:
        if previous_from_store is None or previous_from_arg is None or not previous_from_arg.matches(previous_store):
            fail(TRUST_REASON_CONFIGURATION_INVALID, "previous_snapshot", "previous_snapshot does not match previous_store")
    previous = previous_from_store or previous_from_arg
    bootstrap = previous is None
    selected_bootstrap_policy: BootstrapTrustPolicy | None = None
    if bootstrap:
        if bootstrap_policy is None:
            fail(TRUST_REASON_STORE_UPDATE_BOOTSTRAP_REQUIRED, "bootstrap_policy", "bootstrap requires an explicit policy and root anchors")
        elif not isinstance(bootstrap_policy, BootstrapTrustPolicy):
            fail(TRUST_REASON_CONFIGURATION_INVALID, "bootstrap_policy", "bootstrap_policy must be a BootstrapTrustPolicy")
        else:
            selected_bootstrap_policy = bootstrap_policy
            if bootstrap_policy.store_id != update.store_id:
                fail(TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH, "bootstrap_policy.store_id", "bootstrap policy store_id does not match update")
            if (
                bootstrap_policy.policy_id != update.policy_id
                or bootstrap_policy.policy_version != update.policy_version
            ):
                fail(TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH, "update.policy", "update policy identity does not match bootstrap policy")
            if expected_policy_id is not None and expected_policy_id != bootstrap_policy.policy_id:
                fail(TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH, "expected_policy_id", "expected policy does not match bootstrap policy")
            if expected_policy_version is not None and expected_policy_version != bootstrap_policy.policy_version:
                fail(TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH, "expected_policy_version", "expected policy version does not match bootstrap policy")
        if (
            update.previous_version is not None
            or update.previous_configuration_digest is not None
            or update.previous_chain_digest is not None
            or candidate_snapshot.version != 1
            or candidate_snapshot.previous_version is not None
            or candidate_snapshot.previous_configuration_digest is not None
        ):
            fail(TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED, "update", "bootstrap update must establish initial version 1 from no previous store")
        if authority_store is None:
            fail(TRUST_REASON_CONFIGURATION_INVALID, "authority_store", "bootstrap requires an explicit independent root-authority store")
        authority = authority_store
    else:
        if expected_policy_id is None or expected_policy_version is None:
            fail(TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH, "expected_policy", "normal update verification requires expected policy identity/version")
        elif update.policy_id != expected_policy_id or update.policy_version != expected_policy_version:
            fail(TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH, "update.policy", "update policy identity does not match expected policy")
        if previous is None:
            fail(TRUST_REASON_CONFIGURATION_INVALID, "previous_store", "normal update requires a previous store or snapshot")
        else:
            if (
                update.previous_version != previous.version
                or update.previous_configuration_digest != previous.configuration_digest
                or update.previous_chain_digest != previous.chain_digest
            ):
                fail(TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH, "update.previous", "update previous version/digests do not match supplied previous store")
            structural = verify_store_update(previous, candidate_store)
            for code in structural.reason_codes:
                reasons.append(code)
                if code == TRUST_REASON_STORE_CHAIN_MISMATCH:
                    reasons.append(TRUST_REASON_STORE_UPDATE_FORKED)
                elif code == TRUST_REASON_STORE_ROLLBACK:
                    reasons.append(TRUST_REASON_STORE_UPDATE_REPLAYED)
            issues.extend(structural.issues)
        authority = authority_store if authority_store is not None else previous_store
        if authority is None:
            fail(TRUST_REASON_CONFIGURATION_INVALID, "authority_store", "normal update requires previous_store or explicit authority_store")
    try:
        signer_policy = TrustStoreUpdatePolicy(
            policy_id=update.policy_id,
            policy_version=update.policy_version,
            allowed_algorithms=tuple(allowed_algorithms),
        )
    except (TypeError, ValueError):
        signer_policy = None
        fail(TRUST_REASON_CONFIGURATION_INVALID, "allowed_algorithms", "update policy configuration is invalid")
    signer_view = SimpleNamespace(
        key_id=update.signing_key_id,
        signer_identity=update.signer_identity,
        algorithm=update.algorithm,
    )
    key = None
    if signer_policy is not None:
        key = _validate_update_signer(
            authority_store=authority,
            candidate_store=candidate_store,
            signer=signer_view,
            policy=signer_policy,
            bootstrap_policy=selected_bootstrap_policy,
            reasons=reasons,
            issues=issues,
        )
    signature_verified = False
    if key is not None:
        if key.key_version != update.signing_key_version:
            fail(TRUST_REASON_STORE_UPDATE_KEY_VERSION_MISMATCH, "update.signing_key_version", "update signing key version does not match trusted key")
        if update.algorithm == SIGNATURE_ALGORITHM_HMAC_SHA256 and valid_signature_text(update.signature):
            if verify_hmac_sha256(
                key.secret,
                update.statement_digest.encode("ascii"),
                update.signature,
            ):
                signature_verified = True
            else:
                fail(TRUST_REASON_STORE_UPDATE_SIGNATURE_INVALID, "update.signature", "update signature is invalid")
        else:
            fail(TRUST_REASON_STORE_UPDATE_SIGNATURE_INVALID, "update.signature", "update signature encoding or algorithm is unsupported")
    current_signer_status = None
    if current_store is not None:
        if not isinstance(current_store, TrustedKeyStore):
            fail(TRUST_REASON_CONFIGURATION_INVALID, "current_store", "current_store must be a TrustedKeyStore")
        else:
            current_key = current_store.lookup(update.signing_key_id)
            current_signer_status = getattr(current_key, "status", "unknown")
            if require_current_trust:
                if current_key is None:
                    fail(TRUST_REASON_KEY_UNKNOWN, "current_store", "update signer is absent from current trust store")
                elif current_signer_status != KEY_STATUS_ACTIVE:
                    fail(_key_status_reason(current_signer_status), "current_store", "update signer is not active in current trust store")
    replay_status = None
    if replay_backend is not None:
        expected_namespace = f"trust-store:{update.store_id}"
        if not isinstance(replay_backend, ReplayStateBackend):
            fail(TRUST_REASON_CONFIGURATION_INVALID, "replay_backend", "replay_backend does not satisfy ReplayStateBackend")
        elif replay_backend.namespace != expected_namespace:
            fail(TRUST_REASON_CONFIGURATION_INVALID, "replay_backend.namespace", "replay backend namespace does not match trust store")
        elif not reasons:
            commit = replay_backend.apply_transition(
                ReplayTransition(
                    namespace=expected_namespace,
                    actor_id=update.store_id,
                    sequence=update.new_version,
                    nonce=update.nonce,
                    event_id=update.update_id,
                    metadata={"policy_id": update.policy_id, "policy_version": update.policy_version},
                ),
                expected_version=replay_backend.snapshot().state_version,
            )
            replay_status = commit.status
            if not commit.valid or not commit.committed:
                fail(TRUST_REASON_STORE_UPDATE_REPLAYED, "replay_backend", "trust-store update replay guard rejected the update")
                issues.extend(commit.issues)
    valid = not reasons
    event = create_trust_audit_event(
        action="verify_signed_store_update",
        decision=AUDIT_DECISION_ALLOW if valid else AUDIT_DECISION_DENY,
        subject_kind="trust_store_update",
        subject_id=update.update_id if bounded_text(update.update_id, maximum=128) else "invalid",
        reason_codes=reasons,
        environment="synthetic_test",
        key_id=update.signing_key_id,
        algorithm=update.algorithm,
        store_id=candidate_snapshot.store_id,
        store_version=candidate_snapshot.version,
        configuration_digest=candidate_snapshot.configuration_digest,
        metadata={"bootstrap": bootstrap},
    )
    return SignedTrustStoreUpdateVerificationResult(
        valid=valid,
        update_id=update.update_id,
        store_id=update.store_id,
        previous_version=update.previous_version,
        new_version=update.new_version,
        bootstrap=bootstrap,
        signature_verified=signature_verified,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        audit_event=event,
        metadata={
            "bootstrap": bootstrap,
            "bootstrap_policy": bootstrap_policy.to_dict() if isinstance(bootstrap_policy, BootstrapTrustPolicy) and bootstrap else None,
            "authority_store": authority.to_public_dict() if isinstance(authority, TrustedKeyStore) else None,
            "candidate_store": candidate_snapshot.to_dict(),
            "current_signer_status": current_signer_status,
            "current_store": (
                current_store.to_public_dict()
                if isinstance(current_store, TrustedKeyStore)
                else None
            ),
            "replay_status": replay_status,
        },
    )
