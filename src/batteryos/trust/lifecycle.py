"""V0.5 offline trust-store integrity and trust-anchor lifecycle contracts."""

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any

from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.trust.audit import (
    AUDIT_DECISION_ALLOW,
    AUDIT_DECISION_DENY,
    TrustAuditEvent,
    create_trust_audit_event,
)
from batteryos.trust.canonical import bounded_text, timestamp_moment
from batteryos.trust.models import (
    KEY_STATUS_ACTIVE,
    KEY_STATUS_COMPROMISED,
    KEY_STATUS_DISABLED,
    KEY_STATUS_EXPIRED,
    KEY_STATUS_RETIRED,
    KEY_STATUS_REVOKED,
    SIGNATURE_SCOPE_SOFTWARE_ARTIFACT,
    TRUST_REASON_ALGORITHM_POLICY_VIOLATION,
    TRUST_REASON_ARTIFACT_MODIFIED,
    TRUST_REASON_CONFIGURATION_INVALID,
    TRUST_REASON_KEY_COMPROMISED,
    TRUST_REASON_KEY_UNKNOWN,
    TRUST_REASON_LIFECYCLE_STATE_INVALID,
    TRUST_REASON_LIFECYCLE_TRANSITION_INVALID,
    TRUST_REASON_PROVIDER_UNAVAILABLE,
    TRUST_REASON_STORE_CHAIN_MISMATCH,
    TRUST_REASON_STORE_CONFIGURATION_MODIFIED,
    TRUST_REASON_STORE_IDENTITY_MISMATCH,
    TRUST_REASON_STORE_INTEGRITY_FAILED,
    TRUST_REASON_STORE_ROLLBACK,
    TRUST_REASON_STORE_VERSION_NOT_ADVANCED,
    TRUST_REASON_STORE_VERSION_REGRESSION,
    TrustVerificationResult,
    TrustedKey,
)
from batteryos.trust.signing import TrustedKeyStore

TRUST_STORE_SNAPSHOT_KIND = "batteryos_trust_store_snapshot"
TRUST_STORE_SNAPSHOT_SCHEMA_VERSION = 1
LIFECYCLE_ACTION_REGISTER = "register_anchor"
LIFECYCLE_ACTION_ACTIVATE = "activate_anchor"
LIFECYCLE_ACTION_DEACTIVATE = "deactivate_anchor"
LIFECYCLE_ACTION_ROTATE = "rotate_anchor"
LIFECYCLE_ACTION_REVOKE = "revoke_anchor"
LIFECYCLE_ACTION_COMPROMISE = "report_key_compromise"
LIFECYCLE_ACTION_EXPIRE = "expire_anchor"
LIFECYCLE_ACTIONS = (
    LIFECYCLE_ACTION_REGISTER,
    LIFECYCLE_ACTION_ACTIVATE,
    LIFECYCLE_ACTION_DEACTIVATE,
    LIFECYCLE_ACTION_ROTATE,
    LIFECYCLE_ACTION_REVOKE,
    LIFECYCLE_ACTION_COMPROMISE,
    LIFECYCLE_ACTION_EXPIRE,
)


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


@dataclass(frozen=True)
class TrustStoreSnapshot:
    """Immutable public view of an independently supplied trust-store version."""

    store_id: str
    version: int
    configuration_digest: str
    chain_digest: str
    previous_version: int | None = None
    previous_configuration_digest: str | None = None
    key_ids: tuple[str, ...] = ()
    kind: str = TRUST_STORE_SNAPSHOT_KIND
    schema_version: int = TRUST_STORE_SNAPSHOT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "key_ids", tuple(self.key_ids))

    @classmethod
    def from_store(cls, store: TrustedKeyStore) -> "TrustStoreSnapshot":
        if not isinstance(store, TrustedKeyStore):
            raise TypeError("store must be a TrustedKeyStore")
        public = store.to_public_dict()
        return cls(
            store_id=public["store_id"],
            version=public["version"],
            configuration_digest=public["configuration_digest"],
            chain_digest=public["chain_digest"],
            previous_version=public.get("previous_version"),
            previous_configuration_digest=public.get(
                "previous_configuration_digest"
            ),
            key_ids=tuple(public.get("key_ids", ())),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "store_id": self.store_id,
            "version": self.version,
            "configuration_digest": self.configuration_digest,
            "chain_digest": self.chain_digest,
            "previous_version": self.previous_version,
            "previous_configuration_digest": self.previous_configuration_digest,
            "key_ids": list(self.key_ids),
        }

    def matches(self, store: TrustedKeyStore) -> bool:
        if not isinstance(store, TrustedKeyStore):
            return False
        return self.to_dict() == TrustStoreSnapshot.from_store(store).to_dict()


@dataclass(frozen=True)
class TrustStoreIntegrityResult:
    valid: bool
    snapshot: TrustStoreSnapshot | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    audit_event: TrustAuditEvent | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))


@dataclass(frozen=True)
class TrustStoreUpdateResult:
    valid: bool
    snapshot: TrustStoreSnapshot | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    audit_event: TrustAuditEvent | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))


@dataclass(frozen=True)
class TrustAnchorLifecycleResult:
    valid: bool
    action: str
    key_id: str
    store: TrustedKeyStore | None = None
    snapshot: TrustStoreSnapshot | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    audit_event: TrustAuditEvent | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))


def _audit_event(
    *,
    action: str,
    valid: bool,
    store: TrustedKeyStore | None,
    key_id: str | None,
    reasons: list[str],
    metadata: Mapping[str, Any] | None = None,
) -> TrustAuditEvent:
    public = store.to_public_dict() if isinstance(store, TrustedKeyStore) else None
    return create_trust_audit_event(
        action=action,
        decision=AUDIT_DECISION_ALLOW if valid else AUDIT_DECISION_DENY,
        subject_kind="trust_anchor" if key_id else "trust_store",
        subject_id=key_id or (
            public.get("store_id") if isinstance(public, Mapping) else "unknown"
        ),
        reason_codes=reasons,
        environment="synthetic_test",
        key_id=key_id,
        store_id=public.get("store_id") if isinstance(public, Mapping) else None,
        store_version=public.get("version") if isinstance(public, Mapping) else None,
        configuration_digest=(
            public.get("configuration_digest")
            if isinstance(public, Mapping)
            else None
        ),
        metadata=dict(metadata or {}),
    )


def verify_trust_store_integrity(
    store: Any,
    *,
    expected_configuration_digest: str | None = None,
    expected_chain_digest: str | None = None,
) -> TrustStoreIntegrityResult:
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if not isinstance(store, TrustedKeyStore):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "trust_store", "a TrustedKeyStore is required"))
        event = _audit_event(
            action="verify_trust_store_integrity",
            valid=False,
            store=None,
            key_id=None,
            reasons=reasons,
        )
        return TrustStoreIntegrityResult(
            valid=False, reason_codes=reasons, issues=issues, audit_event=event
        )
    if store.configuration_issues:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.extend(store.configuration_issues)
    if not store.verify_integrity(
        expected_configuration_digest=expected_configuration_digest,
        expected_chain_digest=expected_chain_digest,
    ):
        reasons.append(TRUST_REASON_STORE_INTEGRITY_FAILED)
        issues.append(
            _issue(
                TRUST_REASON_STORE_INTEGRITY_FAILED,
                "trust_store",
                "trust-store integrity does not match independently supplied expectations",
            )
        )
    snapshot = TrustStoreSnapshot.from_store(store)
    valid = not reasons
    event = _audit_event(
        action="verify_trust_store_integrity",
        valid=valid,
        store=store,
        key_id=None,
        reasons=reasons,
    )
    return TrustStoreIntegrityResult(
        valid=valid,
        snapshot=snapshot,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        audit_event=event,
    )


def _store_snapshot(value: Any) -> TrustStoreSnapshot | None:
    if isinstance(value, TrustStoreSnapshot):
        return value
    if isinstance(value, TrustedKeyStore):
        return TrustStoreSnapshot.from_store(value)
    return None


def verify_store_update(
    previous: Any,
    candidate: Any,
) -> TrustStoreUpdateResult:
    """Verify monotonic, linked trust-store transition and reject rollback/forking."""
    previous_snapshot = _store_snapshot(previous)
    candidate_snapshot = _store_snapshot(candidate)
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    candidate_store = candidate if isinstance(candidate, TrustedKeyStore) else None
    if previous_snapshot is None:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "previous_store", "previous store or snapshot is required"))
    if candidate_snapshot is None:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "candidate_store", "candidate TrustedKeyStore or snapshot is required"))
    if candidate_store is not None and candidate_store.configuration_issues:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.extend(candidate_store.configuration_issues)
    if previous_snapshot is not None and candidate_snapshot is not None:
        if previous_snapshot.store_id != candidate_snapshot.store_id:
            reasons.append(TRUST_REASON_STORE_IDENTITY_MISMATCH)
            issues.append(_issue(TRUST_REASON_STORE_IDENTITY_MISMATCH, "candidate_store.store_id", "candidate store_id does not match previous store"))
        if candidate_snapshot.version < previous_snapshot.version:
            reasons.append(TRUST_REASON_STORE_ROLLBACK)
            reasons.append(TRUST_REASON_STORE_VERSION_REGRESSION)
            issues.append(_issue(TRUST_REASON_STORE_ROLLBACK, "candidate_store.version", "trust-store rollback is forbidden"))
        elif candidate_snapshot.version == previous_snapshot.version:
            if candidate_snapshot.configuration_digest != previous_snapshot.configuration_digest:
                reasons.append(TRUST_REASON_STORE_CONFIGURATION_MODIFIED)
                issues.append(_issue(TRUST_REASON_STORE_CONFIGURATION_MODIFIED, "candidate_store.configuration_digest", "trust configuration changed without a version advance"))
            else:
                reasons.append(TRUST_REASON_STORE_VERSION_NOT_ADVANCED)
                issues.append(_issue(TRUST_REASON_STORE_VERSION_NOT_ADVANCED, "candidate_store.version", "trust-store update must advance version"))
        else:
            if (
                candidate_snapshot.previous_version != previous_snapshot.version
                or candidate_snapshot.previous_configuration_digest
                != previous_snapshot.configuration_digest
            ):
                reasons.append(TRUST_REASON_STORE_CHAIN_MISMATCH)
                issues.append(_issue(TRUST_REASON_STORE_CHAIN_MISMATCH, "candidate_store.previous_configuration_digest", "candidate store is not linked to the previous configuration digest"))
    valid = not reasons
    event = _audit_event(
        action="verify_store_update",
        valid=valid,
        store=candidate_store,
        key_id=None,
        reasons=reasons,
        metadata={
            "previous_version": previous_snapshot.version if previous_snapshot else None,
            "candidate_version": candidate_snapshot.version if candidate_snapshot else None,
        },
    )
    return TrustStoreUpdateResult(
        valid=valid,
        snapshot=candidate_snapshot,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        audit_event=event,
    )


def _expected_snapshot_issues(
    current: TrustedKeyStore,
    expected: TrustStoreSnapshot | None,
) -> tuple[list[str], list[TelemetryIssue]]:
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if expected is None:
        return reasons, issues
    if not isinstance(expected, TrustStoreSnapshot):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "expected_previous_snapshot", "expected snapshot must be a TrustStoreSnapshot"))
        return reasons, issues
    if not expected.matches(current):
        if expected.version > current.version:
            reasons.append(TRUST_REASON_STORE_ROLLBACK)
            issues.append(_issue(TRUST_REASON_STORE_ROLLBACK, "current_store.version", "current store is older than expected state"))
        elif expected.version == current.version:
            reasons.append(TRUST_REASON_STORE_CONFIGURATION_MODIFIED)
            issues.append(_issue(TRUST_REASON_STORE_CONFIGURATION_MODIFIED, "current_store", "current store differs from independently expected configuration"))
        else:
            reasons.append(TRUST_REASON_STORE_CHAIN_MISMATCH)
            issues.append(_issue(TRUST_REASON_STORE_CHAIN_MISMATCH, "current_store", "current store does not match expected transition state"))
    return reasons, issues


def _finish_lifecycle(
    current: TrustedKeyStore,
    new_keys: tuple[TrustedKey, ...],
    *,
    action: str,
    key_id: str,
    at_time: str | None = None,
    extra_metadata: Mapping[str, Any] | None = None,
) -> TrustAnchorLifecycleResult:
    candidate = TrustedKeyStore(
        new_keys,
        store_id=current.store_id,
        version=current.version + 1,
        previous_version=current.version,
        previous_configuration_digest=current.configuration_digest,
    )
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if candidate.configuration_issues:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.extend(candidate.configuration_issues)
    update = verify_store_update(current, candidate)
    reasons.extend(update.reason_codes)
    issues.extend(update.issues)
    valid = not reasons
    snapshot = TrustStoreSnapshot.from_store(candidate) if valid else None
    event = _audit_event(
        action=action,
        valid=valid,
        store=candidate if valid else current,
        key_id=key_id,
        reasons=reasons,
        metadata={
            "at_time": at_time,
            "previous_version": current.version,
            "new_version": candidate.version,
            **dict(extra_metadata or {}),
        },
    )
    return TrustAnchorLifecycleResult(
        valid=valid,
        action=action,
        key_id=key_id,
        store=candidate if valid else None,
        snapshot=snapshot,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        audit_event=event,
    )


def _failed_lifecycle(
    current: TrustedKeyStore,
    *,
    action: str,
    key_id: str,
    reasons: list[str],
    issues: list[TelemetryIssue],
    at_time: str | None = None,
) -> TrustAnchorLifecycleResult:
    clean = tuple(dict.fromkeys(reasons))
    event = _audit_event(
        action=action,
        valid=False,
        store=current,
        key_id=key_id,
        reasons=list(clean),
        metadata={"at_time": at_time, "previous_version": current.version},
    )
    return TrustAnchorLifecycleResult(
        valid=False,
        action=action,
        key_id=key_id,
        reason_codes=clean,
        issues=tuple(issues),
        audit_event=event,
    )


def _replace_key(
    keys: tuple[TrustedKey, ...],
    index: int,
    replacement: TrustedKey,
) -> tuple[TrustedKey, ...]:
    values = list(keys)
    values[index] = replacement
    return tuple(values)


def _key_index(store: TrustedKeyStore, key_id: str) -> int | None:
    for index, key in enumerate(store.keys):
        if isinstance(key, TrustedKey) and key.key_id == key_id:
            return index
    return None


def _invalid_lifecycle(
    action: str,
    key_id: str,
    reasons: list[str],
    issues: list[TelemetryIssue],
) -> TrustAnchorLifecycleResult:
    clean = tuple(dict.fromkeys(reasons))
    event = _audit_event(
        action=action,
        valid=False,
        store=None,
        key_id=key_id,
        reasons=list(clean),
    )
    return TrustAnchorLifecycleResult(
        valid=False,
        action=action,
        key_id=key_id,
        reason_codes=clean,
        issues=tuple(issues),
        audit_event=event,
    )


def _precheck(
    store: Any,
    expected_previous_snapshot: TrustStoreSnapshot | None,
    at_time: str | None,
) -> tuple[list[str], list[TelemetryIssue]]:
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if not isinstance(store, TrustedKeyStore):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "trust_store", "a TrustedKeyStore is required"))
        return reasons, issues
    if store.configuration_issues:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.extend(store.configuration_issues)
    if at_time is not None and timestamp_moment(at_time) is None:
        reasons.append(TRUST_REASON_LIFECYCLE_STATE_INVALID)
        issues.append(_issue(TRUST_REASON_LIFECYCLE_STATE_INVALID, "at_time", "at_time must be timezone-aware ISO-8601"))
    expected_reasons, expected_issues = _expected_snapshot_issues(
        store, expected_previous_snapshot
    )
    reasons.extend(expected_reasons)
    issues.extend(expected_issues)
    return reasons, issues


def register_anchor(
    store: Any,
    key: Any,
    *,
    expected_previous_snapshot: TrustStoreSnapshot | None = None,
    at_time: str | None = None,
) -> TrustAnchorLifecycleResult:
    key_id = getattr(key, "key_id", "unknown")
    reasons, issues = _precheck(store, expected_previous_snapshot, at_time)
    if not isinstance(key, TrustedKey):
        reasons.append(TRUST_REASON_LIFECYCLE_STATE_INVALID)
        issues.append(_issue(TRUST_REASON_LIFECYCLE_STATE_INVALID, "key", "a TrustedKey anchor definition is required"))
    elif key.status not in (KEY_STATUS_ACTIVE, KEY_STATUS_DISABLED):
        reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
        issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "key.status", "new anchors must register active or disabled"))
    if isinstance(store, TrustedKeyStore) and _key_index(store, key_id) is not None:
        reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
        issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "key.key_id", "duplicate anchor registration is forbidden"))
    if reasons:
        if not isinstance(store, TrustedKeyStore):
            return _invalid_lifecycle(LIFECYCLE_ACTION_REGISTER, key_id, reasons, issues)
        return _failed_lifecycle(
            store, action=LIFECYCLE_ACTION_REGISTER, key_id=key_id,
            reasons=reasons, issues=issues, at_time=at_time,
        )
    return _finish_lifecycle(
        store,
        (*store.keys, key),
        action=LIFECYCLE_ACTION_REGISTER,
        key_id=key_id,
        at_time=at_time,
        extra_metadata={"registered_status": key.status},
    )


def activate_anchor(
    store: Any,
    key_id: str,
    *,
    expected_previous_snapshot: TrustStoreSnapshot | None = None,
    at_time: str | None = None,
) -> TrustAnchorLifecycleResult:
    reasons, issues = _precheck(store, expected_previous_snapshot, at_time)
    index = _key_index(store, key_id) if isinstance(store, TrustedKeyStore) else None
    if isinstance(store, TrustedKeyStore):
        if index is None:
            reasons.append(TRUST_REASON_KEY_UNKNOWN)
            issues.append(_issue(TRUST_REASON_KEY_UNKNOWN, "key_id", "anchor is not registered in the trust store"))
        else:
            key = store.keys[index]
            if key.status != KEY_STATUS_DISABLED:
                reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
                issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "key.status", "only disabled anchors may be activated"))
            moment = timestamp_moment(at_time)
            expires = timestamp_moment(key.expires_at) if key.expires_at else None
            if moment is not None and expires is not None and moment > expires:
                reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
                issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "key.expires_at", "expired anchor cannot be activated"))
    if reasons:
        if not isinstance(store, TrustedKeyStore):
            return _invalid_lifecycle(LIFECYCLE_ACTION_ACTIVATE, key_id, reasons, issues)
        return _failed_lifecycle(
            store, action=LIFECYCLE_ACTION_ACTIVATE, key_id=key_id,
            reasons=reasons, issues=issues, at_time=at_time,
        )
    key = store.keys[index]
    replacement = replace(key, status=KEY_STATUS_ACTIVE)
    return _finish_lifecycle(
        store,
        _replace_key(store.keys, index, replacement),
        action=LIFECYCLE_ACTION_ACTIVATE,
        key_id=key_id,
        at_time=at_time,
    )


def deactivate_anchor(
    store: Any,
    key_id: str,
    *,
    expected_previous_snapshot: TrustStoreSnapshot | None = None,
    at_time: str | None = None,
) -> TrustAnchorLifecycleResult:
    reasons, issues = _precheck(store, expected_previous_snapshot, at_time)
    index = _key_index(store, key_id) if isinstance(store, TrustedKeyStore) else None
    if isinstance(store, TrustedKeyStore):
        if index is None:
            reasons.append(TRUST_REASON_KEY_UNKNOWN)
            issues.append(_issue(TRUST_REASON_KEY_UNKNOWN, "key_id", "anchor is not registered in the trust store"))
        elif store.keys[index].status != KEY_STATUS_ACTIVE:
            reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
            issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "key.status", "only active anchors may be deactivated"))
    if reasons:
        if not isinstance(store, TrustedKeyStore):
            return _invalid_lifecycle(LIFECYCLE_ACTION_DEACTIVATE, key_id, reasons, issues)
        return _failed_lifecycle(
            store, action=LIFECYCLE_ACTION_DEACTIVATE, key_id=key_id,
            reasons=reasons, issues=issues, at_time=at_time,
        )
    key = store.keys[index]
    replacement = replace(key, status=KEY_STATUS_DISABLED)
    return _finish_lifecycle(
        store,
        _replace_key(store.keys, index, replacement),
        action=LIFECYCLE_ACTION_DEACTIVATE,
        key_id=key_id,
        at_time=at_time,
    )


def rotate_anchor(
    store: Any,
    old_key_id: str,
    new_key: Any,
    *,
    expected_previous_snapshot: TrustStoreSnapshot | None = None,
    at_time: str | None = None,
) -> TrustAnchorLifecycleResult:
    reasons, issues = _precheck(store, expected_previous_snapshot, at_time)
    index = _key_index(store, old_key_id) if isinstance(store, TrustedKeyStore) else None
    if isinstance(store, TrustedKeyStore):
        if index is None:
            reasons.append(TRUST_REASON_KEY_UNKNOWN)
            issues.append(_issue(TRUST_REASON_KEY_UNKNOWN, "old_key_id", "anchor to rotate is not registered"))
        else:
            old_key = store.keys[index]
            if old_key.status != KEY_STATUS_ACTIVE:
                reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
                issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "old_key.status", "only active anchors may be rotated"))
            if not isinstance(new_key, TrustedKey):
                reasons.append(TRUST_REASON_LIFECYCLE_STATE_INVALID)
                issues.append(_issue(TRUST_REASON_LIFECYCLE_STATE_INVALID, "new_key", "replacement must be a TrustedKey"))
            else:
                if new_key.key_id == old_key_id or _key_index(store, new_key.key_id) is not None:
                    reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
                    issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "new_key.key_id", "replacement key_id must be new and unique"))
                if new_key.status != KEY_STATUS_ACTIVE:
                    reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
                    issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "new_key.status", "replacement anchor must be active"))
                moment = timestamp_moment(at_time)
                old_expires = timestamp_moment(old_key.expires_at) if old_key.expires_at else None
                if moment is not None and old_expires is not None and moment > old_expires:
                    reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
                    issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "old_key.expires_at", "expired anchor cannot be rotated"))
                new_from = timestamp_moment(new_key.valid_from) if new_key.valid_from else None
                new_expires = timestamp_moment(new_key.expires_at) if new_key.expires_at else None
                if moment is not None and new_from is not None and moment < new_from:
                    reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
                    issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "new_key.valid_from", "replacement anchor is not yet valid"))
                if moment is not None and new_expires is not None and moment > new_expires:
                    reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
                    issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "new_key.expires_at", "replacement anchor is already expired"))
    if reasons:
        if not isinstance(store, TrustedKeyStore):
            return _invalid_lifecycle(LIFECYCLE_ACTION_ROTATE, old_key_id, reasons, issues)
        return _failed_lifecycle(
            store, action=LIFECYCLE_ACTION_ROTATE, key_id=old_key_id,
            reasons=reasons, issues=issues, at_time=at_time,
        )
    old_key = store.keys[index]
    new_key = replace(
        new_key,
        key_version=max(new_key.key_version, old_key.key_version + 1),
        rotated_from_key_id=old_key_id,
    )
    retired_old = replace(
        old_key,
        status=KEY_STATUS_RETIRED,
        replaced_by_key_id=new_key.key_id,
    )
    keys = _replace_key(store.keys, index, retired_old)
    return _finish_lifecycle(
        store,
        (*keys, new_key),
        action=LIFECYCLE_ACTION_ROTATE,
        key_id=old_key_id,
        at_time=at_time,
        extra_metadata={
            "replacement_key_id": new_key.key_id,
            "replacement_key_version": new_key.key_version,
        },
    )


def revoke_anchor(
    store: Any,
    key_id: str,
    *,
    expected_previous_snapshot: TrustStoreSnapshot | None = None,
    at_time: str | None = None,
) -> TrustAnchorLifecycleResult:
    reasons, issues = _precheck(store, expected_previous_snapshot, at_time)
    index = _key_index(store, key_id) if isinstance(store, TrustedKeyStore) else None
    if isinstance(store, TrustedKeyStore):
        if index is None:
            reasons.append(TRUST_REASON_KEY_UNKNOWN)
            issues.append(_issue(TRUST_REASON_KEY_UNKNOWN, "key_id", "anchor is not registered in the trust store"))
        elif store.keys[index].status in (KEY_STATUS_REVOKED, KEY_STATUS_COMPROMISED):
            reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
            issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "key.status", "revoked or compromised anchor cannot be revoked again"))
    if reasons:
        if not isinstance(store, TrustedKeyStore):
            return _invalid_lifecycle(LIFECYCLE_ACTION_REVOKE, key_id, reasons, issues)
        return _failed_lifecycle(
            store, action=LIFECYCLE_ACTION_REVOKE, key_id=key_id,
            reasons=reasons, issues=issues, at_time=at_time,
        )
    key = store.keys[index]
    replacement = replace(
        key,
        status=KEY_STATUS_REVOKED,
        revoked_at=at_time if at_time is not None else key.revoked_at,
    )
    return _finish_lifecycle(
        store,
        _replace_key(store.keys, index, replacement),
        action=LIFECYCLE_ACTION_REVOKE,
        key_id=key_id,
        at_time=at_time,
    )


def report_compromise(
    store: Any,
    key_id: str,
    *,
    compromise_reason: str | None = None,
    expected_previous_snapshot: TrustStoreSnapshot | None = None,
    at_time: str | None = None,
) -> TrustAnchorLifecycleResult:
    reasons, issues = _precheck(store, expected_previous_snapshot, at_time)
    index = _key_index(store, key_id) if isinstance(store, TrustedKeyStore) else None
    if compromise_reason is not None and not bounded_text(
        compromise_reason, maximum=256
    ):
        reasons.append(TRUST_REASON_LIFECYCLE_STATE_INVALID)
        issues.append(_issue(TRUST_REASON_LIFECYCLE_STATE_INVALID, "compromise_reason", "compromise_reason must be bounded text"))
    if isinstance(store, TrustedKeyStore):
        if index is None:
            reasons.append(TRUST_REASON_KEY_UNKNOWN)
            issues.append(_issue(TRUST_REASON_KEY_UNKNOWN, "key_id", "anchor is not registered in the trust store"))
        elif store.keys[index].status == KEY_STATUS_COMPROMISED:
            reasons.append(TRUST_REASON_KEY_COMPROMISED)
            reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
            issues.append(_issue(TRUST_REASON_KEY_COMPROMISED, "key.status", "compromise is already recorded for this anchor"))
    if reasons:
        if not isinstance(store, TrustedKeyStore):
            return _invalid_lifecycle(LIFECYCLE_ACTION_COMPROMISE, key_id, reasons, issues)
        return _failed_lifecycle(
            store, action=LIFECYCLE_ACTION_COMPROMISE, key_id=key_id,
            reasons=reasons, issues=issues, at_time=at_time,
        )
    key = store.keys[index]
    replacement = replace(
        key,
        status=KEY_STATUS_COMPROMISED,
        compromised_at=at_time if at_time is not None else key.compromised_at,
        compromise_reason=(
            compromise_reason
            if compromise_reason is not None
            else key.compromise_reason
        ),
    )
    return _finish_lifecycle(
        store,
        _replace_key(store.keys, index, replacement),
        action=LIFECYCLE_ACTION_COMPROMISE,
        key_id=key_id,
        at_time=at_time,
        extra_metadata={"compromise_reported": True},
    )


def expire_anchor(
    store: Any,
    key_id: str,
    *,
    at_time: str | None,
    expected_previous_snapshot: TrustStoreSnapshot | None = None,
) -> TrustAnchorLifecycleResult:
    reasons, issues = _precheck(store, expected_previous_snapshot, at_time)
    index = _key_index(store, key_id) if isinstance(store, TrustedKeyStore) else None
    moment = timestamp_moment(at_time)
    if at_time is None:
        reasons.append(TRUST_REASON_LIFECYCLE_STATE_INVALID)
        issues.append(_issue(TRUST_REASON_LIFECYCLE_STATE_INVALID, "at_time", "expiration requires an explicit timestamp"))
    if isinstance(store, TrustedKeyStore):
        if index is None:
            reasons.append(TRUST_REASON_KEY_UNKNOWN)
            issues.append(_issue(TRUST_REASON_KEY_UNKNOWN, "key_id", "anchor is not registered in the trust store"))
        else:
            key = store.keys[index]
            if key.status not in (KEY_STATUS_ACTIVE, KEY_STATUS_DISABLED):
                reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
                issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "key.status", "only active or disabled anchors may expire"))
            valid_from = timestamp_moment(key.valid_from) if key.valid_from else None
            if moment is not None and valid_from is not None and moment < valid_from:
                reasons.append(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID)
                issues.append(_issue(TRUST_REASON_LIFECYCLE_TRANSITION_INVALID, "at_time", "expiration cannot precede key valid_from"))
    if reasons:
        if not isinstance(store, TrustedKeyStore):
            return _invalid_lifecycle(LIFECYCLE_ACTION_EXPIRE, key_id, reasons, issues)
        return _failed_lifecycle(
            store, action=LIFECYCLE_ACTION_EXPIRE, key_id=key_id,
            reasons=reasons, issues=issues, at_time=at_time,
        )
    key = store.keys[index]
    replacement = replace(key, status=KEY_STATUS_EXPIRED, expires_at=at_time)
    return _finish_lifecycle(
        store,
        _replace_key(store.keys, index, replacement),
        action=LIFECYCLE_ACTION_EXPIRE,
        key_id=key_id,
        at_time=at_time,
    )


def verify_historical_artifact_provenance(
    envelope: Any,
    *,
    artifact_kind: str,
    artifact_id: str,
    artifact_digest: str,
    historical_store: Any,
    current_store: Any,
    evaluation_time: str | None,
    scope: str = SIGNATURE_SCOPE_SOFTWARE_ARTIFACT,
    trusted_time_source: str | None = None,
) -> TrustVerificationResult:
    """Verify an old signature with an archived store linked to the current store."""
    from batteryos.trust.audit import verification_audit_event
    from batteryos.trust.provenance import verify_artifact_provenance

    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if not isinstance(historical_store, TrustedKeyStore):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "historical_store", "historical TrustedKeyStore is required"))
    if not isinstance(current_store, TrustedKeyStore):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "current_store", "current TrustedKeyStore is required"))
    if reasons:
        event = _audit_event(
            action="verify_historical_artifact_provenance",
            valid=False,
            store=None,
            key_id=None,
            reasons=reasons,
        )
        return TrustVerificationResult(
            valid=False,
            reason_codes=tuple(dict.fromkeys(reasons)),
            issues=tuple(issues),
            artifact_kind=artifact_kind,
            artifact_id=artifact_id,
            artifact_digest=artifact_digest,
            metadata={
                "historical_verification": True,
                "history_chain_verified": False,
                "audit_event": event.to_dict(),
            },
        )

    historical_snapshot = TrustStoreSnapshot.from_store(historical_store)
    current_snapshot = TrustStoreSnapshot.from_store(current_store)
    if historical_store.configuration_issues:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.extend(historical_store.configuration_issues)
    if current_store.configuration_issues:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.extend(current_store.configuration_issues)
    if historical_snapshot.matches(current_store):
        chain_valid = not reasons
    else:
        update = verify_store_update(historical_store, current_store)
        chain_valid = update.valid and not reasons
        reasons.extend(update.reason_codes)
        issues.extend(update.issues)

    artifact_result = verify_artifact_provenance(
        envelope,
        artifact_kind=artifact_kind,
        artifact_id=artifact_id,
        artifact_digest=artifact_digest,
        trust_store=historical_store,
        evaluation_time=evaluation_time,
        scope=scope,
        trusted_time_source=trusted_time_source,
    )
    reasons.extend(artifact_result.reason_codes)
    issues.extend(artifact_result.issues)
    valid = chain_valid and artifact_result.valid and not reasons
    current_key = current_store.lookup(getattr(envelope, "key_id", None))
    event = verification_audit_event(
        replace(
            artifact_result,
            valid=valid,
            reason_codes=tuple(dict.fromkeys(reasons)),
        ),
        action="verify_historical_artifact_provenance",
        environment="synthetic_test",
        provider_id="historical-store-verifier",
    )
    metadata = dict(artifact_result.metadata)
    metadata.update(
        {
            "historical_verification": True,
            "historical_store": historical_snapshot.to_dict(),
            "current_store": current_snapshot.to_dict(),
            "history_chain_verified": chain_valid,
            "current_key_status": getattr(current_key, "status", None),
            "audit_event": event.to_dict(),
        }
    )
    return replace(
        artifact_result,
        valid=valid,
        authenticity_verified=valid,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        metadata=metadata,
    )
