"""V0.6 deterministic in-memory replay/watermark state contracts.

This module implements only an offline immutable state model and in-memory
backend. It performs no filesystem or host persistence and makes no claim that
in-memory state resists a privileged attacker or process loss.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Protocol, runtime_checkable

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
)
from batteryos.trust.models import (
    TRUST_REASON_REPLAY_STATE_COMMIT_CONFLICT,
    TRUST_REASON_REPLAY_STATE_CORRUPTED,
    TRUST_REASON_REPLAY_STATE_INVALID,
    TRUST_REASON_REPLAY_STATE_MIGRATION_UNSUPPORTED,
    TRUST_REASON_REPLAY_STATE_NONCE_REPLAYED,
    TRUST_REASON_REPLAY_STATE_EVENT_REPLAYED,
    TRUST_REASON_REPLAY_STATE_SEQUENCE_REPLAYED,
    TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT,
    TRUST_REASON_REPLAY_STATE_WATERMARK_ROLLBACK,
)

REPLAY_STATE_KIND = "batteryos_replay_state"
REPLAY_STATE_SCHEMA_VERSION = 1
REPLAY_STATE_GENESIS_DIGEST = "0" * 64
REPLAY_STATUS_COMMITTED = "committed"
REPLAY_STATUS_REJECTED = "rejected"
REPLAY_STATUS_CONFLICT = "conflict"
REPLAY_STATUS_CORRUPTED = "corrupted"
REPLAY_STATUS_CRASHED_BEFORE_COMMIT = "crashed_before_commit"
REPLAY_STATUS_RESPONSE_LOST = "response_lost"


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


@dataclass(frozen=True)
class ReplayState:
    namespace: str
    state_version: int = 1
    last_watermark: str | None = None
    last_sequence_by_actor: tuple[tuple[str, int], ...] = ()
    seen_nonces: frozenset[str] = field(default_factory=frozenset)
    seen_event_ids: frozenset[str] = field(default_factory=frozenset)
    accepted_count: int = 0
    previous_state_digest: str | None = None
    state_digest: str = ""
    kind: str = REPLAY_STATE_KIND
    schema_version: int = REPLAY_STATE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "last_sequence_by_actor",
            tuple(
                sorted(
                    (str(actor), int(sequence))
                    for actor, sequence in self.last_sequence_by_actor
                )
            ),
        )
        object.__setattr__(self, "seen_nonces", frozenset(self.seen_nonces))
        object.__setattr__(self, "seen_event_ids", frozenset(self.seen_event_ids))
        if not self.state_digest:
            object.__setattr__(self, "state_digest", sha256_canonical(self.payload_dict()))

    def payload_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "namespace": self.namespace,
            "state_version": self.state_version,
            "last_watermark": self.last_watermark,
            "last_sequence_by_actor": [
                {"actor_id": actor, "sequence": sequence}
                for actor, sequence in self.last_sequence_by_actor
            ],
            "seen_nonces": sorted(self.seen_nonces),
            "seen_event_ids": sorted(self.seen_event_ids),
            "accepted_count": self.accepted_count,
            "previous_state_digest": self.previous_state_digest,
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.payload_dict()
        payload["state_digest"] = self.state_digest
        return payload

    def last_sequence(self, actor_id: str) -> int:
        for actor, sequence in self.last_sequence_by_actor:
            if actor == actor_id:
                return sequence
        return 0


@dataclass(frozen=True)
class ReplayTransition:
    namespace: str
    actor_id: str
    sequence: int
    nonce: str
    event_id: str
    watermark: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", freeze_value(self.metadata))


@dataclass(frozen=True)
class ReplayStateIntegrityResult:
    valid: bool
    state: ReplayState | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))


@dataclass(frozen=True)
class ReplayAdvanceResult:
    valid: bool
    state: ReplayState
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    audit_event: TrustAuditEvent | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))
        object.__setattr__(self, "metadata", freeze_value(self.metadata))


@dataclass(frozen=True)
class ReplayCommitResult:
    valid: bool
    committed: bool
    status: str
    state: ReplayState
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    audit_event: TrustAuditEvent | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))
        object.__setattr__(self, "metadata", freeze_value(self.metadata))


def _audit_event(
    *,
    action: str,
    valid: bool,
    namespace: str,
    reasons: list[str],
    metadata: Mapping[str, Any] | None = None,
) -> TrustAuditEvent:
    return create_trust_audit_event(
        action=action,
        decision=AUDIT_DECISION_ALLOW if valid else AUDIT_DECISION_DENY,
        subject_kind="replay_state",
        subject_id=namespace if bounded_text(namespace, maximum=128) else "invalid",
        reason_codes=reasons,
        environment="synthetic_test",
        metadata=dict(metadata or {}),
    )


def verify_replay_state_integrity(state: Any) -> ReplayStateIntegrityResult:
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if not isinstance(state, ReplayState):
        reasons.append(TRUST_REASON_REPLAY_STATE_INVALID)
        issues.append(_issue(TRUST_REASON_REPLAY_STATE_INVALID, "replay_state", "a ReplayState is required"))
        return ReplayStateIntegrityResult(valid=False, reason_codes=tuple(reasons), issues=tuple(issues))

    def fail(code: str, path: str, message: str) -> None:
        reasons.append(code)
        issues.append(_issue(code, path, message))

    if state.kind != REPLAY_STATE_KIND:
        fail(TRUST_REASON_REPLAY_STATE_INVALID, "replay_state.kind", "invalid replay-state kind")
    if (
        isinstance(state.schema_version, bool)
        or state.schema_version != REPLAY_STATE_SCHEMA_VERSION
    ):
        fail(TRUST_REASON_REPLAY_STATE_INVALID, "replay_state.schema_version", "unsupported replay-state schema_version")
    if not bounded_text(state.namespace, maximum=128):
        fail(TRUST_REASON_REPLAY_STATE_INVALID, "replay_state.namespace", "namespace must be a bounded identifier")
    if isinstance(state.state_version, bool) or not isinstance(state.state_version, int) or state.state_version < 1:
        fail(TRUST_REASON_REPLAY_STATE_INVALID, "replay_state.state_version", "state_version must be an integer >= 1")
    if isinstance(state.accepted_count, bool) or not isinstance(state.accepted_count, int) or state.accepted_count < 0:
        fail(TRUST_REASON_REPLAY_STATE_INVALID, "replay_state.accepted_count", "accepted_count must be a non-negative integer")
    if state.last_watermark is not None and timestamp_moment(state.last_watermark) is None:
        fail(TRUST_REASON_REPLAY_STATE_INVALID, "replay_state.last_watermark", "last_watermark must be timezone-aware ISO-8601")
    if state.previous_state_digest is not None and not valid_digest(state.previous_state_digest):
        fail(TRUST_REASON_REPLAY_STATE_INVALID, "replay_state.previous_state_digest", "previous_state_digest must be a SHA-256 digest")
    if state.state_version > 1 and state.previous_state_digest is None:
        fail(TRUST_REASON_REPLAY_STATE_INVALID, "replay_state.previous_state_digest", "advanced state requires previous_state_digest")
    actors: set[str] = set()
    for actor_id, sequence in state.last_sequence_by_actor:
        if not bounded_text(actor_id, maximum=128) or actor_id in actors:
            fail(TRUST_REASON_REPLAY_STATE_INVALID, "replay_state.last_sequence_by_actor", "actor IDs must be bounded and unique")
        actors.add(actor_id)
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
            fail(TRUST_REASON_REPLAY_STATE_INVALID, "replay_state.last_sequence_by_actor", "actor sequences must be integers >= 1")
    for label, values in (("seen_nonces", state.seen_nonces), ("seen_event_ids", state.seen_event_ids)):
        for value in values:
            if not bounded_text(value, maximum=128):
                fail(TRUST_REASON_REPLAY_STATE_INVALID, f"replay_state.{label}", f"{label} entries must be bounded identifiers")
    if not valid_digest(state.state_digest):
        fail(TRUST_REASON_REPLAY_STATE_INVALID, "replay_state.state_digest", "state_digest must be a SHA-256 digest")
    elif state.state_digest != sha256_canonical(state.payload_dict()):
        fail(TRUST_REASON_REPLAY_STATE_CORRUPTED, "replay_state.state_digest", "replay-state digest does not match content")
    valid = not reasons
    return ReplayStateIntegrityResult(
        valid=valid,
        state=state if valid else None,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
    )


_REPLAY_STATE_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "namespace",
        "state_version",
        "last_watermark",
        "last_sequence_by_actor",
        "seen_nonces",
        "seen_event_ids",
        "accepted_count",
        "previous_state_digest",
        "state_digest",
    }
)


def restore_replay_state(payload: Any) -> ReplayStateIntegrityResult:
    """Restore and integrity-check an immutable replay-state snapshot."""
    if isinstance(payload, ReplayState):
        return verify_replay_state_integrity(payload)
    if not isinstance(payload, Mapping):
        reason = TRUST_REASON_REPLAY_STATE_INVALID
        return ReplayStateIntegrityResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "replay_state", "snapshot must be a mapping or ReplayState"),),
        )
    if set(payload) != _REPLAY_STATE_KEYS:
        reason = TRUST_REASON_REPLAY_STATE_INVALID
        return ReplayStateIntegrityResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "replay_state", "snapshot keys must be exact"),),
        )
    sequences_raw = payload.get("last_sequence_by_actor")
    pair_values: list[tuple[Any, Any]] = []
    if isinstance(sequences_raw, (list, tuple)):
        for item in sequences_raw:
            if isinstance(item, Mapping):
                pair_values.append((item.get("actor_id"), item.get("sequence")))
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                pair_values.append((item[0], item[1]))
            else:
                pair_values.append((None, None))
    else:
        pair_values.append((None, None))
    try:
        state = ReplayState(
            namespace=payload["namespace"],
            state_version=payload["state_version"],
            last_watermark=payload["last_watermark"],
            last_sequence_by_actor=tuple(pair_values),
            seen_nonces=frozenset(payload["seen_nonces"]),
            seen_event_ids=frozenset(payload["seen_event_ids"]),
            accepted_count=payload["accepted_count"],
            previous_state_digest=payload["previous_state_digest"],
            state_digest=payload["state_digest"],
            kind=payload["kind"],
            schema_version=payload["schema_version"],
        )
    except (TypeError, ValueError):
        reason = TRUST_REASON_REPLAY_STATE_INVALID
        return ReplayStateIntegrityResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "replay_state", "snapshot could not be restored"),),
        )
    return verify_replay_state_integrity(state)


def advance_replay_state(
    state: Any,
    transition: Any,
) -> ReplayAdvanceResult:
    """Apply one monotonic transition to an immutable replay state."""
    if not isinstance(state, ReplayState):
        reason = TRUST_REASON_REPLAY_STATE_INVALID
        placeholder = ReplayState(namespace="invalid-replay-state")
        return ReplayAdvanceResult(
            valid=False,
            state=placeholder,
            reason_codes=(reason,),
            issues=(_issue(reason, "replay_state", "a ReplayState is required"),),
            audit_event=_audit_event(action="advance_replay_state", valid=False, namespace="invalid", reasons=[reason]),
        )
    integrity = verify_replay_state_integrity(state)
    if not integrity.valid:
        reasons = list(integrity.reason_codes)
        return ReplayAdvanceResult(
            valid=False,
            state=state,
            reason_codes=tuple(reasons),
            issues=integrity.issues,
            audit_event=_audit_event(
                action="advance_replay_state",
                valid=False,
                namespace=state.namespace,
                reasons=reasons,
            ),
            metadata={"integrity_valid": False},
        )
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []

    def fail(code: str, path: str, message: str) -> None:
        reasons.append(code)
        issues.append(_issue(code, path, message))

    if not isinstance(transition, ReplayTransition):
        fail(TRUST_REASON_REPLAY_STATE_INVALID, "transition", "a ReplayTransition is required")
    else:
        if transition.namespace != state.namespace:
            fail(TRUST_REASON_REPLAY_STATE_INVALID, "transition.namespace", "transition namespace does not match replay state")
        if not bounded_text(transition.actor_id, maximum=128):
            fail(TRUST_REASON_REPLAY_STATE_INVALID, "transition.actor_id", "actor_id must be a bounded identifier")
        if isinstance(transition.sequence, bool) or not isinstance(transition.sequence, int) or transition.sequence < 1:
            fail(TRUST_REASON_REPLAY_STATE_INVALID, "transition.sequence", "sequence must be an integer >= 1")
        if not bounded_text(transition.nonce, maximum=128):
            fail(TRUST_REASON_REPLAY_STATE_INVALID, "transition.nonce", "nonce must be a bounded identifier")
        if not bounded_text(transition.event_id, maximum=128):
            fail(TRUST_REASON_REPLAY_STATE_INVALID, "transition.event_id", "event_id must be a bounded identifier")
        if isinstance(transition.nonce, str) and transition.nonce in state.seen_nonces:
            fail(TRUST_REASON_REPLAY_STATE_NONCE_REPLAYED, "transition.nonce", "nonce was already consumed")
        if isinstance(transition.event_id, str) and transition.event_id in state.seen_event_ids:
            fail(TRUST_REASON_REPLAY_STATE_EVENT_REPLAYED, "transition.event_id", "event_id was already consumed")
        if (
            isinstance(transition.sequence, int)
            and not isinstance(transition.sequence, bool)
            and transition.sequence <= state.last_sequence(transition.actor_id)
        ):
            fail(TRUST_REASON_REPLAY_STATE_SEQUENCE_REPLAYED, "transition.sequence", "sequence must advance monotonically per actor")
        if transition.watermark is not None:
            watermark_moment = timestamp_moment(transition.watermark)
            if watermark_moment is None:
                fail(TRUST_REASON_REPLAY_STATE_INVALID, "transition.watermark", "watermark must be timezone-aware ISO-8601")
            elif state.last_watermark is not None:
                previous_moment = timestamp_moment(state.last_watermark)
                if previous_moment is not None and watermark_moment < previous_moment:
                    fail(TRUST_REASON_REPLAY_STATE_WATERMARK_ROLLBACK, "transition.watermark", "watermark must not move backwards")
    if reasons:
        clean = tuple(dict.fromkeys(reasons))
        return ReplayAdvanceResult(
            valid=False,
            state=state,
            reason_codes=clean,
            issues=tuple(issues),
            audit_event=_audit_event(
                action="advance_replay_state",
                valid=False,
                namespace=state.namespace,
                reasons=list(clean),
            ),
        )
    assert isinstance(transition, ReplayTransition)
    sequences = dict(state.last_sequence_by_actor)
    sequences[transition.actor_id] = transition.sequence
    new_watermark = state.last_watermark
    if transition.watermark is not None:
        new_moment = timestamp_moment(transition.watermark)
        old_moment = timestamp_moment(state.last_watermark) if state.last_watermark else None
        if old_moment is None or (new_moment is not None and new_moment >= old_moment):
            new_watermark = transition.watermark
    new_state = ReplayState(
        namespace=state.namespace,
        state_version=state.state_version + 1,
        last_watermark=new_watermark,
        last_sequence_by_actor=tuple(sorted(sequences.items())),
        seen_nonces=state.seen_nonces | {transition.nonce},
        seen_event_ids=state.seen_event_ids | {transition.event_id},
        accepted_count=state.accepted_count + 1,
        previous_state_digest=state.state_digest,
    )
    return ReplayAdvanceResult(
        valid=True,
        state=new_state,
        audit_event=_audit_event(
            action="advance_replay_state",
            valid=True,
            namespace=state.namespace,
            reasons=[],
            metadata={
                "state_version": new_state.state_version,
                "state_digest": new_state.state_digest,
                "actor_id": transition.actor_id,
                "sequence": transition.sequence,
            },
        ),
        metadata={
            "previous_state_version": state.state_version,
            "new_state_version": new_state.state_version,
        },
    )


class InMemoryReplayStateBackend:
    """Offline in-memory backend with atomic reference-swap semantics."""

    def __init__(
        self,
        namespace: str = "synthetic-replay-state",
        *,
        initial_state: ReplayState | None = None,
    ) -> None:
        state = initial_state or ReplayState(namespace=namespace)
        integrity = verify_replay_state_integrity(state)
        if not integrity.valid:
            raise ValueError("initial replay state failed integrity validation")
        self._state = state

    @property
    def namespace(self) -> str:
        return self._state.namespace

    def snapshot(self) -> ReplayState:
        return self._state

    def commit_state(
        self,
        new_state: ReplayState,
        *,
        expected_version: int | None = None,
        simulate_crash_before_commit: bool = False,
        simulate_response_lost: bool = False,
    ) -> ReplayCommitResult:
        current = self._state
        reasons: list[str] = []
        issues: list[TelemetryIssue] = []
        if expected_version is not None and expected_version != current.state_version:
            reasons.append(TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT)
            issues.append(_issue(TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT, "expected_version", "expected state version does not match current state"))
        integrity = verify_replay_state_integrity(new_state)
        if not integrity.valid:
            reasons.extend(integrity.reason_codes)
            issues.extend(integrity.issues)
        else:
            if new_state.namespace != current.namespace:
                reasons.append(TRUST_REASON_REPLAY_STATE_INVALID)
                issues.append(_issue(TRUST_REASON_REPLAY_STATE_INVALID, "new_state.namespace", "new state namespace does not match backend"))
            if new_state.previous_state_digest != current.state_digest:
                reasons.append(TRUST_REASON_REPLAY_STATE_COMMIT_CONFLICT)
                issues.append(_issue(TRUST_REASON_REPLAY_STATE_COMMIT_CONFLICT, "new_state.previous_state_digest", "new state is not linked to current backend state"))
            if new_state.state_version != current.state_version + 1:
                reasons.append(TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT)
                issues.append(_issue(TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT, "new_state.state_version", "state version must advance by exactly one"))
        if reasons:
            clean = tuple(dict.fromkeys(reasons))
            status = REPLAY_STATUS_CORRUPTED if TRUST_REASON_REPLAY_STATE_CORRUPTED in clean else REPLAY_STATUS_REJECTED
            if TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT in clean:
                status = REPLAY_STATUS_CONFLICT
            return ReplayCommitResult(
                valid=False,
                committed=False,
                status=status,
                state=current,
                reason_codes=clean,
                issues=tuple(issues),
                audit_event=_audit_event(
                    action="commit_replay_state",
                    valid=False,
                    namespace=current.namespace,
                    reasons=list(clean),
                ),
            )
        if simulate_crash_before_commit:
            return ReplayCommitResult(
                valid=True,
                committed=False,
                status=REPLAY_STATUS_CRASHED_BEFORE_COMMIT,
                state=current,
                metadata={"crash_recovery_required": True},
            )
        self._state = new_state
        status = REPLAY_STATUS_RESPONSE_LOST if simulate_response_lost else REPLAY_STATUS_COMMITTED
        return ReplayCommitResult(
            valid=True,
            committed=True,
            status=status,
            state=new_state,
            audit_event=_audit_event(
                action="commit_replay_state",
                valid=True,
                namespace=new_state.namespace,
                reasons=[],
                metadata={
                    "state_version": new_state.state_version,
                    "state_digest": new_state.state_digest,
                    "response_lost": simulate_response_lost,
                },
            ),
            metadata={"state_version": new_state.state_version, "state_digest": new_state.state_digest},
        )

    def apply_transition(
        self,
        transition: ReplayTransition,
        *,
        expected_version: int | None = None,
        simulate_crash_before_commit: bool = False,
        simulate_response_lost: bool = False,
    ) -> ReplayCommitResult:
        current = self._state
        advanced = advance_replay_state(current, transition)
        if not advanced.valid:
            return ReplayCommitResult(
                valid=False,
                committed=False,
                status=REPLAY_STATUS_REJECTED,
                state=current,
                reason_codes=advanced.reason_codes,
                issues=advanced.issues,
                audit_event=advanced.audit_event,
            )
        return self.commit_state(
            advanced.state,
            expected_version=expected_version,
            simulate_crash_before_commit=simulate_crash_before_commit,
            simulate_response_lost=simulate_response_lost,
        )

    def restore_snapshot(
        self,
        snapshot: Any,
        *,
        expected_version: int | None = None,
    ) -> ReplayCommitResult:
        current = self._state
        restored = restore_replay_state(snapshot)
        if not restored.valid or restored.state is None:
            return ReplayCommitResult(
                valid=False,
                committed=False,
                status=REPLAY_STATUS_CORRUPTED,
                state=current,
                reason_codes=restored.reason_codes,
                issues=restored.issues,
                audit_event=_audit_event(
                    action="restore_replay_state",
                    valid=False,
                    namespace=current.namespace,
                    reasons=list(restored.reason_codes),
                ),
            )
        state = restored.state
        reasons: list[str] = []
        issues: list[TelemetryIssue] = []
        if state.namespace != current.namespace:
            reasons.append(TRUST_REASON_REPLAY_STATE_INVALID)
            issues.append(_issue(TRUST_REASON_REPLAY_STATE_INVALID, "snapshot.namespace", "snapshot namespace does not match backend"))
        if expected_version is not None and state.state_version != expected_version:
            reasons.append(TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT)
            issues.append(_issue(TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT, "expected_version", "snapshot version does not match expected version"))
        if state.state_version < current.state_version:
            reasons.append(TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT)
            issues.append(_issue(TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT, "snapshot.state_version", "restoring an older state is a rollback"))
        if reasons:
            clean = tuple(dict.fromkeys(reasons))
            return ReplayCommitResult(
                valid=False,
                committed=False,
                status=REPLAY_STATUS_CONFLICT,
                state=current,
                reason_codes=clean,
                issues=tuple(issues),
            )
        self._state = state
        return ReplayCommitResult(
            valid=True,
            committed=True,
            status=REPLAY_STATUS_COMMITTED,
            state=state,
            metadata={"state_version": state.state_version, "state_digest": state.state_digest},
        )


@runtime_checkable
class ReplayStateBackend(Protocol):
    @property
    def namespace(self) -> str: ...

    def snapshot(self) -> ReplayState: ...

    def commit_state(
        self,
        new_state: ReplayState,
        *,
        expected_version: int | None = None,
    ) -> ReplayCommitResult: ...


def replay_state_from_trusted_time_state(
    time_state: Any,
    *,
    namespace: str,
    state_version: int = 1,
    previous_state_digest: str | None = None,
) -> ReplayState:
    """Convert V0.5 TrustedTimeState-shaped data into V0.6 replay state."""
    raw = time_state.to_dict() if hasattr(time_state, "to_dict") else time_state
    if not isinstance(raw, Mapping):
        raise ValueError("time_state must be a mapping or object with to_dict()")
    sequences_raw = raw.get("last_sequence_by_authority", ())
    sequences: list[tuple[str, int]] = []
    if isinstance(sequences_raw, (list, tuple)):
        for item in sequences_raw:
            if isinstance(item, Mapping):
                actor = item.get("authority_id", item.get("actor_id"))
                sequence = item.get("sequence")
            elif isinstance(item, (list, tuple)) and len(item) == 2:
                actor, sequence = item
            else:
                raise ValueError("unsupported sequence entry")
            sequences.append((str(actor), int(sequence)))
    nonces_raw = raw.get("seen_nonces", ())
    ids_raw = raw.get("seen_assertion_ids", raw.get("seen_event_ids", ()))
    if not isinstance(nonces_raw, (list, tuple, set, frozenset)):
        raise ValueError("seen_nonces must be iterable")
    if not isinstance(ids_raw, (list, tuple, set, frozenset)):
        raise ValueError("seen identifiers must be iterable")
    return ReplayState(
        namespace=namespace,
        state_version=state_version,
        last_watermark=raw.get("last_trusted_timestamp", raw.get("last_watermark")),
        last_sequence_by_actor=tuple(sequences),
        seen_nonces=frozenset(str(value) for value in nonces_raw),
        seen_event_ids=frozenset(str(value) for value in ids_raw),
        accepted_count=int(raw.get("accepted_count", 0)),
        previous_state_digest=previous_state_digest,
    )


def migrate_legacy_trusted_time_state(
    payload: Any,
    *,
    namespace: str,
) -> ReplayStateIntegrityResult:
    """Migrate V0.5 TrustedTimeState data into current replay-state schema."""
    try:
        state = replay_state_from_trusted_time_state(payload, namespace=namespace)
    except (TypeError, ValueError):
        reason = TRUST_REASON_REPLAY_STATE_MIGRATION_UNSUPPORTED
        return ReplayStateIntegrityResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "legacy_time_state", "legacy trusted-time state could not be migrated"),),
        )
    return verify_replay_state_integrity(state)


def migrate_replay_state_snapshot(
    payload: Any,
    *,
    target_schema_version: int = REPLAY_STATE_SCHEMA_VERSION,
) -> ReplayStateIntegrityResult:
    if (
        isinstance(target_schema_version, bool)
        or target_schema_version != REPLAY_STATE_SCHEMA_VERSION
    ):
        reason = TRUST_REASON_REPLAY_STATE_MIGRATION_UNSUPPORTED
        return ReplayStateIntegrityResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "target_schema_version", "unsupported replay-state migration target"),),
        )
    if isinstance(payload, Mapping):
        schema_version = payload.get("schema_version")
        if schema_version != REPLAY_STATE_SCHEMA_VERSION:
            reason = TRUST_REASON_REPLAY_STATE_MIGRATION_UNSUPPORTED
            return ReplayStateIntegrityResult(
                valid=False,
                reason_codes=(reason,),
                issues=(_issue(reason, "payload.schema_version", "unsupported source replay-state schema"),),
            )
    return restore_replay_state(payload)


def replay_state_to_trusted_time_state(state: ReplayState):
    from batteryos.trust.time_authority import TrustedTimeState

    integrity = verify_replay_state_integrity(state)
    if not integrity.valid:
        raise ValueError("replay state failed integrity validation")
    return TrustedTimeState(
        last_trusted_timestamp=state.last_watermark,
        last_sequence_by_authority=state.last_sequence_by_actor,
        seen_nonces=state.seen_nonces,
        seen_assertion_ids=state.seen_event_ids,
        accepted_count=state.accepted_count,
    )
