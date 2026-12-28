"""Deterministic offline audit events for V0.5 trust decisions."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from batteryos.immutability import freeze_value
from batteryos.trust.canonical import bounded_text, sha256_canonical

TRUST_AUDIT_EVENT_KIND = "batteryos_trust_audit_event"
TRUST_AUDIT_SCHEMA_VERSION = 1
AUDIT_DECISION_ALLOW = "allow"
AUDIT_DECISION_DENY = "deny"
AUDIT_DECISIONS = (AUDIT_DECISION_ALLOW, AUDIT_DECISION_DENY)


def _bounded_or_none(value: Any, *, maximum: int = 256) -> str | None:
    return value if bounded_text(value, maximum=maximum) else None


@dataclass(frozen=True)
class TrustAuditEvent:
    """Self-identifying trust decision record; never contains key material."""

    action: str
    decision: str
    subject_kind: str
    subject_id: str
    reason_codes: tuple[str, ...] = ()
    environment: str | None = None
    provider_id: str | None = None
    key_id: str | None = None
    algorithm: str | None = None
    store_id: str | None = None
    store_version: int | None = None
    configuration_digest: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = TRUST_AUDIT_EVENT_KIND
    schema_version: int = TRUST_AUDIT_SCHEMA_VERSION
    event_id: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "metadata", freeze_value(self.metadata))
        if not self.event_id:
            object.__setattr__(self, "event_id", sha256_canonical(self.payload_dict()))

    def payload_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "action": self.action,
            "decision": self.decision,
            "subject_kind": self.subject_kind,
            "subject_id": self.subject_id,
            "reason_codes": list(self.reason_codes),
            "environment": self.environment,
            "provider_id": self.provider_id,
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "store_id": self.store_id,
            "store_version": self.store_version,
            "configuration_digest": self.configuration_digest,
            "metadata": dict(self.metadata),
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.payload_dict()
        if self.event_id:
            payload["event_id"] = self.event_id
        return payload


def create_trust_audit_event(
    *,
    action: str,
    decision: str,
    subject_kind: str,
    subject_id: str,
    reason_codes: tuple[str, ...] | list[str] = (),
    environment: str | None = None,
    provider_id: str | None = None,
    key_id: str | None = None,
    algorithm: str | None = None,
    store_id: str | None = None,
    store_version: int | None = None,
    configuration_digest: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> TrustAuditEvent:
    """Build a deterministic audit event without reading a clock or host state."""
    if not bounded_text(action, maximum=128):
        raise ValueError("audit action must be a bounded identifier")
    if decision not in AUDIT_DECISIONS:
        raise ValueError("audit decision must be allow or deny")
    if not bounded_text(subject_kind, maximum=128):
        raise ValueError("audit subject_kind must be a bounded identifier")
    if not bounded_text(subject_id, maximum=256):
        raise ValueError("audit subject_id must be bounded text")
    if store_version is not None and (
        isinstance(store_version, bool)
        or not isinstance(store_version, int)
        or store_version < 1
    ):
        raise ValueError("audit store_version must be an integer >= 1")
    return TrustAuditEvent(
        action=action,
        decision=decision,
        subject_kind=subject_kind,
        subject_id=subject_id,
        reason_codes=tuple(dict.fromkeys(str(code) for code in reason_codes)),
        environment=_bounded_or_none(environment, maximum=64),
        provider_id=_bounded_or_none(provider_id),
        key_id=_bounded_or_none(key_id, maximum=128),
        algorithm=_bounded_or_none(algorithm, maximum=128),
        store_id=_bounded_or_none(store_id, maximum=128),
        store_version=store_version,
        configuration_digest=_bounded_or_none(configuration_digest, maximum=64),
        metadata=dict(metadata or {}),
    )


def verification_audit_event(
    result: Any,
    *,
    action: str = "verify",
    environment: str | None = "synthetic_test",
    provider_id: str | None = None,
) -> TrustAuditEvent:
    """Derive a deterministic audit event from a trust verification result."""
    metadata = getattr(result, "metadata", {})
    store_metadata = metadata.get("trust_store") if isinstance(metadata, Mapping) else None
    store_id = None
    store_version = None
    configuration_digest = None
    if isinstance(store_metadata, Mapping):
        store_id = store_metadata.get("store_id")
        store_version = store_metadata.get("version")
        configuration_digest = store_metadata.get("configuration_digest")
    if store_version is not None and (
        isinstance(store_version, bool)
        or not isinstance(store_version, int)
        or store_version < 1
    ):
        store_version = None
    artifact_kind = getattr(result, "artifact_kind", None)
    artifact_id = getattr(result, "artifact_id", None)
    return create_trust_audit_event(
        action=action,
        decision=AUDIT_DECISION_ALLOW if getattr(result, "valid", False) else AUDIT_DECISION_DENY,
        subject_kind=artifact_kind if bounded_text(artifact_kind, maximum=128) else "trust_claim",
        subject_id=artifact_id if bounded_text(artifact_id, maximum=256) else "unidentified",
        reason_codes=tuple(getattr(result, "reason_codes", ())),
        environment=environment,
        provider_id=provider_id,
        key_id=getattr(result, "key_id", None),
        algorithm=metadata.get("algorithm") if isinstance(metadata, Mapping) else None,
        store_id=store_id,
        store_version=store_version,
        configuration_digest=configuration_digest,
    )
