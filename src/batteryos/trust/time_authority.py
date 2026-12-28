"""V0.5 offline trusted-time authority contracts and synthetic assertions.

No wall clock, network time service, OS clock or caller-supplied timestamp is
treated as independently trusted. Production time authorities are explicitly
unavailable and fail closed.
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
    SIGNATURE_ALGORITHM_HMAC_SHA256,
    TRUST_REASON_CONFIGURATION_INVALID,
    TRUST_REASON_CONFIGURATION_MISSING,
    TRUST_REASON_PROVIDER_MISMATCH,
    TRUST_REASON_REPLAY_STATE_COMMIT_CONFLICT,
    TRUST_REASON_STORE_CHAIN_MISMATCH,
    TRUST_REASON_STORE_CONFIGURATION_MODIFIED,
    TRUST_REASON_STORE_IDENTITY_MISMATCH,
    TRUST_REASON_STORE_INTEGRITY_FAILED,
    TRUST_REASON_STORE_ROLLBACK,
    TRUST_REASON_STORE_VERSION_NOT_ADVANCED,
    TRUST_REASON_STORE_VERSION_REGRESSION,
    TRUST_REASON_TIME_ASSERTION_EXPIRED,
    TRUST_REASON_TIME_ASSERTION_INVALID,
    TRUST_REASON_TIME_ASSERTION_MISSING,
    TRUST_REASON_TIME_ASSERTION_NOT_YET_VALID,
    TRUST_REASON_TIME_AUTHORITY_COMPROMISED,
    TRUST_REASON_TIME_AUTHORITY_EXPIRED,
    TRUST_REASON_TIME_AUTHORITY_NOT_YET_VALID,
    TRUST_REASON_TIME_AUTHORITY_REVOKED,
    TRUST_REASON_TIME_AUTHORITY_ROLLBACK,
    TRUST_REASON_TIME_AUTHORITY_UNAVAILABLE,
    TRUST_REASON_TIME_AUTHORITY_UNKNOWN,
    TRUST_REASON_TIME_AUTHORITY_UNTRUSTED,
    TRUST_REASON_TIME_CLOCK_DRIFT,
    TRUST_REASON_TIME_CLOCK_ROLLBACK,
    TRUST_REASON_TIME_FRESHNESS_MISSING,
    TRUST_REASON_TIME_PRODUCTION_UNAVAILABLE,
    TRUST_REASON_TIME_REPLAYED,
    TRUST_REASON_TIME_SEQUENCE_REPLAY,
    TRUST_REASON_TIME_SUBJECT_MISMATCH,
)
from batteryos.trust.provider import (
    TRUST_ENV_PRODUCTION,
    TRUST_ENV_SYNTHETIC_TEST,
    TrustProviderUnavailableError,
    algorithm_descriptor,
)
from batteryos.trust.signing import (
    TrustedKeyStore,
    create_signature_envelope,
    verify_signature_envelope,
)

TIME_AUTHORITY_KIND = "batteryos_trusted_time_authority"
TIME_AUTHORITY_STORE_KIND = "batteryos_trusted_time_authority_store"
TIME_ASSERTION_KIND = "batteryos_trusted_time_assertion"
TIME_VERIFICATION_KIND = "batteryos_trusted_time_verification_result"
TIME_PROVIDER_RESULT_KIND = "batteryos_trusted_time_provider_result"
TIME_SCHEMA_VERSION = 1
TIME_ASSERTION_SCOPE = "batteryos_independent_trusted_time_assertion"
TIME_SOURCE_SYNTHETIC_TEST = "synthetic_test_time_authority"
TIME_SOURCE_PRODUCTION = "production_time_authority"
TIME_SOURCE_KINDS = (TIME_SOURCE_SYNTHETIC_TEST, TIME_SOURCE_PRODUCTION)
TIME_AUTHORITY_STATUS_ACTIVE = "active"
TIME_AUTHORITY_STATUS_DISABLED = "disabled"
TIME_AUTHORITY_STATUS_REVOKED = "revoked"
TIME_AUTHORITY_STATUS_COMPROMISED = "compromised"
TIME_AUTHORITY_STATUS_EXPIRED = "expired"
TIME_AUTHORITY_STATUS_RETIRED = "retired"
TIME_AUTHORITY_STATUSES = (
    TIME_AUTHORITY_STATUS_ACTIVE,
    TIME_AUTHORITY_STATUS_DISABLED,
    TIME_AUTHORITY_STATUS_REVOKED,
    TIME_AUTHORITY_STATUS_COMPROMISED,
    TIME_AUTHORITY_STATUS_EXPIRED,
    TIME_AUTHORITY_STATUS_RETIRED,
)


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


@dataclass(frozen=True)
class TrustedTimeAuthority:
    """Independently configured authority descriptor; contains no private key."""

    authority_id: str
    signer_identity: str
    key_id: str
    algorithm: str = SIGNATURE_ALGORITHM_HMAC_SHA256
    status: str = TIME_AUTHORITY_STATUS_ACTIVE
    authority_version: int = 1
    valid_from: str | None = None
    expires_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = TIME_AUTHORITY_KIND
    schema_version: int = TIME_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", freeze_value(self.metadata))

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "authority_id": self.authority_id,
            "signer_identity": self.signer_identity,
            "key_id": self.key_id,
            "algorithm": self.algorithm,
            "status": self.status,
            "authority_version": self.authority_version,
            "valid_from": self.valid_from,
            "expires_at": self.expires_at,
            "metadata": dict(self.metadata),
        }


class TrustedTimeAuthorityStore:
    """Independently provisioned time authorities with versioned identity."""

    def __init__(
        self,
        authorities: tuple[TrustedTimeAuthority, ...] | list[TrustedTimeAuthority] = (),
        *,
        store_id: str = "synthetic-time-authority-store",
        version: int = 1,
        previous_version: int | None = None,
        previous_configuration_digest: str | None = None,
        environment: str = TRUST_ENV_SYNTHETIC_TEST,
    ) -> None:
        self._authorities = tuple(authorities)
        self._store_id = store_id
        self._version = version
        self._previous_version = previous_version
        self._previous_configuration_digest = previous_configuration_digest
        self._environment = environment
        self._issues: list[TelemetryIssue] = []
        if not bounded_text(store_id, maximum=128):
            self._add_issue("authority_store.store_id", "store_id must be a bounded identifier")
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            self._add_issue("authority_store.version", "version must be an integer >= 1")
        if previous_version is not None:
            if (
                isinstance(previous_version, bool)
                or not isinstance(previous_version, int)
                or previous_version < 1
            ):
                self._add_issue("authority_store.previous_version", "previous_version must be an integer >= 1")
            elif not isinstance(version, bool) and isinstance(version, int) and version <= previous_version:
                self._add_issue("authority_store.previous_version", "version must advance beyond previous_version")
        if previous_configuration_digest is not None and not valid_digest(previous_configuration_digest):
            self._add_issue("authority_store.previous_configuration_digest", "invalid previous configuration digest")
        if previous_version is None and previous_configuration_digest is not None:
            self._add_issue("authority_store.previous_version", "previous_version is required")
        if previous_version is not None and previous_configuration_digest is None:
            self._add_issue("authority_store.previous_configuration_digest", "previous configuration digest is required")
        if environment not in (TRUST_ENV_SYNTHETIC_TEST, TRUST_ENV_PRODUCTION):
            self._add_issue("authority_store.environment", "unsupported authority-store environment")
        lookup: dict[str, TrustedTimeAuthority] = {}
        for index, authority in enumerate(self._authorities):
            path = f"authority_store.authorities[{index}]"
            if not isinstance(authority, TrustedTimeAuthority):
                self._add_issue(path, "authority must be a TrustedTimeAuthority")
                continue
            before = len(self._issues)
            for name, value, maximum in (
                ("authority_id", authority.authority_id, 128),
                ("signer_identity", authority.signer_identity, 256),
                ("key_id", authority.key_id, 128),
            ):
                if not bounded_text(value, maximum=maximum):
                    self._add_issue(f"{path}.{name}", f"{name} must be bounded text")
            if authority.status not in TIME_AUTHORITY_STATUSES:
                self._add_issue(f"{path}.status", "unsupported authority status")
            if (
                isinstance(authority.authority_version, bool)
                or not isinstance(authority.authority_version, int)
                or authority.authority_version < 1
            ):
                self._add_issue(f"{path}.authority_version", "authority_version must be an integer >= 1")
            descriptor = algorithm_descriptor(authority.algorithm)
            if descriptor is None:
                self._add_issue(f"{path}.algorithm", "unsupported algorithm")
            elif environment == TRUST_ENV_SYNTHETIC_TEST and not descriptor.synthetic_tests_allowed:
                self._add_issue(f"{path}.algorithm", "algorithm is not allowed for synthetic test authorities")
            valid_from = timestamp_moment(authority.valid_from) if authority.valid_from is not None else None
            expires_at = timestamp_moment(authority.expires_at) if authority.expires_at is not None else None
            if authority.valid_from is not None and valid_from is None:
                self._add_issue(f"{path}.valid_from", "valid_from must be timezone-aware ISO-8601")
            if authority.expires_at is not None and expires_at is None:
                self._add_issue(f"{path}.expires_at", "expires_at must be timezone-aware ISO-8601")
            if valid_from is not None and expires_at is not None and expires_at < valid_from:
                self._add_issue(f"{path}.expires_at", "expires_at must not precede valid_from")
            if authority.authority_id in lookup:
                self._add_issue(f"{path}.authority_id", "duplicate authority_id")
            if len(self._issues) == before:
                lookup[authority.authority_id] = authority
        self._lookup = lookup

    def _add_issue(self, path: str, message: str) -> None:
        self._issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, path, message))

    @property
    def authorities(self) -> tuple[TrustedTimeAuthority, ...]:
        return self._authorities

    @property
    def store_id(self) -> str:
        return self._store_id

    @property
    def version(self) -> int:
        return self._version

    @property
    def previous_version(self) -> int | None:
        return self._previous_version

    @property
    def previous_configuration_digest(self) -> str | None:
        return self._previous_configuration_digest

    @property
    def environment(self) -> str:
        return self._environment

    @property
    def configuration_issues(self) -> tuple[TelemetryIssue, ...]:
        return tuple(self._issues)

    @property
    def configuration_digest(self) -> str:
        return sha256_canonical(
            {
                "store_id": self._store_id,
                "version": self._version,
                "environment": self._environment,
                "authorities": [
                    authority.to_public_dict()
                    for authority in sorted(
                        self._authorities,
                        key=lambda item: getattr(item, "authority_id", ""),
                    )
                ],
            }
        )

    @property
    def chain_digest(self) -> str:
        return sha256_canonical(
            {
                "configuration_digest": self.configuration_digest,
                "previous_version": self._previous_version,
                "previous_configuration_digest": self._previous_configuration_digest,
            }
        )

    def verify_integrity(
        self,
        *,
        expected_configuration_digest: str | None = None,
        expected_chain_digest: str | None = None,
    ) -> bool:
        if self._issues:
            return False
        if expected_configuration_digest is not None and (
            not valid_digest(expected_configuration_digest)
            or expected_configuration_digest != self.configuration_digest
        ):
            return False
        if expected_chain_digest is not None and (
            not valid_digest(expected_chain_digest)
            or expected_chain_digest != self.chain_digest
        ):
            return False
        return True

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "kind": TIME_AUTHORITY_STORE_KIND,
            "schema_version": TIME_SCHEMA_VERSION,
            "store_id": self._store_id,
            "version": self._version,
            "previous_version": self._previous_version,
            "previous_configuration_digest": self._previous_configuration_digest,
            "configuration_digest": self.configuration_digest,
            "chain_digest": self.chain_digest,
            "environment": self._environment,
            "authority_ids": sorted(self._lookup),
        }

    def lookup(self, authority_id: str) -> TrustedTimeAuthority | None:
        return self._lookup.get(authority_id)


@dataclass(frozen=True)
class TrustedTimeAssertion:
    """Signed time claim bound to an independent authority and subject digest."""

    assertion_id: str
    authority_id: str
    sequence: int
    nonce: str
    timestamp: str
    valid_from: str
    valid_until: str
    subject_kind: str = ""
    subject_id: str = ""
    subject_digest: str = ""
    source_kind: str = TIME_SOURCE_SYNTHETIC_TEST
    provenance: Any = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = TIME_ASSERTION_KIND
    schema_version: int = TIME_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", freeze_value(self.metadata))

    def claim_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "assertion_id": self.assertion_id,
            "authority_id": self.authority_id,
            "sequence": self.sequence,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "subject_kind": self.subject_kind,
            "subject_id": self.subject_id,
            "subject_digest": self.subject_digest,
            "source_kind": self.source_kind,
            "metadata": dict(self.metadata),
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.claim_dict()
        payload["provenance"] = (
            self.provenance.to_dict()
            if hasattr(self.provenance, "to_dict")
            else self.provenance
        )
        return payload


@dataclass(frozen=True)
class TimeVerificationPolicy:
    max_freshness_seconds: int = 300
    max_forward_drift_seconds: int = 60
    max_backward_drift_seconds: int = 0
    require_monotonic_sequence: bool = True
    require_subject_binding: bool = True
    require_freshness_reference: bool = False

    def __post_init__(self) -> None:
        for name in (
            "max_freshness_seconds",
            "max_forward_drift_seconds",
            "max_backward_drift_seconds",
        ):
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_freshness_seconds": self.max_freshness_seconds,
            "max_forward_drift_seconds": self.max_forward_drift_seconds,
            "max_backward_drift_seconds": self.max_backward_drift_seconds,
            "require_monotonic_sequence": self.require_monotonic_sequence,
            "require_subject_binding": self.require_subject_binding,
            "require_freshness_reference": self.require_freshness_reference,
        }


@dataclass(frozen=True)
class TrustedTimeState:
    """Caller-held verification state; updated only after a valid assertion."""

    last_trusted_timestamp: str | None = None
    last_sequence_by_authority: tuple[tuple[str, int], ...] = ()
    seen_nonces: frozenset[str] = field(default_factory=frozenset)
    seen_assertion_ids: frozenset[str] = field(default_factory=frozenset)
    accepted_count: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "last_sequence_by_authority",
            tuple(sorted(tuple(item) for item in self.last_sequence_by_authority)),
        )
        object.__setattr__(self, "seen_nonces", frozenset(self.seen_nonces))
        object.__setattr__(self, "seen_assertion_ids", frozenset(self.seen_assertion_ids))

    def last_sequence(self, authority_id: str) -> int:
        for key, value in self.last_sequence_by_authority:
            if key == authority_id:
                return value
        return 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "last_trusted_timestamp": self.last_trusted_timestamp,
            "last_sequence_by_authority": [
                {"authority_id": key, "sequence": value}
                for key, value in self.last_sequence_by_authority
            ],
            "seen_nonces": sorted(self.seen_nonces),
            "seen_assertion_ids": sorted(self.seen_assertion_ids),
            "accepted_count": self.accepted_count,
        }


@dataclass(frozen=True)
class TimeVerificationResult:
    valid: bool
    assertion_id: str | None = None
    authority_id: str | None = None
    timestamp: str | None = None
    sequence: int | None = None
    source_kind: str | None = None
    signature_verified: bool = False
    freshness_checked: bool = False
    freshness_reference: str | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    updated_state: TrustedTimeState | None = None
    audit_event: TrustAuditEvent | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = TIME_VERIFICATION_KIND
    schema_version: int = TIME_SCHEMA_VERSION
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    real_time_source_accessed: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))
        object.__setattr__(self, "metadata", freeze_value(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "valid": self.valid,
            "assertion_id": self.assertion_id,
            "authority_id": self.authority_id,
            "timestamp": self.timestamp,
            "sequence": self.sequence,
            "source_kind": self.source_kind,
            "signature_verified": self.signature_verified,
            "freshness_checked": self.freshness_checked,
            "freshness_reference": self.freshness_reference,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "updated_state": (
                self.updated_state.to_dict() if self.updated_state else None
            ),
            "audit_event": (
                self.audit_event.to_dict() if self.audit_event else None
            ),
            "metadata": dict(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
            "real_time_source_accessed": self.real_time_source_accessed,
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "hardware_validated": self.hardware_validated,
            "trusted_host_observation": self.trusted_host_observation,
            "grants_hardware_access": self.grants_hardware_access,
            "real_execution_available": self.real_execution_available,
        }


@dataclass(frozen=True)
class TimeProviderRequest:
    subject_kind: str
    subject_id: str
    subject_digest: str
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", freeze_value(self.metadata))


@dataclass(frozen=True)
class TimeProviderResult:
    available: bool
    provider_id: str
    assertion: TrustedTimeAssertion | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    audit_event: TrustAuditEvent | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = TIME_PROVIDER_RESULT_KIND
    schema_version: int = TIME_SCHEMA_VERSION
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    real_time_source_accessed: bool = field(default=False, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))
        object.__setattr__(self, "metadata", freeze_value(self.metadata))


@runtime_checkable
class TrustedTimeProvider(Protocol):
    @property
    def provider_id(self) -> str: ...

    @property
    def available(self) -> bool: ...

    @property
    def source_kind(self) -> str: ...

    def obtain(self, request: TimeProviderRequest) -> TimeProviderResult: ...


@dataclass(frozen=True)
class UnavailableTrustedTimeProvider:
    """Explicit fail-closed provider; never reads a clock or network service."""

    provider_id: str = "unavailable-production-time-authority"
    source_kind: str = TIME_SOURCE_PRODUCTION

    @property
    def available(self) -> bool:
        return False

    def obtain(self, request: TimeProviderRequest) -> TimeProviderResult:
        reasons = [TRUST_REASON_TIME_AUTHORITY_UNAVAILABLE]
        if self.source_kind == TIME_SOURCE_PRODUCTION:
            reasons.append(TRUST_REASON_TIME_PRODUCTION_UNAVAILABLE)
        issues = tuple(
            _issue(code, "trusted_time_provider", "no independently trusted time authority is available")
            for code in reasons
        )
        subject_id = getattr(request, "subject_id", None)
        event = create_trust_audit_event(
            action="obtain_trusted_time",
            decision=AUDIT_DECISION_DENY,
            subject_kind="time_request",
            subject_id=(
                subject_id
                if bounded_text(subject_id, maximum=256)
                else "unidentified"
            ),
            reason_codes=reasons,
            environment=(
                TRUST_ENV_PRODUCTION
                if self.source_kind == TIME_SOURCE_PRODUCTION
                else TRUST_ENV_SYNTHETIC_TEST
            ),
            provider_id=self.provider_id,
        )
        return TimeProviderResult(
            available=False,
            provider_id=self.provider_id,
            reason_codes=tuple(dict.fromkeys(reasons)),
            issues=issues,
            audit_event=event,
            metadata={"source_kind": self.source_kind, "clock_accessed": False},
        )


def sign_time_assertion(
    *,
    assertion_id: str,
    authority_id: str,
    sequence: int,
    nonce: str,
    timestamp: str,
    valid_from: str,
    valid_until: str,
    provider: Any,
    subject_kind: str = "",
    subject_id: str = "",
    subject_digest: str = "",
    source_kind: str = TIME_SOURCE_SYNTHETIC_TEST,
    metadata: Mapping[str, Any] | None = None,
) -> TrustedTimeAssertion:
    """Create synthetic-only signed time evidence (never production time)."""
    if source_kind != TIME_SOURCE_SYNTHETIC_TEST:
        raise ValueError("production trusted-time signing is unavailable and fail-closed")
    if getattr(provider, "algorithm", None) != SIGNATURE_ALGORITHM_HMAC_SHA256:
        raise ValueError("only the synthetic hmac-sha256 provider may sign test time")
    if getattr(provider, "environment", TRUST_ENV_SYNTHETIC_TEST) != TRUST_ENV_SYNTHETIC_TEST:
        raise ValueError("time assertion signing requires synthetic_test environment")
    if not bounded_text(assertion_id, maximum=128):
        raise ValueError("assertion_id must be a bounded identifier")
    if not bounded_text(authority_id, maximum=128):
        raise ValueError("authority_id must be a bounded identifier")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise ValueError("sequence must be an integer >= 1")
    if not bounded_text(nonce, maximum=128):
        raise ValueError("nonce must be a bounded identifier")
    timestamp_value = timestamp_moment(timestamp)
    valid_from_value = timestamp_moment(valid_from)
    valid_until_value = timestamp_moment(valid_until)
    if timestamp_value is None or valid_from_value is None or valid_until_value is None:
        raise ValueError("time assertion timestamps must be timezone-aware ISO-8601")
    if valid_until_value < valid_from_value:
        raise ValueError("valid_until must not precede valid_from")
    if not (valid_from_value <= timestamp_value <= valid_until_value):
        raise ValueError("timestamp must fall inside assertion validity window")
    if subject_kind and not bounded_text(subject_kind, maximum=128):
        raise ValueError("subject_kind must be a bounded identifier")
    if subject_id and not bounded_text(subject_id, maximum=256):
        raise ValueError("subject_id must be bounded text")
    if subject_digest and not valid_digest(subject_digest):
        raise ValueError("subject_digest must be a lowercase SHA-256 digest")
    claim = TrustedTimeAssertion(
        assertion_id=assertion_id,
        authority_id=authority_id,
        sequence=sequence,
        nonce=nonce,
        timestamp=timestamp,
        valid_from=valid_from,
        valid_until=valid_until,
        subject_kind=subject_kind,
        subject_id=subject_id,
        subject_digest=subject_digest,
        source_kind=source_kind,
        metadata=dict(metadata or {}),
    )
    digest = sha256_canonical(claim.claim_dict())
    envelope = create_signature_envelope(
        provider=provider,
        artifact_kind="trusted_time_assertion",
        artifact_id=assertion_id,
        artifact_digest=digest,
        issued_at=timestamp,
        expires_at=valid_until,
        scope=TIME_ASSERTION_SCOPE,
        metadata={"authority_id": authority_id, "source_kind": source_kind},
    )
    return replace(claim, provenance=envelope)


def _prov_field(provenance: Any, name: str) -> Any:
    if isinstance(provenance, Mapping):
        return provenance.get(name)
    return getattr(provenance, name, None)


def _coerce_time_assertion(payload: Any) -> tuple[TrustedTimeAssertion | None, list[TelemetryIssue]]:
    issues: list[TelemetryIssue] = []
    if payload is None:
        issues.append(_issue(TRUST_REASON_TIME_ASSERTION_MISSING, "trusted_time", "independently signed time assertion is required"))
        return None, issues
    if isinstance(payload, TrustedTimeAssertion):
        return payload, issues
    if not isinstance(payload, Mapping):
        issues.append(_issue(TRUST_REASON_TIME_ASSERTION_INVALID, "trusted_time", "time assertion must be a TrustedTimeAssertion or mapping"))
        return None, issues
    metadata = payload.get("metadata", {})
    try:
        return TrustedTimeAssertion(
            assertion_id=payload.get("assertion_id"),
            authority_id=payload.get("authority_id"),
            sequence=payload.get("sequence"),
            nonce=payload.get("nonce"),
            timestamp=payload.get("timestamp"),
            valid_from=payload.get("valid_from"),
            valid_until=payload.get("valid_until"),
            subject_kind=payload.get("subject_kind", ""),
            subject_id=payload.get("subject_id", ""),
            subject_digest=payload.get("subject_digest", ""),
            source_kind=payload.get("source_kind", TIME_SOURCE_SYNTHETIC_TEST),
            provenance=payload.get("provenance"),
            metadata=dict(metadata) if isinstance(metadata, Mapping) else {},
        ), issues
    except Exception:
        issues.append(_issue(TRUST_REASON_TIME_ASSERTION_INVALID, "trusted_time", "time assertion could not be constructed"))
        return None, issues


def _authority_status_reason(status: str) -> str | None:
    if status == TIME_AUTHORITY_STATUS_ACTIVE:
        return None
    if status == TIME_AUTHORITY_STATUS_REVOKED:
        return TRUST_REASON_TIME_AUTHORITY_REVOKED
    if status == TIME_AUTHORITY_STATUS_COMPROMISED:
        return TRUST_REASON_TIME_AUTHORITY_COMPROMISED
    if status == TIME_AUTHORITY_STATUS_EXPIRED:
        return TRUST_REASON_TIME_AUTHORITY_EXPIRED
    return TRUST_REASON_TIME_AUTHORITY_UNTRUSTED


def _time_result(
    *,
    valid: bool,
    assertion: TrustedTimeAssertion | None,
    authority_store: Any,
    reasons: list[str],
    issues: list[TelemetryIssue],
    signature_verified: bool = False,
    freshness_checked: bool = False,
    freshness_reference: str | None = None,
    updated_state: TrustedTimeState | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> TimeVerificationResult:
    assertion_id = assertion.assertion_id if assertion is not None else None
    authority_id = assertion.authority_id if assertion is not None else None
    store_public = (
        authority_store.to_public_dict()
        if isinstance(authority_store, TrustedTimeAuthorityStore)
        else None
    )
    provenance = assertion.provenance if assertion is not None else None
    event = create_trust_audit_event(
        action="verify_trusted_time_assertion",
        decision=AUDIT_DECISION_ALLOW if valid else AUDIT_DECISION_DENY,
        subject_kind="trusted_time_assertion",
        subject_id=assertion_id if bounded_text(assertion_id, maximum=128) else "missing",
        reason_codes=reasons,
        environment=(
            authority_store.environment
            if isinstance(authority_store, TrustedTimeAuthorityStore)
            else None
        ),
        provider_id=authority_id,
        key_id=_prov_field(provenance, "key_id") if provenance is not None else None,
        algorithm=_prov_field(provenance, "algorithm") if provenance is not None else None,
        store_id=store_public.get("store_id") if isinstance(store_public, Mapping) else None,
        store_version=store_public.get("version") if isinstance(store_public, Mapping) else None,
        configuration_digest=(
            store_public.get("configuration_digest")
            if isinstance(store_public, Mapping)
            else None
        ),
    )
    return TimeVerificationResult(
        valid=valid,
        assertion_id=assertion_id,
        authority_id=authority_id,
        timestamp=assertion.timestamp if assertion is not None else None,
        sequence=assertion.sequence if assertion is not None else None,
        source_kind=assertion.source_kind if assertion is not None else None,
        signature_verified=signature_verified,
        freshness_checked=freshness_checked,
        freshness_reference=freshness_reference,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        updated_state=updated_state,
        audit_event=event,
        metadata={
            "authority_store": store_public,
            "freshness_checked": freshness_checked,
            "freshness_reference": freshness_reference,
            **dict(metadata or {}),
        },
    )


def _validate_assertion_semantics(
    assertion: TrustedTimeAssertion,
    policy: TimeVerificationPolicy,
    *,
    expected_subject_kind: str | None,
    expected_subject_id: str | None,
    expected_subject_digest: str | None,
) -> tuple[list[str], list[TelemetryIssue], Any, Any, Any]:
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []

    def fail(code: str, path: str, message: str) -> None:
        reasons.append(code)
        issues.append(_issue(code, path, message))

    if not bounded_text(assertion.assertion_id, maximum=128):
        fail(TRUST_REASON_TIME_ASSERTION_INVALID, "assertion.assertion_id", "assertion_id must be a bounded identifier")
    if not bounded_text(assertion.authority_id, maximum=128):
        fail(TRUST_REASON_TIME_ASSERTION_INVALID, "assertion.authority_id", "authority_id must be a bounded identifier")
    if isinstance(assertion.sequence, bool) or not isinstance(assertion.sequence, int) or assertion.sequence < 1:
        fail(TRUST_REASON_TIME_ASSERTION_INVALID, "assertion.sequence", "sequence must be an integer >= 1")
    if not bounded_text(assertion.nonce, maximum=128):
        fail(TRUST_REASON_TIME_ASSERTION_INVALID, "assertion.nonce", "nonce must be a bounded identifier")
    if assertion.source_kind == TIME_SOURCE_PRODUCTION:
        fail(TRUST_REASON_TIME_PRODUCTION_UNAVAILABLE, "assertion.source_kind", "production trusted-time authorities are unavailable")
    elif assertion.source_kind != TIME_SOURCE_SYNTHETIC_TEST:
        fail(TRUST_REASON_TIME_ASSERTION_INVALID, "assertion.source_kind", "unsupported trusted-time source kind")
    timestamp_value = timestamp_moment(assertion.timestamp)
    valid_from_value = timestamp_moment(assertion.valid_from)
    valid_until_value = timestamp_moment(assertion.valid_until)
    if timestamp_value is None:
        fail(TRUST_REASON_TIME_ASSERTION_INVALID, "assertion.timestamp", "timestamp must be timezone-aware ISO-8601")
    if valid_from_value is None:
        fail(TRUST_REASON_TIME_ASSERTION_INVALID, "assertion.valid_from", "valid_from must be timezone-aware ISO-8601")
    if valid_until_value is None:
        fail(TRUST_REASON_TIME_ASSERTION_INVALID, "assertion.valid_until", "valid_until must be timezone-aware ISO-8601")
    if valid_from_value is not None and valid_until_value is not None and valid_until_value < valid_from_value:
        fail(TRUST_REASON_TIME_ASSERTION_INVALID, "assertion.valid_until", "valid_until must not precede valid_from")
    if timestamp_value is not None and valid_from_value is not None and timestamp_value < valid_from_value:
        fail(TRUST_REASON_TIME_ASSERTION_NOT_YET_VALID, "assertion.timestamp", "time assertion timestamp precedes valid_from")
    if timestamp_value is not None and valid_until_value is not None and timestamp_value > valid_until_value:
        fail(TRUST_REASON_TIME_ASSERTION_EXPIRED, "assertion.timestamp", "time assertion timestamp exceeds valid_until")
    subject_values = (
        assertion.subject_kind,
        assertion.subject_id,
        assertion.subject_digest,
    )
    if policy.require_subject_binding:
        if (
            not bounded_text(assertion.subject_kind, maximum=128)
            or not bounded_text(assertion.subject_id, maximum=256)
            or not valid_digest(assertion.subject_digest)
        ):
            fail(TRUST_REASON_TIME_SUBJECT_MISMATCH, "assertion.subject", "time assertion must bind subject kind, identity and digest")
    elif any(subject_values):
        if (
            not bounded_text(assertion.subject_kind, maximum=128)
            or not bounded_text(assertion.subject_id, maximum=256)
            or not valid_digest(assertion.subject_digest)
        ):
            fail(TRUST_REASON_TIME_SUBJECT_MISMATCH, "assertion.subject", "partial subject binding is invalid")
    for name, expected, actual in (
        ("subject_kind", expected_subject_kind, assertion.subject_kind),
        ("subject_id", expected_subject_id, assertion.subject_id),
        ("subject_digest", expected_subject_digest, assertion.subject_digest),
    ):
        if expected is not None and actual != expected:
            fail(TRUST_REASON_TIME_SUBJECT_MISMATCH, f"assertion.{name}", "time assertion subject does not match expected artifact binding")
    return reasons, issues, timestamp_value, valid_from_value, valid_until_value


def _check_time_state(
    assertion: TrustedTimeAssertion,
    *,
    timestamp_value: Any,
    valid_until_value: Any,
    policy: TimeVerificationPolicy,
    state: TrustedTimeState,
) -> tuple[list[str], list[TelemetryIssue], bool, str | None]:
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    freshness_checked = False
    reference = state.last_trusted_timestamp
    if state.accepted_count > 0 and reference is None:
        reasons.append(TRUST_REASON_TIME_ASSERTION_INVALID)
        issues.append(_issue(TRUST_REASON_TIME_ASSERTION_INVALID, "state.last_trusted_timestamp", "accepted state must retain a trusted timestamp"))
    if policy.require_freshness_reference and reference is None:
        reasons.append(TRUST_REASON_TIME_FRESHNESS_MISSING)
        issues.append(_issue(TRUST_REASON_TIME_FRESHNESS_MISSING, "state", "freshness cannot be established without a prior verified reference"))
    if assertion.assertion_id in state.seen_assertion_ids or assertion.nonce in state.seen_nonces:
        reasons.append(TRUST_REASON_TIME_REPLAYED)
        issues.append(_issue(TRUST_REASON_TIME_REPLAYED, "assertion.nonce", "time assertion nonce or identity was already consumed"))
    if policy.require_monotonic_sequence:
        previous_sequence = state.last_sequence(assertion.authority_id)
        if isinstance(assertion.sequence, int) and assertion.sequence <= previous_sequence:
            reasons.append(TRUST_REASON_TIME_SEQUENCE_REPLAY)
            issues.append(_issue(TRUST_REASON_TIME_SEQUENCE_REPLAY, "assertion.sequence", "time assertion sequence must advance monotonically"))
    if reference is not None:
        reference_value = timestamp_moment(reference)
        if reference_value is None:
            reasons.append(TRUST_REASON_TIME_ASSERTION_INVALID)
            issues.append(_issue(TRUST_REASON_TIME_ASSERTION_INVALID, "state.last_trusted_timestamp", "trusted-time state contains an invalid reference timestamp"))
        elif timestamp_value is not None:
            freshness_checked = True
            delta = (timestamp_value - reference_value).total_seconds()
            if delta < 0 and abs(delta) > policy.max_backward_drift_seconds:
                reasons.append(TRUST_REASON_TIME_CLOCK_ROLLBACK)
                issues.append(_issue(TRUST_REASON_TIME_CLOCK_ROLLBACK, "assertion.timestamp", "verified time moved backwards beyond drift tolerance"))
            if delta > policy.max_forward_drift_seconds:
                reasons.append(TRUST_REASON_TIME_CLOCK_DRIFT)
                issues.append(_issue(TRUST_REASON_TIME_CLOCK_DRIFT, "assertion.timestamp", "verified time moved forward beyond drift tolerance"))
            if delta > policy.max_freshness_seconds:
                reasons.append(TRUST_REASON_TIME_CLOCK_DRIFT)
                issues.append(_issue(TRUST_REASON_TIME_CLOCK_DRIFT, "assertion.timestamp", "time assertion is not fresh relative to the trusted reference"))
            if valid_until_value is not None and reference_value > valid_until_value:
                reasons.append(TRUST_REASON_TIME_ASSERTION_EXPIRED)
                issues.append(_issue(TRUST_REASON_TIME_ASSERTION_EXPIRED, "assertion.valid_until", "time assertion expired at the trusted reference time"))
    return reasons, issues, freshness_checked, reference


def _verify_assertion_signature(
    assertion: TrustedTimeAssertion,
    *,
    authority: TrustedTimeAuthority,
    trust_store: TrustedKeyStore,
) -> tuple[bool, bool, list[str], list[TelemetryIssue]]:
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if assertion.provenance is None:
        reasons.append(TRUST_REASON_TIME_ASSERTION_INVALID)
        issues.append(_issue(TRUST_REASON_TIME_ASSERTION_INVALID, "assertion.provenance", "time assertion has no signature envelope"))
        return False, False, reasons, issues
    provenance = assertion.provenance
    if (
        _prov_field(provenance, "key_id") != authority.key_id
        or _prov_field(provenance, "signer_identity") != authority.signer_identity
        or _prov_field(provenance, "algorithm") != authority.algorithm
    ):
        reasons.append(TRUST_REASON_PROVIDER_MISMATCH)
        issues.append(_issue(TRUST_REASON_PROVIDER_MISMATCH, "assertion.provenance", "signature envelope does not match independent time authority"))
    digest = sha256_canonical(assertion.claim_dict())
    verified = verify_signature_envelope(
        provenance,
        artifact_digest=digest,
        trust_store=trust_store,
        evaluation_time=assertion.timestamp,
        expected_artifact_kind="trusted_time_assertion",
        expected_artifact_id=assertion.assertion_id,
        expected_scope=TIME_ASSERTION_SCOPE,
        trusted_time_source=assertion.source_kind,
    )
    reasons.extend(verified.reason_codes)
    issues.extend(verified.issues)
    valid = verified.valid and not reasons
    return valid, verified.signature_verified, reasons, issues


def _next_time_state(
    state: TrustedTimeState,
    assertion: TrustedTimeAssertion,
    timestamp_value: Any,
) -> TrustedTimeState:
    previous_moment = (
        timestamp_moment(state.last_trusted_timestamp)
        if state.last_trusted_timestamp
        else None
    )
    if previous_moment is None or (
        timestamp_value is not None and timestamp_value > previous_moment
    ):
        last_timestamp = assertion.timestamp
    else:
        last_timestamp = state.last_trusted_timestamp
    sequences = dict(state.last_sequence_by_authority)
    sequences[assertion.authority_id] = assertion.sequence
    return TrustedTimeState(
        last_trusted_timestamp=last_timestamp,
        last_sequence_by_authority=tuple(sorted(sequences.items())),
        seen_nonces=state.seen_nonces | {assertion.nonce},
        seen_assertion_ids=state.seen_assertion_ids | {assertion.assertion_id},
        accepted_count=state.accepted_count + 1,
    )


def _validate_time_configuration(
    assertion: TrustedTimeAssertion,
    *,
    authority_store: Any,
    trust_store: Any,
    expected_authority_store_digest: str | None,
) -> tuple[TrustedTimeAuthority | None, list[str], list[TelemetryIssue]]:
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if authority_store is None:
        reasons.append(TRUST_REASON_CONFIGURATION_MISSING)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_MISSING, "authority_store", "independent time-authority store is required"))
    elif not isinstance(authority_store, TrustedTimeAuthorityStore):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "authority_store", "authority_store must be a TrustedTimeAuthorityStore"))
    else:
        if authority_store.configuration_issues:
            reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
            issues.extend(authority_store.configuration_issues)
        if not authority_store.verify_integrity(
            expected_configuration_digest=expected_authority_store_digest
        ):
            reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
            issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "authority_store", "authority-store integrity check failed"))
        if authority_store.environment == TRUST_ENV_PRODUCTION:
            reasons.append(TRUST_REASON_TIME_PRODUCTION_UNAVAILABLE)
            issues.append(_issue(TRUST_REASON_TIME_PRODUCTION_UNAVAILABLE, "authority_store.environment", "production time authorities are unavailable"))
    if trust_store is None:
        reasons.append(TRUST_REASON_CONFIGURATION_MISSING)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_MISSING, "trust_store", "independent verification trust store is required"))
    elif not isinstance(trust_store, TrustedKeyStore):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "trust_store", "trust_store must be a TrustedKeyStore"))
    elif trust_store.configuration_issues:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.extend(trust_store.configuration_issues)
    if reasons or not isinstance(authority_store, TrustedTimeAuthorityStore):
        return None, reasons, issues
    authority = authority_store.lookup(assertion.authority_id)
    if authority is None:
        reasons.append(TRUST_REASON_TIME_AUTHORITY_UNKNOWN)
        issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_UNKNOWN, "assertion.authority_id", "time authority is not present in the independent authority store"))
        return None, reasons, issues
    status_reason = _authority_status_reason(authority.status)
    if status_reason is not None:
        reasons.append(status_reason)
        issues.append(_issue(status_reason, "authority.status", "time authority is revoked, compromised, expired or inactive"))
    return authority, reasons, issues


def verify_time_assertion(
    assertion: Any,
    *,
    authority_store: Any,
    trust_store: Any,
    policy: TimeVerificationPolicy | None = None,
    state: TrustedTimeState | None = None,
    expected_subject_kind: str | None = None,
    expected_subject_id: str | None = None,
    expected_subject_digest: str | None = None,
    expected_authority_store_digest: str | None = None,
) -> TimeVerificationResult:
    """Verify independently signed time evidence without reading any clock."""
    state_valid = isinstance(state, TrustedTimeState) or state is None
    working_state = state if isinstance(state, TrustedTimeState) else TrustedTimeState()
    if policy is not None and not isinstance(policy, TimeVerificationPolicy):
        reasons = [TRUST_REASON_CONFIGURATION_INVALID]
        issues = [_issue(TRUST_REASON_CONFIGURATION_INVALID, "policy", "policy must be a TimeVerificationPolicy")]
        return _time_result(
            valid=False, assertion=None, authority_store=authority_store,
            reasons=reasons, issues=issues,
            updated_state=working_state if state_valid else None,
        )
    verification_policy = policy or TimeVerificationPolicy()
    model, coercion_issues = _coerce_time_assertion(assertion)
    reasons = [issue.code for issue in coercion_issues]
    issues = list(coercion_issues)
    if not state_valid:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "state", "state must be a TrustedTimeState"))
    if model is None:
        return _time_result(
            valid=False, assertion=None, authority_store=authority_store,
            reasons=reasons, issues=issues,
            updated_state=working_state if state_valid else None,
            metadata={"policy": verification_policy.to_dict()},
        )

    authority, config_reasons, config_issues = _validate_time_configuration(
        model,
        authority_store=authority_store,
        trust_store=trust_store,
        expected_authority_store_digest=expected_authority_store_digest,
    )
    reasons.extend(config_reasons)
    issues.extend(config_issues)
    if authority is None or reasons or not state_valid:
        return _time_result(
            valid=False, assertion=model, authority_store=authority_store,
            reasons=reasons, issues=issues,
            updated_state=working_state if state_valid else None,
            metadata={"policy": verification_policy.to_dict()},
        )

    semantic_reasons, semantic_issues, timestamp_value, _valid_from, valid_until = (
        _validate_assertion_semantics(
            model,
            verification_policy,
            expected_subject_kind=expected_subject_kind,
            expected_subject_id=expected_subject_id,
            expected_subject_digest=expected_subject_digest,
        )
    )
    reasons.extend(semantic_reasons)
    issues.extend(semantic_issues)
    if timestamp_value is not None:
        authority_from = (
            timestamp_moment(authority.valid_from) if authority.valid_from else None
        )
        authority_until = (
            timestamp_moment(authority.expires_at) if authority.expires_at else None
        )
        if authority_from is not None and timestamp_value < authority_from:
            reasons.append(TRUST_REASON_TIME_AUTHORITY_NOT_YET_VALID)
            issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_NOT_YET_VALID, "authority.valid_from", "time authority was not yet valid at assertion time"))
        if authority_until is not None and timestamp_value > authority_until:
            reasons.append(TRUST_REASON_TIME_AUTHORITY_EXPIRED)
            issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_EXPIRED, "authority.expires_at", "time authority was expired at assertion time"))

    state_reasons, state_issues, freshness_checked, freshness_reference = (
        _check_time_state(
            model,
            timestamp_value=timestamp_value,
            valid_until_value=valid_until,
            policy=verification_policy,
            state=working_state,
        )
    )
    reasons.extend(state_reasons)
    issues.extend(state_issues)

    signature_valid, signature_verified, signature_reasons, signature_issues = (
        _verify_assertion_signature(
            model,
            authority=authority,
            trust_store=trust_store,
        )
    )
    reasons.extend(signature_reasons)
    issues.extend(signature_issues)
    valid = not reasons and signature_valid
    updated_state = (
        _next_time_state(working_state, model, timestamp_value)
        if valid
        else working_state
    )
    trust_store_meta = (
        trust_store.to_public_dict()
        if isinstance(trust_store, TrustedKeyStore)
        else None
    )
    return _time_result(
        valid=valid,
        assertion=model,
        authority_store=authority_store,
        reasons=reasons,
        issues=issues,
        signature_verified=signature_verified,
        freshness_checked=freshness_checked,
        freshness_reference=freshness_reference,
        updated_state=updated_state,
        metadata={
            "policy": verification_policy.to_dict(),
            "trust_store": trust_store_meta,
            "authority": authority.to_public_dict(),
            "clock_trust_scope": "signed_independent_offline_time_assertion",
        },
    )


@dataclass(frozen=True)
class TimeAuthoritySnapshot:
    store_id: str
    version: int
    configuration_digest: str
    chain_digest: str
    previous_version: int | None = None
    previous_configuration_digest: str | None = None
    environment: str = TRUST_ENV_SYNTHETIC_TEST

    @classmethod
    def from_store(cls, store: TrustedTimeAuthorityStore) -> "TimeAuthoritySnapshot":
        if not isinstance(store, TrustedTimeAuthorityStore):
            raise TypeError("store must be a TrustedTimeAuthorityStore")
        return cls(
            store_id=store.store_id,
            version=store.version,
            configuration_digest=store.configuration_digest,
            chain_digest=store.chain_digest,
            previous_version=store.previous_version,
            previous_configuration_digest=store.previous_configuration_digest,
            environment=store.environment,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "store_id": self.store_id,
            "version": self.version,
            "configuration_digest": self.configuration_digest,
            "chain_digest": self.chain_digest,
            "previous_version": self.previous_version,
            "previous_configuration_digest": self.previous_configuration_digest,
            "environment": self.environment,
        }

    def matches(self, store: TrustedTimeAuthorityStore) -> bool:
        return isinstance(store, TrustedTimeAuthorityStore) and (
            self.to_dict() == TimeAuthoritySnapshot.from_store(store).to_dict()
        )


@dataclass(frozen=True)
class TimeAuthorityUpdateResult:
    valid: bool
    snapshot: TimeAuthoritySnapshot | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    audit_event: TrustAuditEvent | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))


@dataclass(frozen=True)
class TimeAuthorityLifecycleResult:
    valid: bool
    action: str
    authority_id: str
    store: TrustedTimeAuthorityStore | None = None
    snapshot: TimeAuthoritySnapshot | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    audit_event: TrustAuditEvent | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))


def _time_authority_audit(
    *,
    action: str,
    valid: bool,
    store: TrustedTimeAuthorityStore | None,
    authority_id: str | None,
    reasons: list[str],
    metadata: Mapping[str, Any] | None = None,
) -> TrustAuditEvent:
    public = store.to_public_dict() if isinstance(store, TrustedTimeAuthorityStore) else None
    return create_trust_audit_event(
        action=action,
        decision=AUDIT_DECISION_ALLOW if valid else AUDIT_DECISION_DENY,
        subject_kind="time_authority" if authority_id else "time_authority_store",
        subject_id=authority_id or (
            public.get("store_id") if isinstance(public, Mapping) else "unknown"
        ),
        reason_codes=reasons,
        environment=(
            public.get("environment") if isinstance(public, Mapping) else None
        ),
        provider_id=authority_id,
        store_id=public.get("store_id") if isinstance(public, Mapping) else None,
        store_version=public.get("version") if isinstance(public, Mapping) else None,
        configuration_digest=(
            public.get("configuration_digest")
            if isinstance(public, Mapping)
            else None
        ),
        metadata=dict(metadata or {}),
    )


def _time_authority_snapshot(value: Any) -> TimeAuthoritySnapshot | None:
    if isinstance(value, TimeAuthoritySnapshot):
        return value
    if isinstance(value, TrustedTimeAuthorityStore):
        return TimeAuthoritySnapshot.from_store(value)
    return None


def verify_time_authority_store_update(
    previous: Any,
    candidate: Any,
) -> TimeAuthorityUpdateResult:
    previous_snapshot = _time_authority_snapshot(previous)
    candidate_snapshot = _time_authority_snapshot(candidate)
    candidate_store = (
        candidate if isinstance(candidate, TrustedTimeAuthorityStore) else None
    )
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if previous_snapshot is None:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "previous_authority_store", "previous authority store or snapshot is required"))
    if candidate_snapshot is None:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "candidate_authority_store", "candidate authority store or snapshot is required"))
    if candidate_store is not None and candidate_store.configuration_issues:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.extend(candidate_store.configuration_issues)
    if previous_snapshot is not None and candidate_snapshot is not None:
        if previous_snapshot.store_id != candidate_snapshot.store_id:
            reasons.append(TRUST_REASON_STORE_IDENTITY_MISMATCH)
            issues.append(_issue(TRUST_REASON_STORE_IDENTITY_MISMATCH, "candidate.authority_store_id", "authority-store identity changed"))
        if previous_snapshot.environment != candidate_snapshot.environment:
            reasons.append(TRUST_REASON_STORE_IDENTITY_MISMATCH)
            issues.append(_issue(TRUST_REASON_STORE_IDENTITY_MISMATCH, "candidate.environment", "authority-store environment changed"))
        if candidate_snapshot.version < previous_snapshot.version:
            reasons.append(TRUST_REASON_STORE_ROLLBACK)
            reasons.append(TRUST_REASON_STORE_VERSION_REGRESSION)
            issues.append(_issue(TRUST_REASON_STORE_ROLLBACK, "candidate.version", "time-authority store rollback is forbidden"))
        elif candidate_snapshot.version == previous_snapshot.version:
            if candidate_snapshot.configuration_digest != previous_snapshot.configuration_digest:
                reasons.append(TRUST_REASON_STORE_CONFIGURATION_MODIFIED)
                issues.append(_issue(TRUST_REASON_STORE_CONFIGURATION_MODIFIED, "candidate.configuration_digest", "authority configuration changed without version advance"))
            else:
                reasons.append(TRUST_REASON_STORE_VERSION_NOT_ADVANCED)
                issues.append(_issue(TRUST_REASON_STORE_VERSION_NOT_ADVANCED, "candidate.version", "authority-store update must advance version"))
        else:
            if (
                candidate_snapshot.previous_version != previous_snapshot.version
                or candidate_snapshot.previous_configuration_digest
                != previous_snapshot.configuration_digest
            ):
                reasons.append(TRUST_REASON_STORE_CHAIN_MISMATCH)
                issues.append(_issue(TRUST_REASON_STORE_CHAIN_MISMATCH, "candidate.previous_configuration_digest", "candidate authority store is not linked to previous configuration"))
    valid = not reasons
    event = _time_authority_audit(
        action="verify_time_authority_store_update",
        valid=valid,
        store=candidate_store,
        authority_id=None,
        reasons=reasons,
        metadata={
            "previous_version": previous_snapshot.version if previous_snapshot else None,
            "candidate_version": candidate_snapshot.version if candidate_snapshot else None,
        },
    )
    return TimeAuthorityUpdateResult(
        valid=valid,
        snapshot=candidate_snapshot,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        audit_event=event,
    )


def _time_authority_index(store: TrustedTimeAuthorityStore, authority_id: str) -> int | None:
    for index, authority in enumerate(store.authorities):
        if isinstance(authority, TrustedTimeAuthority) and authority.authority_id == authority_id:
            return index
    return None


def _failed_time_authority_lifecycle(
    store: TrustedTimeAuthorityStore | None,
    *,
    action: str,
    authority_id: str,
    reasons: list[str],
    issues: list[TelemetryIssue],
    metadata: Mapping[str, Any] | None = None,
) -> TimeAuthorityLifecycleResult:
    clean = tuple(dict.fromkeys(reasons))
    event = _time_authority_audit(
        action=action,
        valid=False,
        store=store,
        authority_id=authority_id,
        reasons=list(clean),
        metadata=metadata,
    )
    return TimeAuthorityLifecycleResult(
        valid=False,
        action=action,
        authority_id=authority_id,
        reason_codes=clean,
        issues=tuple(issues),
        audit_event=event,
    )


def _finish_time_authority_lifecycle(
    store: TrustedTimeAuthorityStore,
    authorities: tuple[TrustedTimeAuthority, ...],
    *,
    action: str,
    authority_id: str,
    expected_previous_snapshot: TimeAuthoritySnapshot | None,
    metadata: Mapping[str, Any] | None = None,
) -> TimeAuthorityLifecycleResult:
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if store.configuration_issues:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.extend(store.configuration_issues)
    if expected_previous_snapshot is not None:
        if not isinstance(expected_previous_snapshot, TimeAuthoritySnapshot):
            reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
            issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "expected_previous_snapshot", "expected snapshot must be a TimeAuthoritySnapshot"))
        elif not expected_previous_snapshot.matches(store):
            if expected_previous_snapshot.version > store.version:
                reasons.append(TRUST_REASON_TIME_AUTHORITY_ROLLBACK)
                issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_ROLLBACK, "current_store.version", "current time-authority store is older than expected state"))
            elif expected_previous_snapshot.version == store.version:
                reasons.append(TRUST_REASON_STORE_CONFIGURATION_MODIFIED)
                issues.append(_issue(TRUST_REASON_STORE_CONFIGURATION_MODIFIED, "current_store", "current time-authority store differs from expected configuration"))
            else:
                reasons.append(TRUST_REASON_STORE_CHAIN_MISMATCH)
                issues.append(_issue(TRUST_REASON_STORE_CHAIN_MISMATCH, "current_store", "current time-authority store does not match expected state"))
    if reasons:
        return _failed_time_authority_lifecycle(
            store, action=action, authority_id=authority_id,
            reasons=reasons, issues=issues, metadata=metadata,
        )
    candidate = TrustedTimeAuthorityStore(
        authorities,
        store_id=store.store_id,
        version=store.version + 1,
        previous_version=store.version,
        previous_configuration_digest=store.configuration_digest,
        environment=store.environment,
    )
    if candidate.configuration_issues:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.extend(candidate.configuration_issues)
    update = verify_time_authority_store_update(store, candidate)
    reasons.extend(update.reason_codes)
    issues.extend(update.issues)
    valid = not reasons
    snapshot = TimeAuthoritySnapshot.from_store(candidate) if valid else None
    event = _time_authority_audit(
        action=action,
        valid=valid,
        store=candidate if valid else store,
        authority_id=authority_id,
        reasons=reasons,
        metadata={
            "previous_version": store.version,
            "new_version": candidate.version,
            **dict(metadata or {}),
        },
    )
    return TimeAuthorityLifecycleResult(
        valid=valid,
        action=action,
        authority_id=authority_id,
        store=candidate if valid else None,
        snapshot=snapshot,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        audit_event=event,
    )


def register_time_authority(
    store: Any,
    authority: Any,
    *,
    expected_previous_snapshot: TimeAuthoritySnapshot | None = None,
) -> TimeAuthorityLifecycleResult:
    authority_id = getattr(authority, "authority_id", "unknown")
    if not isinstance(store, TrustedTimeAuthorityStore):
        reason = TRUST_REASON_CONFIGURATION_INVALID
        return _failed_time_authority_lifecycle(
            None, action="register_time_authority", authority_id=authority_id,
            reasons=[reason],
            issues=[_issue(reason, "authority_store", "a TrustedTimeAuthorityStore is required")],
        )
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if not isinstance(authority, TrustedTimeAuthority):
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "authority", "a TrustedTimeAuthority is required"))
    else:
        if authority.authority_version != 1:
            reasons.append(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED)
            issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED, "authority.authority_version", "new authority registration must begin at version 1"))
        if authority.status not in (TIME_AUTHORITY_STATUS_ACTIVE, TIME_AUTHORITY_STATUS_DISABLED):
            reasons.append(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED)
            issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED, "authority.status", "new authority must register active or disabled"))
        if _time_authority_index(store, authority.authority_id) is not None:
            reasons.append(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED)
            issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED, "authority.authority_id", "duplicate authority registration is forbidden"))
    if reasons:
        return _failed_time_authority_lifecycle(
            store, action="register_time_authority", authority_id=authority_id,
            reasons=reasons, issues=issues,
        )
    return _finish_time_authority_lifecycle(
        store,
        (*store.authorities, authority),
        action="register_time_authority",
        authority_id=authority_id,
        expected_previous_snapshot=expected_previous_snapshot,
    )


def rotate_time_authority(
    store: Any,
    authority_id: str,
    *,
    new_key_id: str,
    new_signer_identity: str | None = None,
    expected_previous_snapshot: TimeAuthoritySnapshot | None = None,
    at_time: str | None = None,
) -> TimeAuthorityLifecycleResult:
    if not isinstance(store, TrustedTimeAuthorityStore):
        reason = TRUST_REASON_CONFIGURATION_INVALID
        return _failed_time_authority_lifecycle(
            None, action="rotate_time_authority", authority_id=authority_id,
            reasons=[reason],
            issues=[_issue(reason, "authority_store", "a TrustedTimeAuthorityStore is required")],
        )
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    index = _time_authority_index(store, authority_id)
    if index is None:
        reasons.append(TRUST_REASON_TIME_AUTHORITY_UNKNOWN)
        issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_UNKNOWN, "authority_id", "time authority to rotate is not registered"))
    else:
        old = store.authorities[index]
        if old.status != TIME_AUTHORITY_STATUS_ACTIVE:
            reasons.append(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED)
            issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED, "authority.status", "only active time authorities may be rotated"))
        if not bounded_text(new_key_id, maximum=128) or new_key_id == old.key_id:
            reasons.append(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED)
            issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED, "new_key_id", "rotation requires a new bounded key_id"))
        if new_signer_identity is not None and not bounded_text(
            new_signer_identity, maximum=256
        ):
            reasons.append(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED)
            issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED, "new_signer_identity", "new_signer_identity must be bounded text"))
        if at_time is not None:
            moment = timestamp_moment(at_time)
            if moment is None:
                reasons.append(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED)
                issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_UNTRUSTED, "at_time", "at_time must be timezone-aware ISO-8601"))
            else:
                old_expires = timestamp_moment(old.expires_at) if old.expires_at else None
                if old_expires is not None and moment > old_expires:
                    reasons.append(TRUST_REASON_TIME_AUTHORITY_EXPIRED)
                    issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_EXPIRED, "authority.expires_at", "expired authority cannot be rotated"))
    if reasons:
        return _failed_time_authority_lifecycle(
            store, action="rotate_time_authority", authority_id=authority_id,
            reasons=reasons, issues=issues,
        )
    old = store.authorities[index]
    replacement = replace(
        old,
        key_id=new_key_id,
        signer_identity=new_signer_identity or old.signer_identity,
        authority_version=old.authority_version + 1,
        status=TIME_AUTHORITY_STATUS_ACTIVE,
        valid_from=at_time if at_time is not None else old.valid_from,
    )
    authorities = list(store.authorities)
    authorities[index] = replacement
    return _finish_time_authority_lifecycle(
        store,
        tuple(authorities),
        action="rotate_time_authority",
        authority_id=authority_id,
        expected_previous_snapshot=expected_previous_snapshot,
        metadata={
            "previous_key_id": old.key_id,
            "new_key_id": new_key_id,
            "authority_version": replacement.authority_version,
        },
    )


def _set_time_authority_status(
    store: Any,
    authority_id: str,
    *,
    new_status: str,
    action: str,
    expected_previous_snapshot: TimeAuthoritySnapshot | None = None,
) -> TimeAuthorityLifecycleResult:
    if not isinstance(store, TrustedTimeAuthorityStore):
        reason = TRUST_REASON_CONFIGURATION_INVALID
        return _failed_time_authority_lifecycle(
            None, action=action, authority_id=authority_id,
            reasons=[reason],
            issues=[_issue(reason, "authority_store", "a TrustedTimeAuthorityStore is required")],
        )
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    index = _time_authority_index(store, authority_id)
    if index is None:
        reasons.append(TRUST_REASON_TIME_AUTHORITY_UNKNOWN)
        issues.append(_issue(TRUST_REASON_TIME_AUTHORITY_UNKNOWN, "authority_id", "time authority is not registered"))
    else:
        current = store.authorities[index]
        terminal = (TIME_AUTHORITY_STATUS_REVOKED, TIME_AUTHORITY_STATUS_COMPROMISED)
        if current.status in terminal:
            reasons.append(
                TRUST_REASON_TIME_AUTHORITY_COMPROMISED
                if current.status == TIME_AUTHORITY_STATUS_COMPROMISED
                else TRUST_REASON_TIME_AUTHORITY_REVOKED
            )
            issues.append(_issue(reasons[-1], "authority.status", "time authority is already revoked or compromised"))
    if reasons:
        return _failed_time_authority_lifecycle(
            store, action=action, authority_id=authority_id,
            reasons=reasons, issues=issues,
        )
    current = store.authorities[index]
    replacement = replace(
        current,
        status=new_status,
        authority_version=current.authority_version + 1,
    )
    authorities = list(store.authorities)
    authorities[index] = replacement
    return _finish_time_authority_lifecycle(
        store,
        tuple(authorities),
        action=action,
        authority_id=authority_id,
        expected_previous_snapshot=expected_previous_snapshot,
        metadata={
            "new_status": new_status,
            "authority_version": replacement.authority_version,
        },
    )


def revoke_time_authority(
    store: Any,
    authority_id: str,
    *,
    expected_previous_snapshot: TimeAuthoritySnapshot | None = None,
) -> TimeAuthorityLifecycleResult:
    return _set_time_authority_status(
        store,
        authority_id,
        new_status=TIME_AUTHORITY_STATUS_REVOKED,
        action="revoke_time_authority",
        expected_previous_snapshot=expected_previous_snapshot,
    )


def report_time_authority_compromise(
    store: Any,
    authority_id: str,
    *,
    expected_previous_snapshot: TimeAuthoritySnapshot | None = None,
) -> TimeAuthorityLifecycleResult:
    return _set_time_authority_status(
        store,
        authority_id,
        new_status=TIME_AUTHORITY_STATUS_COMPROMISED,
        action="report_time_authority_compromise",
        expected_previous_snapshot=expected_previous_snapshot,
    )


def verify_time_assertion_with_durable_replay(
    assertion: Any,
    *,
    authority_store: Any,
    trust_store: Any,
    replay_backend: Any,
    policy: TimeVerificationPolicy | None = None,
    expected_subject_kind: str | None = None,
    expected_subject_id: str | None = None,
    expected_subject_digest: str | None = None,
    expected_authority_store_digest: str | None = None,
) -> TimeVerificationResult:
    """Verify signed time and atomically persist replay/watermark state in-memory."""
    from batteryos.trust.replay_state import (
        ReplayStateBackend,
        replay_state_from_trusted_time_state,
        replay_state_to_trusted_time_state,
        verify_replay_state_integrity,
    )

    if not isinstance(replay_backend, ReplayStateBackend):
        reason = TRUST_REASON_CONFIGURATION_INVALID
        return TimeVerificationResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "replay_backend", "a ReplayStateBackend is required"),),
            metadata={"replay_state_committed": False},
        )
    current = replay_backend.snapshot()
    integrity = verify_replay_state_integrity(current)
    if not integrity.valid:
        reasons = tuple(dict.fromkeys(integrity.reason_codes))
        return TimeVerificationResult(
            valid=False,
            reason_codes=reasons,
            issues=integrity.issues,
            metadata={"replay_state_committed": False, "integrity_valid": False},
        )
    try:
        time_state = replay_state_to_trusted_time_state(current)
    except ValueError:
        reason = TRUST_REASON_CONFIGURATION_INVALID
        return TimeVerificationResult(
            valid=False,
            reason_codes=(reason,),
            issues=(_issue(reason, "replay_backend", "replay state could not be converted for time verification"),),
            metadata={"replay_state_committed": False},
        )
    result = verify_time_assertion(
        assertion,
        authority_store=authority_store,
        trust_store=trust_store,
        policy=policy,
        state=time_state,
        expected_subject_kind=expected_subject_kind,
        expected_subject_id=expected_subject_id,
        expected_subject_digest=expected_subject_digest,
        expected_authority_store_digest=expected_authority_store_digest,
    )
    if not result.valid or result.updated_state is None:
        return replace(
            result,
            metadata={
                **dict(result.metadata),
                "replay_state_version": current.state_version,
                "replay_state_digest": current.state_digest,
                "replay_state_committed": False,
            },
        )
    candidate = replay_state_from_trusted_time_state(
        result.updated_state,
        namespace=current.namespace,
        state_version=current.state_version + 1,
        previous_state_digest=current.state_digest,
    )
    commit = replay_backend.commit_state(
        candidate,
        expected_version=current.state_version,
    )
    if not commit.valid or not commit.committed:
        reason = TRUST_REASON_REPLAY_STATE_COMMIT_CONFLICT
        return replace(
            result,
            valid=False,
            authenticity_verified=False,
            reason_codes=tuple(dict.fromkeys((*result.reason_codes, reason))),
            issues=tuple((*result.issues, _issue(reason, "replay_backend", "replay-state commit failed; verification remains uncommitted"))),
            metadata={
                **dict(result.metadata),
                "replay_state_version": current.state_version,
                "replay_state_digest": current.state_digest,
                "replay_state_committed": False,
                "replay_status": commit.status,
                "replay_commit_reasons": list(commit.reason_codes),
            },
        )
    return replace(
        result,
        metadata={
            **dict(result.metadata),
            "replay_state_version": commit.state.state_version,
            "replay_state_digest": commit.state.state_digest,
            "replay_state_committed": True,
            "replay_status": commit.status,
        },
    )
