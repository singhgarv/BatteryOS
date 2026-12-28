"""Independent trust-anchor configuration and HMAC-SHA-256 signature verification."""

from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from typing import Any, Protocol

from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.trust.canonical import (
    bounded_text,
    canonical_bytes,
    hmac_sha256_hex,
    sha256_canonical,
    timestamp_moment,
    valid_digest,
    valid_signature_text,
    verify_hmac_sha256,
)
from batteryos.trust.models import (
    KEY_STATUS_ACTIVE,
    KEY_STATUS_COMPROMISED,
    KEY_STATUS_EXPIRED,
    KEY_STATUS_REVOKED,
    KEY_STATUSES,
    SIGNATURE_ALGORITHM_HMAC_SHA256,
    SIGNATURE_ALGORITHMS,
    SIGNATURE_ENVELOPE_KIND,
    SIGNATURE_SCOPE_SOFTWARE_ARTIFACT,
    TRUST_REASON_ALGORITHM_UNSUPPORTED,
    TRUST_REASON_ARTIFACT_MODIFIED,
    TRUST_REASON_CONFIGURATION_INVALID,
    TRUST_REASON_CONFIGURATION_MISSING,
    TRUST_REASON_IDENTITY_MISMATCH,
    TRUST_REASON_KEY_COMPROMISED,
    TRUST_REASON_KEY_EXPIRED,
    TRUST_REASON_KEY_NOT_YET_VALID,
    TRUST_REASON_KEY_REVOKED,
    TRUST_REASON_KEY_UNKNOWN,
    TRUST_REASON_KEY_UNTRUSTED,
    TRUST_REASON_SIGNATURE_INVALID,
    TRUST_REASON_SIGNATURE_MALFORMED,
    TRUST_REASON_TIME_INCONSISTENT,
    TRUST_REASON_TIME_MISSING,
    TRUST_SCHEMA_VERSION,
    SignatureEnvelope,
    TrustVerificationResult,
    TrustedKey,
)

ENVELOPE_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "key_id",
        "signer_identity",
        "algorithm",
        "artifact_kind",
        "artifact_id",
        "artifact_digest",
        "issued_at",
        "expires_at",
        "scope",
        "metadata",
        "signature",
    }
)


class SignatureProvider(Protocol):
    @property
    def key_id(self) -> str: ...

    @property
    def signer_identity(self) -> str: ...

    @property
    def algorithm(self) -> str: ...

    def sign(self, payload: bytes) -> str: ...


@dataclass(frozen=True)
class HmacSha256Signer:
    """Synthetic deterministic signer for offline tests only; never production custody."""

    key_id: str
    signer_identity: str
    secret: bytes = field(repr=False)
    algorithm: str = SIGNATURE_ALGORITHM_HMAC_SHA256

    def __post_init__(self) -> None:
        if not bounded_text(self.key_id, maximum=128):
            raise ValueError("key_id must be a bounded identifier")
        if not bounded_text(self.signer_identity, maximum=256):
            raise ValueError("signer_identity must be bounded text")
        if not isinstance(self.secret, bytes) or len(self.secret) < 32:
            raise ValueError("synthetic HMAC secret must be at least 32 bytes")
        if self.algorithm != SIGNATURE_ALGORITHM_HMAC_SHA256:
            raise ValueError("only hmac-sha256 is supported")

    @property
    def provider_id(self) -> str:
        return f"synthetic-hmac-sha256:{self.key_id}"

    @property
    def environment(self) -> str:
        return "synthetic_test"

    @property
    def available(self) -> bool:
        return True

    @property
    def can_sign(self) -> bool:
        return True

    @property
    def can_verify(self) -> bool:
        return True

    def sign(self, payload: bytes) -> str:
        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")
        return hmac_sha256_hex(self.secret, payload)

    def verify(self, payload: bytes, signature: str) -> bool:
        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")
        return verify_hmac_sha256(self.secret, payload, signature)


class TrustedKeyStore:
    """Independently supplied verification keys with fail-closed validation."""

    def __init__(
        self,
        keys: tuple[TrustedKey, ...] | list[TrustedKey] = (),
        *,
        store_id: str = "synthetic-trust-store",
        version: int = 1,
        previous_version: int | None = None,
        previous_configuration_digest: str | None = None,
    ) -> None:
        self._keys = tuple(keys)
        self._store_id = store_id
        self._version = version
        self._previous_version = previous_version
        self._previous_configuration_digest = previous_configuration_digest
        self._issues: list[TelemetryIssue] = []
        if not bounded_text(store_id, maximum=128):
            self._add_config_issue(
                "trust_store.store_id", "store_id must be a bounded identifier"
            )
        if isinstance(version, bool) or not isinstance(version, int) or version < 1:
            self._add_config_issue(
                "trust_store.version", "version must be an integer >= 1"
            )
        if previous_version is not None:
            if (
                isinstance(previous_version, bool)
                or not isinstance(previous_version, int)
                or previous_version < 1
            ):
                self._add_config_issue(
                    "trust_store.previous_version",
                    "previous_version must be an integer >= 1",
                )
            elif (
                not isinstance(version, bool)
                and isinstance(version, int)
                and version <= previous_version
            ):
                self._add_config_issue(
                    "trust_store.previous_version",
                    "version must advance beyond previous_version",
                )
        if previous_configuration_digest is not None and not valid_digest(
            previous_configuration_digest
        ):
            self._add_config_issue(
                "trust_store.previous_configuration_digest",
                "previous_configuration_digest must be a lowercase SHA-256 digest",
            )
        if previous_version is None and previous_configuration_digest is not None:
            self._add_config_issue(
                "trust_store.previous_version",
                "previous_version is required with previous_configuration_digest",
            )
        if previous_version is not None and previous_configuration_digest is None:
            self._add_config_issue(
                "trust_store.previous_configuration_digest",
                "previous_configuration_digest is required with previous_version",
            )
        lookup: dict[str, TrustedKey] = {}
        for index, key in enumerate(self._keys):
            path = f"trust_store.keys[{index}]"
            if not isinstance(key, TrustedKey):
                self._add_config_issue(path, "trusted key must be a TrustedKey")
                continue
            before = len(self._issues)
            if not bounded_text(key.key_id, maximum=128):
                self._add_config_issue(
                    f"{path}.key_id", "key_id must be a bounded identifier"
                )
            if not bounded_text(key.signer_identity, maximum=256):
                self._add_config_issue(
                    f"{path}.signer_identity", "signer_identity must be bounded text"
                )
            if key.algorithm not in SIGNATURE_ALGORITHMS:
                self._add_config_issue(
                    f"{path}.algorithm", "unsupported trusted-key algorithm"
                )
            if not isinstance(key.secret, bytes) or len(key.secret) < 32:
                self._add_config_issue(
                    f"{path}.secret", "trusted key material must be at least 32 bytes"
                )
            if key.status not in KEY_STATUSES:
                self._add_config_issue(
                    f"{path}.status", "unsupported trusted-key status"
                )
            if (
                isinstance(key.key_version, bool)
                or not isinstance(key.key_version, int)
                or key.key_version < 1
            ):
                self._add_config_issue(
                    f"{path}.key_version", "key_version must be an integer >= 1"
                )
            if key.replaced_by_key_id is not None and not bounded_text(
                key.replaced_by_key_id, maximum=128
            ):
                self._add_config_issue(
                    f"{path}.replaced_by_key_id",
                    "replaced_by_key_id must be a bounded identifier",
                )
            if key.rotated_from_key_id is not None and not bounded_text(
                key.rotated_from_key_id, maximum=128
            ):
                self._add_config_issue(
                    f"{path}.rotated_from_key_id",
                    "rotated_from_key_id must be a bounded identifier",
                )
            for timestamp_name in ("revoked_at", "compromised_at"):
                timestamp_value = getattr(key, timestamp_name)
                if (
                    timestamp_value is not None
                    and timestamp_moment(timestamp_value) is None
                ):
                    self._add_config_issue(
                        f"{path}.{timestamp_name}",
                        f"{timestamp_name} must be timezone-aware ISO-8601",
                    )
            if key.compromise_reason is not None and not bounded_text(
                key.compromise_reason, maximum=256
            ):
                self._add_config_issue(
                    f"{path}.compromise_reason",
                    "compromise_reason must be bounded text",
                )
            valid_from = (
                timestamp_moment(key.valid_from) if key.valid_from is not None else None
            )
            expires_at = (
                timestamp_moment(key.expires_at) if key.expires_at is not None else None
            )
            if key.valid_from is not None and valid_from is None:
                self._add_config_issue(
                    f"{path}.valid_from", "invalid trusted-key valid_from"
                )
            if key.expires_at is not None and expires_at is None:
                self._add_config_issue(
                    f"{path}.expires_at", "invalid trusted-key expires_at"
                )
            if (
                valid_from is not None
                and expires_at is not None
                and expires_at < valid_from
            ):
                self._add_config_issue(
                    f"{path}.expires_at",
                    "trusted-key expires_at must not precede valid_from",
                )
            if key.key_id in lookup:
                self._add_config_issue(f"{path}.key_id", "duplicate trusted key_id")
            if len(self._issues) == before:
                lookup[key.key_id] = key
        self._lookup = lookup

    def _add_config_issue(self, path: str, message: str) -> None:
        self._issues.append(
            TelemetryIssue(TRUST_REASON_CONFIGURATION_INVALID, "error", path, message)
        )

    @property
    def keys(self) -> tuple[TrustedKey, ...]:
        return self._keys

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
    def configuration_issues(self) -> tuple[TelemetryIssue, ...]:
        return tuple(self._issues)

    @property
    def configuration_digest(self) -> str:
        return sha256_canonical(
            {
                "store_id": self._store_id,
                "version": self._version,
                "keys": [
                    (
                        key.to_public_dict()
                        if isinstance(key, TrustedKey)
                        else {"invalid_key_type": type(key).__name__}
                    )
                    for key in sorted(
                        self._keys, key=lambda item: getattr(item, "key_id", "")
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
        """Compare recomputed store digests with independently held expectations."""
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
            "store_id": self._store_id,
            "version": self._version,
            "previous_version": self._previous_version,
            "previous_configuration_digest": self._previous_configuration_digest,
            "configuration_digest": self.configuration_digest,
            "chain_digest": self.chain_digest,
            "key_ids": [
                key.key_id
                for key in sorted(
                    self._keys, key=lambda item: getattr(item, "key_id", "")
                )
                if isinstance(key, TrustedKey)
            ],
        }

    def lookup(self, key_id: str) -> TrustedKey | None:
        return self._lookup.get(key_id)


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _result(
    *,
    valid: bool,
    reasons: list[str],
    issues: list[TelemetryIssue],
    envelope: dict[str, Any] | None = None,
    integrity_verified: bool = False,
    signature_verified: bool = False,
    trusted_time_source: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> TrustVerificationResult:
    return TrustVerificationResult(
        valid=valid,
        integrity_verified=integrity_verified,
        signature_verified=signature_verified,
        authenticity_verified=valid,
        authorization_granted=False,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        key_id=envelope.get("key_id") if envelope else None,
        signer_identity=envelope.get("signer_identity") if envelope else None,
        artifact_kind=envelope.get("artifact_kind") if envelope else None,
        artifact_id=envelope.get("artifact_id") if envelope else None,
        artifact_digest=envelope.get("artifact_digest") if envelope else None,
        trusted_time_source=trusted_time_source,
        metadata=metadata or {},
    )


def _coerce_envelope(payload: Any) -> tuple[SignatureEnvelope | None, list[TelemetryIssue]]:
    issues: list[TelemetryIssue] = []
    if isinstance(payload, SignatureEnvelope):
        return payload, issues
    if not isinstance(payload, Mapping):
        issues.append(
            _issue(
                TRUST_REASON_SIGNATURE_MALFORMED,
                "signature_envelope",
                "signature envelope must be an object",
            )
        )
        return None, issues
    if set(payload) != ENVELOPE_KEYS:
        issues.append(
            _issue(
                TRUST_REASON_SIGNATURE_MALFORMED,
                "signature_envelope",
                "signature envelope keys must be exact",
            )
        )
        return None, issues
    metadata = payload.get("metadata")
    if not isinstance(metadata, Mapping):
        issues.append(
            _issue(
                TRUST_REASON_SIGNATURE_MALFORMED,
                "signature_envelope.metadata",
                "signature envelope metadata must be an object",
            )
        )
        return None, issues
    try:
        envelope = SignatureEnvelope(
            key_id=payload["key_id"],
            signer_identity=payload["signer_identity"],
            artifact_kind=payload["artifact_kind"],
            artifact_id=payload["artifact_id"],
            artifact_digest=payload["artifact_digest"],
            issued_at=payload["issued_at"],
            signature=payload["signature"],
            algorithm=payload["algorithm"],
            scope=payload["scope"],
            expires_at=payload.get("expires_at"),
            metadata=dict(metadata),
            kind=payload["kind"],
            schema_version=payload["schema_version"],
        )
    except Exception:
        issues.append(
            _issue(
                TRUST_REASON_SIGNATURE_MALFORMED,
                "signature_envelope",
                "signature envelope could not be constructed",
            )
        )
        return None, issues
    return envelope, issues


def create_signature_envelope(
    *,
    provider: SignatureProvider,
    artifact_kind: str,
    artifact_id: str,
    artifact_digest: str,
    issued_at: str,
    expires_at: str | None = None,
    scope: str = SIGNATURE_SCOPE_SOFTWARE_ARTIFACT,
    metadata: dict[str, Any] | None = None,
) -> SignatureEnvelope:
    """Sign canonical artifact metadata with an explicit provider key."""
    if getattr(provider, "algorithm", None) not in SIGNATURE_ALGORITHMS:
        raise ValueError("unsupported signature provider algorithm")
    if not bounded_text(artifact_kind, maximum=128):
        raise ValueError("artifact_kind must be a bounded identifier")
    if not bounded_text(artifact_id, maximum=256):
        raise ValueError("artifact_id must be bounded text")
    if not valid_digest(artifact_digest):
        raise ValueError("artifact_digest must be a lowercase SHA-256 hex digest")
    if timestamp_moment(issued_at) is None:
        raise ValueError("issued_at must be timezone-aware ISO-8601")
    if expires_at is not None:
        issued = timestamp_moment(issued_at)
        expires = timestamp_moment(expires_at)
        if expires is None or issued is None or expires < issued:
            raise ValueError("expires_at must be valid and not precede issued_at")
    if not bounded_text(scope, maximum=256):
        raise ValueError("scope must be bounded text")
    envelope = SignatureEnvelope(
        key_id=provider.key_id,
        signer_identity=provider.signer_identity,
        artifact_kind=artifact_kind,
        artifact_id=artifact_id,
        artifact_digest=artifact_digest,
        issued_at=issued_at,
        expires_at=expires_at,
        scope=scope,
        metadata=metadata or {},
        signature="",
    )
    payload = canonical_bytes(envelope.signing_payload_dict())
    signature = provider.sign(payload)
    if not valid_signature_text(signature):
        raise ValueError("signature provider returned malformed signature text")
    return replace(envelope, signature=signature)


def _add_failure(
    reasons: list[str],
    issues: list[TelemetryIssue],
    code: str,
    path: str,
    message: str,
) -> None:
    reasons.append(code)
    issues.append(_issue(code, path, message))


def _validate_envelope_fields(
    envelope: SignatureEnvelope,
    *,
    artifact_digest: str,
    evaluation_time: str | None,
    expected_artifact_kind: str | None,
    expected_artifact_id: str | None,
    expected_scope: str | None,
) -> tuple[list[str], list[TelemetryIssue], bool]:
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if envelope.kind != SIGNATURE_ENVELOPE_KIND:
        _add_failure(
            reasons, issues, TRUST_REASON_SIGNATURE_MALFORMED,
            "envelope.kind", "invalid signature envelope kind",
        )
    if (
        isinstance(envelope.schema_version, bool)
        or envelope.schema_version != TRUST_SCHEMA_VERSION
    ):
        _add_failure(
            reasons, issues, TRUST_REASON_SIGNATURE_MALFORMED,
            "envelope.schema_version",
            "signature envelope schema_version must be exact integer 1",
        )
    if envelope.algorithm not in SIGNATURE_ALGORITHMS:
        _add_failure(
            reasons, issues, TRUST_REASON_ALGORITHM_UNSUPPORTED,
            "envelope.algorithm", "unsupported signature algorithm",
        )
    for name, value, maximum in (
        ("key_id", envelope.key_id, 128),
        ("signer_identity", envelope.signer_identity, 256),
        ("artifact_kind", envelope.artifact_kind, 128),
        ("artifact_id", envelope.artifact_id, 256),
        ("scope", envelope.scope, 256),
    ):
        if not bounded_text(value, maximum=maximum):
            _add_failure(
                reasons, issues, TRUST_REASON_SIGNATURE_MALFORMED,
                f"envelope.{name}", f"{name} must be bounded text",
            )
    if not valid_digest(envelope.artifact_digest):
        _add_failure(
            reasons, issues, TRUST_REASON_SIGNATURE_MALFORMED,
            "envelope.artifact_digest",
            "artifact_digest must be a lowercase SHA-256 hex digest",
        )
    if not valid_signature_text(envelope.signature):
        _add_failure(
            reasons, issues, TRUST_REASON_SIGNATURE_MALFORMED,
            "envelope.signature",
            "signature must be lowercase HMAC-SHA-256 hex text",
        )
    if not isinstance(envelope.metadata, Mapping):
        _add_failure(
            reasons, issues, TRUST_REASON_SIGNATURE_MALFORMED,
            "envelope.metadata", "metadata must be an object",
        )
    issued_moment = timestamp_moment(envelope.issued_at)
    expires_moment = (
        timestamp_moment(envelope.expires_at) if envelope.expires_at is not None else None
    )
    if issued_moment is None:
        _add_failure(
            reasons, issues, TRUST_REASON_SIGNATURE_MALFORMED,
            "envelope.issued_at", "issued_at must be timezone-aware ISO-8601",
        )
    if envelope.expires_at is not None and expires_moment is None:
        _add_failure(
            reasons, issues, TRUST_REASON_SIGNATURE_MALFORMED,
            "envelope.expires_at", "expires_at must be timezone-aware ISO-8601",
        )
    if (
        issued_moment is not None
        and expires_moment is not None
        and expires_moment < issued_moment
    ):
        _add_failure(
            reasons, issues, TRUST_REASON_TIME_INCONSISTENT,
            "envelope.expires_at", "expires_at must not precede issued_at",
        )
    evaluation_moment = timestamp_moment(evaluation_time)
    if evaluation_moment is None:
        _add_failure(
            reasons, issues, TRUST_REASON_TIME_MISSING,
            "evaluation_time",
            "trusted evaluation time is required for signature verification",
        )
    else:
        if issued_moment is not None and issued_moment > evaluation_moment:
            _add_failure(
                reasons, issues, TRUST_REASON_TIME_INCONSISTENT,
                "envelope.issued_at", "signature issued_at is in the future",
            )
        if expires_moment is not None and evaluation_moment > expires_moment:
            _add_failure(
                reasons, issues, TRUST_REASON_TIME_INCONSISTENT,
                "envelope.expires_at",
                "signature envelope is expired at evaluation time",
            )
    digest_matches = valid_digest(artifact_digest) and (
        envelope.artifact_digest == artifact_digest
    )
    if not digest_matches:
        _add_failure(
            reasons, issues, TRUST_REASON_ARTIFACT_MODIFIED,
            "envelope.artifact_digest",
            "signed artifact digest does not match supplied artifact content",
        )
    if expected_artifact_kind is not None and envelope.artifact_kind != expected_artifact_kind:
        _add_failure(
            reasons, issues, TRUST_REASON_IDENTITY_MISMATCH,
            "envelope.artifact_kind",
            "signature artifact_kind does not match expected artifact",
        )
    if expected_artifact_id is not None and envelope.artifact_id != expected_artifact_id:
        _add_failure(
            reasons, issues, TRUST_REASON_IDENTITY_MISMATCH,
            "envelope.artifact_id",
            "signature artifact_id does not match expected artifact",
        )
    if expected_scope is not None and envelope.scope != expected_scope:
        _add_failure(
            reasons, issues, TRUST_REASON_IDENTITY_MISMATCH,
            "envelope.scope", "signature scope does not match expected scope",
        )
    return reasons, issues, digest_matches


def _check_trusted_key(
    envelope: SignatureEnvelope,
    *,
    trust_store: Any,
    evaluation_time: str | None,
    reasons: list[str],
    issues: list[TelemetryIssue],
) -> TrustedKey | None:
    if trust_store is None:
        _add_failure(
            reasons, issues, TRUST_REASON_CONFIGURATION_MISSING,
            "trust_store", "no independent trust-store configuration was supplied",
        )
        return None
    if not isinstance(trust_store, TrustedKeyStore):
        _add_failure(
            reasons, issues, TRUST_REASON_CONFIGURATION_INVALID,
            "trust_store", "trust_store must be a TrustedKeyStore",
        )
        return None
    if trust_store.configuration_issues:
        _add_failure(
            reasons, issues, TRUST_REASON_CONFIGURATION_INVALID,
            "trust_store", "trust-store configuration is invalid",
        )
        issues.extend(trust_store.configuration_issues)
    key = trust_store.lookup(envelope.key_id)
    if key is None:
        _add_failure(
            reasons, issues, TRUST_REASON_KEY_UNKNOWN,
            "envelope.key_id",
            "signing key_id is not present in the independent trust store",
        )
        return None
    if key.status != KEY_STATUS_ACTIVE:
        if key.status == KEY_STATUS_REVOKED:
            code = TRUST_REASON_KEY_REVOKED
        elif key.status == KEY_STATUS_COMPROMISED:
            code = TRUST_REASON_KEY_COMPROMISED
        elif key.status == KEY_STATUS_EXPIRED:
            code = TRUST_REASON_KEY_EXPIRED
        else:
            code = TRUST_REASON_KEY_UNTRUSTED
        _add_failure(
            reasons, issues, code, "envelope.key_id",
            "trusted key is revoked, compromised, expired or inactive",
        )
    if key.algorithm != envelope.algorithm:
        _add_failure(
            reasons, issues, TRUST_REASON_ALGORITHM_UNSUPPORTED,
            "envelope.algorithm",
            "envelope algorithm does not match trusted key algorithm",
        )
    if key.signer_identity != envelope.signer_identity:
        _add_failure(
            reasons, issues, TRUST_REASON_IDENTITY_MISMATCH,
            "envelope.signer_identity",
            "signer identity does not match independently trusted identity",
        )
    evaluation_moment = timestamp_moment(evaluation_time)
    if evaluation_moment is not None:
        valid_from = (
            timestamp_moment(key.valid_from) if key.valid_from is not None else None
        )
        expires_at = (
            timestamp_moment(key.expires_at) if key.expires_at is not None else None
        )
        if valid_from is not None and evaluation_moment < valid_from:
            _add_failure(
                reasons, issues, TRUST_REASON_KEY_NOT_YET_VALID,
                "trust_store.key.valid_from", "trusted key is not yet valid",
            )
        if expires_at is not None and evaluation_moment > expires_at:
            _add_failure(
                reasons, issues, TRUST_REASON_KEY_EXPIRED,
                "trust_store.key.expires_at", "trusted key is expired",
            )
    return key


def verify_signature_envelope(
    payload: Any,
    *,
    artifact_digest: str,
    trust_store: Any,
    evaluation_time: str | None,
    expected_artifact_kind: str | None = None,
    expected_artifact_id: str | None = None,
    expected_scope: str | None = None,
    trusted_time_source: str | None = None,
) -> TrustVerificationResult:
    """Verify an envelope against a digest and an independent trust anchor."""
    envelope, issues = _coerce_envelope(payload)
    reasons = [issue.code for issue in issues]
    if envelope is None:
        return _result(valid=False, reasons=reasons, issues=issues)
    field_reasons, field_issues, digest_matches = _validate_envelope_fields(
        envelope,
        artifact_digest=artifact_digest,
        evaluation_time=evaluation_time,
        expected_artifact_kind=expected_artifact_kind,
        expected_artifact_id=expected_artifact_id,
        expected_scope=expected_scope,
    )
    reasons.extend(field_reasons)
    issues.extend(field_issues)
    key = _check_trusted_key(
        envelope,
        trust_store=trust_store,
        evaluation_time=evaluation_time,
        reasons=reasons,
        issues=issues,
    )
    signature_verified = False
    if key is not None:
        signature_verified = verify_hmac_sha256(
            key.secret,
            canonical_bytes(envelope.signing_payload_dict()),
            envelope.signature,
        )
        if not signature_verified:
            _add_failure(
                reasons, issues, TRUST_REASON_SIGNATURE_INVALID,
                "envelope.signature",
                "artifact signature is invalid for the independently trusted key",
            )
    valid = not reasons
    return _result(
        valid=valid,
        reasons=reasons,
        issues=issues,
        envelope=envelope.to_dict(),
        integrity_verified=digest_matches,
        signature_verified=signature_verified,
        trusted_time_source=trusted_time_source,
        metadata={
            "algorithm": envelope.algorithm,
            "scope": envelope.scope,
            "authorization_granted": False,
            "trust_store": (
                trust_store.to_public_dict()
                if isinstance(trust_store, TrustedKeyStore)
                else None
            ),
        },
    )
