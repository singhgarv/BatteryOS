"""V0.5 trust-provider architecture with synthetic-only HMAC availability.

Production asymmetric providers are represented as explicit, unavailable
contracts. This module does not generate, store or expose private keys and
never implements cryptographic algorithms itself.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.trust.audit import (
    AUDIT_DECISION_ALLOW,
    AUDIT_DECISION_DENY,
    TrustAuditEvent,
    create_trust_audit_event,
    verification_audit_event,
)
from batteryos.trust.canonical import (
    bounded_text,
    canonical_bytes,
    hmac_sha256_hex,
    verify_hmac_sha256,
)
from batteryos.trust.models import (
    SIGNATURE_ALGORITHM_HMAC_SHA256,
    TRUST_REASON_ALGORITHM_POLICY_VIOLATION,
    TRUST_REASON_CONFIGURATION_INVALID,
    TRUST_REASON_CONFIGURATION_MISSING,
    TRUST_REASON_PROVIDER_MISSING,
    TRUST_REASON_PROVIDER_MISMATCH,
    TRUST_REASON_PROVIDER_UNAVAILABLE,
    TRUST_REASON_PRODUCTION_ALGORITHM_FORBIDDEN,
    TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE,
    SIGNATURE_SCOPE_SOFTWARE_ARTIFACT,
    SignatureEnvelope,
    TrustVerificationResult,
)

TRUST_ENV_SYNTHETIC_TEST = "synthetic_test"
TRUST_ENV_PRODUCTION = "production"
TRUST_ENVIRONMENTS = (TRUST_ENV_SYNTHETIC_TEST, TRUST_ENV_PRODUCTION)
ALGORITHM_ED25519 = "ed25519"
ALGORITHM_ECDSA_P256_SHA256 = "ecdsa-p256-sha256"
PROVIDER_ROLE_SIGN = "sign"
PROVIDER_ROLE_VERIFY = "verify"
PROVIDER_ROLES = (PROVIDER_ROLE_SIGN, PROVIDER_ROLE_VERIFY)


@dataclass(frozen=True)
class AlgorithmDescriptor:
    """Algorithm-policy metadata; production availability is explicit."""

    algorithm_id: str
    family: str
    signature_encoding: str
    synthetic_tests_allowed: bool
    production_allowed: bool
    production_available: bool
    security_note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm_id": self.algorithm_id,
            "family": self.family,
            "signature_encoding": self.signature_encoding,
            "synthetic_tests_allowed": self.synthetic_tests_allowed,
            "production_allowed": self.production_allowed,
            "production_available": self.production_available,
            "security_note": self.security_note,
        }


ALGORITHM_DESCRIPTORS = {
    SIGNATURE_ALGORITHM_HMAC_SHA256: AlgorithmDescriptor(
        algorithm_id=SIGNATURE_ALGORITHM_HMAC_SHA256,
        family="symmetric_mac",
        signature_encoding="lowercase_hex_64",
        synthetic_tests_allowed=True,
        production_allowed=False,
        production_available=False,
        security_note=(
            "Synthetic/test only: every verifier also holds the signing secret "
            "and could forge evidence. Never accepted as a production anchor."
        ),
    ),
    ALGORITHM_ED25519: AlgorithmDescriptor(
        algorithm_id=ALGORITHM_ED25519,
        family="asymmetric_signature",
        signature_encoding="future_reviewed_encoding",
        synthetic_tests_allowed=False,
        production_allowed=True,
        production_available=False,
        security_note=(
            "Planned production algorithm; no cryptographic dependency or "
            "provider implementation is present, so selection fails closed."
        ),
    ),
    ALGORITHM_ECDSA_P256_SHA256: AlgorithmDescriptor(
        algorithm_id=ALGORITHM_ECDSA_P256_SHA256,
        family="asymmetric_signature",
        signature_encoding="future_reviewed_encoding",
        synthetic_tests_allowed=False,
        production_allowed=True,
        production_available=False,
        security_note=(
            "Planned production algorithm; no cryptographic dependency or "
            "provider implementation is present, so selection fails closed."
        ),
    ),
}


def algorithm_descriptor(algorithm: Any) -> AlgorithmDescriptor | None:
    if not isinstance(algorithm, str):
        return None
    return ALGORITHM_DESCRIPTORS.get(algorithm)


@dataclass(frozen=True)
class TrustProviderDescriptor:
    provider_id: str
    role: str
    environment: str
    key_id: str
    signer_identity: str
    algorithm: str
    available: bool
    custody: str

    def __post_init__(self) -> None:
        if not bounded_text(self.provider_id, maximum=128):
            raise ValueError("provider_id must be a bounded identifier")
        if self.role not in PROVIDER_ROLES:
            raise ValueError("provider role must be sign or verify")
        if self.environment not in TRUST_ENVIRONMENTS:
            raise ValueError("unsupported provider environment")
        if not bounded_text(self.key_id, maximum=128):
            raise ValueError("provider key_id must be a bounded identifier")
        if not bounded_text(self.signer_identity, maximum=256):
            raise ValueError("provider signer_identity must be bounded text")
        if algorithm_descriptor(self.algorithm) is None:
            raise ValueError("unsupported provider algorithm")
        if not bounded_text(self.custody, maximum=128):
            raise ValueError("provider custody must be a bounded label")

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider_id": self.provider_id,
            "role": self.role,
            "environment": self.environment,
            "key_id": self.key_id,
            "signer_identity": self.signer_identity,
            "algorithm": self.algorithm,
            "available": self.available,
            "custody": self.custody,
        }


@runtime_checkable
class TrustSigningProvider(Protocol):
    @property
    def descriptor(self) -> TrustProviderDescriptor: ...

    def sign(self, payload: bytes) -> str: ...


@runtime_checkable
class TrustVerificationProvider(Protocol):
    @property
    def descriptor(self) -> TrustProviderDescriptor: ...

    def verify(self, payload: bytes, signature: str) -> bool: ...


class TrustProviderUnavailableError(RuntimeError):
    """Raised when an unavailable production provider is asked to operate."""


@dataclass(frozen=True)
class SyntheticHmacVerificationProvider:
    """Verification-only synthetic provider confined to offline tests."""

    key_id: str
    signer_identity: str
    secret: bytes = field(repr=False)
    algorithm: str = SIGNATURE_ALGORITHM_HMAC_SHA256
    provider_id: str = ""

    def __post_init__(self) -> None:
        if self.algorithm != SIGNATURE_ALGORITHM_HMAC_SHA256:
            raise ValueError("synthetic verification provider supports hmac-sha256 only")
        if not isinstance(self.secret, bytes) or len(self.secret) < 32:
            raise ValueError("synthetic HMAC verifier secret must be at least 32 bytes")
        if not self.provider_id:
            object.__setattr__(
                self, "provider_id", f"synthetic-hmac-sha256-verifier:{self.key_id}"
            )

    @property
    def descriptor(self) -> TrustProviderDescriptor:
        return TrustProviderDescriptor(
            provider_id=self.provider_id,
            role=PROVIDER_ROLE_VERIFY,
            environment=TRUST_ENV_SYNTHETIC_TEST,
            key_id=self.key_id,
            signer_identity=self.signer_identity,
            algorithm=self.algorithm,
            available=True,
            custody="synthetic_test_only",
        )

    def verify(self, payload: bytes, signature: str) -> bool:
        if not isinstance(payload, bytes):
            raise TypeError("payload must be bytes")
        return verify_hmac_sha256(self.secret, payload, signature)


@dataclass(frozen=True)
class UnavailableProductionTrustProvider:
    """Contract-only production provider; contains no key material or crypto code."""

    descriptor: TrustProviderDescriptor

    def __post_init__(self) -> None:
        if self.descriptor.environment != TRUST_ENV_PRODUCTION:
            raise ValueError("unavailable production provider must use production environment")
        if self.descriptor.available is not False:
            raise ValueError("unavailable production provider must remain unavailable")
        if not algorithm_descriptor(self.descriptor.algorithm).production_allowed:
            raise ValueError("unavailable production provider requires an asymmetric algorithm")

    def sign(self, payload: bytes) -> str:
        raise TrustProviderUnavailableError(
            "production signing provider is unavailable and fail-closed"
        )

    def verify(self, payload: bytes, signature: str) -> bool:
        return False


def unavailable_production_provider(
    *,
    role: str,
    algorithm: str,
    key_id: str,
    signer_identity: str,
    provider_id: str = "unavailable-production-provider",
) -> UnavailableProductionTrustProvider:
    descriptor = algorithm_descriptor(algorithm)
    if descriptor is None or not descriptor.production_allowed or descriptor.family != "asymmetric_signature":
        raise ValueError("production provider requires a planned asymmetric algorithm")
    return UnavailableProductionTrustProvider(
        descriptor=TrustProviderDescriptor(
            provider_id=provider_id,
            role=role,
            environment=TRUST_ENV_PRODUCTION,
            key_id=key_id,
            signer_identity=signer_identity,
            algorithm=algorithm,
            available=False,
            custody="external_custody_not_implemented",
        )
    )


@dataclass(frozen=True)
class ProviderSelectionResult:
    valid: bool
    provider: Any = None
    descriptor: TrustProviderDescriptor | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    audit_event: TrustAuditEvent | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _candidate_descriptor(candidate: Any, role: str) -> TrustProviderDescriptor | None:
    supplied = getattr(candidate, "descriptor", None)
    if isinstance(supplied, TrustProviderDescriptor):
        return supplied
    try:
        environment = getattr(candidate, "environment", None)
        provider_id = getattr(candidate, "provider_id", None) or (
            f"{type(candidate).__name__}:{getattr(candidate, 'key_id', 'unknown')}"
        )
        custody = getattr(candidate, "custody", None) or (
            "synthetic_test_only"
            if environment == TRUST_ENV_SYNTHETIC_TEST
            else "unspecified"
        )
        return TrustProviderDescriptor(
            provider_id=provider_id,
            role=role,
            environment=environment,
            key_id=getattr(candidate, "key_id", None),
            signer_identity=getattr(candidate, "signer_identity", None),
            algorithm=getattr(candidate, "algorithm", None),
            available=bool(getattr(candidate, "available", False)),
            custody=custody,
        )
    except (TypeError, ValueError):
        return None


def _selection_result(
    *,
    valid: bool,
    environment: str,
    role: str,
    reasons: list[str],
    issues: list[TelemetryIssue],
    provider: Any = None,
    descriptor: TrustProviderDescriptor | None = None,
    trust_store: Any = None,
    action: str | None = None,
) -> ProviderSelectionResult:
    store_meta = (
        trust_store.to_public_dict()
        if hasattr(trust_store, "to_public_dict")
        else None
    )
    event = create_trust_audit_event(
        action=action or f"select_{role}_provider",
        decision=AUDIT_DECISION_ALLOW if valid else AUDIT_DECISION_DENY,
        subject_kind="trust_provider",
        subject_id=descriptor.provider_id if descriptor else "none",
        reason_codes=reasons,
        environment=environment if environment in TRUST_ENVIRONMENTS else None,
        provider_id=descriptor.provider_id if descriptor else None,
        key_id=descriptor.key_id if descriptor else None,
        algorithm=descriptor.algorithm if descriptor else None,
        store_id=store_meta.get("store_id") if isinstance(store_meta, Mapping) else None,
        store_version=store_meta.get("version") if isinstance(store_meta, Mapping) else None,
        configuration_digest=(
            store_meta.get("configuration_digest")
            if isinstance(store_meta, Mapping)
            else None
        ),
    )
    return ProviderSelectionResult(
        valid=valid,
        provider=provider,
        descriptor=descriptor,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        audit_event=event,
    )


def select_trust_provider(
    environment: Any,
    *,
    role: str,
    candidates: tuple[Any, ...] | list[Any] = (),
    key_id: str | None = None,
    signer_identity: str | None = None,
    algorithm: str | None = None,
    trust_store: Any = None,
    require_store: bool = False,
    action: str | None = None,
) -> ProviderSelectionResult:
    """Select an available provider under explicit synthetic/production policy."""
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if environment not in TRUST_ENVIRONMENTS:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "environment", "unsupported trust environment"))
        return _selection_result(
            valid=False, environment=str(environment), role=role,
            reasons=reasons, issues=issues, trust_store=trust_store, action=action,
        )
    if role not in PROVIDER_ROLES:
        reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "role", "provider role must be sign or verify"))
        return _selection_result(
            valid=False, environment=environment, role=role,
            reasons=reasons, issues=issues, trust_store=trust_store, action=action,
        )
    if require_store and trust_store is None:
        reasons.append(TRUST_REASON_CONFIGURATION_MISSING)
        issues.append(_issue(TRUST_REASON_CONFIGURATION_MISSING, "trust_store", "independent trust-store configuration is required"))
    elif trust_store is not None:
        from batteryos.trust.signing import TrustedKeyStore

        if not isinstance(trust_store, TrustedKeyStore):
            reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
            issues.append(_issue(TRUST_REASON_CONFIGURATION_INVALID, "trust_store", "trust_store must be a TrustedKeyStore"))
        elif trust_store.configuration_issues:
            reasons.append(TRUST_REASON_CONFIGURATION_INVALID)
            issues.extend(trust_store.configuration_issues)

    if environment == TRUST_ENV_PRODUCTION:
        reasons.append(TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE)
        issues.append(_issue(TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE, "environment", "production trust is unavailable and fail-closed"))
        requested_algorithms = [algorithm] if algorithm else []
        for candidate in candidates:
            desc = _candidate_descriptor(candidate, role)
            if desc is not None:
                requested_algorithms.append(desc.algorithm)
        if SIGNATURE_ALGORITHM_HMAC_SHA256 in requested_algorithms:
            reasons.append(TRUST_REASON_PRODUCTION_ALGORITHM_FORBIDDEN)
            issues.append(_issue(TRUST_REASON_PRODUCTION_ALGORITHM_FORBIDDEN, "algorithm", "synthetic HMAC is never a production trust anchor"))
        return _selection_result(
            valid=False, environment=environment, role=role,
            reasons=reasons, issues=issues, trust_store=trust_store, action=action,
        )

    candidate_list = tuple(candidates)
    if not candidate_list:
        reasons.append(TRUST_REASON_PROVIDER_MISSING)
        issues.append(_issue(TRUST_REASON_PROVIDER_MISSING, "provider", "no independent trust provider was supplied"))
        return _selection_result(
            valid=False, environment=environment, role=role,
            reasons=reasons, issues=issues, trust_store=trust_store, action=action,
        )

    matches: list[tuple[Any, TrustProviderDescriptor]] = []
    saw_key_mismatch = False
    saw_algorithm_mismatch = False
    for index, candidate in enumerate(candidate_list):
        path = f"providers[{index}]"
        desc = _candidate_descriptor(candidate, role)
        if desc is None:
            reasons.append(TRUST_REASON_PROVIDER_MISMATCH)
            issues.append(_issue(TRUST_REASON_PROVIDER_MISMATCH, path, "provider has no valid descriptor"))
            continue
        if desc.role != role:
            reasons.append(TRUST_REASON_PROVIDER_MISMATCH)
            issues.append(_issue(TRUST_REASON_PROVIDER_MISMATCH, path, "provider role does not match requested role"))
            continue
        if desc.environment != environment:
            reasons.append(TRUST_REASON_PROVIDER_MISMATCH)
            issues.append(_issue(TRUST_REASON_PROVIDER_MISMATCH, path, "provider environment does not match trust environment"))
            continue
        alg = algorithm_descriptor(desc.algorithm)
        if alg is None or not alg.synthetic_tests_allowed:
            reasons.append(TRUST_REASON_ALGORITHM_POLICY_VIOLATION)
            issues.append(_issue(TRUST_REASON_ALGORITHM_POLICY_VIOLATION, path, "algorithm is not allowed for synthetic testing"))
            continue
        if key_id is not None and desc.key_id != key_id:
            saw_key_mismatch = True
            continue
        if signer_identity is not None and desc.signer_identity != signer_identity:
            reasons.append(TRUST_REASON_PROVIDER_MISMATCH)
            issues.append(_issue(TRUST_REASON_PROVIDER_MISMATCH, path, "provider signer identity does not match expected identity"))
            continue
        if algorithm is not None and desc.algorithm != algorithm:
            saw_algorithm_mismatch = True
            continue
        if not desc.available:
            reasons.append(TRUST_REASON_PROVIDER_UNAVAILABLE)
            issues.append(_issue(TRUST_REASON_PROVIDER_UNAVAILABLE, path, "selected provider is unavailable"))
            continue
        capability = getattr(candidate, f"can_{role}", None)
        operation = getattr(candidate, role, None)
        if capability is False or not callable(operation):
            reasons.append(TRUST_REASON_PROVIDER_UNAVAILABLE)
            issues.append(_issue(TRUST_REASON_PROVIDER_UNAVAILABLE, path, "provider cannot perform requested operation"))
            continue
        if trust_store is not None and not reasons:
            key = trust_store.lookup(desc.key_id)
            if key is None:
                reasons.append(TRUST_REASON_PROVIDER_MISMATCH)
                issues.append(_issue(TRUST_REASON_PROVIDER_MISMATCH, path, "provider key_id is absent from independent trust store"))
                continue
            if key.signer_identity != desc.signer_identity or key.algorithm != desc.algorithm:
                reasons.append(TRUST_REASON_PROVIDER_MISMATCH)
                issues.append(_issue(TRUST_REASON_PROVIDER_MISMATCH, path, "provider identity or algorithm disagrees with trusted key"))
                continue
        matches.append((candidate, desc))

    if len(matches) == 1 and not reasons:
        provider, descriptor = matches[0]
        return _selection_result(
            valid=True, environment=environment, role=role, reasons=[],
            issues=[], provider=provider, descriptor=descriptor,
            trust_store=trust_store, action=action,
        )
    if len(matches) > 1:
        reasons.append(TRUST_REASON_PROVIDER_MISMATCH)
        issues.append(_issue(TRUST_REASON_PROVIDER_MISMATCH, "providers", "provider selection is ambiguous"))
    if not reasons:
        if saw_algorithm_mismatch:
            reasons.append(TRUST_REASON_ALGORITHM_POLICY_VIOLATION)
            issues.append(_issue(TRUST_REASON_ALGORITHM_POLICY_VIOLATION, "provider.algorithm", "no provider matches the requested algorithm policy"))
        elif saw_key_mismatch:
            reasons.append(TRUST_REASON_PROVIDER_MISMATCH)
            issues.append(_issue(TRUST_REASON_PROVIDER_MISMATCH, "provider.key_id", "no provider matches the requested key_id"))
        else:
            reasons.append(TRUST_REASON_PROVIDER_MISSING)
            issues.append(_issue(TRUST_REASON_PROVIDER_MISSING, "provider", "no matching provider was found"))
    return _selection_result(
        valid=False, environment=environment, role=role,
        reasons=reasons, issues=issues, trust_store=trust_store, action=action,
    )


def evaluate_trust_provider_configuration(
    environment: Any,
    *,
    trust_store: Any,
    candidates: tuple[Any, ...] | list[Any] = (),
    role: str = PROVIDER_ROLE_VERIFY,
    key_id: str | None = None,
    signer_identity: str | None = None,
    algorithm: str | None = None,
) -> ProviderSelectionResult:
    """Fail closed on missing, invalid, synthetic-production or unavailable config."""
    return select_trust_provider(
        environment,
        role=role,
        candidates=candidates,
        key_id=key_id,
        signer_identity=signer_identity,
        algorithm=algorithm,
        trust_store=trust_store,
        require_store=True,
        action="evaluate_trust_provider_configuration",
    )


@dataclass(frozen=True)
class ProviderSigningResult:
    valid: bool
    envelope: SignatureEnvelope | None = None
    descriptor: TrustProviderDescriptor | None = None
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    audit_event: TrustAuditEvent | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))


def _envelope_hint(payload: Any) -> tuple[str | None, str | None]:
    if isinstance(payload, Mapping):
        return payload.get("key_id"), payload.get("algorithm")
    return getattr(payload, "key_id", None), getattr(payload, "algorithm", None)


def sign_artifact_with_provider(
    *,
    provider: Any,
    environment: Any,
    artifact_kind: str,
    artifact_id: str,
    artifact_digest: str,
    issued_at: str,
    expires_at: str | None = None,
    scope: str = SIGNATURE_SCOPE_SOFTWARE_ARTIFACT,
    metadata: Mapping[str, Any] | None = None,
    trust_store: Any = None,
) -> ProviderSigningResult:
    """Sign through a selected provider; production signing always fails closed."""
    selection = select_trust_provider(
        environment,
        role=PROVIDER_ROLE_SIGN,
        candidates=(provider,),
        trust_store=trust_store,
        require_store=False,
        action="sign_artifact",
    )
    if not selection.valid:
        return ProviderSigningResult(
            valid=False,
            descriptor=selection.descriptor,
            reason_codes=selection.reason_codes,
            issues=selection.issues,
            audit_event=selection.audit_event,
        )
    from batteryos.trust.signing import create_signature_envelope

    try:
        envelope = create_signature_envelope(
            provider=provider,
            artifact_kind=artifact_kind,
            artifact_id=artifact_id,
            artifact_digest=artifact_digest,
            issued_at=issued_at,
            expires_at=expires_at,
            scope=scope,
            metadata=dict(metadata or {}),
        )
    except Exception as exc:
        issue = _issue(TRUST_REASON_PROVIDER_UNAVAILABLE, "provider", str(exc)[:256])
        event = create_trust_audit_event(
            action="sign_artifact",
            decision=AUDIT_DECISION_DENY,
            subject_kind="artifact",
            subject_id=artifact_id if bounded_text(artifact_id) else "unknown",
            reason_codes=(TRUST_REASON_PROVIDER_UNAVAILABLE,),
            environment=environment,
            provider_id=selection.descriptor.provider_id if selection.descriptor else None,
            algorithm=selection.descriptor.algorithm if selection.descriptor else None,
        )
        return ProviderSigningResult(
            valid=False,
            descriptor=selection.descriptor,
            reason_codes=(TRUST_REASON_PROVIDER_UNAVAILABLE,),
            issues=(issue,),
            audit_event=event,
        )
    event = create_trust_audit_event(
        action="sign_artifact",
        decision=AUDIT_DECISION_ALLOW,
        subject_kind="artifact",
        subject_id=artifact_id,
        reason_codes=(),
        environment=environment,
        provider_id=selection.descriptor.provider_id if selection.descriptor else None,
        key_id=envelope.key_id,
        algorithm=envelope.algorithm,
    )
    return ProviderSigningResult(
        valid=True,
        envelope=envelope,
        descriptor=selection.descriptor,
        audit_event=event,
    )


def verify_envelope_with_provider(
    payload: Any,
    *,
    artifact_digest: str,
    trust_store: Any,
    evaluation_time: str | None,
    environment: Any,
    verification_provider: Any,
    expected_artifact_kind: str | None = None,
    expected_artifact_id: str | None = None,
    expected_scope: str | None = None,
    trusted_time_source: str | None = None,
) -> TrustVerificationResult:
    """Verify an envelope only after explicit provider configuration selection."""
    from dataclasses import replace

    from batteryos.trust.models import TRUST_REASON_SIGNATURE_INVALID
    from batteryos.trust.signing import (
        _coerce_envelope,
        verify_signature_envelope,
    )

    hint_key_id, hint_algorithm = _envelope_hint(payload)
    selection = select_trust_provider(
        environment,
        role=PROVIDER_ROLE_VERIFY,
        candidates=(verification_provider,),
        key_id=hint_key_id,
        algorithm=hint_algorithm,
        trust_store=trust_store,
        require_store=True,
        action="verify_envelope",
    )
    if not selection.valid:
        store_meta = (
            trust_store.to_public_dict()
            if hasattr(trust_store, "to_public_dict")
            else None
        )
        return TrustVerificationResult(
            valid=False,
            integrity_verified=False,
            signature_verified=False,
            authenticity_verified=False,
            authorization_granted=False,
            reason_codes=selection.reason_codes,
            issues=selection.issues,
            key_id=hint_key_id,
            artifact_kind=expected_artifact_kind,
            artifact_id=expected_artifact_id,
            metadata={
                "environment": environment,
                "provider": (
                    selection.descriptor.to_dict() if selection.descriptor else None
                ),
                "trust_store": store_meta,
                "audit_event": (
                    selection.audit_event.to_dict() if selection.audit_event else None
                ),
            },
        )

    result = verify_signature_envelope(
        payload,
        artifact_digest=artifact_digest,
        trust_store=trust_store,
        evaluation_time=evaluation_time,
        expected_artifact_kind=expected_artifact_kind,
        expected_artifact_id=expected_artifact_id,
        expected_scope=expected_scope,
        trusted_time_source=trusted_time_source,
    )
    envelope, _issues = _coerce_envelope(payload)
    provider_verified = False
    if envelope is not None:
        try:
            provider_verified = bool(
                verification_provider.verify(
                    canonical_bytes(envelope.signing_payload_dict()), envelope.signature
                )
            )
        except Exception:
            provider_verified = False
    if result.signature_verified and not provider_verified:
        result = replace(
            result,
            valid=False,
            signature_verified=False,
            authenticity_verified=False,
            reason_codes=tuple(
                dict.fromkeys((*result.reason_codes, TRUST_REASON_SIGNATURE_INVALID))
            ),
            issues=(
                *result.issues,
                _issue(
                    TRUST_REASON_SIGNATURE_INVALID,
                    "provider.verify",
                    "verification provider rejected the envelope signature",
                ),
            ),
        )
    event = verification_audit_event(
        result,
        action="verify_envelope",
        environment=environment,
        provider_id=selection.descriptor.provider_id,
    )
    metadata = dict(result.metadata)
    metadata.update(
        {
            "environment": environment,
            "provider": selection.descriptor.to_dict(),
            "provider_verified": provider_verified,
            "audit_event": event.to_dict(),
        }
    )
    return replace(result, metadata=metadata)
