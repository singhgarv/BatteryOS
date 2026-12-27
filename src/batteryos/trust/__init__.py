"""V0.3 trust-chain and authorization-integrity verification layer.

This package authenticates canonical offline artifacts against an explicit
independently configured synthetic trust anchor, recomputes readiness from
actual upstream artifacts, and verifies explicit authorization contracts. It
never accesses a live host, filesystem, device, hardware, network, subprocess,
privilege, service or power-management interface.
"""

from batteryos.trust.canonical import (
    bounded_text,
    canonical_bytes,
    canonical_json_text,
    hmac_sha256_hex,
    sha256_canonical,
    timestamp_moment,
    valid_digest,
    verify_hmac_sha256,
)
from batteryos.trust.host_authorization import (
    compute_host_authorization_digest,
    sign_host_access_authorization,
    verify_host_access_authorization,
)
from batteryos.trust import models as _trust_models
from batteryos.trust.models import (
    HOST_ACCESS_AUTHORIZATION_KIND,
    HOST_ACCESS_STATUS_APPROVED,
    HOST_ACCESS_STATUSES,
    HOST_AUTHORIZATION_LIMITATION,
    KEY_STATUS_ACTIVE,
    KEY_STATUS_DISABLED,
    KEY_STATUS_REVOKED,
    KEY_STATUSES,
    SIGNATURE_ALGORITHM_HMAC_SHA256,
    SIGNATURE_ALGORITHMS,
    SIGNATURE_ENVELOPE_KIND,
    SIGNATURE_SCOPE_HOST_AUTHORIZATION,
    SIGNATURE_SCOPE_SOFTWARE_ARTIFACT,
    SIGNATURE_SCOPE_TRUSTED_TIME,
    TRUSTED_TIME_SOURCE_CONFIGURED,
    TRUSTED_TIME_SOURCE_KINDS,
    TRUSTED_TIME_SOURCE_SYNTHETIC_TEST,
    TRUST_KIND,
    TRUST_REASON_CODES,
    TRUST_SCHEMA_VERSION,
    HostAccessAuthorization,
    SignatureEnvelope,
    TrustVerificationResult,
    TrustedKey,
    TrustedTimeRecord,
)
from batteryos.trust.provenance import (
    locate_provenance_envelope,
    sign_artifact_provenance,
    sign_evidence_bundle,
    sign_trusted_time,
    verify_artifact_provenance,
    verify_evidence_bundle_provenance,
    verify_trusted_time,
)
from batteryos.trust.readiness import (
    ReadinessRecomputationResult,
    recompute_validation_readiness,
)
from batteryos.trust.signing import (
    ENVELOPE_KEYS,
    HmacSha256Signer,
    SignatureProvider,
    TrustedKeyStore,
    create_signature_envelope,
    verify_signature_envelope,
)

_TRUST_REASON_CONSTANTS = tuple(
    name
    for name in dir(_trust_models)
    if name.startswith("TRUST_REASON_") and name != "TRUST_REASON_CODES"
)
globals().update({name: getattr(_trust_models, name) for name in _TRUST_REASON_CONSTANTS})

__all__ = sorted(
    {
        *_TRUST_REASON_CONSTANTS,
        "ENVELOPE_KEYS",
        "HOST_ACCESS_AUTHORIZATION_KIND",
        "HOST_ACCESS_STATUS_APPROVED",
        "HOST_ACCESS_STATUSES",
        "HOST_AUTHORIZATION_LIMITATION",
        "KEY_STATUS_ACTIVE",
        "KEY_STATUS_DISABLED",
        "KEY_STATUS_REVOKED",
        "KEY_STATUSES",
        "SIGNATURE_ALGORITHM_HMAC_SHA256",
        "SIGNATURE_ALGORITHMS",
        "SIGNATURE_ENVELOPE_KIND",
        "SIGNATURE_SCOPE_HOST_AUTHORIZATION",
        "SIGNATURE_SCOPE_SOFTWARE_ARTIFACT",
        "SIGNATURE_SCOPE_TRUSTED_TIME",
        "TRUSTED_TIME_SOURCE_CONFIGURED",
        "TRUSTED_TIME_SOURCE_KINDS",
        "TRUSTED_TIME_SOURCE_SYNTHETIC_TEST",
        "TRUST_KIND",
        "TRUST_REASON_CODES",
        "TRUST_SCHEMA_VERSION",
        "HostAccessAuthorization",
        "HmacSha256Signer",
        "ReadinessRecomputationResult",
        "SignatureEnvelope",
        "SignatureProvider",
        "TrustVerificationResult",
        "TrustedKey",
        "TrustedKeyStore",
        "TrustedTimeRecord",
        "bounded_text",
        "canonical_bytes",
        "canonical_json_text",
        "compute_host_authorization_digest",
        "create_signature_envelope",
        "hmac_sha256_hex",
        "locate_provenance_envelope",
        "recompute_validation_readiness",
        "sha256_canonical",
        "sign_artifact_provenance",
        "sign_evidence_bundle",
        "sign_host_access_authorization",
        "sign_trusted_time",
        "timestamp_moment",
        "valid_digest",
        "verify_artifact_provenance",
        "verify_evidence_bundle_provenance",
        "verify_hmac_sha256",
        "verify_host_access_authorization",
        "verify_signature_envelope",
        "verify_trusted_time",
    }
)
