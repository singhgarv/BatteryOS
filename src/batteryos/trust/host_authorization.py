"""V0.3 host-access authorization contract and independent verifier."""

from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.trust.canonical import (
    bounded_text,
    sha256_canonical,
    timestamp_moment,
    valid_digest,
)
from batteryos.trust.models import (
    HOST_ACCESS_STATUS_APPROVED,
    HOST_ACCESS_STATUSES,
    SIGNATURE_SCOPE_HOST_AUTHORIZATION,
    TRUST_REASON_ARTIFACT_MODIFIED,
    TRUST_REASON_HOST_AUTH_APPROVAL_MISMATCH,
    TRUST_REASON_HOST_AUTH_BOOLEAN_NOT_SUFFICIENT,
    TRUST_REASON_HOST_AUTH_EXPIRED,
    TRUST_REASON_HOST_AUTH_MISSING,
    TRUST_REASON_HOST_AUTH_NOT_YET_VALID,
    TRUST_REASON_HOST_AUTH_REVOKED,
    TRUST_REASON_HOST_AUTH_SCOPE_MISMATCH,
    TRUST_REASON_HOST_AUTH_TIME_INVALID,
    TRUST_REASON_HOST_AUTH_TIME_SOURCE_MISMATCH,
    TRUST_REASON_SIGNATURE_MALFORMED,
    TRUST_REASON_TRUSTED_TIME_SOURCE_INVALID,
    TrustVerificationResult,
    HostAccessAuthorization,
)
from batteryos.trust.provenance import verify_trusted_time
from batteryos.trust.signing import (
    SignatureProvider,
    create_signature_envelope,
    verify_signature_envelope,
)


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _field(value: Any, name: str, default: Any = None) -> Any:
    if value is None:
        return default
    if isinstance(value, Mapping):
        return value.get(name, default)
    return getattr(value, name, default)


def compute_host_authorization_digest(
    authorization: HostAccessAuthorization,
) -> str:
    if not isinstance(authorization, HostAccessAuthorization):
        raise TypeError("authorization must be a HostAccessAuthorization")
    return sha256_canonical(authorization.authorization_payload_dict())


def sign_host_access_authorization(
    authorization: HostAccessAuthorization,
    *,
    provider: SignatureProvider,
) -> HostAccessAuthorization:
    """Seal and sign an explicit offline host-authorization contract."""
    if not isinstance(authorization, HostAccessAuthorization):
        raise TypeError("authorization must be a HostAccessAuthorization")
    digest = compute_host_authorization_digest(authorization)
    sealed = replace(authorization, authorization_digest=digest)
    envelope = create_signature_envelope(
        provider=provider,
        artifact_kind="host_access_authorization",
        artifact_id=sealed.authorization_id,
        artifact_digest=digest,
        issued_at=sealed.issued_at,
        expires_at=sealed.expires_at,
        scope=SIGNATURE_SCOPE_HOST_AUTHORIZATION,
        metadata={
            "request_id": sealed.request_id,
            "operation": sealed.operation,
            "scope": sealed.scope,
            "policy_id": sealed.policy_id,
            "approval_id": sealed.approval_id,
        },
    )
    return replace(sealed, provenance=envelope)


def _approval_binding_issues(
    authorization: HostAccessAuthorization,
    approval: Any,
    evaluation_moment: Any,
    reasons: list[str],
    issues: list[TelemetryIssue],
) -> None:
    def fail(code: str, path: str, message: str) -> None:
        reasons.append(code)
        issues.append(_issue(code, path, message))

    if approval is None:
        fail(
            TRUST_REASON_HOST_AUTH_APPROVAL_MISMATCH,
            "approval",
            "verified approval object is required for host authorization",
        )
        return
    approval_id = _field(approval, "approval_id")
    if approval_id != authorization.approval_id:
        fail(
            TRUST_REASON_HOST_AUTH_APPROVAL_MISMATCH,
            "approval.approval_id",
            "approval identity does not match host authorization",
        )
    approval_status = _field(approval, "status")
    if approval_status != "approved" or _field(approval, "revoked", False) is True:
        fail(
            TRUST_REASON_HOST_AUTH_APPROVAL_MISMATCH,
            "approval.status",
            "approval is not active and approved",
        )
    requested_operation = _field(approval, "requested_operation")
    if requested_operation not in (None, "") and requested_operation != authorization.operation:
        fail(
            TRUST_REASON_HOST_AUTH_SCOPE_MISMATCH,
            "approval.requested_operation",
            "approval operation does not match host authorization",
        )
    if _field(approval, "policy_id") not in (None, authorization.policy_id):
        fail(
            TRUST_REASON_HOST_AUTH_SCOPE_MISMATCH,
            "approval.policy_id",
            "approval policy identity does not match host authorization",
        )
    if _field(approval, "policy_version") not in (None, authorization.policy_version):
        fail(
            TRUST_REASON_HOST_AUTH_SCOPE_MISMATCH,
            "approval.policy_version",
            "approval policy version does not match host authorization",
        )
    expires_at = _field(approval, "expires_at")
    if expires_at is not None and evaluation_moment is not None:
        expires_moment = timestamp_moment(expires_at)
        if expires_moment is None or evaluation_moment > expires_moment:
            fail(
                TRUST_REASON_HOST_AUTH_EXPIRED,
                "approval.expires_at",
                "approval is expired or has an invalid expiry",
            )


def verify_host_access_authorization(
    authorization: Any,
    *,
    trust_store: Any,
    evaluation_time: str | None,
    trusted_time: Any,
    expected_request_id: str,
    operation: str,
    scope: str,
    policy_id: str,
    policy_version: int,
    approval: Any,
    evidence_bundle_id: str,
    evidence_digest: str,
    readiness_assessment_id: str,
    readiness_assessment_digest: str,
) -> TrustVerificationResult:
    """Independently verify a host-authorization contract without enabling host access."""
    if authorization is None or isinstance(authorization, (bool, int, float, str)):
        reason = (
            TRUST_REASON_HOST_AUTH_MISSING
            if authorization is None
            else TRUST_REASON_HOST_AUTH_BOOLEAN_NOT_SUFFICIENT
            if isinstance(authorization, bool)
            else TRUST_REASON_SIGNATURE_MALFORMED
        )
        return TrustVerificationResult(
            valid=False,
            reason_codes=(reason,),
            issues=(
                _issue(
                    reason,
                    "host_access_authorization",
                    "a caller-supplied boolean or primitive cannot authorize host access",
                ),
            ),
        )
    if not isinstance(authorization, HostAccessAuthorization):
        reason = TRUST_REASON_HOST_AUTH_MISSING
        return TrustVerificationResult(
            valid=False,
            reason_codes=(reason,),
            issues=(
                _issue(
                    reason,
                    "host_access_authorization",
                    "host authorization must be a HostAccessAuthorization contract",
                ),
            ),
        )
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []

    def fail(code: str, path: str, message: str) -> None:
        reasons.append(code)
        issues.append(_issue(code, path, message))

    for name, value, maximum in (
        ("authorization_id", authorization.authorization_id, 128),
        ("request_id", authorization.request_id, 128),
        ("operation", authorization.operation, 128),
        ("scope", authorization.scope, 128),
        ("policy_id", authorization.policy_id, 128),
        ("approval_id", authorization.approval_id, 128),
        ("evidence_bundle_id", authorization.evidence_bundle_id, 128),
        ("readiness_assessment_id", authorization.readiness_assessment_id, 128),
    ):
        if not bounded_text(value, maximum=maximum):
            fail(
                TRUST_REASON_SIGNATURE_MALFORMED,
                f"host_authorization.{name}",
                f"{name} must be bounded text",
            )
    for name, value in (
        ("evidence_digest", authorization.evidence_digest),
        ("readiness_assessment_digest", authorization.readiness_assessment_digest),
    ):
        if not valid_digest(value):
            fail(
                TRUST_REASON_SIGNATURE_MALFORMED,
                f"host_authorization.{name}",
                f"{name} must be a lowercase SHA-256 hex digest",
            )
    if authorization.status not in HOST_ACCESS_STATUSES:
        fail(
            TRUST_REASON_HOST_AUTH_APPROVAL_MISMATCH,
            "host_authorization.status",
            "unsupported host authorization status",
        )
    elif authorization.status == "revoked" or authorization.revoked:
        fail(
            TRUST_REASON_HOST_AUTH_REVOKED,
            "host_authorization.status",
            "host authorization is revoked",
        )
    elif authorization.status != HOST_ACCESS_STATUS_APPROVED:
        fail(
            TRUST_REASON_HOST_AUTH_APPROVAL_MISMATCH,
            "host_authorization.status",
            "host authorization is not approved",
        )
    actual_digest = compute_host_authorization_digest(authorization)
    digest_matches = authorization.authorization_digest == actual_digest
    if not digest_matches:
        fail(
            TRUST_REASON_ARTIFACT_MODIFIED,
            "host_authorization.authorization_digest",
            "host authorization digest does not match canonical contract content",
        )
    trusted_time_result = verify_trusted_time(
        trusted_time,
        trust_store=trust_store,
        expected_evaluation_time=evaluation_time,
    )
    reasons.extend(trusted_time_result.reason_codes)
    issues.extend(trusted_time_result.issues)
    trusted_time_source = _field(trusted_time, "source_kind")
    if trusted_time_source not in (None, "") and (
        authorization.time_source != trusted_time_source
    ):
        fail(
            TRUST_REASON_HOST_AUTH_TIME_SOURCE_MISMATCH,
            "host_authorization.time_source",
            "authorization time_source must match verified trusted-time source",
        )
    if not trusted_time_source:
        fail(
            TRUST_REASON_TRUSTED_TIME_SOURCE_INVALID,
            "trusted_time.source_kind",
            "verified trusted time requires an explicit source kind",
        )

    def bind(name: str, expected: Any, actual: Any) -> None:
        if actual != expected:
            fail(
                TRUST_REASON_HOST_AUTH_SCOPE_MISMATCH,
                f"host_authorization.{name}",
                f"{name} must match independently supplied request context",
            )

    bind("request_id", expected_request_id, authorization.request_id)
    bind("operation", operation, authorization.operation)
    bind("scope", scope, authorization.scope)
    bind("policy_id", policy_id, authorization.policy_id)
    bind("policy_version", policy_version, authorization.policy_version)
    bind("evidence_bundle_id", evidence_bundle_id, authorization.evidence_bundle_id)
    bind("evidence_digest", evidence_digest, authorization.evidence_digest)
    bind(
        "readiness_assessment_id",
        readiness_assessment_id,
        authorization.readiness_assessment_id,
    )
    bind(
        "readiness_assessment_digest",
        readiness_assessment_digest,
        authorization.readiness_assessment_digest,
    )

    evaluation_moment = timestamp_moment(evaluation_time)
    issued_moment = timestamp_moment(authorization.issued_at)
    valid_moment = timestamp_moment(authorization.valid_from)
    expires_moment = timestamp_moment(authorization.expires_at)
    if evaluation_moment is None:
        fail(
            TRUST_REASON_HOST_AUTH_TIME_INVALID,
            "evaluation_time",
            "host authorization requires a valid trusted evaluation time",
        )
    if issued_moment is None:
        fail(
            TRUST_REASON_HOST_AUTH_TIME_INVALID,
            "host_authorization.issued_at",
            "issued_at must be timezone-aware ISO-8601",
        )
    if valid_moment is None:
        fail(
            TRUST_REASON_HOST_AUTH_TIME_INVALID,
            "host_authorization.valid_from",
            "valid_from must be timezone-aware ISO-8601",
        )
    if expires_moment is None:
        fail(
            TRUST_REASON_HOST_AUTH_TIME_INVALID,
            "host_authorization.expires_at",
            "expires_at must be timezone-aware ISO-8601",
        )
    if (
        issued_moment is not None
        and valid_moment is not None
        and valid_moment < issued_moment
    ):
        fail(
            TRUST_REASON_HOST_AUTH_TIME_INVALID,
            "host_authorization.valid_from",
            "valid_from must not precede issued_at",
        )
    if (
        valid_moment is not None
        and expires_moment is not None
        and expires_moment < valid_moment
    ):
        fail(
            TRUST_REASON_HOST_AUTH_TIME_INVALID,
            "host_authorization.expires_at",
            "expires_at must not precede valid_from",
        )
    if evaluation_moment is not None:
        if issued_moment is not None and evaluation_moment < issued_moment:
            fail(
                TRUST_REASON_HOST_AUTH_NOT_YET_VALID,
                "host_authorization.issued_at",
                "host authorization is future-dated",
            )
        if valid_moment is not None and evaluation_moment < valid_moment:
            fail(
                TRUST_REASON_HOST_AUTH_NOT_YET_VALID,
                "host_authorization.valid_from",
                "host authorization is not yet valid",
            )
        if expires_moment is not None and evaluation_moment > expires_moment:
            fail(
                TRUST_REASON_HOST_AUTH_EXPIRED,
                "host_authorization.expires_at",
                "host authorization is expired",
            )
    if authorization.revoked or authorization.revoked_at is not None:
        fail(
            TRUST_REASON_HOST_AUTH_REVOKED,
            "host_authorization.revoked",
            "host authorization revocation state is set",
        )
    _approval_binding_issues(
        authorization,
        approval,
        evaluation_moment,
        reasons,
        issues,
    )
    provenance_valid = False
    signature_verified = False
    if authorization.provenance is None:
        fail(
            TRUST_REASON_SIGNATURE_MALFORMED,
            "host_authorization.provenance",
            "host authorization requires a signed provenance envelope",
        )
    else:
        provenance = verify_signature_envelope(
            authorization.provenance,
            artifact_digest=actual_digest,
            trust_store=trust_store,
            evaluation_time=evaluation_time,
            expected_artifact_kind="host_access_authorization",
            expected_artifact_id=authorization.authorization_id,
            expected_scope=SIGNATURE_SCOPE_HOST_AUTHORIZATION,
            trusted_time_source=trusted_time_result.trusted_time_source,
        )
        provenance_valid = provenance.valid
        signature_verified = provenance.signature_verified
        reasons.extend(provenance.reason_codes)
        issues.extend(provenance.issues)

    valid = (
        not reasons
        and digest_matches
        and trusted_time_result.valid
        and provenance_valid
    )
    return TrustVerificationResult(
        valid=valid,
        integrity_verified=digest_matches,
        signature_verified=signature_verified,
        authenticity_verified=valid,
        authorization_granted=False,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=tuple(issues),
        key_id=getattr(authorization.provenance, "key_id", None),
        signer_identity=getattr(authorization.provenance, "signer_identity", None),
        artifact_kind="host_access_authorization",
        artifact_id=authorization.authorization_id,
        artifact_digest=actual_digest,
        trusted_time_source=trusted_time_source,
        metadata={
            "contract_scope": "offline_verification_only",
            "authorization_granted": False,
            "limitation": (
                "Verified software authorization contract only; no live host path "
                "is enabled by V0.3."
            ),
        },
    )
