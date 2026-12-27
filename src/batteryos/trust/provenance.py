"""V0.3 provenance helpers for evidence bundles, artifacts and signed time."""

from collections.abc import Mapping
from dataclasses import replace
from typing import Any

from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.trust.canonical import (
    bounded_text,
    sha256_canonical,
    timestamp_moment,
)
from batteryos.trust.models import (
    SIGNATURE_SCOPE_SOFTWARE_ARTIFACT,
    SIGNATURE_SCOPE_TRUSTED_TIME,
    TRUST_REASON_ARTIFACT_MODIFIED,
    TRUST_REASON_PROVENANCE_DUPLICATE,
    TRUST_REASON_PROVENANCE_MISSING,
    TRUST_REASON_SIGNATURE_MALFORMED,
    TRUST_REASON_TIME_INCONSISTENT,
    TRUST_REASON_TRUSTED_TIME_INVALID,
    TRUST_REASON_TRUSTED_TIME_MISMATCH,
    TRUST_REASON_TRUSTED_TIME_MISSING,
    TRUST_REASON_TRUSTED_TIME_SOURCE_INVALID,
    TRUSTED_TIME_SOURCE_KINDS,
    SignatureEnvelope,
    TrustVerificationResult,
    TrustedTimeRecord,
)
from batteryos.trust.signing import (
    SignatureProvider,
    create_signature_envelope,
    verify_signature_envelope,
)


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def sign_artifact_provenance(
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
    """Create a signed provenance envelope for a canonical artifact digest."""
    return create_signature_envelope(
        provider=provider,
        artifact_kind=artifact_kind,
        artifact_id=artifact_id,
        artifact_digest=artifact_digest,
        issued_at=issued_at,
        expires_at=expires_at,
        scope=scope,
        metadata=metadata,
    )


def verify_artifact_provenance(
    envelope: Any,
    *,
    artifact_kind: str,
    artifact_id: str,
    artifact_digest: str,
    trust_store: Any,
    evaluation_time: str | None,
    scope: str = SIGNATURE_SCOPE_SOFTWARE_ARTIFACT,
    trusted_time_source: str | None = None,
) -> TrustVerificationResult:
    """Verify an artifact digest against a signed envelope and trust anchor."""
    return verify_signature_envelope(
        envelope,
        artifact_digest=artifact_digest,
        trust_store=trust_store,
        evaluation_time=evaluation_time,
        expected_artifact_kind=artifact_kind,
        expected_artifact_id=artifact_id,
        expected_scope=scope,
        trusted_time_source=trusted_time_source,
    )


def locate_provenance_envelope(
    envelopes: Any,
    *,
    artifact_kind: str,
    artifact_id: str,
) -> tuple[Any | None, tuple[str, ...], tuple[TelemetryIssue, ...]]:
    """Select one envelope by artifact identity, failing closed on ambiguity."""
    if envelopes is None:
        envelopes = ()
    if not isinstance(envelopes, (list, tuple)):
        return (
            None,
            (TRUST_REASON_PROVENANCE_MISSING,),
            (
                _issue(
                    TRUST_REASON_PROVENANCE_MISSING,
                    "provenance_envelopes",
                    "provenance envelopes must be a list or tuple",
                ),
            ),
        )
    matches: list[Any] = []
    for item in envelopes:
        payload = item.to_dict() if hasattr(item, "to_dict") else item
        if not isinstance(payload, Mapping):
            continue
        if (
            payload.get("artifact_kind") == artifact_kind
            and payload.get("artifact_id") == artifact_id
        ):
            matches.append(item)
    if not matches:
        return (
            None,
            (TRUST_REASON_PROVENANCE_MISSING,),
            (
                _issue(
                    TRUST_REASON_PROVENANCE_MISSING,
                    "provenance_envelopes",
                    f"no signed provenance envelope for {artifact_kind}:{artifact_id}",
                ),
            ),
        )
    if len(matches) > 1:
        return (
            None,
            (TRUST_REASON_PROVENANCE_DUPLICATE,),
            (
                _issue(
                    TRUST_REASON_PROVENANCE_DUPLICATE,
                    "provenance_envelopes",
                    f"duplicate provenance envelopes for {artifact_kind}:{artifact_id}",
                ),
            ),
        )
    return matches[0], (), ()


def sign_evidence_bundle(
    bundle: Any,
    *,
    provider: SignatureProvider,
    issued_at: str,
    expires_at: str | None = None,
    scope: str = SIGNATURE_SCOPE_SOFTWARE_ARTIFACT,
    metadata: dict[str, Any] | None = None,
) -> SignatureEnvelope:
    """Sign canonical R3.5 evidence bundle contents and identity metadata."""
    from batteryos.attestation.canonicalization import compute_evidence_digest
    from batteryos.attestation.models import EvidenceBundle

    if not isinstance(bundle, EvidenceBundle):
        raise TypeError("bundle must be an EvidenceBundle")
    return sign_artifact_provenance(
        provider=provider,
        artifact_kind="evidence_bundle",
        artifact_id=bundle.bundle_id,
        artifact_digest=compute_evidence_digest(bundle),
        issued_at=issued_at,
        expires_at=expires_at,
        scope=scope,
        metadata=metadata,
    )


def verify_evidence_bundle_provenance(
    envelope: Any,
    bundle: Any,
    *,
    trust_store: Any,
    evaluation_time: str | None,
    trusted_time_source: str | None = None,
) -> TrustVerificationResult:
    """Verify bundle integrity plus independent cryptographic provenance."""
    from batteryos.attestation.canonicalization import compute_evidence_digest
    from batteryos.attestation.models import EvidenceBundle
    from batteryos.attestation.validation import validate_evidence_bundle

    if not isinstance(bundle, EvidenceBundle):
        return TrustVerificationResult(
            valid=False,
            integrity_verified=False,
            signature_verified=False,
            authenticity_verified=False,
            authorization_granted=False,
            reason_codes=(TRUST_REASON_ARTIFACT_MODIFIED,),
            issues=(
                _issue(
                    TRUST_REASON_ARTIFACT_MODIFIED,
                    "evidence_bundle",
                    "evidence provenance requires an EvidenceBundle",
                ),
            ),
        )
    digest = compute_evidence_digest(bundle)
    bundle_validation = validate_evidence_bundle(bundle, expected_digest=digest)
    result = verify_artifact_provenance(
        envelope,
        artifact_kind="evidence_bundle",
        artifact_id=bundle.bundle_id,
        artifact_digest=digest,
        trust_store=trust_store,
        evaluation_time=evaluation_time,
        trusted_time_source=trusted_time_source,
    )
    if bundle_validation.valid and bundle_validation.integrity_verified:
        return result
    return replace(
        result,
        valid=False,
        integrity_verified=False,
        authenticity_verified=False,
        reason_codes=tuple(
            dict.fromkeys((*result.reason_codes, TRUST_REASON_ARTIFACT_MODIFIED))
        ),
        issues=tuple((*result.issues, *bundle_validation.issues)),
    )


def sign_trusted_time(
    *,
    timestamp: str,
    provider: SignatureProvider,
    source_id: str = "synthetic-clock-1",
    source_kind: str = "synthetic_test_clock",
    metadata: dict[str, Any] | None = None,
    expires_at: str | None = None,
) -> TrustedTimeRecord:
    """Wrap a deterministic time claim in independently verifiable signature evidence."""
    if source_kind not in TRUSTED_TIME_SOURCE_KINDS:
        raise ValueError("unsupported trusted-time source_kind")
    record = TrustedTimeRecord(
        source_id=source_id,
        timestamp=timestamp,
        source_kind=source_kind,
        metadata=metadata or {},
    )
    digest = sha256_canonical(record.time_claim_dict())
    envelope = create_signature_envelope(
        provider=provider,
        artifact_kind="trusted_time",
        artifact_id=source_id,
        artifact_digest=digest,
        issued_at=timestamp,
        expires_at=expires_at,
        scope=SIGNATURE_SCOPE_TRUSTED_TIME,
        metadata={"source_kind": source_kind},
    )
    return replace(record, provenance=envelope)


def verify_trusted_time(
    record: Any,
    *,
    trust_store: Any,
    expected_evaluation_time: str | None = None,
) -> TrustVerificationResult:
    """Verify signed time evidence; caller-provided timestamps alone are insufficient."""
    reasons: list[str] = []
    issues: list[TelemetryIssue] = []
    if record is None:
        return TrustVerificationResult(
            valid=False,
            reason_codes=(TRUST_REASON_TRUSTED_TIME_MISSING,),
            issues=(
                _issue(
                    TRUST_REASON_TRUSTED_TIME_MISSING,
                    "trusted_time",
                    "signed trusted-time evidence is required",
                ),
            ),
        )
    if isinstance(record, TrustedTimeRecord):
        model = record
    elif isinstance(record, Mapping):
        try:
            metadata = record.get("metadata", {})
            model = TrustedTimeRecord(
                source_id=record.get("source_id"),
                timestamp=record.get("timestamp"),
                source_kind=record.get("source_kind", "synthetic_test_clock"),
                provenance=record.get("provenance"),
                metadata=dict(metadata) if isinstance(metadata, Mapping) else {},
            )
        except Exception:
            return TrustVerificationResult(
                valid=False,
                reason_codes=(TRUST_REASON_TRUSTED_TIME_INVALID,),
                issues=(
                    _issue(
                        TRUST_REASON_TRUSTED_TIME_INVALID,
                        "trusted_time",
                        "trusted-time record could not be constructed",
                    ),
                ),
            )
    else:
        return TrustVerificationResult(
            valid=False,
            reason_codes=(TRUST_REASON_TRUSTED_TIME_INVALID,),
            issues=(
                _issue(
                    TRUST_REASON_TRUSTED_TIME_INVALID,
                    "trusted_time",
                    "trusted-time record must be a TrustedTimeRecord or mapping",
                ),
            ),
        )
    if not bounded_text(model.source_id, maximum=128):
        reasons.append(TRUST_REASON_TRUSTED_TIME_SOURCE_INVALID)
        issues.append(
            _issue(
                TRUST_REASON_TRUSTED_TIME_SOURCE_INVALID,
                "trusted_time.source_id",
                "source_id must be a bounded identifier",
            )
        )
    if model.source_kind not in TRUSTED_TIME_SOURCE_KINDS:
        reasons.append(TRUST_REASON_TRUSTED_TIME_SOURCE_INVALID)
        issues.append(
            _issue(
                TRUST_REASON_TRUSTED_TIME_SOURCE_INVALID,
                "trusted_time.source_kind",
                "trusted-time source_kind is not allowed",
            )
        )
    record_moment = timestamp_moment(model.timestamp)
    if record_moment is None:
        reasons.append(TRUST_REASON_TRUSTED_TIME_INVALID)
        issues.append(
            _issue(
                TRUST_REASON_TRUSTED_TIME_INVALID,
                "trusted_time.timestamp",
                "timestamp must be timezone-aware ISO-8601",
            )
        )
    if expected_evaluation_time is not None:
        expected_moment = timestamp_moment(expected_evaluation_time)
        if expected_moment is None:
            reasons.append(TRUST_REASON_TIME_INCONSISTENT)
            issues.append(
                _issue(
                    TRUST_REASON_TIME_INCONSISTENT,
                    "evaluation_time",
                    "evaluation_time must be timezone-aware ISO-8601",
                )
            )
        elif record_moment is not None and record_moment != expected_moment:
            reasons.append(TRUST_REASON_TRUSTED_TIME_MISMATCH)
            issues.append(
                _issue(
                    TRUST_REASON_TRUSTED_TIME_MISMATCH,
                    "evaluation_time",
                    "evaluation_time must match signed trusted-time evidence",
                )
            )
    if model.provenance is None:
        reasons.append(TRUST_REASON_TRUSTED_TIME_INVALID)
        issues.append(
            _issue(
                TRUST_REASON_TRUSTED_TIME_INVALID,
                "trusted_time.provenance",
                "trusted-time evidence has no signature envelope",
            )
        )
        return TrustVerificationResult(
            valid=False,
            reason_codes=tuple(dict.fromkeys(reasons)),
            issues=tuple(issues),
            trusted_time_source=model.source_kind,
        )
    digest = sha256_canonical(model.time_claim_dict())
    verified = verify_artifact_provenance(
        model.provenance,
        artifact_kind="trusted_time",
        artifact_id=model.source_id,
        artifact_digest=digest,
        trust_store=trust_store,
        evaluation_time=model.timestamp,
        scope=SIGNATURE_SCOPE_TRUSTED_TIME,
        trusted_time_source=model.source_kind,
    )
    combined_reasons = tuple(dict.fromkeys((*reasons, *verified.reason_codes)))
    combined_issues = tuple((*issues, *verified.issues))
    valid = not reasons and verified.valid
    return replace(
        verified,
        valid=valid,
        authenticity_verified=valid,
        reason_codes=combined_reasons,
        issues=combined_issues,
        trusted_time_source=model.source_kind,
        metadata={
            **dict(verified.metadata),
            "source_id": model.source_id,
            "evaluation_time": model.timestamp,
            "clock_trust_scope": "signed_offline_time_evidence",
        },
    )
