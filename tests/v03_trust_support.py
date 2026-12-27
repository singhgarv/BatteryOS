"""Synthetic V0.3 test keys and provenance fixtures confined to tests."""

from batteryos.attestation.canonicalization import compute_evidence_digest
from batteryos.reporting.r3_canonical import compute_r3_report_digest
from batteryos.trust import (
    HmacSha256Signer,
    TrustedKey,
    TrustedKeyStore,
    sign_artifact_provenance,
    sign_evidence_bundle,
    sign_trusted_time,
)
from batteryos.validation_readiness.canonical import compute_readiness_digest

SYNTHETIC_TEST_KEY_ID = "v03-synthetic-test-key-001"
SYNTHETIC_TEST_SIGNER_IDENTITY = "v03-synthetic-test-signer"
SYNTHETIC_TEST_KEY_MATERIAL = (
    b"batteryos-v03-synthetic-test-only-key-material-0001"
)


def synthetic_test_key(
    *,
    key_id: str = SYNTHETIC_TEST_KEY_ID,
    signer_identity: str = SYNTHETIC_TEST_SIGNER_IDENTITY,
    status: str = "active",
) -> TrustedKey:
    return TrustedKey(
        key_id=key_id,
        signer_identity=signer_identity,
        secret=SYNTHETIC_TEST_KEY_MATERIAL,
        status=status,
    )


def synthetic_test_signer(key: TrustedKey | None = None) -> HmacSha256Signer:
    key = key or synthetic_test_key()
    return HmacSha256Signer(
        key_id=key.key_id,
        signer_identity=key.signer_identity,
        secret=key.secret,
    )


def synthetic_test_store(keys: tuple[TrustedKey, ...] | list[TrustedKey] | None = None) -> TrustedKeyStore:
    return TrustedKeyStore(tuple(keys) if keys is not None else (synthetic_test_key(),))


def sign_test_evidence(
    bundle,
    *,
    signer: HmacSha256Signer | None = None,
    issued_at: str,
    expires_at: str | None = None,
):
    return sign_evidence_bundle(
        bundle,
        provider=signer or synthetic_test_signer(),
        issued_at=issued_at,
        expires_at=expires_at,
    )


def sign_test_report(
    report,
    *,
    signer: HmacSha256Signer | None = None,
    issued_at: str,
    expires_at: str | None = None,
):
    return sign_artifact_provenance(
        provider=signer or synthetic_test_signer(),
        artifact_kind="r3_acquisition_report",
        artifact_id=report.report_id,
        artifact_digest=compute_r3_report_digest(report),
        issued_at=issued_at,
        expires_at=expires_at,
    )


def sign_test_readiness(
    assessment,
    *,
    signer: HmacSha256Signer | None = None,
    issued_at: str,
    expires_at: str | None = None,
):
    return sign_artifact_provenance(
        provider=signer or synthetic_test_signer(),
        artifact_kind="validation_readiness_assessment",
        artifact_id=assessment.assessment_id,
        artifact_digest=compute_readiness_digest(assessment),
        issued_at=issued_at,
        expires_at=expires_at,
    )


def sign_test_trusted_time(
    timestamp: str,
    *,
    signer: HmacSha256Signer | None = None,
    source_id: str = "v03-synthetic-test-clock-1",
    source_kind: str = "synthetic_test_clock",
):
    return sign_trusted_time(
        timestamp=timestamp,
        provider=signer or synthetic_test_signer(),
        source_id=source_id,
        source_kind=source_kind,
    )


def build_execution_provenance(assessment, report, bundle, *, issued_at: str, expires_at: str):
    key = synthetic_test_key()
    signer = synthetic_test_signer(key)
    return {
        "trust_store": synthetic_test_store((key,)),
        "provenance_envelopes": (
            sign_test_evidence(
                bundle, signer=signer, issued_at=issued_at, expires_at=expires_at
            ),
            sign_test_report(
                report, signer=signer, issued_at=issued_at, expires_at=expires_at
            ),
            sign_test_readiness(
                assessment, signer=signer, issued_at=issued_at, expires_at=expires_at
            ),
        ),
        "trusted_time": sign_test_trusted_time(issued_at, signer=signer),
        "signer": signer,
        "key": key,
    }
