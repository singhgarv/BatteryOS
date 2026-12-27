"""Deterministic canonical JSON, readiness IDs and digests for R3.7 results."""

from collections.abc import Mapping
from dataclasses import replace
import hashlib
import json
from typing import Any

from batteryos.validation_readiness.models import ValidationReadinessAssessment
from batteryos.validation_readiness.reasons import READINESS_ID_PREFIX


def readiness_payload(value: Any) -> dict[str, Any]:
    """Return assessment payload excluding deterministic identity/digest fields."""
    if isinstance(value, ValidationReadinessAssessment):
        payload = value.to_dict()
    elif isinstance(value, Mapping):
        payload = dict(value)
    else:
        raise TypeError(
            "assessment value must be a ValidationReadinessAssessment or mapping"
        )
    payload.pop("assessment_id", None)
    payload.pop("assessment_digest", None)
    return payload


def _normalize(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _normalize(value[key]) for key in sorted(value, key=str)}
    if isinstance(value, (list, tuple)):
        return [_normalize(item) for item in value]
    return value


def canonical_readiness_text(value: Any) -> str:
    """Compact sorted-key ASCII canonical JSON over readiness content."""
    payload = readiness_payload(value)
    normalized = {key: _normalize(payload[key]) for key in sorted(payload)}
    return json.dumps(
        normalized,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def compute_readiness_digest(value: Any) -> str:
    """Return SHA-256 hex digest of canonical readiness content."""
    return hashlib.sha256(canonical_readiness_text(value).encode("utf-8")).hexdigest()


def readiness_id_for_digest(digest: str) -> str:
    """Return deterministic readiness identifier derived from a SHA-256 digest."""
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(char not in "0123456789abcdef" for char in digest)
    ):
        raise ValueError("digest must be a 64-character lowercase SHA-256 hex string")
    return READINESS_ID_PREFIX + digest[:24]


def seal_readiness_assessment(
    assessment: ValidationReadinessAssessment,
) -> ValidationReadinessAssessment:
    """Return a copy with deterministic assessment ID and digest."""
    if not isinstance(assessment, ValidationReadinessAssessment):
        raise TypeError("assessment must be a ValidationReadinessAssessment")
    digest = compute_readiness_digest(assessment)
    return replace(
        assessment,
        assessment_id=readiness_id_for_digest(digest),
        assessment_digest=digest,
    )
