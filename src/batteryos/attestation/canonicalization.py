"""Deterministic canonical JSON and SHA-256 integrity for synthetic evidence."""

from collections.abc import Mapping
from dataclasses import replace
import hashlib
import json
from typing import Any

from batteryos.attestation.models import EvidenceBundle


def canonical_json_text(value: Any) -> str:
    if isinstance(value, EvidenceBundle):
        payload = value.without_digest_dict()
    elif isinstance(value, Mapping):
        payload = dict(value)
        payload.pop("digest", None)
    elif hasattr(value, "to_dict"):
        payload = value.to_dict()
        if isinstance(payload, Mapping):
            payload = dict(payload)
            payload.pop("digest", None)
    else:
        raise TypeError("canonical evidence value must be a bundle or mapping")
    return json.dumps(
        payload,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def canonical_evidence_bytes(value: Any) -> bytes:
    return canonical_json_text(value).encode("utf-8")


def compute_evidence_digest(value: Any) -> str:
    return hashlib.sha256(canonical_evidence_bytes(value)).hexdigest()


def seal_evidence_bundle(bundle: EvidenceBundle) -> EvidenceBundle:
    if not isinstance(bundle, EvidenceBundle):
        raise TypeError("bundle must be an EvidenceBundle")
    return replace(bundle, digest=compute_evidence_digest(bundle))
