"""Canonical JSON, SHA-256, HMAC and timestamp helpers for V0.3 trust objects."""

from collections.abc import Mapping
from datetime import datetime, timezone
import hashlib
import hmac
import json
import re
from typing import Any

DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
SIGNATURE_PATTERN = re.compile(r"^[0-9a-f]{64}$")
MAX_TRUST_TEXT = 512


def _normalize(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _normalize(value[key]) for key in sorted(value, key=str)}
    if isinstance(value, (list, tuple)):
        return [_normalize(item) for item in value]
    return value


def canonical_json_text(value: Any) -> str:
    normalized = _normalize(value)
    return json.dumps(
        normalized,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def canonical_bytes(value: Any) -> bytes:
    return canonical_json_text(value).encode("utf-8")


def sha256_canonical(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def timestamp_moment(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.strip() or len(value) > 128:
        return None
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def bounded_text(value: Any, *, maximum: int = MAX_TRUST_TEXT) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and len(value) <= maximum
        and not any(ord(char) < 32 for char in value)
    )


def valid_digest(value: Any) -> bool:
    return isinstance(value, str) and DIGEST_PATTERN.match(value) is not None


def valid_signature_text(value: Any) -> bool:
    return isinstance(value, str) and SIGNATURE_PATTERN.match(value) is not None


def hmac_sha256_hex(secret: bytes, payload: bytes) -> str:
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


def verify_hmac_sha256(secret: bytes, payload: bytes, signature: str) -> bool:
    if not isinstance(signature, str):
        return False
    expected = hmac_sha256_hex(secret, payload)
    return hmac.compare_digest(expected, signature)
