"""Timestamp generation for acquisition snapshots (Phase 4)."""

from datetime import datetime, timezone
from typing import Any, Callable


def utc_now_iso() -> str:
    """Return the current UTC time as an ISO-8601 ``Z`` timestamp."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def normalize_timestamp(value: Any) -> tuple[str | None, str | None]:
    """Normalize an injected timestamp to canonical UTC ISO-8601.

    Returns ``(timestamp, None)`` on success or ``(None, reason)`` when the value
    cannot be interpreted. Invalid timestamps are reported, never invented.
    """
    if isinstance(value, datetime):
        moment = value if value.tzinfo is not None else value.replace(tzinfo=timezone.utc)
        try:
            return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"), None
        except (ValueError, OverflowError):
            return None, "timestamp datetime could not be normalized"
    if not isinstance(value, str) or not value.strip():
        return None, "timestamp must be a non-empty ISO-8601 string or datetime"
    text = value.strip()
    if "T" not in text and "t" not in text and " " not in text:
        return None, "timestamp must include a time component"
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (ValueError, OverflowError, TypeError):
        return None, "timestamp is not valid ISO-8601"
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    try:
        return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"), None
    except (ValueError, OverflowError):
        return None, "timestamp offset could not be normalized"


TimestampProvider = Callable[[], Any]
