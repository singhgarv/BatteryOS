"""Deterministic canonical JSON, report IDs and digests for R3.6 reports."""

from collections.abc import Mapping
from dataclasses import replace
import hashlib
import json
from typing import Any

from batteryos.reporting.r3_models import R3AcquisitionReport


def r3_report_payload(value: Any) -> dict[str, Any]:
    if isinstance(value, R3AcquisitionReport):
        payload = value.to_dict()
    elif isinstance(value, Mapping):
        payload = dict(value)
    else:
        raise TypeError("report value must be an R3AcquisitionReport or mapping")
    payload.pop("report_id", None)
    payload.pop("report_digest", None)
    return payload


def canonical_r3_report_text(value: Any) -> str:
    payload = r3_report_payload(value)
    payload = {key: _normalize(payload[key]) for key in sorted(payload)}
    return json.dumps(
        payload,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _normalize(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _normalize(value[key]) for key in sorted(value, key=str)}
    if isinstance(value, (list, tuple)):
        return [_normalize(item) for item in value]
    return value


def compute_r3_report_digest(value: Any) -> str:
    return hashlib.sha256(canonical_r3_report_text(value).encode("utf-8")).hexdigest()


def r3_report_id_for_digest(digest: str) -> str:
    if not isinstance(digest, str) or len(digest) != 64:
        raise ValueError("digest must be a 64-character SHA-256 hex string")
    return "r3_report_" + digest[:24]


def seal_r3_acquisition_report(report: R3AcquisitionReport) -> R3AcquisitionReport:
    if not isinstance(report, R3AcquisitionReport):
        raise TypeError("report must be an R3AcquisitionReport")
    digest = compute_r3_report_digest(report)
    return replace(
        report,
        report_id=r3_report_id_for_digest(digest),
        report_digest=digest,
    )
