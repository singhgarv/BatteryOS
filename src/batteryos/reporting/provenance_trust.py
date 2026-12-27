"""R2.3 provenance trust boundary for externally supplied evidence.

Trust concepts are distinct: ``external_claim`` is a label supplied by a caller
or fixture/JSON file; ``validated_classification`` means the integration layer
validated/classified the claim but did not authenticate its origin; reserved
``trusted_host_observation`` requires a future independently attested producer
and is unavailable in R2.3. No public trusted boolean or ordinary metadata value
can establish host observation.
"""

from collections.abc import Mapping
from dataclasses import dataclass, fields, is_dataclass, replace
from typing import Any

TRUST_LEVEL_UNAVAILABLE = "unavailable"
TRUST_LEVEL_EXTERNAL_CLAIM = "external_claim"
TRUST_LEVEL_VALIDATED_CLASSIFICATION = "validated_classification"
TRUST_LEVEL_TRUSTED_HOST_ATTESTATION = "trusted_host_observation"
TRUST_LEVELS = (
    TRUST_LEVEL_UNAVAILABLE,
    TRUST_LEVEL_EXTERNAL_CLAIM,
    TRUST_LEVEL_VALIDATED_CLASSIFICATION,
    TRUST_LEVEL_TRUSTED_HOST_ATTESTATION,
)
ATTESTATION_STATUS_UNAVAILABLE = "unavailable"

HOST_CLAIM_CODE = "provenance.host_observed_forbidden"
ATTESTATION_CLAIM_CODE = "provenance.attestation_claim_forbidden"
VALIDATION_CLAIM_CODE = "provenance.validation_claim_forbidden"
KERNEL_CLAIM_CODE = "provenance.unverified_kernel_reported"
FORBIDDEN_CLAIM_CODES = frozenset(
    {HOST_CLAIM_CODE, ATTESTATION_CLAIM_CODE, VALIDATION_CLAIM_CODE}
)
TRUST_NOTE = (
    "R2.3: externally supplied evidence is an unverified claim; no trusted "
    "host-observation producer attestation is available; hardware_validated "
    "remains false."
)

_HOST_CLAIM_KEYS = frozenset(
    {"host_observed", "hardware_observed", "host_access_performed", "hardware_access_performed"}
)
_ATTESTATION_CLAIM_KEYS = frozenset(
    {"trusted", "trusted_host_observation", "trusted_host_attestation", "attestation_verified", "host_trusted"}
)
_VALIDATION_CLAIM_KEYS = frozenset({"hardware_validated"})
_HOST_CLAIM_TOKENS = frozenset(
    {"host_observed", "trusted_host_observation", "trusted_host_attestation"}
)
_SAFE_FALSE_STRINGS = frozenset(
    {"", "false", "0", "no", "none", "null", "unavailable", "unverified", "not_attested", "external_claim"}
)
_KERNEL_CLAIM_TOKEN = "kernel_reported"
_SANITIZED_KERNEL_CLASS = "unknown"
_MAX_SCAN_DEPTH = 64
_MAX_SCAN_NODES = 100000
MAX_TRUST_DIAGNOSTIC_CLAIMS = 64


@dataclass(frozen=True)
class ClaimFinding:
    """One provenance claim found in externally supplied evidence."""

    code: str
    path: str
    claim: Any
    message: str

    def to_dict(self) -> dict[str, Any]:
        return {"code": self.code, "path": self.path, "claim": self.claim, "message": self.message}


def _claim_text(value: Any) -> str:
    text = value if isinstance(value, str) else repr(value)
    return text if len(text) <= 160 else text[:157] + "..."


def _is_truthy_claim(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().casefold() not in _SAFE_FALSE_STRINGS
    if isinstance(value, Mapping):
        return bool(value)
    if isinstance(value, (list, tuple, set, frozenset)):
        return bool(value)
    return bool(value)


def _child_path(path: str, key: Any) -> str:
    key_text = key if isinstance(key, str) else repr(key)
    return f"{path}.{key_text}" if path else key_text


def _scan(
    value: Any,
    *,
    path: str,
    findings: list[ClaimFinding],
    seen: set[int],
    state: dict[str, int],
) -> None:
    state["nodes"] += 1
    if state["nodes"] > _MAX_SCAN_NODES or state["depth"] > _MAX_SCAN_DEPTH:
        return
    if isinstance(value, str):
        folded = value.strip().casefold()
        if folded in _HOST_CLAIM_TOKENS:
            findings.append(
                ClaimFinding(
                    HOST_CLAIM_CODE,
                    path,
                    value,
                    "host-observation/attestation token is forbidden in external evidence",
                )
            )
        elif folded == _KERNEL_CLAIM_TOKEN:
            findings.append(
                ClaimFinding(
                    KERNEL_CLAIM_CODE,
                    path,
                    value,
                    "externally supplied kernel_reported claim is unverified and is quarantined as unknown",
                )
            )
        return
    if isinstance(value, Mapping):
        identity = id(value)
        if identity in seen:
            return
        seen.add(identity)
        state["depth"] += 1
        try:
            for key, item in value.items():
                child = _child_path(path, key)
                key_folded = key.strip().casefold() if isinstance(key, str) else ""
                if key_folded in _HOST_CLAIM_KEYS and _is_truthy_claim(item):
                    findings.append(
                        ClaimFinding(
                            HOST_CLAIM_CODE,
                            child,
                            item,
                            "host-observation claim is forbidden in external evidence",
                        )
                    )
                elif key_folded in _ATTESTATION_CLAIM_KEYS and _is_truthy_claim(item):
                    findings.append(
                        ClaimFinding(
                            ATTESTATION_CLAIM_CODE,
                            child,
                            item,
                            "trusted-attestation claim is forbidden in external evidence",
                        )
                    )
                elif key_folded in _VALIDATION_CLAIM_KEYS and _is_truthy_claim(item):
                    findings.append(
                        ClaimFinding(
                            VALIDATION_CLAIM_CODE,
                            child,
                            item,
                            "hardware-validation claim is forbidden in external evidence",
                        )
                    )
                elif key_folded == _KERNEL_CLAIM_TOKEN:
                    findings.append(
                        ClaimFinding(
                            KERNEL_CLAIM_CODE,
                            child,
                            _KERNEL_CLAIM_TOKEN,
                            "externally supplied kernel_reported key is unverified and is quarantined as unknown",
                        )
                    )
                _scan(item, path=child, findings=findings, seen=seen, state=state)
        finally:
            state["depth"] -= 1
            seen.remove(identity)
        return
    if isinstance(value, (list, tuple)):
        identity = id(value)
        if identity in seen:
            return
        seen.add(identity)
        state["depth"] += 1
        try:
            for index, item in enumerate(value):
                _scan(
                    item,
                    path=f"{path}[{index}]",
                    findings=findings,
                    seen=seen,
                    state=state,
                )
        finally:
            state["depth"] -= 1
            seen.remove(identity)
        return
    if is_dataclass(value) and not isinstance(value, type):
        identity = id(value)
        if identity in seen:
            return
        seen.add(identity)
        state["depth"] += 1
        try:
            for data_field in fields(value):
                child = f"{path}.{data_field.name}"
                item = getattr(value, data_field.name)
                field_folded = data_field.name.strip().casefold()
                if field_folded in _HOST_CLAIM_KEYS and _is_truthy_claim(item):
                    findings.append(
                        ClaimFinding(
                            HOST_CLAIM_CODE,
                            child,
                            item,
                            "host-observation field is forbidden in external evidence",
                        )
                    )
                elif field_folded in _ATTESTATION_CLAIM_KEYS and _is_truthy_claim(item):
                    findings.append(
                        ClaimFinding(
                            ATTESTATION_CLAIM_CODE,
                            child,
                            item,
                            "trusted-attestation field is forbidden in external evidence",
                        )
                    )
                elif field_folded in _VALIDATION_CLAIM_KEYS and _is_truthy_claim(item):
                    findings.append(
                        ClaimFinding(
                            VALIDATION_CLAIM_CODE,
                            child,
                            item,
                            "hardware-validation field is forbidden in external evidence",
                        )
                    )
                elif field_folded == _KERNEL_CLAIM_TOKEN:
                    findings.append(
                        ClaimFinding(
                            KERNEL_CLAIM_CODE,
                            child,
                            _KERNEL_CLAIM_TOKEN,
                            "externally supplied kernel_reported field is unverified and is quarantined as unknown",
                        )
                    )
                _scan(
                    item,
                    path=child,
                    findings=findings,
                    seen=seen,
                    state=state,
                )
        finally:
            state["depth"] -= 1
            seen.remove(identity)


def inspect_external_claims(
    value: Any,
    *,
    path: str = "evidence",
) -> tuple[ClaimFinding, ...]:
    """Return deterministic forbidden-claim and unverified-kernel findings."""
    findings: list[ClaimFinding] = []
    _scan(
        value,
        path=path,
        findings=findings,
        seen=set(),
        state={"depth": 0, "nodes": 0},
    )
    unique: dict[tuple[str, str, str], ClaimFinding] = {}
    for finding in findings:
        key = (finding.code, finding.path, _claim_text(finding.claim))
        unique.setdefault(key, finding)
    return tuple(unique[key] for key in sorted(unique))


def forbidden_claim_findings(
    findings: tuple[ClaimFinding, ...] | list[ClaimFinding],
) -> tuple[ClaimFinding, ...]:
    return tuple(f for f in findings if f.code in FORBIDDEN_CLAIM_CODES)


def kernel_claim_findings(
    findings: tuple[ClaimFinding, ...] | list[ClaimFinding],
) -> tuple[ClaimFinding, ...]:
    return tuple(f for f in findings if f.code == KERNEL_CLAIM_CODE)


def sanitize_kernel_reported_claims(
    value: Any,
    *,
    path: str = "evidence",
) -> tuple[Any, tuple[ClaimFinding, ...]]:
    """Deep-copy ``value`` while replacing exact kernel_reported claims with unknown."""
    findings: list[ClaimFinding] = []
    seen: set[int] = set()

    def _clean(item: Any, item_path: str, depth: int) -> Any:
        if depth > _MAX_SCAN_DEPTH:
            return item
        if isinstance(item, str):
            if item.strip().casefold() == _KERNEL_CLAIM_TOKEN:
                findings.append(
                    ClaimFinding(
                        KERNEL_CLAIM_CODE,
                        item_path,
                        "kernel_reported",
                        "externally supplied kernel_reported claim is unverified and was quarantined as unknown",
                    )
                )
                return _SANITIZED_KERNEL_CLASS
            return item
        if isinstance(item, Mapping):
            identity = id(item)
            if identity in seen:
                return "unknown"
            seen.add(identity)
            result: dict[Any, Any] = {}
            try:
                for key, child in item.items():
                    child_path = _child_path(item_path, key)
                    new_key = key
                    if isinstance(key, str) and key.strip().casefold() == _KERNEL_CLAIM_TOKEN:
                        findings.append(
                            ClaimFinding(
                                KERNEL_CLAIM_CODE,
                                child_path,
                                "kernel_reported",
                                "externally supplied kernel_reported key is unverified and was quarantined as unknown",
                            )
                        )
                        new_key = "unknown"
                    result[new_key] = _clean(child, child_path, depth + 1)
            finally:
                seen.remove(identity)
            return result
        if isinstance(item, list):
            identity = id(item)
            if identity in seen:
                return []
            seen.add(identity)
            try:
                return [
                    _clean(child, f"{item_path}[{index}]", depth + 1)
                    for index, child in enumerate(item)
                ]
            finally:
                seen.remove(identity)
        if isinstance(item, tuple):
            return tuple(
                _clean(child, f"{item_path}[{index}]", depth + 1)
                for index, child in enumerate(item)
            )
        if is_dataclass(item) and not isinstance(item, type):
            identity = id(item)
            if identity in seen:
                return item
            seen.add(identity)
            try:
                field_defs = tuple(fields(item))
                has_kernel_field = any(
                    data_field.name.strip().casefold() == _KERNEL_CLAIM_TOKEN
                    for data_field in field_defs
                )
                if has_kernel_field:
                    renamed: dict[str, Any] = {}
                    for data_field in field_defs:
                        child_path = _child_path(item_path, data_field.name)
                        key = data_field.name
                        if data_field.name.strip().casefold() == _KERNEL_CLAIM_TOKEN:
                            findings.append(
                                ClaimFinding(
                                    KERNEL_CLAIM_CODE,
                                    child_path,
                                    "kernel_reported",
                                    "externally supplied kernel_reported field is unverified and was quarantined as unknown",
                                )
                            )
                            key = "unknown"
                        original = getattr(item, data_field.name)
                        renamed[key] = _clean(original, child_path, depth + 1)
                    return renamed
                updates: dict[str, Any] = {}
                for data_field in field_defs:
                    child_path = _child_path(item_path, data_field.name)
                    original = getattr(item, data_field.name)
                    cleaned = _clean(original, child_path, depth + 1)
                    if cleaned is not original:
                        updates[data_field.name] = cleaned
                if not updates:
                    return item
                try:
                    return replace(item, **updates)
                except Exception:
                    return item
            finally:
                seen.remove(identity)
        return item

    sanitized = _clean(value, path, 0)
    unique: dict[tuple[str, str, str], ClaimFinding] = {}
    for finding in findings:
        key = (finding.code, finding.path, _claim_text(finding.claim))
        unique.setdefault(key, finding)
    return sanitized, tuple(unique[key] for key in sorted(unique))


def _base_trust_summary() -> dict[str, Any]:
    return {
        "trust_level": TRUST_LEVEL_EXTERNAL_CLAIM,
        "classification_status": TRUST_LEVEL_VALIDATED_CLASSIFICATION,
        "attestation_status": ATTESTATION_STATUS_UNAVAILABLE,
        "trusted_host_observation": False,
        "hardware_observed": False,
        "host_access_performed": False,
        "hardware_access_performed": False,
        "hardware_validated": False,
        "trusted_host_attestation_available": False,
        "source_note": TRUST_NOTE,
    }


def build_external_trust_summary(
    findings: tuple[ClaimFinding, ...] | list[ClaimFinding] = (),
    *,
    input_kind: str | None = None,
) -> dict[str, Any]:
    """Build an explicit external-claim trust block with no trusted host proof."""
    kernel = kernel_claim_findings(findings)
    unverified: list[dict[str, Any]] = []
    for finding in sorted(kernel, key=lambda item: (item.path, _claim_text(item.claim))):
        unverified.append(
            {
                "path": finding.path,
                "claimed_provenance": _claim_text(finding.claim),
                "treatment": "quarantined_as_unknown",
            }
        )
    summary = _base_trust_summary()
    if input_kind is not None:
        summary["input_kind"] = input_kind
    truncated = len(unverified) > MAX_TRUST_DIAGNOSTIC_CLAIMS
    summary.update(
        {
            "claimed_kernel_reported": bool(unverified),
            "quarantined_kernel_reported": bool(unverified),
            "original_claimed_provenance_classes": (
                ["kernel_reported"] if unverified else []
            ),
            "unverified_claim_count": len(unverified),
            "unverified_claims_truncated": truncated,
            "unverified_claims": unverified[:MAX_TRUST_DIAGNOSTIC_CLAIMS],
        }
    )
    return summary


def unavailable_trust_summary(reason: str | None = None) -> dict[str, Any]:
    """Trust block for invalid/unavailable evidence (no host claim is accepted)."""
    summary = _base_trust_summary()
    summary.update(
        {
            "trust_level": TRUST_LEVEL_UNAVAILABLE,
            "classification_status": TRUST_LEVEL_UNAVAILABLE,
            "claimed_kernel_reported": False,
            "quarantined_kernel_reported": False,
            "original_claimed_provenance_classes": [],
            "unverified_claim_count": 0,
            "unverified_claims_truncated": False,
            "unverified_claims": [],
        }
    )
    if reason is not None:
        summary["reason"] = reason
    return summary


def combine_trust_summaries(
    parts: Mapping[str, Mapping[str, Any] | None],
) -> dict[str, Any]:
    """Aggregate several untrusted evidence trust blocks when present."""
    available: list[tuple[str, Mapping[str, Any]]] = [
        (label, summary)
        for label, summary in parts.items()
        if isinstance(summary, Mapping)
    ]
    if not available:
        return unavailable_trust_summary("no evidence trust metadata was available")
    merged: list[dict[str, Any]] = []
    claimed = False
    for label, summary in sorted(available, key=lambda item: item[0]):
        if (
            summary.get("claimed_kernel_reported") is True
            or summary.get("quarantined_kernel_reported") is True
        ):
            claimed = True
        claims = summary.get("unverified_claims")
        if isinstance(claims, list):
            for claim in claims:
                if not isinstance(claim, Mapping):
                    continue
                record = dict(claim)
                record["path"] = f"{label}:{record.get('path', '')}"
                merged.append(record)
    merged.sort(
        key=lambda item: (
            str(item.get("path", "")),
            str(item.get("claimed_provenance", "")),
        )
    )
    summary = _base_trust_summary()
    truncated = len(merged) > MAX_TRUST_DIAGNOSTIC_CLAIMS
    claimed = claimed or bool(merged)
    summary.update(
        {
            "claimed_kernel_reported": claimed,
            "quarantined_kernel_reported": claimed,
            "original_claimed_provenance_classes": (
                ["kernel_reported"] if claimed else []
            ),
            "unverified_claim_count": max(len(merged), 1 if claimed else 0),
            "unverified_claims_truncated": truncated,
            "unverified_claims": merged[:MAX_TRUST_DIAGNOSTIC_CLAIMS],
            "evidence_item_count": len(available),
        }
    )
    return summary
