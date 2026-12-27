"""Strict validation for R3.2 offline acquisition policy/allowlist/approval."""

from collections.abc import Mapping
from datetime import datetime, timezone
import re
from typing import Any

from batteryos.acquisition_contract.validation import (
    _add_forbidden_claim_issues,
    _bounded_text,
    _parse_issues_strict,
    _parse_metadata,
)
from batteryos.acquisition_policy.models import (
    ACQUISITION_ALLOWLIST_KIND,
    ACQUISITION_APPROVAL_KIND,
    ACQUISITION_MODES,
    ACQUISITION_OPERATIONS,
    ACQUISITION_POLICY_KIND,
    ACQUISITION_POLICY_SCHEMA_VERSION,
    ACQUISITION_REQUEST_KIND,
    ALLOWLIST_FORMATS,
    APPROVAL_STATUSES,
    LIVE_MODES,
    SUPPORTED_POLICY_VERSIONS,
    AcquisitionAllowlist,
    AcquisitionAllowlistEntry,
    AcquisitionAllowlistValidationResult,
    AcquisitionApproval,
    AcquisitionApprovalValidationResult,
    AcquisitionPolicy,
    AcquisitionPolicySetValidationResult,
    AcquisitionPolicyValidationResult,
    AcquisitionRequest,
    AcquisitionRequestValidationResult,
)
from batteryos.integration.mappings import KNOWN_UNIT_NAMES
from batteryos.integration.validation import (
    _bounded_identifier,
    _finite_number,
    _strict_keys,
    _validate_source_root,
    _validate_timestamp,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue

MAX_POLICY_SECONDS = 1_000_000_000.0
MAX_POLICY_COUNT = 1_000_000
MAX_POLICY_METRICS = 256
MAX_POLICY_INTERFACES = 256
MAX_ALLOWLIST_ENTRIES = 1000
MAX_SCOPE_IDS = 256
_MAX_METRIC_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")
_MAX_INTERFACE_PATTERN = re.compile(r"^[A-Za-z][A-Za-z0-9_.:-]{0,127}$")

POLICY_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "policy_id",
        "policy_version",
        "allowed_modes",
        "allowed_device_kinds",
        "allowed_source_kinds",
        "allowed_metrics",
        "allowed_interfaces",
        "allowlist_ids",
        "allowed_source_roots",
        "min_sampling_interval_seconds",
        "max_sampling_interval_seconds",
        "max_session_duration_seconds",
        "max_measurements",
        "max_payload_bytes",
        "require_approval",
        "valid_from",
        "expires_at",
        "metadata",
        "read_only",
        "advisory_only",
        "execution_performed",
        "hardware_validated",
        "host_access_performed",
        "hardware_observed",
        "trusted_host_observation",
        "grants_hardware_access",
    }
)
ALLOWLIST_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "allowlist_id",
        "allowlist_version",
        "entries",
        "denied_interfaces",
        "metadata",
        "read_only",
        "advisory_only",
        "execution_performed",
        "hardware_validated",
        "host_access_performed",
        "hardware_observed",
        "trusted_host_observation",
        "grants_hardware_access",
    }
)
ALLOWLIST_ENTRY_KEYS = frozenset(
    {
        "interface_id",
        "metric",
        "device_scope",
        "source_scope",
        "expected_format",
        "expected_unit",
        "source_root",
        "source_paths",
        "denied",
        "metadata",
    }
)
APPROVAL_KEYS = frozenset(
    {
        "kind",
        "approval_id",
        "requested_operation",
        "policy_id",
        "policy_version",
        "issuing_authority",
        "created_at",
        "expires_at",
        "target_device_ids",
        "target_source_ids",
        "target_metrics",
        "target_interfaces",
        "status",
        "revoked",
        "revocation_state",
        "revoked_at",
        "revocation_reason",
        "metadata",
        "read_only",
        "advisory_only",
        "execution_performed",
        "hardware_validated",
        "host_access_performed",
        "hardware_observed",
        "trusted_host_observation",
        "grants_hardware_access",
    }
)
REQUEST_KEYS = frozenset(
    {
        "kind",
        "request_id",
        "operation",
        "mode",
        "device_id",
        "source_id",
        "device_kind",
        "source_kind",
        "metric",
        "interface_id",
        "requested_sampling_interval_seconds",
        "requested_session_duration_seconds",
        "requested_measurement_count",
        "requested_payload_bytes",
        "expected_format",
        "expected_unit",
        "policy_id",
        "policy_version",
        "request_timestamp",
        "metadata",
        "read_only",
        "advisory_only",
        "execution_performed",
        "hardware_validated",
        "host_access_performed",
        "hardware_observed",
        "trusted_host_observation",
        "grants_hardware_access",
    }
)
SAFETY_FLAGS = {
    "read_only": True,
    "advisory_only": True,
    "execution_performed": False,
    "hardware_validated": False,
    "host_access_performed": False,
    "hardware_observed": False,
    "trusted_host_observation": False,
    "grants_hardware_access": False,
}


def _issue(code: str, path: str, message: str, severity: str = "error") -> TelemetryIssue:
    return TelemetryIssue(code, severity, path, message)


def _dedupe_issues(issues: list[TelemetryIssue]) -> tuple[TelemetryIssue, ...]:
    unique: dict[tuple[str, str, str, str], TelemetryIssue] = {}
    for issue in issues:
        key = (issue.code, issue.severity, issue.path, issue.message)
        unique.setdefault(key, issue)
    return tuple(unique.values())


def _reason_codes(issues: tuple[TelemetryIssue, ...]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(issue.code for issue in issues))


def _timestamp_moment(value: str | None) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return None
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError, TypeError):
        return None


def _parse_string_tuple(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    code: str,
    label: str,
    pattern: re.Pattern[str] | None = None,
    max_length: int = 64,
    max_items: int = 256,
    allow_empty: bool = False,
    allowed_values: tuple[str, ...] | None = None,
) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)):
        issues.append(_issue(code, path, f"{label} must be a list of strings"))
        return ()
    if len(value) > max_items:
        issues.append(
            _issue(f"{code}.too_many", path, f"{label} exceeds {max_items} entries")
        )
        value = value[:max_items]
    parsed: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        item_path = f"{path}[{index}]"
        if allowed_values is not None:
            valid = isinstance(item, str) and item in allowed_values
        elif pattern is not None:
            valid = (
                isinstance(item, str)
                and len(item) <= max_length
                and pattern.match(item) is not None
            )
        else:
            valid = (
                isinstance(item, str)
                and bool(item.strip())
                and len(item) <= max_length
                and not any(ord(char) < 32 for char in item)
            )
        if not valid:
            issues.append(_issue(code, item_path, f"invalid {label} entry {item!r}"))
            continue
        if item in seen:
            issues.append(_issue(f"{code}.duplicate", item_path, f"duplicate {label} entry"))
            continue
        seen.add(item)
        parsed.append(item)
    if not parsed and not allow_empty:
        issues.append(_issue(f"{code}.empty", path, f"{label} must not be empty"))
    return tuple(parsed)


def _parse_identifier_tuple(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    code: str,
    label: str,
    allow_empty: bool = True,
    max_items: int = MAX_SCOPE_IDS,
) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        issues.append(_issue(code, path, f"{label} must be a list of identifiers"))
        return ()
    if len(value) > max_items:
        issues.append(
            _issue(f"{code}.too_many", path, f"{label} exceeds {max_items} entries")
        )
        value = value[:max_items]
    parsed: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        item_path = f"{path}[{index}]"
        if not _bounded_identifier(item):
            issues.append(
                _issue(code, item_path, f"{label} entries must be opaque bounded identifiers")
            )
            continue
        if item in seen:
            issues.append(_issue(f"{code}.duplicate", item_path, f"duplicate {label} entry"))
            continue
        seen.add(item)
        parsed.append(item)
    if not parsed and not allow_empty:
        issues.append(_issue(f"{code}.empty", path, f"{label} must not be empty"))
    return tuple(parsed)


def _parse_descriptive_roots(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    label: str,
    allow_empty: bool = True,
) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, (list, tuple)):
        issues.append(_issue("source.root_invalid", path, f"{label} must be a list of paths"))
        return ()
    if len(value) > MAX_SCOPE_IDS:
        issues.append(
            _issue("source.root_invalid", path, f"{label} exceeds {MAX_SCOPE_IDS} entries")
        )
        value = value[:MAX_SCOPE_IDS]
    parsed: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        item_path = f"{path}[{index}]"
        if not isinstance(item, str):
            issues.append(
                _issue("source.root_invalid", item_path, "path metadata must be text")
            )
            continue
        validated = _validate_source_root(item, item_path, issues)
        if validated is None:
            continue
        if validated in seen:
            issues.append(
                _issue("source.root_invalid.duplicate", item_path, "duplicate path metadata")
            )
            continue
        seen.add(validated)
        parsed.append(validated)
    if not parsed and not allow_empty:
        issues.append(_issue("source.root_invalid.empty", path, f"{label} must not be empty"))
    return tuple(parsed)


def _parse_positive_seconds(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    code: str,
    label: str,
    required: bool = True,
) -> float | None:
    if value is None:
        if required:
            issues.append(_issue(code, path, f"{label} must be explicitly supplied"))
        return None
    number = _finite_number(value)
    if number is None or number <= 0 or number > MAX_POLICY_SECONDS:
        issues.append(
            _issue(
                code,
                path,
                f"{label} must be a finite positive number within bounds",
            )
        )
        return None
    return number


def _parse_positive_count(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    code: str,
    label: str,
) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        issues.append(_issue(code, path, f"{label} must be an integer"))
        return None
    if value <= 0 or value > MAX_POLICY_COUNT:
        issues.append(
            _issue(code, path, f"{label} must be between 1 and {MAX_POLICY_COUNT}")
        )
        return None
    return value


def _check_safety_flags(raw: Mapping[str, Any], path: str, issues: list[TelemetryIssue]) -> None:
    for flag_name, expected in SAFETY_FLAGS.items():
        if flag_name in raw and raw.get(flag_name) is not expected:
            issues.append(
                _issue(
                    "safety.flag_invalid",
                    f"{path}.{flag_name}",
                    f"{flag_name} must be {expected!r}",
                )
            )


def _validate_policy_payload(
    payload: Any, *, path: str = "policy"
) -> AcquisitionPolicyValidationResult:
    if isinstance(payload, AcquisitionPolicy):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return AcquisitionPolicyValidationResult(
            False,
            None,
            (_issue("policy.invalid_structure", path, "policy must be an object"),),
        )
    issues: list[TelemetryIssue] = []
    _strict_keys(
        raw,
        POLICY_KEYS,
        (
            "schema_version",
            "policy_id",
            "policy_version",
            "allowed_modes",
            "allowed_device_kinds",
            "allowed_source_kinds",
            "allowed_metrics",
            "allowed_interfaces",
            "min_sampling_interval_seconds",
            "max_sampling_interval_seconds",
            "max_session_duration_seconds",
            "max_measurements",
            "max_payload_bytes",
        ),
        path,
        issues,
    )
    kind = raw.get("kind", ACQUISITION_POLICY_KIND)
    if kind != ACQUISITION_POLICY_KIND:
        issues.append(_issue("policy.kind_invalid", f"{path}.kind", "invalid policy kind"))
    version = raw.get("schema_version")
    if version is not None:
        if isinstance(version, bool) or not isinstance(version, int):
            issues.append(
                _issue(
                    "schema.version_invalid",
                    f"{path}.schema_version",
                    "schema_version must be the exact integer 1",
                )
            )
        elif version != ACQUISITION_POLICY_SCHEMA_VERSION:
            issues.append(
                _issue(
                    "schema.unsupported_version",
                    f"{path}.schema_version",
                    f"unsupported policy schema version {version}",
                )
            )
    policy_id = raw.get("policy_id")
    if not _bounded_identifier(policy_id):
        issues.append(
            _issue(
                "policy.id_invalid",
                f"{path}.policy_id",
                "policy_id must be an opaque bounded identifier",
            )
        )
        policy_id = None
    policy_version = raw.get("policy_version")
    if (
        isinstance(policy_version, bool)
        or not isinstance(policy_version, int)
        or policy_version <= 0
        or policy_version > MAX_POLICY_COUNT
    ):
        issues.append(
            _issue(
                "policy.version_invalid",
                f"{path}.policy_version",
                "policy_version must be an explicit positive integer within bounds",
            )
        )
        policy_version = None
    elif policy_version not in SUPPORTED_POLICY_VERSIONS:
        issues.append(
            _issue(
                "policy.unsupported_version",
                f"{path}.policy_version",
                f"unsupported policy_version {policy_version}",
            )
        )
        policy_version = None
    allowed_modes = _parse_string_tuple(
        raw.get("allowed_modes"),
        f"{path}.allowed_modes",
        issues,
        code="policy.mode_invalid",
        label="allowed_modes",
        allowed_values=ACQUISITION_MODES,
    )
    allowed_device_kinds = _parse_string_tuple(
        raw.get("allowed_device_kinds"),
        f"{path}.allowed_device_kinds",
        issues,
        code="policy.device_kind_invalid",
        label="allowed_device_kinds",
        max_length=64,
    )
    allowed_source_kinds = _parse_string_tuple(
        raw.get("allowed_source_kinds"),
        f"{path}.allowed_source_kinds",
        issues,
        code="policy.source_kind_invalid",
        label="allowed_source_kinds",
        max_length=64,
    )
    allowed_metrics = _parse_string_tuple(
        raw.get("allowed_metrics"),
        f"{path}.allowed_metrics",
        issues,
        code="policy.metric_invalid",
        label="allowed_metrics",
        pattern=_MAX_METRIC_PATTERN,
        max_length=128,
        max_items=MAX_POLICY_METRICS,
    )
    allowed_interfaces = _parse_string_tuple(
        raw.get("allowed_interfaces"),
        f"{path}.allowed_interfaces",
        issues,
        code="policy.interface_invalid",
        label="allowed_interfaces",
        pattern=_MAX_INTERFACE_PATTERN,
        max_length=128,
        max_items=MAX_POLICY_INTERFACES,
    )
    allowlist_ids = _parse_identifier_tuple(
        raw.get("allowlist_ids", ()),
        f"{path}.allowlist_ids",
        issues,
        code="policy.allowlist_id_invalid",
        label="allowlist_ids",
        allow_empty=True,
    )
    allowed_source_roots = _parse_descriptive_roots(
        raw.get("allowed_source_roots", ()),
        f"{path}.allowed_source_roots",
        issues,
        label="allowed_source_roots",
        allow_empty=True,
    )
    min_interval = _parse_positive_seconds(
        raw.get("min_sampling_interval_seconds"),
        f"{path}.min_sampling_interval_seconds",
        issues,
        code="policy.sampling_interval_invalid",
        label="min_sampling_interval_seconds",
    )
    max_interval = _parse_positive_seconds(
        raw.get("max_sampling_interval_seconds"),
        f"{path}.max_sampling_interval_seconds",
        issues,
        code="policy.sampling_interval_invalid",
        label="max_sampling_interval_seconds",
    )
    if min_interval is not None and max_interval is not None and min_interval > max_interval:
        issues.append(
            _issue(
                "policy.sampling_bounds_invalid",
                f"{path}.min_sampling_interval_seconds",
                "min_sampling_interval_seconds must not exceed max_sampling_interval_seconds",
            )
        )
    max_duration = _parse_positive_seconds(
        raw.get("max_session_duration_seconds"),
        f"{path}.max_session_duration_seconds",
        issues,
        code="policy.duration_invalid",
        label="max_session_duration_seconds",
    )
    max_measurements = _parse_positive_count(
        raw.get("max_measurements"),
        f"{path}.max_measurements",
        issues,
        code="policy.max_measurements_invalid",
        label="max_measurements",
    )
    max_payload = _parse_positive_count(
        raw.get("max_payload_bytes"),
        f"{path}.max_payload_bytes",
        issues,
        code="policy.max_payload_invalid",
        label="max_payload_bytes",
    )
    require_approval = raw.get("require_approval", True)
    if not isinstance(require_approval, bool):
        issues.append(
            _issue(
                "policy.require_approval_invalid",
                f"{path}.require_approval",
                "require_approval must be a boolean",
            )
        )
        require_approval = None
    valid_from = _validate_timestamp(
        raw.get("valid_from"), f"{path}.valid_from", issues, required=False
    )
    expires_at = _validate_timestamp(
        raw.get("expires_at"), f"{path}.expires_at", issues, required=False
    )
    if valid_from is not None and expires_at is not None:
        start_moment = _timestamp_moment(valid_from)
        end_moment = _timestamp_moment(expires_at)
        if start_moment is not None and end_moment is not None and end_moment < start_moment:
            issues.append(
                _issue(
                    "policy.validity_order_invalid",
                    f"{path}.expires_at",
                    "expires_at must not precede valid_from",
                )
            )
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    _check_safety_flags(raw, path, issues)
    _add_forbidden_claim_issues(raw, path, issues)
    issue_tuple = _dedupe_issues(issues)
    if any(issue.severity == "error" for issue in issue_tuple):
        return AcquisitionPolicyValidationResult(False, None, issue_tuple)
    policy = AcquisitionPolicy(
        policy_id=policy_id,
        policy_version=policy_version,
        schema_version=ACQUISITION_POLICY_SCHEMA_VERSION,
        allowed_modes=allowed_modes,
        allowed_device_kinds=allowed_device_kinds,
        allowed_source_kinds=allowed_source_kinds,
        allowed_metrics=allowed_metrics,
        allowed_interfaces=allowed_interfaces,
        allowlist_ids=allowlist_ids,
        allowed_source_roots=allowed_source_roots,
        min_sampling_interval_seconds=min_interval,
        max_sampling_interval_seconds=max_interval,
        max_session_duration_seconds=max_duration,
        max_measurements=max_measurements,
        max_payload_bytes=max_payload,
        require_approval=require_approval,
        valid_from=valid_from,
        expires_at=expires_at,
        metadata=metadata,
        kind=ACQUISITION_POLICY_KIND,
    )
    return AcquisitionPolicyValidationResult(True, policy, issue_tuple)


def validate_acquisition_policy(
    payload: Any, *, path: str = "policy"
) -> AcquisitionPolicyValidationResult:
    try:
        return _validate_policy_payload(payload, path=path)
    except Exception as error:
        return AcquisitionPolicyValidationResult(
            False,
            None,
            (
                _issue(
                    "policy.validation_error",
                    path,
                    f"policy validation failed: {type(error).__name__}",
                ),
            ),
        )


def acquisition_policy_from_dict(
    payload: Any, *, path: str = "policy"
) -> AcquisitionPolicyValidationResult:
    return validate_acquisition_policy(payload, path=path)


def _parse_allowlist_entry(
    entry: Any, index: int, issues: list[TelemetryIssue]
) -> AcquisitionAllowlistEntry | None:
    path = f"entries[{index}]"
    if not isinstance(entry, Mapping):
        issues.append(
            _issue("allowlist.entry_invalid_structure", path, "entry must be an object")
        )
        return None
    before = len(issues)
    _strict_keys(entry, ALLOWLIST_ENTRY_KEYS, ("interface_id",), path, issues)
    interface_id = entry.get("interface_id")
    if (
        not isinstance(interface_id, str)
        or len(interface_id) > 128
        or _MAX_INTERFACE_PATTERN.match(interface_id) is None
    ):
        issues.append(
            _issue(
                "allowlist.interface_id_invalid",
                f"{path}.interface_id",
                "interface_id must be a bounded identifier beginning with a letter",
            )
        )
        interface_id = None
    denied = entry.get("denied", False)
    if not isinstance(denied, bool):
        issues.append(
            _issue(
                "allowlist.denied_invalid",
                f"{path}.denied",
                "denied must be a boolean",
            )
        )
        denied = False
    metric = entry.get("metric", "")
    if not isinstance(metric, str):
        issues.append(
            _issue(
                "allowlist.metric_invalid",
                f"{path}.metric",
                "metric must be a string",
            )
        )
        metric = ""
    if not denied and (
        not metric
        or len(metric) > 128
        or _MAX_METRIC_PATTERN.match(metric) is None
    ):
        issues.append(
            _issue(
                "allowlist.metric_invalid",
                f"{path}.metric",
                "active allowlist entries require a bounded metric identifier",
            )
        )
        metric = ""
    device_scope = _parse_identifier_tuple(
        entry.get("device_scope", ()),
        f"{path}.device_scope",
        issues,
        code="allowlist.device_scope_invalid",
        label="device_scope",
        allow_empty=True,
    )
    source_scope = _parse_identifier_tuple(
        entry.get("source_scope", ()),
        f"{path}.source_scope",
        issues,
        code="allowlist.source_scope_invalid",
        label="source_scope",
        allow_empty=True,
    )
    if not denied and not device_scope and not source_scope:
        issues.append(
            _issue(
                "allowlist.scope_missing",
                path,
                "active allowlist entries require device_scope or source_scope",
            )
        )
    expected_format = entry.get("expected_format", "decimal")
    if expected_format not in ALLOWLIST_FORMATS:
        issues.append(
            _issue(
                "allowlist.format_invalid",
                f"{path}.expected_format",
                f"unsupported expected_format {expected_format!r}",
            )
        )
        expected_format = None
    expected_unit = entry.get("expected_unit")
    if expected_unit is not None and (
        not isinstance(expected_unit, str) or expected_unit not in KNOWN_UNIT_NAMES
    ):
        issues.append(
            _issue(
                "allowlist.unit_invalid",
                f"{path}.expected_unit",
                f"unsupported expected_unit {expected_unit!r}",
            )
        )
        expected_unit = None
    source_root = _validate_source_root(
        entry.get("source_root"), f"{path}.source_root", issues
    )
    source_paths = _parse_descriptive_roots(
        entry.get("source_paths", ()),
        f"{path}.source_paths",
        issues,
        label="source_paths",
        allow_empty=True,
    )
    metadata = _parse_metadata(entry.get("metadata"), f"{path}.metadata", issues)
    if any(issue.severity == "error" for issue in issues[before:]):
        return None
    return AcquisitionAllowlistEntry(
        interface_id=interface_id,
        metric=metric,
        device_scope=device_scope,
        source_scope=source_scope,
        expected_format=expected_format,
        expected_unit=expected_unit,
        source_root=source_root,
        source_paths=source_paths,
        denied=denied,
        metadata=metadata,
    )


def _validate_allowlist_payload(
    payload: Any, *, path: str = "allowlist"
) -> AcquisitionAllowlistValidationResult:
    if isinstance(payload, AcquisitionAllowlist):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return AcquisitionAllowlistValidationResult(
            False,
            None,
            (_issue("allowlist.invalid_structure", path, "allowlist must be an object"),),
        )
    issues: list[TelemetryIssue] = []
    _strict_keys(
        raw,
        ALLOWLIST_KEYS,
        ("schema_version", "allowlist_id", "allowlist_version", "entries"),
        path,
        issues,
    )
    kind = raw.get("kind", ACQUISITION_ALLOWLIST_KIND)
    if kind != ACQUISITION_ALLOWLIST_KIND:
        issues.append(
            _issue("allowlist.kind_invalid", f"{path}.kind", "invalid allowlist kind")
        )
    version = raw.get("schema_version")
    if version is not None:
        if isinstance(version, bool) or not isinstance(version, int):
            issues.append(
                _issue(
                    "schema.version_invalid",
                    f"{path}.schema_version",
                    "schema_version must be the exact integer 1",
                )
            )
        elif version != ACQUISITION_POLICY_SCHEMA_VERSION:
            issues.append(
                _issue(
                    "schema.unsupported_version",
                    f"{path}.schema_version",
                    f"unsupported allowlist schema version {version}",
                )
            )
    allowlist_id = raw.get("allowlist_id")
    if not _bounded_identifier(allowlist_id):
        issues.append(
            _issue(
                "allowlist.id_invalid",
                f"{path}.allowlist_id",
                "allowlist_id must be an opaque bounded identifier",
            )
        )
        allowlist_id = None
    allowlist_version = raw.get("allowlist_version")
    if (
        isinstance(allowlist_version, bool)
        or not isinstance(allowlist_version, int)
        or allowlist_version <= 0
        or allowlist_version > MAX_POLICY_COUNT
    ):
        issues.append(
            _issue(
                "allowlist.version_invalid",
                f"{path}.allowlist_version",
                "allowlist_version must be an explicit positive integer within bounds",
            )
        )
        allowlist_version = None
    raw_entries = raw.get("entries")
    parsed_entries: list[AcquisitionAllowlistEntry] = []
    denied_set: set[str] = set()
    denied_order: list[str] = []
    active_keys: set[tuple[str, str]] = set()
    if not isinstance(raw_entries, (list, tuple)):
        issues.append(
            _issue("allowlist.entries_invalid", f"{path}.entries", "entries must be a list")
        )
    else:
        if len(raw_entries) > MAX_ALLOWLIST_ENTRIES:
            issues.append(
                _issue(
                    "allowlist.entries_too_many",
                    f"{path}.entries",
                    f"at most {MAX_ALLOWLIST_ENTRIES} entries are supported",
                )
            )
            raw_entries = raw_entries[:MAX_ALLOWLIST_ENTRIES]
        for index, entry in enumerate(raw_entries):
            parsed = _parse_allowlist_entry(entry, index, issues)
            if parsed is None:
                continue
            if parsed.denied:
                if parsed.interface_id in denied_set:
                    issues.append(
                        _issue(
                            "allowlist.denied_duplicate",
                            f"{path}.entries[{index}].interface_id",
                            f"interface {parsed.interface_id!r} is already denied",
                        )
                    )
                if parsed.interface_id not in denied_set:
                    denied_order.append(parsed.interface_id)
                denied_set.add(parsed.interface_id)
                parsed_entries.append(parsed)
                continue
            key = (parsed.interface_id, parsed.metric)
            if key in active_keys:
                issues.append(
                    _issue(
                        "allowlist.duplicate_entry",
                        f"{path}.entries[{index}]",
                        "duplicate interface/metric allowlist entry",
                    )
                )
                continue
            active_keys.add(key)
            parsed_entries.append(parsed)
    denied_interfaces = _parse_identifier_tuple(
        raw.get("denied_interfaces", ()),
        f"{path}.denied_interfaces",
        issues,
        code="allowlist.denied_interface_invalid",
        label="denied_interfaces",
        allow_empty=True,
    )
    for item in denied_interfaces:
        if item in denied_set:
            issues.append(
                _issue(
                    "allowlist.denied_duplicate",
                    f"{path}.denied_interfaces",
                    f"duplicate denied interface {item!r}",
                )
            )
        else:
            denied_order.append(item)
        denied_set.add(item)
    for entry in parsed_entries:
        if entry.denied:
            continue
        if entry.interface_id in denied_set:
            issues.append(
                _issue(
                    "allowlist.denied_conflict",
                    f"{path}.entries",
                    f"interface {entry.interface_id!r} is both allowed and denied",
                )
            )
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    _check_safety_flags(raw, path, issues)
    _add_forbidden_claim_issues(raw, path, issues)
    issue_tuple = _dedupe_issues(issues)
    if any(issue.severity == "error" for issue in issue_tuple):
        return AcquisitionAllowlistValidationResult(False, None, issue_tuple)
    allowlist = AcquisitionAllowlist(
        allowlist_id=allowlist_id,
        allowlist_version=allowlist_version,
        schema_version=ACQUISITION_POLICY_SCHEMA_VERSION,
        entries=tuple(parsed_entries),
        denied_interfaces=tuple(denied_order),
        metadata=metadata,
        kind=ACQUISITION_ALLOWLIST_KIND,
    )
    return AcquisitionAllowlistValidationResult(True, allowlist, issue_tuple)


def validate_acquisition_allowlist(
    payload: Any, *, path: str = "allowlist"
) -> AcquisitionAllowlistValidationResult:
    try:
        return _validate_allowlist_payload(payload, path=path)
    except Exception as error:
        return AcquisitionAllowlistValidationResult(
            False,
            None,
            (
                _issue(
                    "allowlist.validation_error",
                    path,
                    f"allowlist validation failed: {type(error).__name__}",
                ),
            ),
        )


def acquisition_allowlist_from_dict(
    payload: Any, *, path: str = "allowlist"
) -> AcquisitionAllowlistValidationResult:
    return validate_acquisition_allowlist(payload, path=path)


def _validate_approval_payload(
    payload: Any, *, path: str = "approval"
) -> AcquisitionApprovalValidationResult:
    if isinstance(payload, AcquisitionApproval):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return AcquisitionApprovalValidationResult(
            False,
            None,
            (_issue("approval.invalid_structure", path, "approval must be an object"),),
        )
    issues: list[TelemetryIssue] = []
    _strict_keys(raw, APPROVAL_KEYS, ("approval_id", "status"), path, issues)
    approval_id = raw.get("approval_id")
    if not _bounded_identifier(approval_id):
        issues.append(
            _issue(
                "approval.id_invalid",
                f"{path}.approval_id",
                "approval_id must be an opaque bounded identifier",
            )
        )
        approval_id = None
    status = raw.get("status", "not_requested")
    if status not in APPROVAL_STATUSES:
        issues.append(
            _issue(
                "approval.status_invalid",
                f"{path}.status",
                f"unsupported approval status {status!r}",
            )
        )
        status = None
    is_not_requested = status == "not_requested"
    requested_operation = raw.get("requested_operation", "")
    if is_not_requested and not requested_operation:
        requested_operation_value = requested_operation
    elif requested_operation not in ACQUISITION_OPERATIONS:
        issues.append(
            _issue(
                "approval.operation_invalid",
                f"{path}.requested_operation",
                f"unsupported requested_operation {requested_operation!r}",
            )
        )
        requested_operation_value = None
    else:
        requested_operation_value = requested_operation
    policy_id = raw.get("policy_id", "")
    if is_not_requested and not policy_id:
        policy_id_value = policy_id
    elif not _bounded_identifier(policy_id):
        issues.append(
            _issue(
                "approval.policy_id_invalid",
                f"{path}.policy_id",
                "policy_id must be an opaque bounded identifier",
            )
        )
        policy_id_value = None
    else:
        policy_id_value = policy_id
    policy_version = raw.get("policy_version", 1)
    if (
        isinstance(policy_version, bool)
        or not isinstance(policy_version, int)
        or policy_version <= 0
        or policy_version > MAX_POLICY_COUNT
    ):
        issues.append(
            _issue(
                "approval.policy_version_invalid",
                f"{path}.policy_version",
                "policy_version must be an explicit positive integer within bounds",
            )
        )
        policy_version_value = None
    else:
        policy_version_value = policy_version
    issuing_authority = raw.get("issuing_authority", "")
    if is_not_requested and not issuing_authority:
        issuing_authority_value = issuing_authority
    else:
        issuing_authority_value = _bounded_text(
            issuing_authority,
            f"{path}.issuing_authority",
            issues,
            code="approval.authority_invalid",
            label="issuing_authority",
            max_length=128,
        )
    created_at = _validate_timestamp(
        raw.get("created_at"),
        f"{path}.created_at",
        issues,
        required=not is_not_requested,
    )
    expires_at = _validate_timestamp(
        raw.get("expires_at"), f"{path}.expires_at", issues, required=False
    )
    if created_at is not None and expires_at is not None:
        created_moment = _timestamp_moment(created_at)
        expires_moment = _timestamp_moment(expires_at)
        if created_moment is not None and expires_moment is not None and expires_moment < created_moment:
            issues.append(
                _issue(
                    "approval.expiry_order_invalid",
                    f"{path}.expires_at",
                    "expires_at must not precede created_at",
                )
            )
    target_device_ids = _parse_identifier_tuple(
        raw.get("target_device_ids", ()),
        f"{path}.target_device_ids",
        issues,
        code="approval.device_scope_invalid",
        label="target_device_ids",
        allow_empty=True,
    )
    target_source_ids = _parse_identifier_tuple(
        raw.get("target_source_ids", ()),
        f"{path}.target_source_ids",
        issues,
        code="approval.source_scope_invalid",
        label="target_source_ids",
        allow_empty=True,
    )
    if not is_not_requested and not target_device_ids and not target_source_ids:
        issues.append(
            _issue(
                "approval.scope_missing",
                path,
                "approval requires explicit target device or source scope",
            )
        )
    target_metrics = _parse_string_tuple(
        raw.get("target_metrics", ()),
        f"{path}.target_metrics",
        issues,
        code="approval.metric_scope_invalid",
        label="target_metrics",
        pattern=_MAX_METRIC_PATTERN,
        max_length=128,
        allow_empty=True,
    )
    target_interfaces = _parse_string_tuple(
        raw.get("target_interfaces", ()),
        f"{path}.target_interfaces",
        issues,
        code="approval.interface_scope_invalid",
        label="target_interfaces",
        pattern=_MAX_INTERFACE_PATTERN,
        max_length=128,
        allow_empty=True,
    )
    revoked = raw.get("revoked", False)
    if not isinstance(revoked, bool):
        issues.append(
            _issue("approval.revoked_invalid", f"{path}.revoked", "revoked must be a boolean")
        )
        revoked = False
    revocation_state = raw.get("revocation_state")
    effective_revoked = status == "revoked" or revoked
    if revocation_state is not None:
        expected_state = "revoked" if effective_revoked else "not_revoked"
        if revocation_state not in {"revoked", "not_revoked"}:
            issues.append(
                _issue(
                    "approval.revocation_state_invalid",
                    f"{path}.revocation_state",
                    "revocation_state must be 'revoked' or 'not_revoked'",
                )
            )
        elif revocation_state != expected_state:
            issues.append(
                _issue(
                    "approval.revocation_state_conflict",
                    f"{path}.revocation_state",
                    "revocation_state conflicts with status/revoked",
                )
            )
    if revoked and status != "revoked":
        issues.append(
            _issue(
                "approval.state_conflict",
                f"{path}.status",
                "revoked approval must use status 'revoked'",
            )
        )
    revoked_at = _validate_timestamp(
        raw.get("revoked_at"), f"{path}.revoked_at", issues, required=False
    )
    revocation_reason = raw.get("revocation_reason")
    if revocation_reason is not None:
        revocation_reason = _bounded_text(
            revocation_reason,
            f"{path}.revocation_reason",
            issues,
            code="approval.revocation_reason_invalid",
            label="revocation_reason",
            max_length=256,
        )
    if not effective_revoked and revocation_reason:
        issues.append(
            _issue(
                "approval.revocation_state_conflict",
                f"{path}.revocation_reason",
                "revocation_reason cannot accompany a non-revoked approval",
            )
        )
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    _check_safety_flags(raw, path, issues)
    _add_forbidden_claim_issues(raw, path, issues)
    issue_tuple = _dedupe_issues(issues)
    if any(issue.severity == "error" for issue in issue_tuple):
        return AcquisitionApprovalValidationResult(False, None, issue_tuple)
    approval = AcquisitionApproval(
        approval_id=approval_id,
        requested_operation=requested_operation_value,
        policy_id=policy_id_value,
        policy_version=policy_version_value,
        issuing_authority=issuing_authority_value,
        created_at=created_at,
        expires_at=expires_at,
        target_device_ids=target_device_ids,
        target_source_ids=target_source_ids,
        target_metrics=target_metrics,
        target_interfaces=target_interfaces,
        status=status,
        revoked=effective_revoked,
        revoked_at=revoked_at,
        revocation_reason=revocation_reason,
        metadata=metadata,
        kind=ACQUISITION_APPROVAL_KIND,
    )
    return AcquisitionApprovalValidationResult(True, approval, issue_tuple)


def validate_acquisition_approval(
    payload: Any, *, path: str = "approval"
) -> AcquisitionApprovalValidationResult:
    try:
        return _validate_approval_payload(payload, path=path)
    except Exception as error:
        return AcquisitionApprovalValidationResult(
            False,
            None,
            (
                _issue(
                    "approval.validation_error",
                    path,
                    f"approval validation failed: {type(error).__name__}",
                ),
            ),
        )


def acquisition_approval_from_dict(
    payload: Any, *, path: str = "approval"
) -> AcquisitionApprovalValidationResult:
    return validate_acquisition_approval(payload, path=path)


def _validate_request_payload(
    payload: Any, *, path: str = "request"
) -> AcquisitionRequestValidationResult:
    if isinstance(payload, AcquisitionRequest):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return AcquisitionRequestValidationResult(
            False,
            None,
            (_issue("request.invalid_structure", path, "request must be an object"),),
        )
    issues: list[TelemetryIssue] = []
    _strict_keys(
        raw,
        REQUEST_KEYS,
        (
            "request_id",
            "operation",
            "mode",
            "device_id",
            "source_id",
            "device_kind",
            "source_kind",
            "metric",
            "interface_id",
            "requested_sampling_interval_seconds",
            "requested_session_duration_seconds",
            "requested_measurement_count",
            "requested_payload_bytes",
        ),
        path,
        issues,
    )
    kind = raw.get("kind", ACQUISITION_REQUEST_KIND)
    if kind != ACQUISITION_REQUEST_KIND:
        issues.append(
            _issue("request.kind_invalid", f"{path}.kind", "invalid acquisition request kind")
        )
    request_id = raw.get("request_id")
    if not _bounded_identifier(request_id):
        issues.append(
            _issue(
                "request.id_invalid",
                f"{path}.request_id",
                "request_id must be an opaque bounded identifier",
            )
        )
        request_id = None
    operation = raw.get("operation")
    if operation not in ACQUISITION_OPERATIONS:
        issues.append(
            _issue(
                "request.operation_invalid",
                f"{path}.operation",
                f"unsupported acquisition operation {operation!r}",
            )
        )
        operation = None
    mode = raw.get("mode")
    if mode not in ACQUISITION_MODES:
        issues.append(
            _issue(
                "request.mode_invalid",
                f"{path}.mode",
                f"unsupported acquisition mode {mode!r}",
            )
        )
        mode = None
    identifiers: dict[str, str | None] = {}
    for key in ("device_id", "source_id"):
        value = raw.get(key)
        if not _bounded_identifier(value):
            issues.append(
                _issue(
                    "request.identifier_invalid",
                    f"{path}.{key}",
                    f"{key} must be an opaque bounded identifier",
                )
            )
            identifiers[key] = None
        else:
            identifiers[key] = value
    kinds: dict[str, str | None] = {}
    for key in ("device_kind", "source_kind"):
        kinds[key] = _bounded_text(
            raw.get(key),
            f"{path}.{key}",
            issues,
            code="request.kind_invalid",
            label=key,
            max_length=64,
        )
    metric = raw.get("metric")
    if (
        not isinstance(metric, str)
        or len(metric) > 128
        or _MAX_METRIC_PATTERN.match(metric) is None
    ):
        issues.append(
            _issue("request.metric_invalid", f"{path}.metric", "invalid requested metric")
        )
        metric = None
    interface_id = raw.get("interface_id")
    if (
        not isinstance(interface_id, str)
        or len(interface_id) > 128
        or _MAX_INTERFACE_PATTERN.match(interface_id) is None
    ):
        issues.append(
            _issue(
                "request.interface_invalid",
                f"{path}.interface_id",
                "invalid requested interface_id",
            )
        )
        interface_id = None
    interval = _parse_positive_seconds(
        raw.get("requested_sampling_interval_seconds"),
        f"{path}.requested_sampling_interval_seconds",
        issues,
        code="request.sampling_interval_invalid",
        label="requested_sampling_interval_seconds",
    )
    duration = _parse_positive_seconds(
        raw.get("requested_session_duration_seconds"),
        f"{path}.requested_session_duration_seconds",
        issues,
        code="request.duration_invalid",
        label="requested_session_duration_seconds",
    )
    measurement_count = _parse_positive_count(
        raw.get("requested_measurement_count"),
        f"{path}.requested_measurement_count",
        issues,
        code="request.measurement_count_invalid",
        label="requested_measurement_count",
    )
    payload_bytes = _parse_positive_count(
        raw.get("requested_payload_bytes"),
        f"{path}.requested_payload_bytes",
        issues,
        code="request.payload_invalid",
        label="requested_payload_bytes",
    )
    expected_format = raw.get("expected_format")
    if expected_format is not None and expected_format not in ALLOWLIST_FORMATS:
        issues.append(
            _issue(
                "request.format_invalid",
                f"{path}.expected_format",
                f"unsupported expected_format {expected_format!r}",
            )
        )
        expected_format = None
    expected_unit = raw.get("expected_unit")
    if expected_unit is not None and (
        not isinstance(expected_unit, str) or expected_unit not in KNOWN_UNIT_NAMES
    ):
        issues.append(
            _issue(
                "request.unit_invalid",
                f"{path}.expected_unit",
                f"unsupported expected_unit {expected_unit!r}",
            )
        )
        expected_unit = None
    policy_id = raw.get("policy_id")
    policy_version = raw.get("policy_version")
    if policy_id is not None and not _bounded_identifier(policy_id):
        issues.append(
            _issue(
                "request.policy_id_invalid",
                f"{path}.policy_id",
                "policy_id must be an opaque bounded identifier or null",
            )
        )
        policy_id = None
    if policy_version is not None and (
        isinstance(policy_version, bool)
        or not isinstance(policy_version, int)
        or policy_version <= 0
        or policy_version > MAX_POLICY_COUNT
    ):
        issues.append(
            _issue(
                "request.policy_version_invalid",
                f"{path}.policy_version",
                "policy_version must be a positive integer or null",
            )
        )
        policy_version = None
    request_timestamp = _validate_timestamp(
        raw.get("request_timestamp"),
        f"{path}.request_timestamp",
        issues,
        required=False,
    )
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    _check_safety_flags(raw, path, issues)
    _add_forbidden_claim_issues(raw, path, issues)
    issue_tuple = _dedupe_issues(issues)
    if any(issue.severity == "error" for issue in issue_tuple):
        return AcquisitionRequestValidationResult(False, None, issue_tuple)
    request = AcquisitionRequest(
        request_id=request_id,
        operation=operation,
        mode=mode,
        device_id=identifiers["device_id"],
        source_id=identifiers["source_id"],
        device_kind=kinds["device_kind"],
        source_kind=kinds["source_kind"],
        metric=metric,
        interface_id=interface_id,
        requested_sampling_interval_seconds=interval,
        requested_session_duration_seconds=duration,
        requested_measurement_count=measurement_count,
        requested_payload_bytes=payload_bytes,
        expected_format=expected_format,
        expected_unit=expected_unit,
        policy_id=policy_id,
        policy_version=policy_version,
        request_timestamp=request_timestamp,
        metadata=metadata,
        kind=ACQUISITION_REQUEST_KIND,
    )
    return AcquisitionRequestValidationResult(True, request, issue_tuple)


def validate_acquisition_request(
    payload: Any, *, path: str = "request"
) -> AcquisitionRequestValidationResult:
    try:
        return _validate_request_payload(payload, path=path)
    except Exception as error:
        return AcquisitionRequestValidationResult(
            False,
            None,
            (
                _issue(
                    "request.validation_error",
                    path,
                    f"request validation failed: {type(error).__name__}",
                ),
            ),
        )


def acquisition_request_from_dict(
    payload: Any, *, path: str = "request"
) -> AcquisitionRequestValidationResult:
    return validate_acquisition_request(payload, path=path)


def validate_policy_allowlist_consistency(
    policy_payload: Any,
    allowlist_payload: Any,
    *,
    policy_path: str = "policy",
    allowlist_path: str = "allowlist",
) -> AcquisitionPolicySetValidationResult:
    policy_result = validate_acquisition_policy(policy_payload, path=policy_path)
    allowlist_result = validate_acquisition_allowlist(
        allowlist_payload, path=allowlist_path
    )
    issues: list[TelemetryIssue] = list(policy_result.issues) + list(
        allowlist_result.issues
    )
    policy = policy_result.policy
    allowlist = allowlist_result.allowlist
    if policy_result.valid and allowlist_result.valid and policy is not None and allowlist is not None:
        if policy.allowlist_ids and allowlist.allowlist_id not in policy.allowlist_ids:
            issues.append(
                _issue(
                    "allowlist.policy_id_mismatch",
                    f"{allowlist_path}.allowlist_id",
                    "allowlist_id is not permitted by the policy",
                )
            )
        for entry in allowlist.entries:
            if entry.denied:
                continue
            if entry.interface_id not in policy.allowed_interfaces:
                issues.append(
                    _issue(
                        "allowlist.interface_not_allowed",
                        f"{allowlist_path}.entries",
                        f"interface {entry.interface_id!r} is not allowed by policy",
                    )
                )
            if entry.metric not in policy.allowed_metrics:
                issues.append(
                    _issue(
                        "allowlist.metric_not_allowed",
                        f"{allowlist_path}.entries",
                        f"metric {entry.metric!r} is not allowed by policy",
                    )
                )
            if policy.allowed_source_roots:
                declared_roots = tuple(
                    [entry.source_root] if entry.source_root is not None else []
                ) + entry.source_paths
                for declared_root in declared_roots:
                    if declared_root not in policy.allowed_source_roots:
                        issues.append(
                            _issue(
                                "allowlist.source_root_not_allowed",
                                f"{allowlist_path}.entries",
                                f"descriptive source path {declared_root!r} is not allowed by policy",
                            )
                        )
    issue_tuple = _dedupe_issues(issues)
    valid = policy_result.valid and allowlist_result.valid and not any(
        issue.severity == "error" for issue in issue_tuple
    )
    return AcquisitionPolicySetValidationResult(
        valid,
        policy if valid else None,
        allowlist if valid else None,
        issue_tuple,
        _reason_codes(issue_tuple),
    )


def validate_acquisition_policy_set(
    policy_payload: Any,
    allowlist_payload: Any,
    *,
    policy_path: str = "policy",
    allowlist_path: str = "allowlist",
) -> AcquisitionPolicySetValidationResult:
    return validate_policy_allowlist_consistency(
        policy_payload,
        allowlist_payload,
        policy_path=policy_path,
        allowlist_path=allowlist_path,
    )


def validate_policy_allowlist(
    policy_payload: Any,
    allowlist_payload: Any,
    *,
    policy_path: str = "policy",
    allowlist_path: str = "allowlist",
) -> AcquisitionPolicySetValidationResult:
    return validate_policy_allowlist_consistency(
        policy_payload,
        allowlist_payload,
        policy_path=policy_path,
        allowlist_path=allowlist_path,
    )
