"""Strict validation for R3.4 simulated session requests and configs."""

from collections.abc import Mapping
from typing import Any

from batteryos.acquisition_policy.models import AcquisitionRequest
from batteryos.acquisition_policy.validation import (
    _add_forbidden_claim_issues,
    _bounded_text,
    _parse_metadata,
    validate_acquisition_allowlist,
    validate_acquisition_approval,
    validate_acquisition_policy,
    validate_acquisition_request,
    validate_policy_allowlist_consistency,
)
from batteryos.acquisition_session.models import (
    SESSION_ORDER_REQUEST_ID,
    SESSION_ORDERINGS,
    SIMULATED_SESSION_CONFIG_KIND,
    SIMULATED_SESSION_REQUEST_KIND,
    SIMULATED_SESSION_SCHEMA_VERSION,
    SimulatedSessionConfig,
    SimulatedSessionConfigValidationResult,
    SimulatedSessionRequest,
    SimulatedSessionRequestValidationResult,
)
from batteryos.integration.validation import (
    _bounded_identifier,
    _strict_keys,
    _validate_timestamp,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue

MAX_SESSION_REQUESTS = 256
MAX_SESSION_LIMIT = 100000
MAX_SESSION_BYTES = 1_000_000
MAX_SESSION_METADATA = 1_000_000

REQUEST_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "session_id",
        "requests",
        "metadata",
        "read_only",
        "advisory_only",
        "execution_performed",
        "hardware_validated",
        "host_access_performed",
        "hardware_observed",
        "trusted_host_observation",
    }
)
CONFIG_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "policy",
        "allowlist",
        "approval",
        "max_requests",
        "max_measurements",
        "max_total_bytes",
        "max_metadata_size",
        "order_by",
        "evaluated_at",
        "cancel_after_requests",
        "deadline_after_requests",
        "metadata",
        "read_only",
        "advisory_only",
        "execution_performed",
        "hardware_validated",
        "host_access_performed",
        "hardware_observed",
        "trusted_host_observation",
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
}


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _dedupe(issues: list[TelemetryIssue]) -> tuple[TelemetryIssue, ...]:
    unique: dict[tuple[str, str, str, str], TelemetryIssue] = {}
    for issue in issues:
        unique.setdefault((issue.code, issue.severity, issue.path, issue.message), issue)
    return tuple(unique.values())


def _check_flags(raw: Mapping[str, Any], path: str, issues: list[TelemetryIssue]) -> None:
    for name, expected in SAFETY_FLAGS.items():
        if name in raw and raw.get(name) is not expected:
            issues.append(
                _issue(
                    "safety.flag_invalid",
                    f"{path}.{name}",
                    f"{name} must be {expected!r}",
                )
            )


def _check_schema_kind(
    raw: Mapping[str, Any],
    *,
    path: str,
    expected_kind: str,
    issues: list[TelemetryIssue],
) -> None:
    kind = raw.get("kind", expected_kind)
    if kind != expected_kind:
        issues.append(_issue("session.kind_invalid", f"{path}.kind", "invalid session kind"))
    version = raw.get("schema_version")
    if isinstance(version, bool) or not isinstance(version, int):
        issues.append(
            _issue(
                "schema.version_invalid",
                f"{path}.schema_version",
                "schema_version must be the exact integer 1",
            )
        )
    elif version != SIMULATED_SESSION_SCHEMA_VERSION:
        issues.append(
            _issue(
                "schema.unsupported_version",
                f"{path}.schema_version",
                f"unsupported session schema version {version}",
            )
        )


def _parse_positive_limit(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    code: str,
    label: str,
    maximum: int,
) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        issues.append(_issue(code, path, f"{label} must be an integer"))
        return None
    if value <= 0 or value > maximum:
        issues.append(
            _issue(code, path, f"{label} must be between 1 and {maximum}")
        )
        return None
    return value


def _parse_optional_nonnegative(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    code: str,
    label: str,
) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        issues.append(_issue(code, path, f"{label} must be a non-negative integer"))
        return None
    if value < 0 or value > MAX_SESSION_LIMIT:
        issues.append(
            _issue(code, path, f"{label} must be between 0 and {MAX_SESSION_LIMIT}")
        )
        return None
    return value


def _validate_session_request_payload(
    payload: Any, *, path: str = "session_request"
) -> SimulatedSessionRequestValidationResult:
    if isinstance(payload, SimulatedSessionRequest):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return SimulatedSessionRequestValidationResult(
            False,
            None,
            (_issue("session.invalid_structure", path, "session request must be an object"),),
        )
    issues: list[TelemetryIssue] = []
    _strict_keys(raw, REQUEST_KEYS, ("schema_version", "session_id", "requests"), path, issues)
    _check_schema_kind(
        raw,
        path=path,
        expected_kind=SIMULATED_SESSION_REQUEST_KIND,
        issues=issues,
    )
    session_id = raw.get("session_id")
    if not _bounded_identifier(session_id):
        issues.append(
            _issue(
                "session.id_invalid",
                f"{path}.session_id",
                "session_id must be an opaque bounded identifier",
            )
        )
        session_id = None
    raw_requests = raw.get("requests")
    parsed_requests: list[AcquisitionRequest] = []
    if not isinstance(raw_requests, (list, tuple)):
        issues.append(
            _issue("session.requests_invalid", f"{path}.requests", "requests must be a list")
        )
    else:
        if len(raw_requests) > MAX_SESSION_REQUESTS:
            issues.append(
                _issue(
                    "session.requests_too_many",
                    f"{path}.requests",
                    f"at most {MAX_SESSION_REQUESTS} requests are supported",
                )
            )
            raw_requests = raw_requests[:MAX_SESSION_REQUESTS]
        seen_ids: set[str] = set()
        seen_identities: set[tuple[Any, ...]] = set()
        source_to_device: dict[str, str] = {}
        device_to_source: dict[str, str] = {}
        for index, raw_request in enumerate(raw_requests):
            request_path = f"{path}.requests[{index}]"
            result = validate_acquisition_request(raw_request, path=request_path)
            if not result.valid or result.request is None:
                issues.append(
                    _issue(
                        "session.request_invalid",
                        request_path,
                        "embedded acquisition request is invalid",
                    )
                )
                issues.extend(result.issues)
                continue
            request = result.request
            if request.request_id in seen_ids:
                issues.append(
                    _issue(
                        "session.duplicate_request_id",
                        f"{request_path}.request_id",
                        f"duplicate request_id {request.request_id!r}",
                    )
                )
            seen_ids.add(request.request_id)
            identity = (
                request.device_id,
                request.source_id,
                request.interface_id,
                request.metric,
                request.request_timestamp,
            )
            if identity in seen_identities:
                issues.append(
                    _issue(
                        "session.duplicate_request_identity",
                        request_path,
                        "duplicate device/source/interface/metric/timestamp request identity",
                    )
                )
            seen_identities.add(identity)
            previous_device = source_to_device.get(request.source_id)
            if previous_device is not None and previous_device != request.device_id:
                issues.append(
                    _issue(
                        "session.conflicting_source_identity",
                        request_path,
                        "source_id is bound to more than one device in this session",
                    )
                )
            source_to_device[request.source_id] = request.device_id
            previous_source = device_to_source.get(request.device_id)
            if previous_source is not None and previous_source != request.source_id:
                issues.append(
                    _issue(
                        "session.conflicting_source_identity",
                        request_path,
                        "device_id is bound to more than one source in this session",
                    )
                )
            device_to_source[request.device_id] = request.source_id
            parsed_requests.append(request)
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    _check_flags(raw, path, issues)
    _add_forbidden_claim_issues(raw, path, issues)
    issue_tuple = _dedupe(issues)
    if any(issue.severity == "error" for issue in issue_tuple):
        return SimulatedSessionRequestValidationResult(False, None, issue_tuple)
    return SimulatedSessionRequestValidationResult(
        True,
        SimulatedSessionRequest(
            session_id=session_id,
            requests=tuple(parsed_requests),
            schema_version=SIMULATED_SESSION_SCHEMA_VERSION,
            metadata=metadata,
            kind=SIMULATED_SESSION_REQUEST_KIND,
        ),
        issue_tuple,
    )


def validate_simulated_session_request(
    payload: Any, *, path: str = "session_request"
) -> SimulatedSessionRequestValidationResult:
    try:
        return _validate_session_request_payload(payload, path=path)
    except Exception as error:
        return SimulatedSessionRequestValidationResult(
            False,
            None,
            (
                _issue(
                    "session.request_validation_error",
                    path,
                    f"simulated session request validation failed: {type(error).__name__}",
                ),
            ),
        )


def simulated_session_request_from_dict(
    payload: Any, *, path: str = "session_request"
) -> SimulatedSessionRequestValidationResult:
    return validate_simulated_session_request(payload, path=path)


def _validate_session_config_payload(
    payload: Any, *, path: str = "session_config"
) -> SimulatedSessionConfigValidationResult:
    if isinstance(payload, SimulatedSessionConfig):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return SimulatedSessionConfigValidationResult(
            False,
            None,
            (_issue("session.invalid_config", path, "session config must be an object"),),
        )
    issues: list[TelemetryIssue] = []
    _strict_keys(raw, CONFIG_KEYS, ("policy", "allowlist"), path, issues)
    _check_schema_kind(
        raw,
        path=path,
        expected_kind=SIMULATED_SESSION_CONFIG_KIND,
        issues=issues,
    )
    policy_result = validate_acquisition_policy(
        raw.get("policy"), path=f"{path}.policy"
    )
    allowlist_result = validate_acquisition_allowlist(
        raw.get("allowlist"), path=f"{path}.allowlist"
    )
    issues.extend(policy_result.issues)
    issues.extend(allowlist_result.issues)
    if policy_result.valid and allowlist_result.valid:
        if policy_result.policy is not None and allowlist_result.allowlist is not None:
            consistency = validate_policy_allowlist_consistency(
                policy_result.policy, allowlist_result.allowlist
            )
            if not consistency.valid:
                issues.extend(consistency.issues)
    approval_result = None
    approval_raw = raw.get("approval")
    if approval_raw is not None:
        approval_result = validate_acquisition_approval(
            approval_raw, path=f"{path}.approval"
        )
        issues.extend(approval_result.issues)
    max_requests = _parse_positive_limit(
        raw.get("max_requests", 64),
        f"{path}.max_requests",
        issues,
        code="session.config_limit_invalid",
        label="max_requests",
        maximum=MAX_SESSION_LIMIT,
    )
    max_measurements = _parse_positive_limit(
        raw.get("max_measurements", 64),
        f"{path}.max_measurements",
        issues,
        code="session.config_limit_invalid",
        label="max_measurements",
        maximum=MAX_SESSION_LIMIT,
    )
    max_total_bytes = _parse_positive_limit(
        raw.get("max_total_bytes", 16384),
        f"{path}.max_total_bytes",
        issues,
        code="session.config_limit_invalid",
        label="max_total_bytes",
        maximum=MAX_SESSION_BYTES,
    )
    max_metadata_size = _parse_positive_limit(
        raw.get("max_metadata_size", 4096),
        f"{path}.max_metadata_size",
        issues,
        code="session.config_limit_invalid",
        label="max_metadata_size",
        maximum=MAX_SESSION_METADATA,
    )
    order_by = raw.get("order_by", SESSION_ORDER_REQUEST_ID)
    if order_by not in SESSION_ORDERINGS:
        issues.append(
            _issue(
                "session.order_invalid",
                f"{path}.order_by",
                f"unsupported session ordering {order_by!r}",
            )
        )
        order_by = None
    evaluated_at = _validate_timestamp(
        raw.get("evaluated_at"),
        f"{path}.evaluated_at",
        issues,
        required=False,
    )
    cancel_after = _parse_optional_nonnegative(
        raw.get("cancel_after_requests"),
        f"{path}.cancel_after_requests",
        issues,
        code="session.cancel_invalid",
        label="cancel_after_requests",
    )
    deadline_after = _parse_optional_nonnegative(
        raw.get("deadline_after_requests"),
        f"{path}.deadline_after_requests",
        issues,
        code="session.deadline_invalid",
        label="deadline_after_requests",
    )
    metadata = _parse_metadata(raw.get("metadata"), f"{path}.metadata", issues)
    if max_metadata_size is not None and len(str(metadata)) > max_metadata_size:
        issues.append(
            _issue(
                "session.metadata_limit_exceeded",
                f"{path}.metadata",
                "session metadata exceeds configured max_metadata_size",
            )
        )
    _check_flags(raw, path, issues)
    _add_forbidden_claim_issues(raw, path, issues)
    issue_tuple = _dedupe(issues)
    if any(issue.severity == "error" for issue in issue_tuple):
        return SimulatedSessionConfigValidationResult(False, None, issue_tuple)
    config = SimulatedSessionConfig(
        policy=policy_result.policy,
        allowlist=allowlist_result.allowlist,
        approval=approval_result.approval if approval_result is not None else None,
        max_requests=max_requests,
        max_measurements=max_measurements,
        max_total_bytes=max_total_bytes,
        max_metadata_size=max_metadata_size,
        order_by=order_by,
        evaluated_at=evaluated_at,
        cancel_after_requests=cancel_after,
        deadline_after_requests=deadline_after,
        metadata=metadata,
        kind=SIMULATED_SESSION_CONFIG_KIND,
        schema_version=SIMULATED_SESSION_SCHEMA_VERSION,
    )
    return SimulatedSessionConfigValidationResult(True, config, issue_tuple)


def validate_simulated_session_config(
    payload: Any, *, path: str = "session_config"
) -> SimulatedSessionConfigValidationResult:
    try:
        return _validate_session_config_payload(payload, path=path)
    except Exception as error:
        return SimulatedSessionConfigValidationResult(
            False,
            None,
            (
                _issue(
                    "session.config_validation_error",
                    path,
                    f"simulated session config validation failed: {type(error).__name__}",
                ),
            ),
        )


def simulated_session_config_from_dict(
    payload: Any, *, path: str = "session_config"
) -> SimulatedSessionConfigValidationResult:
    return validate_simulated_session_config(payload, path=path)
