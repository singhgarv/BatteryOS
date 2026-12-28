"""Strict validation for R4.0 controlled-execution artifacts and reports."""

from collections.abc import Mapping
from dataclasses import dataclass
import math
import re
from typing import Any

from batteryos.acquisition_policy.validation import (
    _parse_metadata,
    _timestamp_moment,
)
from batteryos.execution import reasons as r
from batteryos.execution.canonical import (
    canonical_execution_authorization_text,
    canonical_execution_plan_text,
    canonical_execution_report_text,
    canonical_execution_request_text,
    compute_execution_audit_event_digest,
    compute_execution_authorization_digest,
    compute_execution_plan_digest,
    compute_execution_report_digest,
    compute_execution_request_digest,
    compute_execution_result_digest,
    compute_rollback_plan_digest,
    execution_audit_event_id_for_digest,
    execution_plan_id_for_digest,
    execution_report_id_for_digest,
    execution_request_id_for_digest,
    execution_result_id_for_digest,
    rollback_plan_id_for_digest,
)
from batteryos.execution.audit import AUDIT_EVENT_TYPES
from batteryos.execution.limits import (
    ExecutionLimits,
    validate_execution_limits,
)
from batteryos.execution.models import (
    EXECUTION_VALIDATION_FORGED_CLAIM,
    EXECUTION_VALIDATION_INVALID,
    EXECUTION_VALIDATION_RESOURCE_LIMIT,
    EXECUTION_VALIDATION_TAMPERED,
    EXECUTION_VALIDATION_VALID,
    DisabledExecutionResult,
    ExecutionAuditEvent,
    ExecutionAuthorization,
    ExecutionPlan,
    ExecutionPreconditionResult,
    ExecutionReport,
    ExecutionRequest,
    ExecutionResult,
    ExecutionStateTransition,
    ExecutionValidationResult,
    RecoveryProposal,
    RollbackPlan,
    RollbackStep,
    SimulatedActionOutcome,
)
from batteryos.execution.registry import (
    ACTION_REGISTRY,
    get_action_definition,
    validate_request_against_registry,
)
from batteryos.provenance_trust import (
    FORBIDDEN_CLAIM_CODES,
    forbidden_claim_findings,
    inspect_external_claims,
)
from batteryos.execution.state_machine import transition_rejection_reason
from batteryos.telemetry.linux_validation.model import TelemetryIssue

_DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_REQUEST_ID_PATTERN = re.compile(r"^execution_request_[0-9a-f]{24}$")
_PLAN_ID_PATTERN = re.compile(r"^execution_plan_[0-9a-f]{24}$")
_RESULT_ID_PATTERN = re.compile(r"^execution_result_[0-9a-f]{24}$")
_REPORT_ID_PATTERN = re.compile(r"^execution_report_[0-9a-f]{24}$")
_EVENT_ID_PATTERN = re.compile(r"^execution_event_[0-9a-f]{24}$")
_ROLLBACK_ID_PATTERN = re.compile(r"^execution_rollback_[0-9a-f]{24}$")
_OUTCOME_ID_PATTERN = re.compile(r"^execution_simulated_outcome_[0-9a-f]{24}$")
_RECOVERY_ID_PATTERN = re.compile(r"^execution_recovery_[0-9a-f]{24}$")

_FIXED_FLAGS = {
    "simulated": True,
    "offline_only": True,
    "real_filesystem_access_performed": False,
    "hardware_observed": False,
    "hardware_validated": False,
    "host_access_performed": False,
    "trusted_host_observation": False,
    "read_only": True,
    "advisory_only": True,
    "execution_performed": False,
    "authenticity_verified": False,
    "hardware_attestation_available": False,
    "grants_hardware_access": False,
    "real_execution_available": False,
}
_PRIVILEGE_FLAGS = {"grants_os_privileges": False}
_FLAG_KEYS = frozenset(_FIXED_FLAGS)
_TRUTHY_CLAIM_KEYS = frozenset(
    {
        "trusted",
        "host_trusted",
        "attestation_verified",
        "host_observed",
        "authenticity_verified",
        "hardware_attestation_available",
        "hardware_observed",
        "hardware_validated",
        "host_access_performed",
        "execution_performed",
        "grants_hardware_access",
        "real_execution_available",
        "grants_os_privileges",
    }
)
MAX_SCAN_DEPTH = 64
MAX_SCAN_NODES = 50000


@dataclass(frozen=True)
class ArtifactValidation:
    valid: bool
    classification: str
    artifact: Any | None = None
    issues: tuple[TelemetryIssue, ...] = ()
    reason_codes: tuple[str, ...] = ()
    metadata: dict[str, Any] | None = None


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _dedupe(issues: list[TelemetryIssue]) -> tuple[TelemetryIssue, ...]:
    unique: dict[tuple[str, str, str, str], TelemetryIssue] = {}
    for issue in issues:
        unique.setdefault((issue.code, issue.severity, issue.path, issue.message), issue)
    return tuple(unique.values())


def _artifact_result(
    classification: str,
    issues: list[TelemetryIssue],
    *,
    artifact: Any = None,
    metadata: dict[str, Any] | None = None,
) -> ArtifactValidation:
    issue_tuple = _dedupe(issues)
    return ArtifactValidation(
        valid=classification == EXECUTION_VALIDATION_VALID,
        classification=classification,
        artifact=artifact if classification == EXECUTION_VALIDATION_VALID else None,
        issues=issue_tuple,
        reason_codes=tuple(
            dict.fromkeys(
                (f"execution.{classification}", *(issue.code for issue in issue_tuple))
            )
        ),
        metadata=metadata or {},
    )


def _strict_keys(
    raw: Mapping[str, Any],
    allowed: frozenset[str],
    required: frozenset[str],
    path: str,
    issues: list[TelemetryIssue],
) -> bool:
    valid = True
    for key in raw:
        if key not in allowed:
            valid = False
            issues.append(
                _issue(
                    "execution.unknown_field",
                    f"{path}.{key}",
                    "unknown execution artifact field",
                )
            )
    for key in sorted(required):
        if key not in raw:
            valid = False
            issues.append(
                _issue(
                    "execution.missing_field",
                    f"{path}.{key}",
                    "required execution artifact field is missing",
                )
            )
    return valid


def _check_fixed_flags(
    raw: Mapping[str, Any],
    path: str,
    issues: list[TelemetryIssue],
    *,
    include_privilege: bool = False,
) -> bool:
    valid = True
    expected = dict(_FIXED_FLAGS)
    if include_privilege:
        expected.update(_PRIVILEGE_FLAGS)
    for name, value in expected.items():
        if name not in raw or raw.get(name) is not value:
            valid = False
            issues.append(
                _issue(
                    "execution.safety_flag_invalid",
                    f"{path}.{name}",
                    f"{name} must be {value!r}",
                )
            )
    return valid


def _is_truthy_claim(value: Any) -> bool:
    if value is None or value is False:
        return False
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value != 0
    if isinstance(value, str):
        return value.strip().casefold() not in {
            "",
            "false",
            "0",
            "no",
            "none",
            "null",
            "unavailable",
            "unverified",
            "not_attested",
            "external_claim",
        }
    return bool(value)


def _scan_truthy_claims(value: Any, path: str) -> list[TelemetryIssue]:
    issues: list[TelemetryIssue] = []
    seen: set[int] = set()
    nodes = 0

    def visit(item: Any, current: str, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_SCAN_NODES or depth > MAX_SCAN_DEPTH:
            return
        if isinstance(item, Mapping):
            identity = id(item)
            if identity in seen:
                return
            seen.add(identity)
            try:
                for key, child in item.items():
                    child_path = f"{current}.{key}"
                    if (
                        isinstance(key, str)
                        and key.casefold() in _TRUTHY_CLAIM_KEYS
                        and _is_truthy_claim(child)
                    ):
                        issues.append(
                            _issue(
                                "execution.unsupported_claim",
                                child_path,
                                f"unsupported execution/trust claim key {key!r} must not be truthy",
                            )
                        )
                    visit(child, child_path, depth + 1)
            finally:
                seen.remove(identity)
        elif isinstance(item, (list, tuple)):
            identity = id(item)
            if identity in seen:
                return
            seen.add(identity)
            try:
                for index, child in enumerate(item):
                    visit(child, f"{current}[{index}]", depth + 1)
            finally:
                seen.remove(identity)

    visit(value, path, 0)
    return issues


def _check_forged_claims(
    raw: Mapping[str, Any], path: str, issues: list[TelemetryIssue]
) -> bool:
    forged = False
    try:
        findings = inspect_external_claims(raw, path=path)
    except Exception:
        findings = ()
    for finding in forbidden_claim_findings(findings):
        if finding.code in FORBIDDEN_CLAIM_CODES:
            forged = True
            issues.append(
                _issue(
                    finding.code,
                    finding.path,
                    "forged host/attestation/validation claim is forbidden in execution artifacts",
                )
            )
    for issue in _scan_truthy_claims(raw, path):
        forged = True
        issues.append(issue)
    return forged


def _string(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    maximum: int = 256,
    allow_empty: bool = False,
) -> str | None:
    if (
        not isinstance(value, str)
        or (not allow_empty and not value.strip())
        or len(value) > maximum
        or any(ord(char) < 32 for char in value)
    ):
        issues.append(
            _issue(
                "execution.field_invalid",
                path,
                "expected a bounded string without control characters",
            )
        )
        return None
    return value


def _identifier(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    maximum: int = 128,
) -> str | None:
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        issues.append(
            _issue(
                "execution.identifier_invalid",
                path,
                "expected a bounded non-empty identifier",
            )
        )
        return None
    if any(ord(char) < 32 or char in " /\\" for char in value):
        issues.append(
            _issue(
                "execution.identifier_invalid",
                path,
                "identifier contains forbidden characters",
            )
        )
        return None
    return value


def _digest_value(
    value: Any, path: str, issues: list[TelemetryIssue]
) -> str | None:
    if not isinstance(value, str) or _DIGEST_PATTERN.match(value) is None:
        issues.append(
            _issue(
                "execution.digest_invalid",
                path,
                "digest must be a lowercase 64-character SHA-256 hex string",
            )
        )
        return None
    return value


def _timestamp_optional(
    value: Any, path: str, issues: list[TelemetryIssue]
) -> str | None:
    if value is None:
        return None
    if (
        not isinstance(value, str)
        or len(value) > 128
        or _timestamp_moment(value) is None
    ):
        issues.append(
            _issue(
                "execution.timestamp_invalid",
                path,
                "timestamp must be timezone-aware ISO-8601 or null",
            )
        )
        return None
    return value


def _number(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    positive: bool = True,
) -> float | None:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(float(value))
        or (positive and value <= 0)
    ):
        issues.append(
            _issue(
                "execution.field_invalid",
                path,
                "expected a finite positive number" if positive else "expected a finite number",
            )
        )
        return None
    return float(value)


def _integer(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    minimum: int = 0,
) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        issues.append(
            _issue(
                "execution.field_invalid",
                path,
                f"expected an integer >= {minimum}",
            )
        )
        return None
    return value


def _string_list(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    maximum_items: int = 64,
    maximum_length: int = 256,
) -> list[str]:
    if not isinstance(value, (list, tuple)):
        issues.append(_issue("execution.field_invalid", path, "expected a list of strings"))
        return []
    if len(value) > maximum_items:
        issues.append(_issue("execution.field_too_many", path, "string list exceeds bound"))
        value = value[:maximum_items]
    result: list[str] = []
    for index, item in enumerate(value):
        text = _string(item, f"{path}[{index}]", issues, maximum=maximum_length)
        if text is not None:
            result.append(text)
    return result


def _issue_list(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    *,
    maximum_items: int,
) -> list[dict[str, Any]]:
    if not isinstance(value, (list, tuple)):
        issues.append(_issue("execution.field_invalid", path, "expected a list of issues"))
        return []
    if len(value) > maximum_items:
        issues.append(_issue("execution.issue_limit_exceeded", path, "issue list exceeds configured limit"))
        value = value[:maximum_items]
    parsed: list[dict[str, Any]] = []
    for index, item in enumerate(value):
        item_path = f"{path}[{index}]"
        if not isinstance(item, Mapping):
            issues.append(_issue("execution.field_invalid", item_path, "issue must be an object"))
            continue
        if set(item) != {"code", "severity", "path", "message"}:
            issues.append(_issue("execution.field_invalid", item_path, "issue fields must be exact"))
        if not all(isinstance(item.get(key), str) for key in ("code", "severity", "path", "message")):
            issues.append(_issue("execution.field_invalid", item_path, "issue fields must be strings"))
        parsed.append(dict(item))
    return parsed


def _metadata(
    value: Any,
    path: str,
    issues: list[TelemetryIssue],
    limits: ExecutionLimits,
) -> dict[str, Any]:
    parsed = _parse_metadata(value, path, issues)
    metadata = dict(parsed) if isinstance(parsed, Mapping) else {}
    if len(str(metadata)) > limits.max_metadata_size:
        issues.append(
            _issue(
                "execution.metadata_limit_exceeded",
                path,
                "metadata exceeds configured bound",
            )
        )
    return metadata


def _classification(
    issues: list[TelemetryIssue],
    *,
    forged: bool = False,
    structural: bool = False,
    tampered: bool = False,
    resource: bool = False,
) -> str:
    if forged:
        return EXECUTION_VALIDATION_FORGED_CLAIM
    if structural:
        return EXECUTION_VALIDATION_INVALID
    if tampered:
        return EXECUTION_VALIDATION_TAMPERED
    if resource:
        return EXECUTION_VALIDATION_RESOURCE_LIMIT
    if issues:
        return EXECUTION_VALIDATION_INVALID
    return EXECUTION_VALIDATION_VALID


_ROLLBACK_STEP_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "step_id",
        "description",
        "target_kind",
        "verification_required",
        "metadata",
    }
    | _FLAG_KEYS
)
_ROLLBACK_PLAN_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "rollback_plan_id",
        "rollback_plan_digest",
        "action_id",
        "reversibility",
        "preconditions",
        "steps",
        "verification_requirements",
        "timeout_seconds",
        "metadata",
    }
    | _FLAG_KEYS
)


def _validate_rollback_step(
    raw: Any,
    path: str,
    limits: ExecutionLimits,
    issues: list[TelemetryIssue],
) -> RollbackStep | None:
    if not isinstance(raw, Mapping):
        issues.append(_issue("execution.field_invalid", path, "rollback step must be an object"))
        return None
    before = len(issues)
    _strict_keys(raw, _ROLLBACK_STEP_KEYS, _ROLLBACK_STEP_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    if raw.get("kind") != r.ROLLBACK_STEP_KIND:
        issues.append(_issue("execution.kind_invalid", f"{path}.kind", "invalid rollback step kind"))
    if raw.get("schema_version") != r.EXECUTION_SCHEMA_VERSION:
        issues.append(_issue("execution.schema_invalid", f"{path}.schema_version", "schema_version must be exact integer 1"))
    step_id = _identifier(raw.get("step_id"), f"{path}.step_id", issues, maximum=160)
    description = _string(raw.get("description"), f"{path}.description", issues, maximum=512)
    target_kind = _identifier(raw.get("target_kind"), f"{path}.target_kind", issues, maximum=64)
    verification = _string_list(
        raw.get("verification_required"),
        f"{path}.verification_required",
        issues,
        maximum_items=16,
    )
    metadata = _metadata(raw.get("metadata"), f"{path}.metadata", issues, limits)
    if any(issue.severity == "error" for issue in issues[before:]):
        return None
    return RollbackStep(
        step_id=step_id,
        description=description,
        target_kind=target_kind,
        verification_required=tuple(verification),
        metadata=metadata,
    )


def validate_rollback_plan(
    payload: Any,
    *,
    limits: ExecutionLimits | None = None,
) -> ArtifactValidation:
    limits = limits if limits is not None else ExecutionLimits()
    if isinstance(payload, RollbackPlan):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return _artifact_result(
            EXECUTION_VALIDATION_INVALID,
            [_issue("execution.invalid_structure", "rollback_plan", "rollback plan must be an object")],
        )
    issues: list[TelemetryIssue] = []
    keys_ok = _strict_keys(raw, _ROLLBACK_PLAN_KEYS, _ROLLBACK_PLAN_KEYS, "rollback_plan", issues)
    forged = _check_forged_claims(raw, "rollback_plan", issues)
    _check_fixed_flags(raw, "rollback_plan", issues)
    structural = not keys_ok
    if raw.get("kind") != r.ROLLBACK_PLAN_KIND:
        structural = True
        issues.append(_issue("execution.kind_invalid", "rollback_plan.kind", "invalid rollback plan kind"))
    if raw.get("schema_version") != r.EXECUTION_SCHEMA_VERSION:
        structural = True
        issues.append(_issue("execution.schema_invalid", "rollback_plan.schema_version", "schema_version must be exact integer 1"))
    action_id = _identifier(raw.get("action_id"), "rollback_plan.action_id", issues)
    if action_id is not None and get_action_definition(action_id) is None:
        issues.append(_issue("execution.action_unknown", "rollback_plan.action_id", "rollback action is not allowlisted"))
    reversibility = raw.get("reversibility")
    if reversibility not in r.REVERSIBILITY_CLASSIFICATIONS:
        issues.append(_issue("execution.field_invalid", "rollback_plan.reversibility", "unsupported reversibility classification"))
    preconditions = _string_list(
        raw.get("preconditions"), "rollback_plan.preconditions", issues, maximum_items=32
    )
    verification = _string_list(
        raw.get("verification_requirements"),
        "rollback_plan.verification_requirements",
        issues,
        maximum_items=32,
    )
    raw_steps = raw.get("steps")
    steps: list[RollbackStep] = []
    if not isinstance(raw_steps, (list, tuple)):
        issues.append(_issue("execution.field_invalid", "rollback_plan.steps", "steps must be a list"))
        raw_steps = []
    elif len(raw_steps) > limits.max_rollback_steps:
        issues.append(_issue("execution.field_too_many", "rollback_plan.steps", "rollback step count exceeds bound"))
        raw_steps = raw_steps[: limits.max_rollback_steps]
    seen_step_ids: set[str] = set()
    for index, item in enumerate(raw_steps):
        step = _validate_rollback_step(item, f"rollback_plan.steps[{index}]", limits, issues)
        if step is not None:
            if step.step_id in seen_step_ids:
                issues.append(_issue("execution.field_invalid", f"rollback_plan.steps[{index}].step_id", "duplicate rollback step id"))
            seen_step_ids.add(step.step_id)
            steps.append(step)
    timeout = _number(raw.get("timeout_seconds"), "rollback_plan.timeout_seconds", issues)
    if timeout is not None and timeout > limits.max_timeout_seconds:
        issues.append(_issue("execution.field_invalid", "rollback_plan.timeout_seconds", "rollback timeout exceeds configured limit"))
    metadata = _metadata(raw.get("metadata"), "rollback_plan.metadata", issues, limits)
    digest = _digest_value(raw.get("rollback_plan_digest"), "rollback_plan.rollback_plan_digest", issues)
    plan_id = raw.get("rollback_plan_id")
    if not isinstance(plan_id, str) or _ROLLBACK_ID_PATTERN.match(plan_id) is None:
        issues.append(_issue("execution.id_invalid", "rollback_plan.rollback_plan_id", "invalid rollback plan id"))
    actual_digest: str | None = None
    try:
        actual_digest = compute_rollback_plan_digest(raw)
    except (TypeError, ValueError, RecursionError):
        structural = True
        issues.append(_issue("execution.canonicalization_failed", "rollback_plan", "rollback plan cannot be canonicalized"))
    tampered = False
    if actual_digest is not None and digest is not None and digest != actual_digest:
        tampered = True
        issues.append(_issue("execution.digest_mismatch", "rollback_plan.rollback_plan_digest", "rollback plan digest mismatch"))
    if actual_digest is not None and plan_id != rollback_plan_id_for_digest(actual_digest):
        tampered = True
        issues.append(_issue("execution.id_mismatch", "rollback_plan.rollback_plan_id", "rollback plan id mismatch"))
    resource = any(
        issue.code in {"execution.metadata_limit_exceeded", "execution.field_too_many", "execution.issue_limit_exceeded"}
        for issue in issues
    )
    if any(
        issue.code in {
            "execution.unknown_field",
            "execution.missing_field",
            "execution.kind_invalid",
            "execution.schema_invalid",
        }
        for issue in issues
    ):
        structural = True
    classification = _classification(
        issues, forged=forged, structural=structural, tampered=tampered, resource=resource
    )
    model = None
    if classification == EXECUTION_VALIDATION_VALID:
        model = RollbackPlan(
            rollback_plan_id=plan_id,
            rollback_plan_digest=digest,
            action_id=action_id,
            reversibility=reversibility,
            preconditions=tuple(preconditions),
            steps=tuple(steps),
            verification_requirements=tuple(verification),
            timeout_seconds=timeout,
            metadata=metadata,
        )
    return _artifact_result(
        classification,
        issues,
        artifact=model,
        metadata={"action_id": action_id},
    )


_REQUEST_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "request_id",
        "request_digest",
        "action_id",
        "target_kind",
        "target_id",
        "scope",
        "parameters",
        "requested_timeout_seconds",
        "max_actions",
        "requested_mode",
        "requester_label",
        "readiness_assessment_id",
        "readiness_assessment_digest",
        "report_id",
        "report_digest",
        "evidence_bundle_id",
        "evidence_digest",
        "policy_request_id",
        "policy_id",
        "policy_version",
        "created_at",
        "expires_at",
        "metadata",
    }
    | _FLAG_KEYS
)


def validate_execution_request(
    payload: Any,
    *,
    limits: ExecutionLimits | None = None,
) -> ArtifactValidation:
    limits = limits if limits is not None else ExecutionLimits()
    if isinstance(payload, ExecutionRequest):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return _artifact_result(
            EXECUTION_VALIDATION_INVALID,
            [_issue("execution.invalid_structure", "request", "execution request must be an object")],
        )
    issues: list[TelemetryIssue] = []
    keys_ok = _strict_keys(raw, _REQUEST_KEYS, _REQUEST_KEYS, "request", issues)
    forged = _check_forged_claims(raw, "request", issues)
    _check_fixed_flags(raw, "request", issues)
    structural = not keys_ok
    if raw.get("kind") != r.EXECUTION_REQUEST_KIND:
        structural = True
        issues.append(_issue("execution.kind_invalid", "request.kind", "invalid execution request kind"))
    if raw.get("schema_version") != r.EXECUTION_SCHEMA_VERSION:
        structural = True
        issues.append(_issue("execution.schema_invalid", "request.schema_version", "schema_version must be exact integer 1"))
    action_id = _identifier(raw.get("action_id"), "request.action_id", issues)
    target_kind = _identifier(raw.get("target_kind"), "request.target_kind", issues, maximum=64)
    target_id = _identifier(raw.get("target_id"), "request.target_id", issues)
    scope = _identifier(raw.get("scope"), "request.scope", issues, maximum=64)
    parameters = raw.get("parameters")
    if not isinstance(parameters, Mapping):
        issues.append(_issue("execution.field_invalid", "request.parameters", "parameters must be an object"))
        parameters = {}
    elif len(parameters) > limits.max_parameters:
        issues.append(_issue("execution.field_too_many", "request.parameters", "parameter count exceeds bound"))
    for key, value in parameters.items():
        if not isinstance(key, str) or len(key) > 64 or not key.strip():
            issues.append(_issue("execution.field_invalid", "request.parameters", "parameter key is invalid"))
        if isinstance(value, str) and len(value) > limits.max_parameter_string:
            issues.append(_issue("execution.field_invalid", f"request.parameters.{key}", "parameter string exceeds bound"))
    timeout = _number(raw.get("requested_timeout_seconds"), "request.requested_timeout_seconds", issues)
    if timeout is not None and (
        timeout < limits.min_timeout_seconds or timeout > limits.max_timeout_seconds
    ):
        issues.append(_issue("execution.field_invalid", "request.requested_timeout_seconds", "timeout must be within configured bounds"))
    max_actions = _integer(raw.get("max_actions"), "request.max_actions", issues, minimum=1)
    requested_mode = raw.get("requested_mode")
    if requested_mode != r.EXECUTION_MODE_SIMULATED:
        issues.append(_issue("execution.real_execution_forbidden", "request.requested_mode", "only simulated execution mode is permitted"))

    _string(raw.get("requester_label"), "request.requester_label", issues, maximum=128)
    for name in (
        "readiness_assessment_id",
        "report_id",
        "evidence_bundle_id",
        "policy_request_id",
        "policy_id",
    ):
        _identifier(raw.get(name), f"request.{name}", issues)
    for name in (
        "readiness_assessment_digest",
        "report_digest",
        "evidence_digest",
    ):
        _digest_value(raw.get(name), f"request.{name}", issues)
    _integer(raw.get("policy_version"), "request.policy_version", issues, minimum=1)
    created_at = _timestamp_optional(raw.get("created_at"), "request.created_at", issues)
    expires_at = _timestamp_optional(raw.get("expires_at"), "request.expires_at", issues)
    if created_at is not None and expires_at is not None:
        created_moment = _timestamp_moment(created_at)
        expires_moment = _timestamp_moment(expires_at)
        if created_moment is not None and expires_moment is not None and expires_moment < created_moment:
            issues.append(_issue("execution.timestamp_invalid", "request.expires_at", "expires_at must not precede created_at"))
    metadata = _metadata(raw.get("metadata"), "request.metadata", issues, limits)
    registry_validation = validate_request_against_registry(
        action_id,
        target_kind,
        target_id,
        scope,
        parameters,
        max_actions=max_actions,
        requested_mode=requested_mode,
        timeout_seconds=timeout,
    )
    for code in registry_validation.reason_codes:
        issues.append(_issue(code, "request", f"action registry rejected request: {code}"))
    for name in registry_validation.invalid_parameters:
        issues.append(_issue("execution.action_parameter_forbidden", f"request.parameters.{name}", "parameter is not permitted for this action"))
    digest = _digest_value(raw.get("request_digest"), "request.request_digest", issues)
    request_id = raw.get("request_id")
    if not isinstance(request_id, str) or _REQUEST_ID_PATTERN.match(request_id) is None:
        issues.append(_issue("execution.id_invalid", "request.request_id", "invalid execution request id"))
    actual_digest: str | None = None
    try:
        actual_digest = compute_execution_request_digest(raw)
        encoded_size = len(canonical_execution_request_text(raw).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        structural = True
        encoded_size = limits.max_report_bytes + 1
        issues.append(_issue("execution.canonicalization_failed", "request", "execution request cannot be canonicalized"))
    if encoded_size > limits.max_report_bytes:
        issues.append(_issue("execution.size_limit_exceeded", "request", "request exceeds configured canonical byte limit"))
    tampered = False
    if actual_digest is not None and digest is not None and digest != actual_digest:
        tampered = True
        issues.append(_issue("execution.digest_mismatch", "request.request_digest", "request digest mismatch"))
    if actual_digest is not None and request_id != execution_request_id_for_digest(actual_digest):
        tampered = True
        issues.append(_issue("execution.id_mismatch", "request.request_id", "request id mismatch"))
    resource = any(
        issue.code in {
            "execution.metadata_limit_exceeded",
            "execution.field_too_many",
            "execution.issue_limit_exceeded",
            "execution.size_limit_exceeded",
        }
        for issue in issues
    )
    classification = _classification(
        issues, forged=forged, structural=structural, tampered=tampered, resource=resource
    )
    model = None
    if classification == EXECUTION_VALIDATION_VALID:
        model = ExecutionRequest(
            request_id=request_id,
            request_digest=digest,
            action_id=action_id,
            target_kind=target_kind,
            target_id=target_id,
            scope=scope,
            readiness_assessment_id=raw.get("readiness_assessment_id"),
            readiness_assessment_digest=raw.get("readiness_assessment_digest"),
            report_id=raw.get("report_id"),
            report_digest=raw.get("report_digest"),
            evidence_bundle_id=raw.get("evidence_bundle_id"),
            evidence_digest=raw.get("evidence_digest"),
            policy_request_id=raw.get("policy_request_id"),
            policy_id=raw.get("policy_id"),
            policy_version=raw.get("policy_version"),
            parameters=dict(parameters),
            requested_timeout_seconds=timeout,
            max_actions=max_actions,
            requested_mode=requested_mode,
            requester_label=raw.get("requester_label"),
            created_at=created_at,
            expires_at=expires_at,
            metadata=metadata,
        )
    return _artifact_result(
        classification,
        issues,
        artifact=model,
        metadata={
            "request_id": request_id if isinstance(request_id, str) else None,
            "action_id": action_id,
        },
    )



_PLAN_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "plan_id",
        "plan_digest",
        "request_id",
        "request_digest",
        "action_id",
        "target_kind",
        "target_id",
        "scope",
        "parameters",
        "timeout_seconds",
        "max_actions",
        "rollback_plan",
        "prerequisite_checks",
        "created_at",
        "metadata",
    }
    | _FLAG_KEYS
)


def validate_execution_plan(
    payload: Any,
    *,
    limits: ExecutionLimits | None = None,
) -> ArtifactValidation:
    limits = limits if limits is not None else ExecutionLimits()
    if isinstance(payload, ExecutionPlan):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return _artifact_result(
            EXECUTION_VALIDATION_INVALID,
            [_issue("execution.invalid_structure", "plan", "execution plan must be an object")],
        )
    issues: list[TelemetryIssue] = []
    keys_ok = _strict_keys(raw, _PLAN_KEYS, _PLAN_KEYS, "plan", issues)
    forged = _check_forged_claims(raw, "plan", issues)
    _check_fixed_flags(raw, "plan", issues)
    structural = not keys_ok
    if raw.get("kind") != r.EXECUTION_PLAN_KIND:
        structural = True
        issues.append(_issue("execution.kind_invalid", "plan.kind", "invalid execution plan kind"))
    if raw.get("schema_version") != r.EXECUTION_SCHEMA_VERSION:
        structural = True
        issues.append(_issue("execution.schema_invalid", "plan.schema_version", "schema_version must be exact integer 1"))
    action_id = _identifier(raw.get("action_id"), "plan.action_id", issues)
    target_kind = _identifier(raw.get("target_kind"), "plan.target_kind", issues, maximum=64)
    target_id = _identifier(raw.get("target_id"), "plan.target_id", issues)
    scope = _identifier(raw.get("scope"), "plan.scope", issues, maximum=64)
    parameters = raw.get("parameters")
    if not isinstance(parameters, Mapping):
        issues.append(_issue("execution.field_invalid", "plan.parameters", "parameters must be an object"))
        parameters = {}
    timeout = _number(raw.get("timeout_seconds"), "plan.timeout_seconds", issues)
    if timeout is not None and (
        timeout < limits.min_timeout_seconds or timeout > limits.max_timeout_seconds
    ):
        issues.append(_issue("execution.field_invalid", "plan.timeout_seconds", "timeout must be within configured bounds"))
    max_actions = _integer(raw.get("max_actions"), "plan.max_actions", issues, minimum=1)
    registry_validation = validate_request_against_registry(
        action_id,
        target_kind,
        target_id,
        scope,
        parameters,
        max_actions=max_actions,
        timeout_seconds=timeout,
    )
    for code in registry_validation.reason_codes:
        issues.append(_issue(code, "plan", f"action registry rejected plan: {code}"))
    for name in registry_validation.invalid_parameters:
        issues.append(_issue("execution.action_parameter_forbidden", f"plan.parameters.{name}", "parameter is not permitted for this action"))
    rollback_raw = raw.get("rollback_plan")
    rollback_validation = validate_rollback_plan(rollback_raw, limits=limits)
    rollback_model: RollbackPlan | None = rollback_validation.artifact
    if not rollback_validation.valid or rollback_model is None:
        issues.extend(rollback_validation.issues)
        issues.append(_issue("execution.rollback_plan_invalid", "plan.rollback_plan", "plan requires a valid rollback plan"))
    else:
        if rollback_model.action_id != action_id:
            issues.append(_issue("execution.rollback_plan_invalid", "plan.rollback_plan.action_id", "rollback plan action must match plan action"))
    prerequisite_checks = _string_list(
        raw.get("prerequisite_checks"),
        "plan.prerequisite_checks",
        issues,
        maximum_items=32,
    )
    if any(item not in r.PRECONDITION_IDS for item in prerequisite_checks):
        issues.append(_issue("execution.field_invalid", "plan.prerequisite_checks", "unknown prerequisite check id"))
    if len(set(prerequisite_checks)) != len(prerequisite_checks):
        issues.append(_issue("execution.field_invalid", "plan.prerequisite_checks", "prerequisite check ids must be unique"))
    created_at = _timestamp_optional(raw.get("created_at"), "plan.created_at", issues)
    metadata = _metadata(raw.get("metadata"), "plan.metadata", issues, limits)

    request_id = raw.get("request_id")
    if not isinstance(request_id, str) or _REQUEST_ID_PATTERN.match(request_id) is None:
        issues.append(_issue("execution.id_invalid", "plan.request_id", "invalid request id"))
    request_digest = _digest_value(raw.get("request_digest"), "plan.request_digest", issues)
    digest = _digest_value(raw.get("plan_digest"), "plan.plan_digest", issues)
    plan_id = raw.get("plan_id")
    if not isinstance(plan_id, str) or _PLAN_ID_PATTERN.match(plan_id) is None:
        issues.append(_issue("execution.id_invalid", "plan.plan_id", "invalid plan id"))
    actual_digest: str | None = None
    try:
        actual_digest = compute_execution_plan_digest(raw)
        encoded_size = len(_canonical_plan_text(raw).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        structural = True
        encoded_size = limits.max_report_bytes + 1
        issues.append(_issue("execution.canonicalization_failed", "plan", "execution plan cannot be canonicalized"))
    if encoded_size > limits.max_report_bytes:
        issues.append(_issue("execution.size_limit_exceeded", "plan", "plan exceeds configured canonical byte limit"))
    tampered = False
    if actual_digest is not None and digest is not None and digest != actual_digest:
        tampered = True
        issues.append(_issue("execution.digest_mismatch", "plan.plan_digest", "plan digest mismatch"))
    if actual_digest is not None and plan_id != execution_plan_id_for_digest(actual_digest):
        tampered = True
        issues.append(_issue("execution.id_mismatch", "plan.plan_id", "plan id mismatch"))
    resource = any(
        issue.code in {
            "execution.metadata_limit_exceeded",
            "execution.field_too_many",
            "execution.issue_limit_exceeded",
            "execution.size_limit_exceeded",
        }
        for issue in issues
    )
    if any(
        issue.code in {
            "execution.unknown_field",
            "execution.missing_field",
            "execution.kind_invalid",
            "execution.schema_invalid",
        }
        for issue in issues
    ):
        structural = True
    classification = _classification(
        issues, forged=forged, structural=structural, tampered=tampered, resource=resource
    )
    model = None
    if classification == EXECUTION_VALIDATION_VALID:
        model = ExecutionPlan(
            plan_id=plan_id,
            plan_digest=digest,
            request_id=request_id,
            request_digest=request_digest,
            action_id=action_id,
            target_kind=target_kind,
            target_id=target_id,
            scope=scope,
            parameters=dict(parameters),
            timeout_seconds=timeout,
            max_actions=max_actions,
            rollback_plan=rollback_model,
            prerequisite_checks=tuple(prerequisite_checks),
            created_at=created_at,
            metadata=metadata,
        )
    return _artifact_result(
        classification,
        issues,
        artifact=model,
        metadata={
            "plan_id": plan_id if isinstance(plan_id, str) else None,
            "action_id": action_id,
        },
    )


def _canonical_plan_text(raw: Mapping[str, Any]) -> str:
    from batteryos.execution.canonical import canonical_execution_plan_text

    return canonical_execution_plan_text(raw)



_AUTHORIZATION_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "authorization_id",
        "request_id",
        "request_digest",
        "plan_id",
        "plan_digest",
        "report_id",
        "report_digest",
        "evidence_bundle_id",
        "evidence_digest",
        "readiness_assessment_id",
        "readiness_assessment_digest",
        "policy_request_id",
        "policy_id",
        "policy_version",
        "issued_at",
        "clock_assumption",
        "authorization_digest",
        "approved_action_ids",
        "approved_target_ids",
        "approved_scopes",
        "max_actions",
        "status",
        "issued_by",
        "created_at",
        "valid_from",
        "expires_at",
        "revoked",
        "revoked_at",
        "revocation_reason",
        "metadata",
        "grants_os_privileges",
    }
    | _FLAG_KEYS
)


def validate_execution_authorization(
    payload: Any,
    *,
    limits: ExecutionLimits | None = None,
) -> ArtifactValidation:
    limits = limits if limits is not None else ExecutionLimits()
    if isinstance(payload, ExecutionAuthorization):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return _artifact_result(
            EXECUTION_VALIDATION_INVALID,
            [_issue("execution.invalid_structure", "authorization", "execution authorization must be an object")],
        )
    issues: list[TelemetryIssue] = []
    keys_ok = _strict_keys(raw, _AUTHORIZATION_KEYS, _AUTHORIZATION_KEYS, "authorization", issues)
    forged = _check_forged_claims(raw, "authorization", issues)
    _check_fixed_flags(raw, "authorization", issues, include_privilege=True)
    structural = not keys_ok
    if raw.get("kind") != r.EXECUTION_AUTHORIZATION_KIND:
        structural = True
        issues.append(_issue("execution.kind_invalid", "authorization.kind", "invalid authorization kind"))
    if raw.get("schema_version") != r.EXECUTION_SCHEMA_VERSION:
        structural = True
        issues.append(_issue("execution.schema_invalid", "authorization.schema_version", "schema_version must be exact integer 1"))
    authorization_id = _identifier(raw.get("authorization_id"), "authorization.authorization_id", issues)
    request_id = raw.get("request_id")
    if not isinstance(request_id, str) or _REQUEST_ID_PATTERN.match(request_id) is None:
        issues.append(_issue("execution.id_invalid", "authorization.request_id", "invalid request id"))
    plan_id = raw.get("plan_id")
    if not isinstance(plan_id, str) or _PLAN_ID_PATTERN.match(plan_id) is None:
        issues.append(_issue("execution.id_invalid", "authorization.plan_id", "invalid plan id"))
    _digest_value(raw.get("request_digest"), "authorization.request_digest", issues)
    _digest_value(raw.get("plan_digest"), "authorization.plan_digest", issues)
    for name in (
        "report_id",
        "evidence_bundle_id",
        "readiness_assessment_id",
        "policy_request_id",
        "policy_id",
    ):
        _identifier(raw.get(name), f"authorization.{name}", issues)
    for name in (
        "report_digest",
        "evidence_digest",
        "readiness_assessment_digest",
    ):
        _digest_value(raw.get(name), f"authorization.{name}", issues)
    _integer(raw.get("policy_version"), "authorization.policy_version", issues, minimum=1)
    for name in ("approved_action_ids", "approved_target_ids", "approved_scopes"):
        values = _string_list(raw.get(name), f"authorization.{name}", issues, maximum_items=32)
        if len(set(values)) != len(values):
            issues.append(_issue("execution.field_invalid", f"authorization.{name}", "authorization scope list must be unique"))
    _integer(raw.get("max_actions"), "authorization.max_actions", issues, minimum=1)
    status = raw.get("status")
    if status not in r.APPROVAL_STATUSES:
        issues.append(_issue("execution.field_invalid", "authorization.status", "unsupported authorization status"))
    _string(raw.get("issued_by"), "authorization.issued_by", issues, maximum=128)

    created_at = _timestamp_optional(raw.get("created_at"), "authorization.created_at", issues)
    issued_at = _timestamp_optional(raw.get("issued_at"), "authorization.issued_at", issues)
    valid_from = _timestamp_optional(raw.get("valid_from"), "authorization.valid_from", issues)
    expires_at = _timestamp_optional(raw.get("expires_at"), "authorization.expires_at", issues)
    if raw.get("clock_assumption") != r.AUTHORIZATION_CLOCK_ASSUMPTION_SIGNED_TRUSTED_TIME:
        issues.append(
            _issue(
                "execution.field_invalid",
                "authorization.clock_assumption",
                "clock_assumption must require signed trusted time",
            )
        )
    if issued_at is None:
        issues.append(
            _issue(
                "execution.timestamp_invalid",
                "authorization.issued_at",
                "issued_at is required for V0.3 authorization binding",
            )
        )
    if created_at is not None and issued_at is not None:
        created_moment = _timestamp_moment(created_at)
        issued_moment = _timestamp_moment(issued_at)
        if (
            created_moment is not None
            and issued_moment is not None
            and created_moment != issued_moment
        ):
            issues.append(
                _issue(
                    "execution.timestamp_invalid",
                    "authorization.issued_at",
                    "issued_at must agree with created_at when both are present",
                )
            )
    if issued_at is not None and valid_from is not None:
        issued_moment = _timestamp_moment(issued_at)
        valid_moment = _timestamp_moment(valid_from)
        if (
            issued_moment is not None
            and valid_moment is not None
            and valid_moment < issued_moment
        ):
            issues.append(
                _issue(
                    "execution.timestamp_invalid",
                    "authorization.valid_from",
                    "valid_from must not precede issued_at",
                )
            )
    if created_at is not None and expires_at is not None:
        created_moment = _timestamp_moment(created_at)
        expires_moment = _timestamp_moment(expires_at)
        if created_moment is not None and expires_moment is not None and expires_moment < created_moment:
            issues.append(_issue("execution.timestamp_invalid", "authorization.expires_at", "expires_at must not precede created_at"))
    if issued_at is not None and expires_at is not None:
        issued_moment = _timestamp_moment(issued_at)
        expires_moment = _timestamp_moment(expires_at)
        if (
            issued_moment is not None
            and expires_moment is not None
            and expires_moment < issued_moment
        ):
            issues.append(
                _issue(
                    "execution.timestamp_invalid",
                    "authorization.expires_at",
                    "expires_at must not precede issued_at",
                )
            )
    if valid_from is not None and expires_at is not None:
        valid_moment = _timestamp_moment(valid_from)
        expires_moment = _timestamp_moment(expires_at)
        if valid_moment is not None and expires_moment is not None and expires_moment < valid_moment:
            issues.append(_issue("execution.timestamp_invalid", "authorization.expires_at", "expires_at must not precede valid_from"))
    revoked = raw.get("revoked")
    if not isinstance(revoked, bool):
        issues.append(_issue("execution.field_invalid", "authorization.revoked", "revoked must be boolean"))
        revoked = False
    _timestamp_optional(raw.get("revoked_at"), "authorization.revoked_at", issues)
    if raw.get("revocation_reason") is not None:
        _string(raw.get("revocation_reason"), "authorization.revocation_reason", issues, maximum=256)
    if (status == r.APPROVAL_REVOKED) is not bool(revoked):
        issues.append(_issue("execution.field_invalid", "authorization.status", "revoked status and revoked flag must agree"))
    metadata = _metadata(raw.get("metadata"), "authorization.metadata", issues, limits)
    authorization_digest = _digest_value(
        raw.get("authorization_digest"),
        "authorization.authorization_digest",
        issues,
    )
    actual_digest: str | None = None
    try:
        actual_digest = compute_execution_authorization_digest(raw)
        encoded_size = len(canonical_execution_authorization_text(raw).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        structural = True
        encoded_size = limits.max_report_bytes + 1
        issues.append(
            _issue(
                "execution.canonicalization_failed",
                "authorization",
                "execution authorization cannot be canonicalized",
            )
        )
    if encoded_size > limits.max_report_bytes:
        issues.append(
            _issue(
                "execution.size_limit_exceeded",
                "authorization",
                "authorization exceeds configured canonical byte limit",
            )
        )
    tampered = False
    if (
        actual_digest is not None
        and authorization_digest is not None
        and authorization_digest != actual_digest
    ):
        tampered = True
        issues.append(
            _issue(
                "execution.digest_mismatch",
                "authorization.authorization_digest",
                "authorization digest mismatch",
            )
        )
    resource = any(
        issue.code in {
            "execution.metadata_limit_exceeded",
            "execution.field_too_many",
            "execution.issue_limit_exceeded",
            "execution.size_limit_exceeded",
        }
        for issue in issues
    )
    classification = _classification(
        issues, forged=forged, structural=structural, tampered=tampered, resource=resource
    )
    model = None
    if classification == EXECUTION_VALIDATION_VALID:
        model = ExecutionAuthorization(
            authorization_id=authorization_id,
            request_id=request_id,
            request_digest=raw.get("request_digest"),
            plan_id=plan_id,
            plan_digest=raw.get("plan_digest"),
            report_id=raw.get("report_id"),
            report_digest=raw.get("report_digest"),
            evidence_bundle_id=raw.get("evidence_bundle_id"),
            evidence_digest=raw.get("evidence_digest"),
            readiness_assessment_id=raw.get("readiness_assessment_id"),
            readiness_assessment_digest=raw.get("readiness_assessment_digest"),
            policy_request_id=raw.get("policy_request_id"),
            policy_id=raw.get("policy_id"),
            policy_version=raw.get("policy_version"),
            issued_at=issued_at,
            clock_assumption=raw.get("clock_assumption"),
            authorization_digest=authorization_digest,
            approved_action_ids=tuple(raw.get("approved_action_ids")),
            approved_target_ids=tuple(raw.get("approved_target_ids")),
            approved_scopes=tuple(raw.get("approved_scopes")),
            max_actions=raw.get("max_actions"),
            status=status,
            issued_by=raw.get("issued_by"),
            created_at=created_at,
            valid_from=valid_from,
            expires_at=expires_at,
            revoked=revoked,
            revoked_at=raw.get("revoked_at"),
            revocation_reason=raw.get("revocation_reason"),
            metadata=metadata,
        )
    return _artifact_result(
        classification,
        issues,
        artifact=model,
        metadata={"authorization_id": authorization_id, "status": status},
    )


_PRECONDITION_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "passed",
        "input_valid",
        "failure_classifications",
        "reason_codes",
        "issues",
        "checked_conditions",
        "metadata",
    }
    | _FLAG_KEYS
)
_TRANSITION_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "sequence",
        "from_state",
        "to_state",
        "reason_code",
        "timestamp",
        "metadata",
    }
    | _FLAG_KEYS
)
_AUDIT_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "event_id",
        "event_digest",
        "sequence",
        "event_type",
        "state",
        "message",
        "request_id",
        "plan_id",
        "reason_codes",
        "timestamp",
        "metadata",
    }
    | _FLAG_KEYS
)
_OUTCOME_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "outcome_id",
        "outcome_status",
        "success",
        "action_id",
        "request_id",
        "plan_id",
        "target_kind",
        "target_id",
        "reason_codes",
        "details",
        "timestamp",
        "metadata",
    }
    | _FLAG_KEYS
)
_RESULT_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "result_id",
        "result_digest",
        "request_id",
        "plan_id",
        "authorization_id",
        "final_state",
        "simulated_outcome",
        "state_history",
        "failure_classifications",
        "reason_codes",
        "issues",
        "metadata",
    }
    | _FLAG_KEYS
)
_RECOVERY_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "recovery_id",
        "plan_id",
        "action_id",
        "status",
        "reversibility",
        "steps",
        "verification_required",
        "reason_codes",
        "issues",
        "metadata",
    }
    | _FLAG_KEYS
)


def _validate_precondition_entry(
    raw: Any,
    path: str,
    limits: ExecutionLimits,
    issues: list[TelemetryIssue],
) -> bool:
    if not isinstance(raw, Mapping):
        issues.append(_issue("execution.field_invalid", path, "precondition result must be an object"))
        return False
    before = len(issues)
    _strict_keys(raw, _PRECONDITION_KEYS, _PRECONDITION_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    if raw.get("kind") != r.EXECUTION_PRECONDITION_KIND:
        issues.append(_issue("execution.kind_invalid", f"{path}.kind", "invalid precondition kind"))
    if raw.get("schema_version") != r.EXECUTION_SCHEMA_VERSION:
        issues.append(_issue("execution.schema_invalid", f"{path}.schema_version", "schema_version must be exact integer 1"))
    for name in ("passed", "input_valid"):
        if not isinstance(raw.get(name), bool):
            issues.append(_issue("execution.field_invalid", f"{path}.{name}", f"{name} must be boolean"))
    _string_list(raw.get("failure_classifications"), f"{path}.failure_classifications", issues)
    _string_list(raw.get("reason_codes"), f"{path}.reason_codes", issues, maximum_items=limits.max_issues)
    _issue_list(raw.get("issues"), f"{path}.issues", issues, maximum_items=limits.max_issues)
    _string_list(raw.get("checked_conditions"), f"{path}.checked_conditions", issues, maximum_items=32)
    _metadata(raw.get("metadata"), f"{path}.metadata", issues, limits)
    return not any(issue.severity == "error" for issue in issues[before:])


def _validate_transition_entry(
    raw: Any,
    index: int,
    path: str,
    limits: ExecutionLimits,
    issues: list[TelemetryIssue],
) -> bool:
    if not isinstance(raw, Mapping):
        issues.append(_issue("execution.field_invalid", path, "state transition must be an object"))
        return False
    before = len(issues)
    _strict_keys(raw, _TRANSITION_KEYS, _TRANSITION_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    if raw.get("kind") != r.EXECUTION_TRANSITION_KIND:
        issues.append(_issue("execution.kind_invalid", f"{path}.kind", "invalid transition kind"))
    if raw.get("schema_version") != r.EXECUTION_SCHEMA_VERSION:
        issues.append(_issue("execution.schema_invalid", f"{path}.schema_version", "schema_version must be exact integer 1"))
    sequence = _integer(raw.get("sequence"), f"{path}.sequence", issues, minimum=1)
    if sequence is not None and sequence != index + 1:
        issues.append(_issue("execution.state_invalid_transition", f"{path}.sequence", "transition sequence must be contiguous from 1"))
    from_state = raw.get("from_state")
    to_state = raw.get("to_state")
    if from_state is not None and from_state not in r.EXECUTION_STATES:
        issues.append(_issue("execution.field_invalid", f"{path}.from_state", "invalid from_state"))
    if to_state not in r.EXECUTION_STATES:
        issues.append(_issue("execution.field_invalid", f"{path}.to_state", "invalid to_state"))
    elif from_state is not None:
        rejection = transition_rejection_reason(from_state, to_state)
        if rejection is not None:
            issues.append(_issue("execution.state_invalid_transition", path, f"illegal transition: {rejection}"))
    _string(raw.get("reason_code", ""), f"{path}.reason_code", issues, maximum=128, allow_empty=True)
    _timestamp_optional(raw.get("timestamp"), f"{path}.timestamp", issues)
    _metadata(raw.get("metadata"), f"{path}.metadata", issues, limits)
    return not any(issue.severity == "error" for issue in issues[before:])



def _validate_audit_event_entry(
    raw: Any,
    index: int,
    path: str,
    limits: ExecutionLimits,
    issues: list[TelemetryIssue],
) -> bool:
    if not isinstance(raw, Mapping):
        issues.append(_issue("execution.field_invalid", path, "audit event must be an object"))
        return False
    before = len(issues)
    _strict_keys(raw, _AUDIT_KEYS, _AUDIT_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    if raw.get("kind") != r.EXECUTION_AUDIT_EVENT_KIND:
        issues.append(_issue("execution.kind_invalid", f"{path}.kind", "invalid audit event kind"))
    if raw.get("schema_version") != r.EXECUTION_SCHEMA_VERSION:
        issues.append(_issue("execution.schema_invalid", f"{path}.schema_version", "schema_version must be exact integer 1"))
    sequence = _integer(raw.get("sequence"), f"{path}.sequence", issues, minimum=1)
    if sequence is not None and sequence != index + 1:
        issues.append(_issue("execution.field_invalid", f"{path}.sequence", "audit sequence must be contiguous from 1"))
    if raw.get("event_type") not in AUDIT_EVENT_TYPES:
        issues.append(_issue("execution.field_invalid", f"{path}.event_type", "unsupported audit event type"))
    state = raw.get("state")
    if state is not None and state not in r.EXECUTION_STATES:
        issues.append(_issue("execution.field_invalid", f"{path}.state", "invalid audit state"))
    _string(raw.get("message"), f"{path}.message", issues, maximum=512)
    for name in ("request_id", "plan_id"):
        value = raw.get(name)
        if value is not None:
            _identifier(value, f"{path}.{name}", issues)
    _string_list(raw.get("reason_codes"), f"{path}.reason_codes", issues, maximum_items=limits.max_issues)
    _timestamp_optional(raw.get("timestamp"), f"{path}.timestamp", issues)
    _metadata(raw.get("metadata"), f"{path}.metadata", issues, limits)
    event_id = raw.get("event_id")
    if not isinstance(event_id, str) or _EVENT_ID_PATTERN.match(event_id) is None:
        issues.append(_issue("execution.id_invalid", f"{path}.event_id", "invalid audit event id"))
    event_digest = _digest_value(raw.get("event_digest"), f"{path}.event_digest", issues)
    actual_digest: str | None = None
    try:
        actual_digest = compute_execution_audit_event_digest(raw)
    except (TypeError, ValueError, RecursionError):
        issues.append(_issue("execution.canonicalization_failed", path, "audit event cannot be canonicalized"))
    if actual_digest is not None and event_digest is not None and event_digest != actual_digest:
        issues.append(_issue("execution.digest_mismatch", f"{path}.event_digest", "audit event digest mismatch"))
    if actual_digest is not None and event_id != execution_audit_event_id_for_digest(actual_digest):
        issues.append(_issue("execution.id_mismatch", f"{path}.event_id", "audit event id mismatch"))
    return not any(issue.severity == "error" for issue in issues[before:])


def _validate_outcome_entry(
    raw: Any,
    path: str,
    limits: ExecutionLimits,
    issues: list[TelemetryIssue],
) -> bool:
    if not isinstance(raw, Mapping):
        issues.append(_issue("execution.field_invalid", path, "simulated outcome must be an object"))
        return False
    before = len(issues)
    _strict_keys(raw, _OUTCOME_KEYS, _OUTCOME_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    if raw.get("kind") != r.SIMULATED_OUTCOME_KIND:
        issues.append(_issue("execution.kind_invalid", f"{path}.kind", "invalid simulated outcome kind"))
    if raw.get("schema_version") != r.EXECUTION_SCHEMA_VERSION:
        issues.append(_issue("execution.schema_invalid", f"{path}.schema_version", "schema_version must be exact integer 1"))
    outcome_status = raw.get("outcome_status")
    if outcome_status not in r.SIMULATED_OUTCOME_STATUSES:
        issues.append(_issue("execution.field_invalid", f"{path}.outcome_status", "unsupported simulated outcome status"))
    success = raw.get("success")
    if not isinstance(success, bool):
        issues.append(_issue("execution.field_invalid", f"{path}.success", "success must be boolean"))
    elif outcome_status in r.SIMULATED_OUTCOME_STATUSES:
        if success is not (outcome_status == r.SIMULATED_OUTCOME_SUCCESS):
            issues.append(_issue("execution.field_invalid", f"{path}.success", "success must match simulated outcome status"))
    for name in ("action_id", "request_id", "plan_id", "target_kind", "target_id"):
        _identifier(raw.get(name), f"{path}.{name}", issues)
    outcome_id = raw.get("outcome_id")
    if not isinstance(outcome_id, str) or _OUTCOME_ID_PATTERN.match(outcome_id) is None:
        issues.append(_issue("execution.id_invalid", f"{path}.outcome_id", "invalid simulated outcome id"))
    _string_list(raw.get("reason_codes"), f"{path}.reason_codes", issues, maximum_items=limits.max_issues)
    details = raw.get("details")
    if not isinstance(details, Mapping):
        issues.append(_issue("execution.field_invalid", f"{path}.details", "details must be an object"))
    else:
        if len(str(details)) > limits.max_metadata_size:
            issues.append(_issue("execution.metadata_limit_exceeded", f"{path}.details", "details exceed configured bound"))
    _timestamp_optional(raw.get("timestamp"), f"{path}.timestamp", issues)
    _metadata(raw.get("metadata"), f"{path}.metadata", issues, limits)
    return not any(issue.severity == "error" for issue in issues[before:])



def _validate_recovery_entry(
    raw: Any,
    path: str,
    limits: ExecutionLimits,
    issues: list[TelemetryIssue],
) -> bool:
    if not isinstance(raw, Mapping):
        issues.append(_issue("execution.field_invalid", path, "recovery proposal must be an object"))
        return False
    before = len(issues)
    _strict_keys(raw, _RECOVERY_KEYS, _RECOVERY_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    if raw.get("kind") != r.RECOVERY_PROPOSAL_KIND:
        issues.append(_issue("execution.kind_invalid", f"{path}.kind", "invalid recovery proposal kind"))
    if raw.get("schema_version") != r.EXECUTION_SCHEMA_VERSION:
        issues.append(_issue("execution.schema_invalid", f"{path}.schema_version", "schema_version must be exact integer 1"))
    recovery_id = raw.get("recovery_id")
    if not isinstance(recovery_id, str) or _RECOVERY_ID_PATTERN.match(recovery_id) is None:
        issues.append(_issue("execution.id_invalid", f"{path}.recovery_id", "invalid recovery id"))
    plan_id = raw.get("plan_id")
    if not isinstance(plan_id, str) or _PLAN_ID_PATTERN.match(plan_id) is None:
        issues.append(_issue("execution.id_invalid", f"{path}.plan_id", "invalid plan id"))
    _identifier(raw.get("action_id"), f"{path}.action_id", issues)
    if raw.get("status") not in r.RECOVERY_STATUSES:
        issues.append(_issue("execution.field_invalid", f"{path}.status", "unsupported recovery status"))
    if raw.get("reversibility") not in r.REVERSIBILITY_CLASSIFICATIONS:
        issues.append(_issue("execution.field_invalid", f"{path}.reversibility", "unsupported reversibility"))
    raw_steps = raw.get("steps")
    if not isinstance(raw_steps, (list, tuple)):
        issues.append(_issue("execution.field_invalid", f"{path}.steps", "recovery steps must be a list"))
    else:
        if len(raw_steps) > limits.max_rollback_steps:
            issues.append(_issue("execution.field_too_many", f"{path}.steps", "recovery steps exceed bound"))
            raw_steps = raw_steps[: limits.max_rollback_steps]
        for index, item in enumerate(raw_steps):
            _validate_rollback_step(item, f"{path}.steps[{index}]", limits, issues)
    _string_list(raw.get("verification_required"), f"{path}.verification_required", issues, maximum_items=32)
    _string_list(raw.get("reason_codes"), f"{path}.reason_codes", issues, maximum_items=limits.max_issues)
    _issue_list(raw.get("issues"), f"{path}.issues", issues, maximum_items=limits.max_issues)
    _metadata(raw.get("metadata"), f"{path}.metadata", issues, limits)
    return not any(issue.severity == "error" for issue in issues[before:])



def _validate_result_entry(
    raw: Any,
    path: str,
    limits: ExecutionLimits,
    issues: list[TelemetryIssue],
) -> bool:
    if not isinstance(raw, Mapping):
        issues.append(_issue("execution.field_invalid", path, "execution result must be an object"))
        return False
    before = len(issues)
    _strict_keys(raw, _RESULT_KEYS, _RESULT_KEYS, path, issues)
    _check_fixed_flags(raw, path, issues)
    if raw.get("kind") != r.EXECUTION_RESULT_KIND:
        issues.append(_issue("execution.kind_invalid", f"{path}.kind", "invalid execution result kind"))
    if raw.get("schema_version") != r.EXECUTION_SCHEMA_VERSION:
        issues.append(_issue("execution.schema_invalid", f"{path}.schema_version", "schema_version must be exact integer 1"))
    request_id = raw.get("request_id")
    if not isinstance(request_id, str) or _REQUEST_ID_PATTERN.match(request_id) is None:
        issues.append(_issue("execution.id_invalid", f"{path}.request_id", "invalid request id"))
    plan_id = raw.get("plan_id")
    if not isinstance(plan_id, str) or _PLAN_ID_PATTERN.match(plan_id) is None:
        issues.append(_issue("execution.id_invalid", f"{path}.plan_id", "invalid plan id"))
    if raw.get("authorization_id") is not None:
        _identifier(raw.get("authorization_id"), f"{path}.authorization_id", issues)
    final_state = raw.get("final_state")
    if final_state not in r.SIMULATED_TERMINAL_STATES:
        issues.append(_issue("execution.state_invalid_transition", f"{path}.final_state", "result final_state must be a simulation-only terminal state"))
    history = raw.get("state_history")
    if not isinstance(history, (list, tuple)):
        issues.append(_issue("execution.field_invalid", f"{path}.state_history", "state_history must be a list"))
        history = []
    elif len(history) > limits.max_transitions:
        issues.append(_issue("execution.field_too_many", f"{path}.state_history", "state history exceeds configured limit"))
        history = history[: limits.max_transitions]
    previous_state: str | None = None
    last_transition_to_state: str | None = None
    for index, item in enumerate(history):
        _validate_transition_entry(item, index, f"{path}.state_history[{index}]", limits, issues)
        if isinstance(item, Mapping):
            if index == 0:
                if item.get("from_state") != r.STATE_PROPOSED:
                    issues.append(_issue("execution.state_invalid_transition", f"{path}.state_history[0].from_state", "state history must start at proposed"))
            elif previous_state is not None and item.get("from_state") != previous_state:
                issues.append(_issue("execution.state_invalid_transition", f"{path}.state_history[{index}].from_state", "transition chain is discontinuous"))
            previous_state = item.get("to_state") if isinstance(item.get("to_state"), str) else None
            last_transition_to_state = previous_state
    if history and final_state in r.EXECUTION_STATES and last_transition_to_state != final_state:
        issues.append(_issue("execution.state_invalid_transition", f"{path}.final_state", "final_state must match final transition"))
    outcome_raw = raw.get("simulated_outcome")
    if outcome_raw is not None:
        if _validate_outcome_entry(outcome_raw, f"{path}.simulated_outcome", limits, issues):
            if isinstance(outcome_raw, Mapping):
                if outcome_raw.get("request_id") != request_id or outcome_raw.get("plan_id") != plan_id:
                    issues.append(_issue("execution.identity_mismatch", f"{path}.simulated_outcome", "outcome identity must match result"))
                expected_status = {
                    r.STATE_SIMULATED: r.SIMULATED_OUTCOME_SUCCESS,
                    r.STATE_FAILED: r.SIMULATED_OUTCOME_FAILURE,
                    r.STATE_CANCELLED: r.SIMULATED_OUTCOME_CANCELLED,
                    r.STATE_EXPIRED: r.SIMULATED_OUTCOME_TIMEOUT,
                    r.STATE_TIMED_OUT: r.SIMULATED_OUTCOME_TIMEOUT,
                }.get(final_state)
                if expected_status is not None and outcome_raw.get("outcome_status") != expected_status:
                    issues.append(_issue("execution.state_invalid_transition", f"{path}.simulated_outcome.outcome_status", "simulated outcome status does not match final state"))
    elif final_state == r.STATE_SIMULATED:
        issues.append(_issue("execution.state_invalid_transition", f"{path}.simulated_outcome", "simulated final state requires a simulated outcome"))
    _string_list(raw.get("failure_classifications"), f"{path}.failure_classifications", issues)
    _string_list(raw.get("reason_codes"), f"{path}.reason_codes", issues, maximum_items=limits.max_issues)
    _issue_list(raw.get("issues"), f"{path}.issues", issues, maximum_items=limits.max_issues)
    _metadata(raw.get("metadata"), f"{path}.metadata", issues, limits)
    result_id = raw.get("result_id")
    if not isinstance(result_id, str) or _RESULT_ID_PATTERN.match(result_id) is None:
        issues.append(_issue("execution.id_invalid", f"{path}.result_id", "invalid result id"))
    result_digest = _digest_value(raw.get("result_digest"), f"{path}.result_digest", issues)
    actual_digest: str | None = None
    try:
        actual_digest = compute_execution_result_digest(raw)
    except (TypeError, ValueError, RecursionError):
        issues.append(_issue("execution.canonicalization_failed", path, "execution result cannot be canonicalized"))
    if actual_digest is not None and result_digest is not None and result_digest != actual_digest:
        issues.append(_issue("execution.digest_mismatch", f"{path}.result_digest", "result digest mismatch"))
    if actual_digest is not None and result_id != execution_result_id_for_digest(actual_digest):
        issues.append(_issue("execution.id_mismatch", f"{path}.result_id", "result id mismatch"))
    return not any(issue.severity == "error" for issue in issues[before:])



def _issue_from_mapping(raw: Mapping[str, Any]) -> TelemetryIssue:
    return TelemetryIssue(raw["code"], raw["severity"], raw["path"], raw["message"])


def _precondition_from_mapping(raw: Mapping[str, Any]) -> ExecutionPreconditionResult:
    return ExecutionPreconditionResult(
        passed=raw["passed"],
        input_valid=raw["input_valid"],
        failure_classifications=tuple(raw["failure_classifications"]),
        reason_codes=tuple(raw["reason_codes"]),
        issues=tuple(_issue_from_mapping(item) for item in raw["issues"]),
        checked_conditions=tuple(raw["checked_conditions"]),
        metadata=raw.get("metadata", {}),
    )


def _transition_from_mapping(raw: Mapping[str, Any]) -> ExecutionStateTransition:
    return ExecutionStateTransition(
        sequence=raw["sequence"],
        from_state=raw["from_state"],
        to_state=raw["to_state"],
        reason_code=raw.get("reason_code", ""),
        timestamp=raw.get("timestamp"),
        metadata=raw.get("metadata", {}),
    )


def _audit_event_from_mapping(raw: Mapping[str, Any]) -> ExecutionAuditEvent:
    return ExecutionAuditEvent(
        event_id=raw["event_id"],
        event_digest=raw["event_digest"],
        sequence=raw["sequence"],
        event_type=raw["event_type"],
        state=raw.get("state"),
        message=raw["message"],
        request_id=raw.get("request_id"),
        plan_id=raw.get("plan_id"),
        reason_codes=tuple(raw["reason_codes"]),
        timestamp=raw.get("timestamp"),
        metadata=raw.get("metadata", {}),
    )


def _outcome_from_mapping(raw: Mapping[str, Any]) -> SimulatedActionOutcome:
    return SimulatedActionOutcome(
        outcome_id=raw["outcome_id"],
        outcome_status=raw["outcome_status"],
        success=raw["success"],
        action_id=raw["action_id"],
        request_id=raw["request_id"],
        plan_id=raw["plan_id"],
        target_kind=raw["target_kind"],
        target_id=raw["target_id"],
        reason_codes=tuple(raw["reason_codes"]),
        details=raw.get("details", {}),
        timestamp=raw.get("timestamp"),
        metadata=raw.get("metadata", {}),
    )


def _rollback_step_from_mapping(raw: Mapping[str, Any]) -> RollbackStep:
    return RollbackStep(
        step_id=raw["step_id"],
        description=raw["description"],
        target_kind=raw["target_kind"],
        verification_required=tuple(raw["verification_required"]),
        metadata=raw.get("metadata", {}),
    )


def _recovery_from_mapping(raw: Mapping[str, Any]) -> RecoveryProposal:
    return RecoveryProposal(
        recovery_id=raw["recovery_id"],
        plan_id=raw["plan_id"],
        action_id=raw["action_id"],
        status=raw["status"],
        reversibility=raw["reversibility"],
        steps=tuple(_rollback_step_from_mapping(item) for item in raw["steps"]),
        verification_required=tuple(raw["verification_required"]),
        reason_codes=tuple(raw["reason_codes"]),
        issues=tuple(_issue_from_mapping(item) for item in raw["issues"]),
        metadata=raw.get("metadata", {}),
    )



def _result_from_mapping(raw: Mapping[str, Any]) -> ExecutionResult:
    outcome_raw = raw.get("simulated_outcome")
    return ExecutionResult(
        result_id=raw["result_id"],
        result_digest=raw["result_digest"],
        request_id=raw["request_id"],
        plan_id=raw["plan_id"],
        authorization_id=raw.get("authorization_id"),
        final_state=raw["final_state"],
        simulated_outcome=(
            _outcome_from_mapping(outcome_raw) if isinstance(outcome_raw, Mapping) else None
        ),
        state_history=tuple(
            _transition_from_mapping(item) for item in raw["state_history"]
        ),
        failure_classifications=tuple(raw["failure_classifications"]),
        reason_codes=tuple(raw["reason_codes"]),
        issues=tuple(_issue_from_mapping(item) for item in raw["issues"]),
        metadata=raw.get("metadata", {}),
    )


def _report_from_mapping(raw: Mapping[str, Any]) -> ExecutionReport:
    result_raw = raw.get("execution_result")
    outcome_raw = raw.get("simulated_outcome")
    rollback_raw = raw.get("rollback_plan")
    recovery_raw = raw.get("recovery_proposal")
    rollback_model = None
    if isinstance(rollback_raw, Mapping):
        rollback_validation = validate_rollback_plan(rollback_raw)
        rollback_model = rollback_validation.artifact
    return ExecutionReport(
        report_id=raw["report_id"],
        report_digest=raw["report_digest"],
        report_status=raw["report_status"],
        outcome_classification=raw["outcome_classification"],
        request_id=raw.get("request_id"),
        request_digest=raw.get("request_digest"),
        plan_id=raw.get("plan_id"),
        plan_digest=raw.get("plan_digest"),
        authorization_id=raw.get("authorization_id"),
        readiness_assessment_id=raw.get("readiness_assessment_id"),
        readiness_assessment_digest=raw.get("readiness_assessment_digest"),
        upstream_report_id=raw.get("upstream_report_id"),
        upstream_report_digest=raw.get("upstream_report_digest"),
        evidence_bundle_id=raw.get("evidence_bundle_id"),
        evidence_digest=raw.get("evidence_digest"),
        policy_request_id=raw.get("policy_request_id"),
        policy_id=raw.get("policy_id"),
        policy_version=raw.get("policy_version"),
        authorization_status=raw.get("authorization_status"),
        precondition_result=_precondition_from_mapping(raw["precondition_result"]),
        state_history=tuple(
            _transition_from_mapping(item) for item in raw["state_history"]
        ),
        execution_result=(
            _result_from_mapping(result_raw) if isinstance(result_raw, Mapping) else None
        ),
        simulated_outcome=(
            _outcome_from_mapping(outcome_raw) if isinstance(outcome_raw, Mapping) else None
        ),
        rollback_plan=rollback_model,
        recovery_proposal=(
            _recovery_from_mapping(recovery_raw)
            if isinstance(recovery_raw, Mapping)
            else None
        ),
        audit_events=tuple(
            _audit_event_from_mapping(item) for item in raw["audit_events"]
        ),
        failure_classifications=tuple(raw["failure_classifications"]),
        reason_codes=tuple(raw["reason_codes"]),
        issues=tuple(_issue_from_mapping(item) for item in raw["issues"]),
        limitations=tuple(raw["limitations"]),
        created_at=raw.get("created_at"),
        metadata=raw.get("metadata", {}),
    )



_REPORT_KEYS = frozenset(
    {
        "kind",
        "schema_version",
        "report_id",
        "report_digest",
        "report_status",
        "outcome_classification",
        "request_id",
        "request_digest",
        "plan_id",
        "plan_digest",
        "authorization_id",
        "readiness_assessment_id",
        "readiness_assessment_digest",
        "upstream_report_id",
        "upstream_report_digest",
        "evidence_bundle_id",
        "evidence_digest",
        "policy_request_id",
        "policy_id",
        "policy_version",
        "authorization_status",
        "precondition_result",
        "state_history",
        "execution_result",
        "simulated_outcome",
        "rollback_plan",
        "recovery_proposal",
        "audit_events",
        "failure_classifications",
        "reason_codes",
        "issues",
        "limitations",
        "created_at",
        "metadata",
        "grants_os_privileges",
    }
    | _FLAG_KEYS
)
_REQUIRED_REPORT_KEYS = frozenset(_REPORT_KEYS - {"created_at"})


def _validation_result(
    classification: str,
    issues: list[TelemetryIssue],
    *,
    report: ExecutionReport | None = None,
    metadata: dict[str, Any] | None = None,
) -> ExecutionValidationResult:
    issue_tuple = _dedupe(issues)
    return ExecutionValidationResult(
        valid=classification == EXECUTION_VALIDATION_VALID,
        report=report if classification == EXECUTION_VALIDATION_VALID else None,
        classification=classification,
        issues=issue_tuple,
        reason_codes=tuple(
            dict.fromkeys(
                (f"execution.validation_{classification}", *(issue.code for issue in issue_tuple))
            )
        ),
        metadata=metadata or {},
    )


def validate_execution_report(
    payload: Any,
    *,
    limits: ExecutionLimits | None = None,
) -> ExecutionValidationResult:
    limits = limits if limits is not None else ExecutionLimits()
    valid_limits, limit_issues = validate_execution_limits(limits)
    if not valid_limits:
        return _validation_result(EXECUTION_VALIDATION_INVALID, list(limit_issues))
    if isinstance(payload, ExecutionReport):
        raw: Mapping[str, Any] = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return _validation_result(
            EXECUTION_VALIDATION_INVALID,
            [_issue("execution.invalid_structure", "report", "execution report must be an object")],
        )
    issues: list[TelemetryIssue] = []
    keys_ok = _strict_keys(raw, _REPORT_KEYS, _REQUIRED_REPORT_KEYS, "report", issues)
    forged = _check_forged_claims(raw, "report", issues)
    _check_fixed_flags(raw, "report", issues, include_privilege=True)
    structural = not keys_ok
    if raw.get("kind") != r.EXECUTION_REPORT_KIND:
        structural = True
        issues.append(_issue("execution.kind_invalid", "report.kind", "invalid execution report kind"))
    if raw.get("schema_version") != r.EXECUTION_SCHEMA_VERSION:
        structural = True
        issues.append(_issue("execution.schema_invalid", "report.schema_version", "schema_version must be exact integer 1"))
    report_status = raw.get("report_status")
    if report_status not in r.REPORT_STATUSES:
        issues.append(_issue("execution.field_invalid", "report.report_status", "unsupported report status"))
    outcome_classification = raw.get("outcome_classification")
    if outcome_classification not in r.OUTCOME_CLASSIFICATIONS:
        issues.append(_issue("execution.field_invalid", "report.outcome_classification", "unsupported outcome classification"))
    for name in (
        "request_id",
        "plan_id",
        "authorization_id",
        "readiness_assessment_id",
        "upstream_report_id",
        "evidence_bundle_id",
        "policy_request_id",
        "policy_id",
    ):
        value = raw.get(name)
        if value is not None:
            _identifier(value, f"report.{name}", issues)
    for name in ("request_digest", "plan_digest", "readiness_assessment_digest", "upstream_report_digest", "evidence_digest"):
        value = raw.get(name)
        if value is not None:
            _digest_value(value, f"report.{name}", issues)
    if raw.get("policy_version") is not None:
        _integer(raw.get("policy_version"), "report.policy_version", issues, minimum=1)
    if raw.get("authorization_status") is not None and raw.get("authorization_status") not in r.APPROVAL_STATUSES:
        issues.append(_issue("execution.field_invalid", "report.authorization_status", "unsupported authorization status"))
    created_at = _timestamp_optional(raw.get("created_at"), "report.created_at", issues)
    metadata = _metadata(raw.get("metadata"), "report.metadata", issues, limits)
    limitations = _string_list(raw.get("limitations"), "report.limitations", issues, maximum_items=16, maximum_length=512)
    if r.EXECUTION_LIMITATION_NOTE not in limitations or r.EXECUTION_BOUNDARY_NOTE not in limitations:
        issues.append(_issue("execution.field_invalid", "report.limitations", "required execution limitations must be preserved"))

    precondition_ok = _validate_precondition_entry(
        raw.get("precondition_result"), "report.precondition_result", limits, issues
    )
    history = raw.get("state_history")
    if not isinstance(history, (list, tuple)):
        issues.append(_issue("execution.field_invalid", "report.state_history", "state_history must be a list"))
        history = []
    elif len(history) > limits.max_transitions:
        issues.append(_issue("execution.field_too_many", "report.state_history", "state history exceeds configured limit"))
        history = history[: limits.max_transitions]
    previous_state: str | None = None
    final_history_state: str | None = None
    for index, item in enumerate(history):
        _validate_transition_entry(item, index, f"report.state_history[{index}]", limits, issues)
        if isinstance(item, Mapping):
            if index == 0:
                if item.get("from_state") != r.STATE_PROPOSED:
                    issues.append(_issue("execution.state_invalid_transition", "report.state_history[0].from_state", "state history must start at proposed"))
            elif previous_state is not None and item.get("from_state") != previous_state:
                issues.append(_issue("execution.state_invalid_transition", f"report.state_history[{index}].from_state", "transition chain is discontinuous"))
            previous_state = item.get("to_state") if isinstance(item.get("to_state"), str) else None
            final_history_state = previous_state
    outcome_raw = raw.get("simulated_outcome")
    outcome_ok = True
    if outcome_raw is not None:
        outcome_ok = _validate_outcome_entry(outcome_raw, "report.simulated_outcome", limits, issues)
        if outcome_ok and isinstance(outcome_raw, Mapping):
            if outcome_raw.get("request_id") != raw.get("request_id") or outcome_raw.get("plan_id") != raw.get("plan_id"):
                issues.append(_issue("execution.identity_mismatch", "report.simulated_outcome", "simulated outcome identity must match report"))
    result_raw = raw.get("execution_result")
    if result_raw is not None:
        if _validate_result_entry(result_raw, "report.execution_result", limits, issues) and isinstance(result_raw, Mapping):
            if result_raw.get("request_id") != raw.get("request_id") or result_raw.get("plan_id") != raw.get("plan_id"):
                issues.append(_issue("execution.identity_mismatch", "report.execution_result", "execution result identity must match report"))
            if result_raw.get("final_state") != final_history_state and final_history_state is not None:
                issues.append(_issue("execution.state_invalid_transition", "report.execution_result.final_state", "result final state must match report state history"))
            if result_raw.get("state_history") != history:
                issues.append(_issue("execution.state_invalid_transition", "report.execution_result.state_history", "result state history must match report state history"))
            if result_raw.get("simulated_outcome") != outcome_raw:
                issues.append(_issue("execution.identity_mismatch", "report.execution_result.simulated_outcome", "result outcome must match report outcome"))
            if result_raw.get("authorization_id") != raw.get("authorization_id"):
                issues.append(_issue("execution.identity_mismatch", "report.execution_result.authorization_id", "result authorization_id must match report"))
    rollback_raw = raw.get("rollback_plan")
    if rollback_raw is not None:
        rollback_validation = validate_rollback_plan(rollback_raw, limits=limits)
        if not rollback_validation.valid:
            issues.extend(rollback_validation.issues)
        elif isinstance(rollback_raw, Mapping) and rollback_raw.get("action_id") != raw.get("action_id"):
            pass
    recovery_raw = raw.get("recovery_proposal")
    if recovery_raw is not None:
        if _validate_recovery_entry(recovery_raw, "report.recovery_proposal", limits, issues) and isinstance(recovery_raw, Mapping):
            if recovery_raw.get("plan_id") != raw.get("plan_id"):
                issues.append(_issue("execution.identity_mismatch", "report.recovery_proposal.plan_id", "recovery plan_id must match report"))
    audit_events = raw.get("audit_events")
    if not isinstance(audit_events, (list, tuple)):
        issues.append(_issue("execution.field_invalid", "report.audit_events", "audit_events must be a list"))
        audit_events = []
    elif len(audit_events) > limits.max_audit_events:
        issues.append(_issue("execution.field_too_many", "report.audit_events", "audit event count exceeds configured limit"))
        audit_events = audit_events[: limits.max_audit_events]
    for index, event in enumerate(audit_events):
        _validate_audit_event_entry(event, index, f"report.audit_events[{index}]", limits, issues)
    _string_list(raw.get("failure_classifications"), "report.failure_classifications", issues)
    _string_list(raw.get("reason_codes"), "report.reason_codes", issues, maximum_items=limits.max_issues)
    _issue_list(raw.get("issues"), "report.issues", issues, maximum_items=limits.max_issues)

    precondition_raw = raw.get("precondition_result")
    precondition_passed = (
        precondition_raw.get("passed")
        if isinstance(precondition_raw, Mapping) and isinstance(precondition_raw.get("passed"), bool)
        else None
    )
    precondition_input_valid = (
        precondition_raw.get("input_valid")
        if isinstance(precondition_raw, Mapping) and isinstance(precondition_raw.get("input_valid"), bool)
        else None
    )
    if report_status == r.REPORT_STATUS_INVALID:
        if outcome_classification != r.OUTCOME_INVALID_INPUT:
            issues.append(_issue("execution.field_invalid", "report.outcome_classification", "invalid report must use invalid_input outcome"))
        if result_raw is not None:
            issues.append(_issue("execution.field_invalid", "report.execution_result", "invalid input report cannot carry an execution result"))
    elif report_status == r.REPORT_STATUS_VALID and outcome_classification == r.OUTCOME_INVALID_INPUT:
        issues.append(_issue("execution.field_invalid", "report.outcome_classification", "valid report cannot use invalid_input outcome"))
    if precondition_input_valid is False and report_status != r.REPORT_STATUS_INVALID:
        issues.append(_issue("execution.field_invalid", "report.report_status", "invalid input precondition must yield an invalid report"))
    expected_outcome: str = r.OUTCOME_INVALID_INPUT
    if report_status == r.REPORT_STATUS_VALID:
        if isinstance(outcome_raw, Mapping) and outcome_raw.get("outcome_status") in r.SIMULATED_OUTCOME_STATUSES:
            expected_outcome = outcome_raw["outcome_status"]
        elif final_history_state is not None and final_history_state in r.EXECUTION_STATES:
            expected_outcome = r.execution_outcome_for_state(final_history_state)
    if outcome_classification in r.OUTCOME_CLASSIFICATIONS and outcome_classification != expected_outcome:
        issues.append(_issue("execution.field_invalid", "report.outcome_classification", "outcome classification does not match final state/outcome"))
    simulated_outcomes = {
        r.OUTCOME_SIMULATED_SUCCESS,
        r.OUTCOME_SIMULATED_FAILURE,
        r.OUTCOME_SIMULATED_TIMEOUT,
        r.OUTCOME_SIMULATED_CANCELLED,
    }
    if precondition_passed is True:
        if report_status != r.REPORT_STATUS_VALID or outcome_classification not in simulated_outcomes:
            issues.append(_issue("execution.field_invalid", "report.precondition_result.passed", "passed preconditions require a simulated outcome report"))
        if final_history_state not in {
            r.STATE_SIMULATED,
            r.STATE_FAILED,
            r.STATE_CANCELLED,
            r.STATE_EXPIRED,
            r.STATE_TIMED_OUT,
        }:
            issues.append(_issue("execution.state_invalid_transition", "report.state_history", "passed preconditions require a post-simulation terminal state"))
    elif precondition_passed is False:
        if outcome_classification in simulated_outcomes:
            issues.append(_issue("execution.field_invalid", "report.outcome_classification", "failed preconditions cannot report a simulated outcome"))
        if precondition_input_valid is not False and final_history_state not in {
            r.STATE_AWAITING_APPROVAL,
            r.STATE_PRECONDITION_FAILED,
            r.STATE_CANCELLED,
            r.STATE_EXPIRED,
        }:
            issues.append(_issue("execution.state_invalid_transition", "report.state_history", "failed preconditions require a pre-simulation terminal state"))
    if isinstance(result_raw, Mapping) and final_history_state is not None:
        if result_raw.get("final_state") != final_history_state:
            issues.append(_issue("execution.state_invalid_transition", "report.execution_result.final_state", "result final state must match report state history"))

    report_id = raw.get("report_id")
    if not isinstance(report_id, str) or _REPORT_ID_PATTERN.match(report_id) is None:
        issues.append(_issue("execution.id_invalid", "report.report_id", "invalid execution report id"))
    report_digest = _digest_value(raw.get("report_digest"), "report.report_digest", issues)
    actual_digest: str | None = None
    try:
        actual_digest = compute_execution_report_digest(raw)
        encoded_size = len(canonical_execution_report_text(raw).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        structural = True
        encoded_size = limits.max_report_bytes + 1
        issues.append(_issue("execution.canonicalization_failed", "report", "execution report cannot be canonicalized"))
    if encoded_size > limits.max_report_bytes:
        issues.append(_issue("execution.size_limit_exceeded", "report", "report exceeds configured canonical byte limit"))
    tampered = False
    if actual_digest is not None and report_digest is not None and report_digest != actual_digest:
        tampered = True
        issues.append(_issue("execution.digest_mismatch", "report.report_digest", "report digest mismatch"))
    if actual_digest is not None and report_id != execution_report_id_for_digest(actual_digest):
        tampered = True
        issues.append(_issue("execution.id_mismatch", "report.report_id", "report id mismatch"))
    if any(issue.code == "execution.safety_flag_invalid" for issue in issues):
        forged = True
    if any(
        issue.code in {
            "execution.unknown_field",
            "execution.missing_field",
            "execution.kind_invalid",
            "execution.schema_invalid",
        }
        for issue in issues
    ):
        structural = True
    resource = any(
        issue.code in {
            "execution.metadata_limit_exceeded",
            "execution.field_too_many",
            "execution.issue_limit_exceeded",
            "execution.size_limit_exceeded",
        }
        for issue in issues
    )
    classification = _classification(
        issues, forged=forged, structural=structural, tampered=tampered, resource=resource
    )
    report_model = None
    if classification == EXECUTION_VALIDATION_VALID:
        try:
            report_model = _report_from_mapping(raw)
        except Exception as error:
            return _validation_result(
                EXECUTION_VALIDATION_INVALID,
                [
                    _issue(
                        "execution.deserialization_error",
                        "report",
                        f"validated report could not be reconstructed: {type(error).__name__}",
                    )
                ],
            )
    return _validation_result(
        classification,
        issues,
        report=report_model,
        metadata={
            "report_id": report_id if isinstance(report_id, str) else None,
            "outcome_classification": outcome_classification,
            "actual_digest": actual_digest,
        },
    )


def validate_disabled_execution_result(payload: Any) -> bool:
    """Validate explicit real-execution rejection semantics."""
    if isinstance(payload, DisabledExecutionResult):
        raw = payload.to_dict()
    elif isinstance(payload, Mapping):
        raw = payload
    else:
        return False
    return (
        raw.get("kind") == r.DISABLED_EXECUTION_KIND
        and raw.get("schema_version") == r.EXECUTION_SCHEMA_VERSION
        and raw.get("rejected") is True
        and raw.get("accepted") is False
        and raw.get("execution_performed") is False
        and raw.get("real_execution_available") is False
        and r.REASON_REAL_EXECUTION_DISABLED in raw.get("reason_codes", [])
    )
