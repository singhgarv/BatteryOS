"""Pure deterministic R3.2 policy/allowlist/approval evaluation."""

from collections.abc import Mapping
from typing import Any

from batteryos.acquisition_policy.models import (
    ACQUISITION_POLICY_KIND,
    APPROVAL_STATUSES,
    DECISION_ALLOWED,
    DECISION_APPROVAL_EXPIRED,
    DECISION_APPROVAL_REQUIRED,
    DECISION_APPROVAL_REVOKED,
    DECISION_DENIED,
    DECISION_INVALID_REQUEST,
    LIVE_MODES,
    AcquisitionApproval,
    AcquisitionPolicy,
    AcquisitionPolicyDecision,
    AcquisitionRequest,
)
from batteryos.acquisition_policy.validation import (
    _issue,
    _timestamp_moment,
    validate_acquisition_allowlist,
    validate_acquisition_approval,
    validate_acquisition_policy,
    validate_acquisition_request,
    validate_policy_allowlist_consistency,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue


def _reason_issue(code: str) -> TelemetryIssue:
    return _issue(code, "evaluation", code)


def _unique_reasons(*groups: Any) -> tuple[str, ...]:
    seen: list[str] = []
    for group in groups:
        for value in group or ():
            if isinstance(value, str) and value and value not in seen:
                seen.append(value)
    return tuple(seen)


def _decision(
    decision: str,
    *,
    allowed: bool,
    reasons: tuple[str, ...],
    issues: tuple[TelemetryIssue, ...] = (),
    policy: AcquisitionPolicy | None = None,
    request: AcquisitionRequest | None = None,
    approval: AcquisitionApproval | None = None,
    evaluation_time: str | None = None,
) -> AcquisitionPolicyDecision:
    combined_reasons = _unique_reasons(reasons)
    reason_issues = tuple(
        _reason_issue(code)
        for code in combined_reasons
        if not any(issue.code == code for issue in issues)
    )
    return AcquisitionPolicyDecision(
        decision=decision,
        allowed=allowed and decision == DECISION_ALLOWED,
        reason_codes=combined_reasons,
        issues=tuple(issues) + reason_issues,
        policy_id=policy.policy_id if policy is not None else None,
        policy_version=policy.policy_version if policy is not None else None,
        request_id=request.request_id if request is not None else None,
        approval_id=approval.approval_id if approval is not None else None,
        approval_status=approval.status if approval is not None else None,
        evaluation_time=evaluation_time,
    )


def _policy_moment(
    request: AcquisitionRequest,
    evaluated_at: str | None,
) -> tuple[str | None, Any, list[TelemetryIssue]]:
    issues: list[TelemetryIssue] = []
    if evaluated_at is not None:
        moment = _timestamp_moment(evaluated_at)
        if moment is None:
            issues.append(
                _issue(
                    "evaluation.timestamp_invalid",
                    "evaluated_at",
                    "evaluated_at must be a timezone-aware ISO-8601 timestamp",
                )
            )
            return None, None, issues
        return evaluated_at, moment, issues
    if request.request_timestamp is not None:
        moment = _timestamp_moment(request.request_timestamp)
        if moment is None:
            issues.append(
                _issue(
                    "evaluation.timestamp_invalid",
                    "request.request_timestamp",
                    "request_timestamp is not a valid timezone-aware timestamp",
                )
            )
            return request.request_timestamp, None, issues
        return request.request_timestamp, moment, issues
    return None, None, issues


def _policy_validity_reasons(
    policy: AcquisitionPolicy,
    moment: Any,
) -> tuple[str, ...]:
    reasons: list[str] = []
    if policy.valid_from is not None or policy.expires_at is not None:
        if moment is None:
            return ("policy.evaluation_time_missing",)
        if policy.valid_from is not None:
            valid_from = _timestamp_moment(policy.valid_from)
            if valid_from is not None and moment < valid_from:
                reasons.append("policy.not_yet_valid")
        if policy.expires_at is not None:
            expires_at = _timestamp_moment(policy.expires_at)
            if expires_at is not None and moment > expires_at:
                reasons.append("policy.expired")
    return tuple(reasons)


def _approval_expiry_reason(
    approval: AcquisitionApproval,
    moment: Any,
) -> str | None:
    if approval.expires_at is None:
        return None
    if moment is None:
        return "approval.evaluation_time_missing"
    expires_at = _timestamp_moment(approval.expires_at)
    if expires_at is not None and moment > expires_at:
        return "approval.expired"
    return None


def _request_scope_reasons(
    request: AcquisitionRequest,
    policy: AcquisitionPolicy,
    allowlist: Any,
) -> tuple[str, ...]:
    reasons: list[str] = []
    if request.policy_id is not None and request.policy_id != policy.policy_id:
        reasons.append("policy.id_mismatch")
    if request.policy_version is not None and request.policy_version != policy.policy_version:
        reasons.append("policy.version_mismatch")
    if request.mode not in policy.allowed_modes:
        reasons.append("policy.mode_not_allowed")
    if request.device_kind not in policy.allowed_device_kinds:
        reasons.append("policy.device_kind_not_allowed")
    if request.source_kind not in policy.allowed_source_kinds:
        reasons.append("policy.source_kind_not_allowed")
    if request.metric not in policy.allowed_metrics:
        reasons.append("policy.metric_not_allowed")
    if request.interface_id not in policy.allowed_interfaces:
        reasons.append("policy.interface_not_allowed")
    interval = request.requested_sampling_interval_seconds
    if interval is not None:
        if policy.min_sampling_interval_seconds is not None and interval < policy.min_sampling_interval_seconds:
            reasons.append("limits.interval_below_min")
        if policy.max_sampling_interval_seconds is not None and interval > policy.max_sampling_interval_seconds:
            reasons.append("limits.interval_above_max")
    if (
        policy.max_session_duration_seconds is not None
        and request.requested_session_duration_seconds is not None
        and request.requested_session_duration_seconds > policy.max_session_duration_seconds
    ):
        reasons.append("limits.duration_exceeded")
    if (
        policy.max_measurements is not None
        and request.requested_measurement_count is not None
        and request.requested_measurement_count > policy.max_measurements
    ):
        reasons.append("limits.measurements_exceeded")
    if (
        policy.max_payload_bytes is not None
        and request.requested_payload_bytes is not None
        and request.requested_payload_bytes > policy.max_payload_bytes
    ):
        reasons.append("limits.payload_exceeded")
    denied_interfaces = set(allowlist.denied_interfaces)
    for entry in allowlist.entries:
        if entry.denied:
            denied_interfaces.add(entry.interface_id)
    if request.interface_id in denied_interfaces:
        reasons.append("allowlist.interface_denied")
        return tuple(reasons)
    interface_entries = [
        entry
        for entry in allowlist.entries
        if not entry.denied and entry.interface_id == request.interface_id
    ]
    if not interface_entries:
        reasons.append("allowlist.interface_not_allowed")
        return tuple(reasons)
    matching = [entry for entry in interface_entries if entry.metric == request.metric]
    if not matching:
        reasons.append("allowlist.metric_not_allowed")
        return tuple(reasons)
    entry = matching[0]
    if entry.device_scope and request.device_id not in entry.device_scope:
        reasons.append("allowlist.device_scope_mismatch")
    if entry.source_scope and request.source_id not in entry.source_scope:
        reasons.append("allowlist.source_scope_mismatch")
    if request.expected_format is not None and request.expected_format != entry.expected_format:
        reasons.append("allowlist.format_mismatch")
    if request.expected_unit is not None and request.expected_unit != entry.expected_unit:
        reasons.append("allowlist.unit_mismatch")
    return tuple(reasons)


def _approval_scope_reasons(
    request: AcquisitionRequest,
    policy: AcquisitionPolicy,
    approval: AcquisitionApproval,
) -> tuple[str, ...]:
    reasons: list[str] = []
    if approval.policy_id != policy.policy_id:
        reasons.append("approval.policy_id_mismatch")
    if approval.policy_version != policy.policy_version:
        reasons.append("approval.policy_version_mismatch")
    if approval.requested_operation != request.operation:
        reasons.append("approval.operation_mismatch")
    if approval.target_device_ids and request.device_id not in approval.target_device_ids:
        reasons.append("approval.device_scope_mismatch")
    if approval.target_source_ids and request.source_id not in approval.target_source_ids:
        reasons.append("approval.source_scope_mismatch")
    if approval.target_metrics and request.metric not in approval.target_metrics:
        reasons.append("approval.metric_scope_mismatch")
    if approval.target_interfaces and request.interface_id not in approval.target_interfaces:
        reasons.append("approval.interface_scope_mismatch")
    return tuple(reasons)


def evaluate_acquisition_request(
    request: Any,
    policy: Any,
    allowlist: Any,
    approval: Any = None,
    *,
    evaluated_at: str | None = None,
) -> AcquisitionPolicyDecision:
    """Evaluate a synthetic request offline; never authorizes hardware access."""
    request_result = validate_acquisition_request(request, path="request")
    if not request_result.valid or request_result.request is None:
        reasons = _unique_reasons(
            ("request.invalid",), tuple(issue.code for issue in request_result.issues)
        )
        return _decision(
            DECISION_INVALID_REQUEST,
            allowed=False,
            reasons=reasons,
            issues=request_result.issues,
            evaluation_time=evaluated_at,
        )
    req = request_result.request
    policy_result = validate_acquisition_policy(policy, path="policy")
    if not policy_result.valid or policy_result.policy is None:
        reasons = _unique_reasons(
            ("policy.invalid",), tuple(issue.code for issue in policy_result.issues)
        )
        return _decision(
            DECISION_DENIED,
            allowed=False,
            reasons=reasons,
            issues=request_result.issues + policy_result.issues,
            request=req,
            evaluation_time=evaluated_at,
        )
    policy_obj = policy_result.policy
    allowlist_result = validate_acquisition_allowlist(allowlist, path="allowlist")
    if not allowlist_result.valid or allowlist_result.allowlist is None:
        reasons = _unique_reasons(
            ("allowlist.invalid",), tuple(issue.code for issue in allowlist_result.issues)
        )
        return _decision(
            DECISION_DENIED,
            allowed=False,
            reasons=reasons,
            issues=request_result.issues
            + policy_result.issues
            + allowlist_result.issues,
            policy=policy_obj,
            request=req,
            evaluation_time=evaluated_at,
        )
    allowlist_obj = allowlist_result.allowlist
    set_result = validate_policy_allowlist_consistency(policy_obj, allowlist_obj)
    if not set_result.valid:
        reasons = _unique_reasons(
            ("allowlist.policy_mismatch",), set_result.reason_codes
        )
        return _decision(
            DECISION_DENIED,
            allowed=False,
            reasons=reasons,
            issues=request_result.issues
            + policy_result.issues
            + allowlist_result.issues
            + set_result.issues,
            policy=policy_obj,
            request=req,
            evaluation_time=evaluated_at,
        )
    evaluation_time, moment, time_issues = _policy_moment(req, evaluated_at)
    if time_issues:
        reasons = _unique_reasons(
            ("evaluation.timestamp_invalid",),
            tuple(issue.code for issue in time_issues),
        )
        return _decision(
            DECISION_INVALID_REQUEST,
            allowed=False,
            reasons=reasons,
            issues=request_result.issues + time_issues,
            policy=policy_obj,
            request=req,
            evaluation_time=evaluation_time,
        )
    validity_reasons = _policy_validity_reasons(policy_obj, moment)
    if validity_reasons:
        return _decision(
            DECISION_DENIED,
            allowed=False,
            reasons=validity_reasons,
            issues=request_result.issues,
            policy=policy_obj,
            request=req,
            evaluation_time=evaluation_time,
        )
    scope_reasons = _request_scope_reasons(req, policy_obj, allowlist_obj)
    if scope_reasons:
        return _decision(
            DECISION_DENIED,
            allowed=False,
            reasons=scope_reasons,
            issues=request_result.issues,
            policy=policy_obj,
            request=req,
            evaluation_time=evaluation_time,
        )
    approval_obj = None
    approval_required = policy_obj.require_approval or req.mode in LIVE_MODES
    if approval is not None:
        approval_result = validate_acquisition_approval(approval, path="approval")
        if not approval_result.valid or approval_result.approval is None:
            reasons = _unique_reasons(
                ("approval.invalid",),
                tuple(issue.code for issue in approval_result.issues),
            )
            return _decision(
                DECISION_DENIED,
                allowed=False,
                reasons=reasons,
                issues=request_result.issues + approval_result.issues,
                policy=policy_obj,
                request=req,
                evaluation_time=evaluation_time,
            )
        approval_obj = approval_result.approval
        if approval_obj.revoked or approval_obj.status == "revoked":
            return _decision(
                DECISION_APPROVAL_REVOKED,
                allowed=False,
                reasons=("approval.revoked",),
                issues=request_result.issues,
                policy=policy_obj,
                request=req,
                approval=approval_obj,
                evaluation_time=evaluation_time,
            )
        if approval_obj.status == "expired":
            return _decision(
                DECISION_APPROVAL_EXPIRED,
                allowed=False,
                reasons=("approval.expired",),
                issues=request_result.issues,
                policy=policy_obj,
                request=req,
                approval=approval_obj,
                evaluation_time=evaluation_time,
            )
        if approval_obj.status == "denied":
            return _decision(
                DECISION_DENIED,
                allowed=False,
                reasons=("approval.denied",),
                issues=request_result.issues,
                policy=policy_obj,
                request=req,
                approval=approval_obj,
                evaluation_time=evaluation_time,
            )
        if approval_obj.status in {"pending", "not_requested"}:
            if approval_required or approval_obj.status == "pending":
                code = (
                    "approval.pending"
                    if approval_obj.status == "pending"
                    else "approval.not_requested"
                )
                return _decision(
                    DECISION_APPROVAL_REQUIRED,
                    allowed=False,
                    reasons=(code,),
                    issues=request_result.issues,
                    policy=policy_obj,
                    request=req,
                    approval=approval_obj,
                    evaluation_time=evaluation_time,
                )
        if approval_obj.status == "approved":
            expiry_reason = _approval_expiry_reason(approval_obj, moment)
            if expiry_reason == "approval.expired":
                return _decision(
                    DECISION_APPROVAL_EXPIRED,
                    allowed=False,
                    reasons=(expiry_reason,),
                    issues=request_result.issues,
                    policy=policy_obj,
                    request=req,
                    approval=approval_obj,
                    evaluation_time=evaluation_time,
                )
            if expiry_reason is not None:
                return _decision(
                    DECISION_DENIED,
                    allowed=False,
                    reasons=(expiry_reason,),
                    issues=request_result.issues,
                    policy=policy_obj,
                    request=req,
                    approval=approval_obj,
                    evaluation_time=evaluation_time,
                )
            approval_scope_reasons = _approval_scope_reasons(
                req, policy_obj, approval_obj
            )
            if approval_scope_reasons:
                return _decision(
                    DECISION_DENIED,
                    allowed=False,
                    reasons=approval_scope_reasons,
                    issues=request_result.issues,
                    policy=policy_obj,
                    request=req,
                    approval=approval_obj,
                    evaluation_time=evaluation_time,
                )
    elif approval_required:
        return _decision(
            DECISION_APPROVAL_REQUIRED,
            allowed=False,
            reasons=("approval.required",),
            issues=request_result.issues,
            policy=policy_obj,
            request=req,
            evaluation_time=evaluation_time,
        )
    return _decision(
        DECISION_ALLOWED,
        allowed=True,
        reasons=("policy.allowed",),
        issues=request_result.issues,
        policy=policy_obj,
        request=req,
        approval=approval_obj,
        evaluation_time=evaluation_time,
    )


def evaluate_acquisition_policy(
    request: Any,
    policy: Any,
    allowlist: Any,
    approval: Any = None,
    *,
    evaluated_at: str | None = None,
) -> AcquisitionPolicyDecision:
    return evaluate_acquisition_request(
        request,
        policy,
        allowlist,
        approval,
        evaluated_at=evaluated_at,
    )


def evaluate_policy_request(
    request: Any,
    policy: Any,
    allowlist: Any,
    approval: Any = None,
    *,
    evaluated_at: str | None = None,
) -> AcquisitionPolicyDecision:
    return evaluate_acquisition_request(
        request,
        policy,
        allowlist,
        approval,
        evaluated_at=evaluated_at,
    )
