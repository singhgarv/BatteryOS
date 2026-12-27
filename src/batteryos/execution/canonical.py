"""Deterministic canonical JSON, IDs and digests for R4.0 exec artifacts."""

from collections.abc import Mapping
from dataclasses import replace
import hashlib
import json
from typing import Any

from batteryos.execution import reasons as r
from batteryos.execution.models import (
    ExecutionAuditEvent,
    ExecutionAuthorization,
    ExecutionPlan,
    ExecutionReport,
    ExecutionRequest,
    ExecutionResult,
    RollbackPlan,
)

DIGEST_PATTERN_LENGTH = 64


def _canonical_text(payload: Mapping[str, Any]) -> str:
    def normalize(value: Any) -> Any:
        if isinstance(value, Mapping):
            return {str(key): normalize(value[key]) for key in sorted(value, key=str)}
        if isinstance(value, (list, tuple)):
            return [normalize(item) for item in value]
        return value

    normalized = {key: normalize(payload[key]) for key in sorted(payload)}
    return json.dumps(
        normalized,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _digest(payload: Mapping[str, Any]) -> str:
    return hashlib.sha256(_canonical_text(payload).encode("utf-8")).hexdigest()


def _payload(value: Any, excluded: tuple[str, ...]) -> dict[str, Any]:
    if hasattr(value, "to_dict"):
        payload = value.to_dict()
    elif isinstance(value, Mapping):
        payload = dict(value)
    else:
        raise TypeError("execution canonicalization requires an object or mapping")
    for field in excluded:
        payload.pop(field, None)
    return payload


def _id_for_digest(prefix: str, digest: str) -> str:
    if (
        not isinstance(digest, str)
        or len(digest) != DIGEST_PATTERN_LENGTH
        or any(char not in "0123456789abcdef" for char in digest)
    ):
        raise ValueError("digest must be a 64-character lowercase SHA-256 hex string")
    return prefix + digest[:24]


def execution_request_payload(value: Any) -> dict[str, Any]:
    return _payload(value, ("request_id", "request_digest"))


def canonical_execution_request_text(value: Any) -> str:
    return _canonical_text(execution_request_payload(value))


def compute_execution_request_digest(value: Any) -> str:
    return _digest(execution_request_payload(value))


def execution_request_id_for_digest(digest: str) -> str:
    return _id_for_digest(r.EXECUTION_REQUEST_ID_PREFIX, digest)


def seal_execution_request(request: ExecutionRequest) -> ExecutionRequest:
    if not isinstance(request, ExecutionRequest):
        raise TypeError("request must be an ExecutionRequest")
    digest = compute_execution_request_digest(request)
    return replace(
        request,
        request_id=execution_request_id_for_digest(digest),
        request_digest=digest,
    )


def execution_authorization_payload(value: Any) -> dict[str, Any]:
    return _payload(value, ("authorization_digest",))


def canonical_execution_authorization_text(value: Any) -> str:
    return _canonical_text(execution_authorization_payload(value))


def compute_execution_authorization_digest(value: Any) -> str:
    return _digest(execution_authorization_payload(value))


def seal_execution_authorization(
    authorization: ExecutionAuthorization,
) -> ExecutionAuthorization:
    if not isinstance(authorization, ExecutionAuthorization):
        raise TypeError("authorization must be an ExecutionAuthorization")
    digest = compute_execution_authorization_digest(authorization)
    return replace(authorization, authorization_digest=digest)


def execution_plan_payload(value: Any) -> dict[str, Any]:
    return _payload(value, ("plan_id", "plan_digest"))


def canonical_execution_plan_text(value: Any) -> str:
    return _canonical_text(execution_plan_payload(value))


def compute_execution_plan_digest(value: Any) -> str:
    return _digest(execution_plan_payload(value))


def execution_plan_id_for_digest(digest: str) -> str:
    return _id_for_digest(r.EXECUTION_PLAN_ID_PREFIX, digest)


def seal_execution_plan(plan: ExecutionPlan) -> ExecutionPlan:
    if not isinstance(plan, ExecutionPlan):
        raise TypeError("plan must be an ExecutionPlan")
    digest = compute_execution_plan_digest(plan)
    return replace(
        plan,
        plan_id=execution_plan_id_for_digest(digest),
        plan_digest=digest,
    )


def rollback_plan_payload(value: Any) -> dict[str, Any]:
    return _payload(value, ("rollback_plan_id", "rollback_plan_digest"))


def canonical_rollback_plan_text(value: Any) -> str:
    return _canonical_text(rollback_plan_payload(value))


def compute_rollback_plan_digest(value: Any) -> str:
    return _digest(rollback_plan_payload(value))


def rollback_plan_id_for_digest(digest: str) -> str:
    return _id_for_digest(r.EXECUTION_ROLLBACK_ID_PREFIX, digest)


def seal_rollback_plan(plan: RollbackPlan) -> RollbackPlan:
    if not isinstance(plan, RollbackPlan):
        raise TypeError("plan must be a RollbackPlan")
    digest = compute_rollback_plan_digest(plan)
    return replace(
        plan,
        rollback_plan_id=rollback_plan_id_for_digest(digest),
        rollback_plan_digest=digest,
    )


def execution_result_payload(value: Any) -> dict[str, Any]:
    return _payload(value, ("result_id", "result_digest"))


def canonical_execution_result_text(value: Any) -> str:
    return _canonical_text(execution_result_payload(value))


def compute_execution_result_digest(value: Any) -> str:
    return _digest(execution_result_payload(value))


def execution_result_id_for_digest(digest: str) -> str:
    return _id_for_digest(r.EXECUTION_RESULT_ID_PREFIX, digest)


def seal_execution_result(result: ExecutionResult) -> ExecutionResult:
    if not isinstance(result, ExecutionResult):
        raise TypeError("result must be an ExecutionResult")
    digest = compute_execution_result_digest(result)
    return replace(
        result,
        result_id=execution_result_id_for_digest(digest),
        result_digest=digest,
    )


def execution_report_payload(value: Any) -> dict[str, Any]:
    return _payload(value, ("report_id", "report_digest"))


def canonical_execution_report_text(value: Any) -> str:
    return _canonical_text(execution_report_payload(value))


def compute_execution_report_digest(value: Any) -> str:
    return _digest(execution_report_payload(value))


def execution_report_id_for_digest(digest: str) -> str:
    return _id_for_digest(r.EXECUTION_REPORT_ID_PREFIX, digest)


def seal_execution_report(report: ExecutionReport) -> ExecutionReport:
    if not isinstance(report, ExecutionReport):
        raise TypeError("report must be an ExecutionReport")
    digest = compute_execution_report_digest(report)
    return replace(
        report,
        report_id=execution_report_id_for_digest(digest),
        report_digest=digest,
    )


def execution_audit_event_payload(value: Any) -> dict[str, Any]:
    return _payload(value, ("event_id", "event_digest"))


def canonical_execution_audit_event_text(value: Any) -> str:
    return _canonical_text(execution_audit_event_payload(value))


def compute_execution_audit_event_digest(value: Any) -> str:
    return _digest(execution_audit_event_payload(value))


def execution_audit_event_id_for_digest(digest: str) -> str:
    return _id_for_digest(r.EXECUTION_EVENT_ID_PREFIX, digest)


def seal_execution_audit_event(event: ExecutionAuditEvent) -> ExecutionAuditEvent:
    if not isinstance(event, ExecutionAuditEvent):
        raise TypeError("event must be an ExecutionAuditEvent")
    digest = compute_execution_audit_event_digest(event)
    return replace(
        event,
        event_id=execution_audit_event_id_for_digest(digest),
        event_digest=digest,
    )
