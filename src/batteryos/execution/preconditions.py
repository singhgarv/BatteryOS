"""Fail-closed precondition evaluation for R4.0 simulation-only proposals."""

from collections.abc import Mapping
from typing import Any

from batteryos.acquisition_policy.models import (
    ACQUISITION_DECISION_KIND,
    DECISION_ALLOWED,
    AcquisitionPolicyDecision,
)
from batteryos.acquisition_policy.validation import _timestamp_moment
from batteryos.attestation.models import (
    EVIDENCE_VALID_SYNTHETIC,
    EvidenceBundle,
    EvidenceValidationResult,
)
from batteryos.attestation.canonicalization import compute_evidence_digest
from batteryos.attestation.validation import validate_evidence_bundle
from batteryos.execution import reasons as r
from batteryos.execution.authorization import evaluate_execution_authorization
from batteryos.execution.limits import (
    ExecutionLimits,
    validate_execution_limits,
)
from batteryos.execution.models import (
    ExecutionArchitectureInput,
    ExecutionAuthorization,
    ExecutionPlan,
    ExecutionPreconditionResult,
    ExecutionRequest,
    RollbackPlan,
)
from batteryos.execution.registry import (
    get_action_definition,
    validate_request_against_registry,
)
from batteryos.execution.validation import (
    _check_fixed_flags,
    _check_forged_claims,
    validate_execution_authorization,
    validate_execution_plan,
    validate_execution_request,
    validate_rollback_plan,
)
from batteryos.reporting.r3_models import (
    R3_REPORT_STATUS_VALID,
    R3AcquisitionReport,
)
from batteryos.reporting.r3_canonical import compute_r3_report_digest
from batteryos.reporting.r3_validation import validate_r3_acquisition_report
from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.trust.models import (
    TRUST_REASON_PROVENANCE_MISSING,
    TRUST_REASON_READINESS_ARTIFACTS_MISSING,
    TRUST_REASON_TRUSTED_TIME_MISSING,
)
from batteryos.trust.provenance import (
    locate_provenance_envelope,
    verify_artifact_provenance,
    verify_trusted_time,
)
from batteryos.trust.readiness import recompute_validation_readiness
from batteryos.validation_readiness import (
    OUTCOME_READY,
    ValidationReadinessAssessment,
    validate_validation_readiness_assessment,
)
from batteryos.validation_readiness.canonical import compute_readiness_digest
from batteryos.validation_readiness.models import ValidationReadinessValidationResult


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _unique(values: Any) -> tuple[str, ...]:
    return tuple(dict.fromkeys(value for value in values if value))


def _dedupe_issues(issues: list[TelemetryIssue]) -> tuple[TelemetryIssue, ...]:
    unique: dict[tuple[str, str, str, str], TelemetryIssue] = {}
    for issue in issues:
        unique.setdefault((issue.code, issue.severity, issue.path, issue.message), issue)
    return tuple(unique.values())


def _artifact_failure_codes(validation: Any, default: str) -> tuple[str, ...]:
    codes = {issue.code for issue in validation.issues}
    failures: list[str] = []
    if validation.classification == "forged_trust_claim" or "execution.safety_flag_invalid" in codes:
        failures.extend((r.FAILURE_TRUST_CLAIM_FORBIDDEN, r.FAILURE_SAFETY_FLAG_MODIFIED))
    if "execution.action_unknown" in codes:
        failures.append(r.FAILURE_ACTION_UNKNOWN)
    if "execution.action_forbidden" in codes or "execution.real_execution_forbidden" in codes:
        failures.append(r.FAILURE_ACTION_FORBIDDEN)
    if "execution.request_plan_mismatch" in codes:
        failures.append(r.FAILURE_REQUEST_PLAN_MISMATCH)
    if "execution.identity_mismatch" in codes:
        failures.append(r.FAILURE_IDENTITY_MISMATCH)
    if "execution.metadata_limit_exceeded" in codes or "execution.size_limit_exceeded" in codes or "execution.field_too_many" in codes:
        failures.append(r.FAILURE_RESOURCE_LIMIT)
    if "execution.digest_mismatch" in codes or "execution.id_mismatch" in codes:
        failures.append(r.FAILURE_TAMPERED)
    if not failures:
        failures.append(default)
    return tuple(dict.fromkeys(failures))


def _fixed_model_flags_valid(*values: Any) -> bool:
    for value in values:
        if value is None:
            continue
        if hasattr(value, "to_dict"):
            raw = value.to_dict()
        elif isinstance(value, Mapping):
            raw = value
        else:
            continue
        scratch: list[TelemetryIssue] = []
        _check_fixed_flags(raw, "execution_input", scratch)
        if scratch:
            return False
    return True


def evaluate_execution_preconditions(
    input_value: Any,
    *,
    limits: ExecutionLimits | None = None,
) -> ExecutionPreconditionResult:
    limits = limits if limits is not None else ExecutionLimits()
    valid_limits, limit_issues = validate_execution_limits(limits)
    if not valid_limits:
        return ExecutionPreconditionResult(
            passed=False,
            input_valid=False,
            failure_classifications=(r.FAILURE_RESOURCE_LIMIT,),
            reason_codes=("execution.limits_invalid",),
            issues=tuple(limit_issues),
            checked_conditions=(),
            metadata={"input_valid": False},
        )
    if not isinstance(input_value, ExecutionArchitectureInput):
        return ExecutionPreconditionResult(
            passed=False,
            input_valid=False,
            failure_classifications=(r.FAILURE_INPUT_INVALID,),
            reason_codes=("precondition.input_invalid",),
            issues=(
                _issue(
                    "precondition.input_invalid",
                    "execution_input",
                    "input must be an ExecutionArchitectureInput",
                ),
            ),
            checked_conditions=(),
            metadata={"input_valid": False},
        )
    try:
        return _evaluate_core(input_value, limits)
    except Exception as error:
        return ExecutionPreconditionResult(
            passed=False,
            input_valid=False,
            failure_classifications=(r.FAILURE_COMPONENT_ERROR,),
            reason_codes=("precondition.component_error",),
            issues=(
                _issue(
                    "precondition.component_error",
                    "precondition_evaluator",
                    f"precondition evaluation failed closed: {type(error).__name__}",
                ),
            ),
            checked_conditions=(),
            metadata={"input_valid": False},
        )


def _evaluate_core(
    input_value: ExecutionArchitectureInput,
    limits: ExecutionLimits,
) -> ExecutionPreconditionResult:
    issues: list[TelemetryIssue] = []
    failures: list[str] = []
    reasons: list[str] = []
    checked: list[str] = []
    input_valid = True

    request_raw = input_value.execution_request
    plan_raw = input_value.execution_plan
    auth_raw = input_value.execution_authorization

    request_validation = validate_execution_request(request_raw, limits=limits)
    request_model: ExecutionRequest | None = request_validation.artifact
    if not request_validation.valid or request_model is None:
        input_valid = False
        issues.extend(request_validation.issues)
        failures.extend(_artifact_failure_codes(request_validation, r.FAILURE_INPUT_INVALID))
        reasons.append("precondition.request_invalid")
        issues.append(_issue("precondition.request_invalid", "execution_request", "execution request is invalid"))
        checked.append(r.PRECONDITION_ACTION_ALLOWED)

    plan_validation = validate_execution_plan(plan_raw, limits=limits)
    plan_model: ExecutionPlan | None = plan_validation.artifact
    if not plan_validation.valid or plan_model is None:
        input_valid = False
        issues.extend(plan_validation.issues)
        failures.extend(_artifact_failure_codes(plan_validation, r.FAILURE_INPUT_INVALID))
        reasons.append("precondition.plan_invalid")
        issues.append(_issue("precondition.plan_invalid", "execution_plan", "execution plan is invalid"))
        checked.append(r.PRECONDITION_REQUEST_PLAN_MATCH)

    auth_model: ExecutionAuthorization | None = None
    if auth_raw is not None:
        auth_validation = validate_execution_authorization(auth_raw, limits=limits)
        auth_model = auth_validation.artifact
        if not auth_validation.valid or auth_model is None:
            input_valid = False
            issues.extend(auth_validation.issues)
            failures.extend(_artifact_failure_codes(auth_validation, r.FAILURE_APPROVAL_MISMATCH))
            reasons.append("precondition.authorization_invalid")
            issues.append(_issue("precondition.authorization_invalid", "execution_authorization", "execution authorization is invalid"))
            checked.append(r.PRECONDITION_APPROVAL_STATE)

    if not input_valid:
        failure_tuple = _unique(failures) or (r.FAILURE_INPUT_INVALID,)
        return ExecutionPreconditionResult(
            passed=False,
            input_valid=False,
            failure_classifications=failure_tuple,
            reason_codes=_unique((*reasons, "precondition.input_invalid")),
            issues=_dedupe_issues(issues)[: limits.max_issues],
            checked_conditions=_unique(checked),
            metadata={"input_valid": False, "issue_count": len(_dedupe_issues(issues))},
        )

    checked.append(r.PRECONDITION_READINESS_VALID)
    readiness_raw = input_value.readiness_assessment
    readiness_validation = validate_validation_readiness_assessment(readiness_raw)
    readiness_model: ValidationReadinessAssessment | None = readiness_validation.assessment
    if not readiness_validation.valid or readiness_model is None:
        failures.append(r.FAILURE_READINESS_NOT_READY)
        reasons.append("precondition.readiness_invalid")
        issues.extend(readiness_validation.issues)
        issues.append(_issue("precondition.readiness_invalid", "readiness_assessment", "R3.7 readiness assessment is invalid"))
    checked.append(r.PRECONDITION_READINESS_READY)
    if readiness_model is not None:
        if readiness_model.outcome != OUTCOME_READY or readiness_model.ready is not True:
            failures.append(r.FAILURE_READINESS_NOT_READY)
            reasons.append("precondition.readiness_not_ready")
            issues.append(_issue("precondition.readiness_not_ready", "readiness_assessment.outcome", "R3.7 readiness outcome is not ready_for_future_validation"))

    checked.append(r.PRECONDITION_REPORT_INTEGRITY)
    report_raw = input_value.report
    report_validation = validate_r3_acquisition_report(report_raw)
    report_model: R3AcquisitionReport | None = report_validation.report
    if not report_validation.valid or report_model is None:
        failures.append(r.FAILURE_REPORT_INVALID)
        reasons.append("precondition.report_invalid")
        issues.extend(report_validation.issues)
        issues.append(_issue("precondition.report_invalid", "report", "R3.6 report is invalid"))
    elif report_model.report_status != R3_REPORT_STATUS_VALID:
        failures.append(r.FAILURE_REPORT_INVALID)
        reasons.append("precondition.report_status_invalid")
        issues.append(_issue("precondition.report_status_invalid", "report.report_status", "R3.6 report status must be valid"))
    elif report_model.report_digest == "" or report_model.report_id == "":
        failures.append(r.FAILURE_REPORT_INVALID)
        reasons.append("precondition.report_identity_missing")
        issues.append(_issue("precondition.report_identity_missing", "report", "R3.6 report requires deterministic id and digest"))

    checked.append(r.PRECONDITION_EVIDENCE_INTEGRITY)
    bundle_raw = input_value.evidence_bundle
    evidence_validation_raw = input_value.evidence_validation
    bundle_model: EvidenceBundle | None = bundle_raw if isinstance(bundle_raw, EvidenceBundle) else None
    evidence_validation_model: EvidenceValidationResult | None = (
        evidence_validation_raw
        if isinstance(evidence_validation_raw, EvidenceValidationResult)
        else None
    )
    if bundle_model is None or evidence_validation_model is None:
        failures.append(r.FAILURE_EVIDENCE_INVALID)
        reasons.append("precondition.evidence_missing_or_invalid")
        issues.append(_issue("precondition.evidence_missing_or_invalid", "evidence", "evidence bundle and validation result are required"))
    else:
        bundle_validation = validate_evidence_bundle(bundle_model)
        if not bundle_validation.valid or bundle_validation.classification != EVIDENCE_VALID_SYNTHETIC:
            failures.append(r.FAILURE_EVIDENCE_INVALID)
            reasons.append("precondition.evidence_bundle_invalid")
            issues.extend(bundle_validation.issues)
        if (
            evidence_validation_model.valid is not True
            or evidence_validation_model.classification != EVIDENCE_VALID_SYNTHETIC
            or evidence_validation_model.integrity_verified is not True
            or evidence_validation_model.authenticity_verified is not False
            or evidence_validation_model.hardware_attestation_available is not False
        ):
            failures.append(r.FAILURE_EVIDENCE_INVALID)
            reasons.append("precondition.evidence_validation_invalid")
            issues.append(_issue("precondition.evidence_validation_invalid", "evidence_validation", "evidence validation must be valid synthetic with verified integrity and no authenticity claim"))
        if evidence_validation_model.bundle_id != bundle_model.bundle_id:
            failures.append(r.FAILURE_IDENTITY_MISMATCH)
            reasons.append("precondition.evidence_bundle_id_mismatch")
            issues.append(_issue("precondition.evidence_bundle_id_mismatch", "evidence_validation.bundle_id", "evidence validation bundle_id must match bundle"))
        if evidence_validation_model.actual_digest != bundle_model.digest:
            failures.append(r.FAILURE_IDENTITY_MISMATCH)
            reasons.append("precondition.evidence_digest_mismatch")
            issues.append(_issue("precondition.evidence_digest_mismatch", "evidence_validation.actual_digest", "evidence validation digest must match bundle digest"))

    checked.append(r.PRECONDITION_POLICY_ALLOWED)
    policy_raw = input_value.policy_decision
    policy_model: AcquisitionPolicyDecision | None = (
        policy_raw if isinstance(policy_raw, AcquisitionPolicyDecision) else None
    )
    if policy_model is None:
        failures.append(r.FAILURE_POLICY_DENIED)
        reasons.append("precondition.policy_missing")
        issues.append(_issue("precondition.policy_missing", "policy_decision", "R3.2 policy decision is required"))
    else:
        if policy_model.kind != ACQUISITION_DECISION_KIND:
            failures.append(r.FAILURE_POLICY_DENIED)
            reasons.append("precondition.policy_kind_invalid")
            issues.append(_issue("precondition.policy_kind_invalid", "policy_decision.kind", "policy decision kind is invalid"))
        if policy_model.allowed is not True or policy_model.decision != DECISION_ALLOWED:
            failures.append(r.FAILURE_POLICY_DENIED)
            reasons.append("precondition.policy_not_allowed")
            issues.append(_issue("precondition.policy_not_allowed", "policy_decision.decision", "R3.2 policy decision does not allow the proposal"))

    checked.append(r.PRECONDITION_TRUSTED_TIME)
    trusted_time_result = verify_trusted_time(
        input_value.trusted_time,
        trust_store=input_value.trust_store,
        expected_evaluation_time=input_value.evaluation_time,
    )
    trusted_time_valid = trusted_time_result.valid
    if not trusted_time_valid:
        failures.append(r.FAILURE_PRECONDITION_FAILED)
        reasons.extend(
            trusted_time_result.reason_codes or (TRUST_REASON_TRUSTED_TIME_MISSING,)
        )
        issues.extend(trusted_time_result.issues)
    provenance_evaluation_time = (
        trusted_time_result.metadata.get("evaluation_time")
        if trusted_time_valid
        else input_value.evaluation_time
    )

    checked.append(r.PRECONDITION_PROVENANCE)
    if input_value.trust_store is None:
        failures.append(r.FAILURE_PRECONDITION_FAILED)
        reasons.append("v03.trust.configuration_missing")
        issues.append(
            _issue(
                "v03.trust.configuration_missing",
                "trust_store",
                "independent trust-store configuration is required",
            )
        )

    def verify_provenance(
        *,
        artifact_kind: str,
        artifact_id: str | None,
        artifact_digest: str | None,
        failure_code: str,
    ) -> None:
        if artifact_id is None or artifact_digest is None:
            return
        envelope, select_reasons, select_issues = locate_provenance_envelope(
            input_value.provenance_envelopes,
            artifact_kind=artifact_kind,
            artifact_id=artifact_id,
        )
        if select_reasons or envelope is None:
            failures.append(failure_code)
            reasons.extend(select_reasons or (TRUST_REASON_PROVENANCE_MISSING,))
            issues.extend(select_issues)
            return
        result = verify_artifact_provenance(
            envelope,
            artifact_kind=artifact_kind,
            artifact_id=artifact_id,
            artifact_digest=artifact_digest,
            trust_store=input_value.trust_store,
            evaluation_time=provenance_evaluation_time,
            trusted_time_source=trusted_time_result.trusted_time_source,
        )
        if not result.valid:
            failures.append(failure_code)
            reasons.extend(result.reason_codes or (TRUST_REASON_PROVENANCE_MISSING,))
            issues.extend(result.issues)

    if bundle_model is not None:
        verify_provenance(
            artifact_kind="evidence_bundle",
            artifact_id=bundle_model.bundle_id,
            artifact_digest=compute_evidence_digest(bundle_model),
            failure_code=r.FAILURE_EVIDENCE_INVALID,
        )
    if report_model is not None:
        verify_provenance(
            artifact_kind="r3_acquisition_report",
            artifact_id=report_model.report_id,
            artifact_digest=compute_r3_report_digest(report_model),
            failure_code=r.FAILURE_REPORT_INVALID,
        )
    if readiness_model is not None:
        verify_provenance(
            artifact_kind="validation_readiness_assessment",
            artifact_id=readiness_model.assessment_id,
            artifact_digest=compute_readiness_digest(readiness_model),
            failure_code=r.FAILURE_READINESS_NOT_READY,
        )

    checked.append(r.PRECONDITION_READINESS_RECOMPUTATION)
    recomputation = recompute_validation_readiness(
        supplied_assessment=readiness_model if readiness_model is not None else readiness_raw,
        acquisition_session=input_value.acquisition_session,
        policy=input_value.policy,
        allowlist=input_value.allowlist,
        approval=input_value.approval,
        session_result=input_value.session_result,
        evidence_bundle=bundle_model if bundle_model is not None else bundle_raw,
        evidence_validation=(
            evidence_validation_model
            if evidence_validation_model is not None
            else evidence_validation_raw
        ),
        report=report_model if report_model is not None else report_raw,
    )
    if not recomputation.passed:
        failures.append(r.FAILURE_READINESS_NOT_READY)
        if recomputation.metadata.get("missing_artifacts"):
            reasons.append(TRUST_REASON_READINESS_ARTIFACTS_MISSING)
        reasons.extend(
            recomputation.reason_codes or ("v03.readiness.recomputed_mismatch",)
        )
        issues.extend(recomputation.issues)

    checked.append(r.PRECONDITION_IDENTITY_AGREEMENT)
    identity_issues: list[TelemetryIssue] = []

    def identity_issue(code: str, path: str, message: str) -> None:
        identity_issues.append(_issue(code, path, message))

    if request_model is not None:
        if readiness_model is not None:
            if request_model.readiness_assessment_id != readiness_model.assessment_id:
                identity_issue("precondition.readiness_id_mismatch", "execution_request.readiness_assessment_id", "request readiness_assessment_id must match assessment")
            if request_model.readiness_assessment_digest != readiness_model.assessment_digest:
                identity_issue("precondition.readiness_digest_mismatch", "execution_request.readiness_assessment_digest", "request readiness_assessment_digest must match assessment")
        if report_model is not None:
            if request_model.report_id != report_model.report_id:
                identity_issue("precondition.report_id_mismatch", "execution_request.report_id", "request report_id must match R3.6 report")
            if request_model.report_digest != report_model.report_digest:
                identity_issue("precondition.report_digest_mismatch", "execution_request.report_digest", "request report_digest must match R3.6 report")
            if report_model.policy_summary.policy_id != request_model.policy_id:
                identity_issue("precondition.report_policy_mismatch", "execution_request.policy_id", "request policy_id must match report policy summary")
            if report_model.policy_summary.policy_version != request_model.policy_version:
                identity_issue("precondition.report_policy_mismatch", "execution_request.policy_version", "request policy_version must match report policy summary")
            if not any(
                decision.request_id == request_model.policy_request_id and decision.allowed
                for decision in report_model.policy_summary.decisions
            ):
                failures.append(r.FAILURE_POLICY_DENIED)
                reasons.append("precondition.policy_request_missing")
                issues.append(_issue("precondition.policy_request_missing", "execution_request.policy_request_id", "request policy_request_id must match an allowed report policy decision"))
        if bundle_model is not None:
            if request_model.evidence_bundle_id != bundle_model.bundle_id:
                identity_issue("precondition.evidence_bundle_id_mismatch", "execution_request.evidence_bundle_id", "request evidence_bundle_id must match bundle")
            if request_model.evidence_digest != bundle_model.digest:
                identity_issue("precondition.evidence_digest_mismatch", "execution_request.evidence_digest", "request evidence_digest must match bundle")
        if policy_model is not None:
            if request_model.policy_request_id != policy_model.request_id:
                identity_issue("precondition.policy_request_id_mismatch", "execution_request.policy_request_id", "request policy_request_id must match policy decision")
            if request_model.policy_id != policy_model.policy_id:
                identity_issue("precondition.policy_id_mismatch", "execution_request.policy_id", "request policy_id must match policy decision")
            if request_model.policy_version != policy_model.policy_version:
                identity_issue("precondition.policy_version_mismatch", "execution_request.policy_version", "request policy_version must match policy decision")
        if readiness_model is not None:
            identifiers = readiness_model.traceability.artifact_identifiers
            comparisons = (
                ("report_id", "report_id"),
                ("report_digest", "report_digest"),
                ("bundle_id", "evidence_bundle_id"),
                ("evidence_digest", "evidence_digest"),
                ("policy_id", "policy_id"),
                ("policy_version", "policy_version"),
            )
            for trace_key, request_attr in comparisons:
                expected = identifiers.get(trace_key)
                actual = getattr(request_model, request_attr)
                if expected is not None and actual != expected:
                    identity_issue("precondition.readiness_traceability_mismatch", f"execution_request.{request_attr}", f"request {request_attr} must match readiness traceability {trace_key}")
    if identity_issues:
        failures.append(r.FAILURE_IDENTITY_MISMATCH)
        reasons.append("precondition.identity_mismatch")
        issues.extend(identity_issues)

    checked.append(r.PRECONDITION_REQUEST_PLAN_MATCH)
    if request_model is not None and plan_model is not None:
        plan_checks = (
            ("request_id", request_model.request_id, plan_model.request_id),
            ("request_digest", request_model.request_digest, plan_model.request_digest),
            ("action_id", request_model.action_id, plan_model.action_id),
            ("target_kind", request_model.target_kind, plan_model.target_kind),
            ("target_id", request_model.target_id, plan_model.target_id),
            ("scope", request_model.scope, plan_model.scope),
            ("parameters", dict(request_model.parameters), dict(plan_model.parameters)),
            ("timeout_seconds", float(request_model.requested_timeout_seconds), float(plan_model.timeout_seconds)),
            ("max_actions", request_model.max_actions, plan_model.max_actions),
        )
        plan_mismatch = False
        for name, expected, actual in plan_checks:
            if expected != actual:
                plan_mismatch = True
                issues.append(_issue("precondition.request_plan_mismatch", f"execution_plan.{name}", f"plan {name} does not match request"))
        if plan_mismatch:
            failures.append(r.FAILURE_REQUEST_PLAN_MISMATCH)
            reasons.append("precondition.request_plan_mismatch")

    checked.append(r.PRECONDITION_ACTION_ALLOWED)
    if request_model is not None and plan_model is not None:
        definition = get_action_definition(request_model.action_id)
        if definition is None:
            failures.append(r.FAILURE_ACTION_UNKNOWN)
            reasons.append("precondition.action_unknown")
            issues.append(_issue("precondition.action_unknown", "execution_request.action_id", "requested action is not allowlisted"))
        else:
            registry_validation = validate_request_against_registry(
                request_model.action_id,
                request_model.target_kind,
                request_model.target_id,
                request_model.scope,
                request_model.parameters,
                max_actions=request_model.max_actions,
                requested_mode=request_model.requested_mode,
                timeout_seconds=request_model.requested_timeout_seconds,
            )
            if not registry_validation.valid:
                if "execution.action_unknown" in registry_validation.reason_codes:
                    failures.append(r.FAILURE_ACTION_UNKNOWN)
                else:
                    failures.append(r.FAILURE_ACTION_FORBIDDEN)
                reasons.append("precondition.action_forbidden")
                for code in registry_validation.reason_codes:
                    issues.append(_issue(code, "execution_request.action", f"action registry rejected request: {code}"))
            if definition.real_execution_allowed is not False or definition.simulation_only is not True:
                failures.append(r.FAILURE_REAL_EXECUTION_DISABLED)
                reasons.append("precondition.real_execution_forbidden")
                issues.append(_issue("precondition.real_execution_forbidden", "action_registry", "action definition must remain simulation-only"))

    checked.extend(
        (
            r.PRECONDITION_APPROVAL_STATE,
            r.PRECONDITION_APPROVAL_BINDING,
            r.PRECONDITION_APPROVAL_EXPIRY,
        )
    )
    if auth_model is None:
        failures.append(r.FAILURE_APPROVAL_MISSING)
        reasons.append("approval.missing")
        issues.append(_issue("approval.missing", "execution_authorization", "execution authorization is missing"))
    elif request_model is not None and plan_model is not None:
        auth_evaluation = evaluate_execution_authorization(
            auth_model,
            request_model,
            plan_model,
            evaluation_time=input_value.evaluation_time,
            trust_store=input_value.trust_store,
            trusted_time=input_value.trusted_time,
        )
        failures.extend(auth_evaluation.failure_classifications)
        reasons.extend(auth_evaluation.reason_codes)
        issues.extend(auth_evaluation.issues)

    checked.append(r.PRECONDITION_RESOURCE_LIMITS)
    resource_issues: list[TelemetryIssue] = []
    if request_model is not None:
        if request_model.max_actions > limits.max_actions_per_request:
            resource_issues.append(_issue("precondition.resource_limit_exceeded", "execution_request.max_actions", "requested max_actions exceeds configured limit"))
        if len(request_model.parameters) > limits.max_parameters:
            resource_issues.append(_issue("precondition.resource_limit_exceeded", "execution_request.parameters", "parameter count exceeds configured limit"))
        if (
            request_model.requested_timeout_seconds < limits.min_timeout_seconds
            or request_model.requested_timeout_seconds > limits.max_timeout_seconds
        ):
            resource_issues.append(_issue("precondition.resource_limit_exceeded", "execution_request.requested_timeout_seconds", "requested timeout exceeds configured limits"))
    if plan_model is not None and isinstance(plan_model.rollback_plan, RollbackPlan):
        if len(plan_model.rollback_plan.steps) > limits.max_rollback_steps:
            resource_issues.append(_issue("precondition.resource_limit_exceeded", "execution_plan.rollback_plan.steps", "rollback step count exceeds configured limit"))
    if len(str(dict(input_value.metadata))) > limits.max_metadata_size:
        resource_issues.append(_issue("precondition.resource_limit_exceeded", "execution_input.metadata", "input metadata exceeds configured limit"))
    if resource_issues:
        input_valid = False
        failures.append(r.FAILURE_RESOURCE_LIMIT)
        reasons.append("precondition.resource_limit_exceeded")
        issues.extend(resource_issues)

    checked.append(r.PRECONDITION_TIMEOUT)
    evaluation_time = input_value.evaluation_time
    moment = _timestamp_moment(evaluation_time) if evaluation_time is not None else None
    if evaluation_time is None or moment is None:
        failures.append(r.FAILURE_PRECONDITION_FAILED)
        reasons.append("precondition.evaluation_time_invalid")
        issues.append(_issue("precondition.evaluation_time_invalid", "evaluation_time", "evaluation_time must be a timezone-aware ISO-8601 timestamp"))
    elif request_model is not None:
        if request_model.created_at is not None:
            created_moment = _timestamp_moment(request_model.created_at)
            if created_moment is not None and moment < created_moment:
                failures.append(r.FAILURE_PRECONDITION_FAILED)
                reasons.append("precondition.evaluation_before_request")
                issues.append(_issue("precondition.evaluation_before_request", "evaluation_time", "evaluation_time must not precede request created_at"))
        if request_model.expires_at is not None:
            expires_moment = _timestamp_moment(request_model.expires_at)
            if expires_moment is not None and moment > expires_moment:
                failures.append(r.FAILURE_PRECONDITION_FAILED)
                reasons.append("precondition.request_expired")
                issues.append(_issue("precondition.request_expired", "execution_request.expires_at", "execution request is expired at evaluation time"))

    checked.append(r.PRECONDITION_ROLLBACK_PLAN)
    rollback_issues: list[TelemetryIssue] = []
    if plan_model is not None and request_model is not None:
        rollback_plan = plan_model.rollback_plan
        if not isinstance(rollback_plan, RollbackPlan):
            failures.append(r.FAILURE_ROLLBACK_REQUIRED)
            reasons.append("precondition.rollback_plan_missing")
            rollback_issues.append(_issue("precondition.rollback_plan_missing", "execution_plan.rollback_plan", "plan requires a conceptual rollback plan"))
        else:
            rollback_validation = validate_rollback_plan(rollback_plan, limits=limits)
            if not rollback_validation.valid:
                rollback_issues.extend(rollback_validation.issues)
                if rollback_plan.reversibility in {
                    r.REVERSIBILITY_IRREVERSIBLE,
                    r.REVERSIBILITY_UNKNOWN,
                }:
                    failures.append(r.FAILURE_ROLLBACK_IRREVERSIBLE)
                    reasons.append("precondition.rollback_irreversible")
                else:
                    failures.append(r.FAILURE_ROLLBACK_REQUIRED)
                    reasons.append("precondition.rollback_plan_invalid")
            else:
                if rollback_plan.action_id != request_model.action_id:
                    failures.append(r.FAILURE_ROLLBACK_REQUIRED)
                    reasons.append("precondition.rollback_action_mismatch")
                    rollback_issues.append(_issue("precondition.rollback_action_mismatch", "execution_plan.rollback_plan.action_id", "rollback plan action must match request"))
                if rollback_plan.reversibility not in r.ROLLBACK_ALLOWED_REVERSIBILITY:
                    failures.append(r.FAILURE_ROLLBACK_IRREVERSIBLE)
                    reasons.append("precondition.rollback_irreversible")
                    rollback_issues.append(_issue("precondition.rollback_irreversible", "execution_plan.rollback_plan.reversibility", "irreversible or unknown reversibility is rejected"))
                if not rollback_plan.steps:
                    failures.append(r.FAILURE_ROLLBACK_REQUIRED)
                    reasons.append("precondition.rollback_steps_missing")
                    rollback_issues.append(_issue("precondition.rollback_steps_missing", "execution_plan.rollback_plan.steps", "rollback plan requires at least one conceptual step"))
                if not rollback_plan.verification_requirements:
                    failures.append(r.FAILURE_ROLLBACK_UNVERIFIED)
                    reasons.append("precondition.rollback_verification_missing")
                    rollback_issues.append(_issue("precondition.rollback_verification_missing", "execution_plan.rollback_plan.verification_requirements", "rollback plan requires verification requirements"))
    if rollback_issues:
        issues.extend(rollback_issues)

    checked.append(r.PRECONDITION_SAFETY_INVARIANTS)
    safety_issues: list[TelemetryIssue] = []
    if not _fixed_model_flags_valid(input_value, request_model, plan_model, auth_model):
        input_valid = False
        failures.append(r.FAILURE_SAFETY_FLAG_MODIFIED)
        reasons.append("precondition.safety_flag_violation")
        safety_issues.append(_issue("precondition.safety_flag_violation", "execution_input", "mandatory safety invariants are not preserved"))
    metadata_probe = {"metadata": dict(input_value.metadata)}
    if _check_forged_claims(metadata_probe, "execution_input", safety_issues):
        input_valid = False
        failures.append(r.FAILURE_TRUST_CLAIM_FORBIDDEN)
        reasons.append("precondition.unsupported_claim")
    if safety_issues:
        issues.extend(safety_issues)

    checked.append(r.PRECONDITION_REAL_EXECUTION_BOUNDARY)
    boundary_issues: list[TelemetryIssue] = []
    for label, model in (
        ("execution_input", input_value),
        ("execution_request", request_model),
        ("execution_plan", plan_model),
        ("execution_authorization", auth_model),
    ):
        if model is None:
            continue
        if getattr(model, "real_execution_available", False) is not False:
            boundary_issues.append(_issue("precondition.real_execution_available", f"{label}.real_execution_available", "real_execution_available must remain false"))
        if getattr(model, "execution_performed", False) is not False:
            boundary_issues.append(_issue("precondition.execution_performed", f"{label}.execution_performed", "execution_performed must remain false"))
        if getattr(model, "grants_os_privileges", False) is not False:
            boundary_issues.append(_issue("precondition.os_privilege_claim", f"{label}.grants_os_privileges", "execution metadata cannot grant OS privileges"))
    if request_model is not None and request_model.requested_mode != r.EXECUTION_MODE_SIMULATED:
        boundary_issues.append(_issue("precondition.real_execution_forbidden", "execution_request.requested_mode", "only simulated mode is permitted"))
    if boundary_issues:
        input_valid = False
        failures.extend(
            (r.FAILURE_REAL_EXECUTION_DISABLED, r.FAILURE_SAFETY_FLAG_MODIFIED)
        )
        reasons.append("precondition.real_execution_disabled")
        issues.extend(boundary_issues)

    deduped_issues = _dedupe_issues(issues)
    kept_issues = deduped_issues[: limits.max_issues]
    failure_tuple = _unique(failures)
    pass_value = input_valid and not failure_tuple
    return ExecutionPreconditionResult(
        passed=pass_value,
        input_valid=input_valid,
        failure_classifications=failure_tuple,
        reason_codes=_unique(reasons),
        issues=kept_issues,
        checked_conditions=_unique(checked),
        metadata={
            "input_valid": input_valid,
            "issue_count": len(deduped_issues),
            "issues_truncated": len(deduped_issues) > len(kept_issues),
            "evaluation_time": input_value.evaluation_time,
            "trusted_time_source": trusted_time_result.trusted_time_source,
            "trust_store_configured": input_value.trust_store is not None,
            "provenance_envelope_count": len(input_value.provenance_envelopes),
            "readiness_recomputed_digest": recomputation.metadata.get(
                "recomputed_digest"
            ),
        },
    )

    return True
