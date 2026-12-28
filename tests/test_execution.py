"""R4.0 controlled-execution architecture and simulation-only tests."""

import copy
import dataclasses
import json
import unittest

from batteryos.attestation import seal_evidence_bundle, validate_evidence_bundle
from batteryos.execution import (
    ACTION_PROPOSE_BRIGHTNESS_CHANGE,
    ACTION_PROPOSE_POWER_PROFILE,
    ACTION_PROPOSE_SAMPLING_ADJUSTMENT,
    ACTION_PROPOSE_THERMAL_PROFILE,
    APPROVAL_APPROVED,
    APPROVAL_DENIED,
    APPROVAL_EXPIRED,
    APPROVAL_NOT_REQUESTED,
    APPROVAL_PENDING,
    APPROVAL_REVOKED,
    AUDIT_AUTHORIZATION_CHECKED,
    AUDIT_EVENT_TYPES,
    AUDIT_PLAN_VALIDATED,
    AUDIT_PRECONDITION_EVALUATED,
    AUDIT_RECOVERY_EVALUATED,
    AUDIT_REQUEST_RECEIVED,
    AUDIT_SIMULATION_COMPLETED,
    AUDIT_SIMULATION_STARTED,
    AUDIT_STATE_TRANSITION,
    DEFAULT_DISABLED_EXECUTOR,
    EXECUTION_VALIDATION_FORGED_CLAIM,
    EXECUTION_VALIDATION_INVALID,
    EXECUTION_VALIDATION_RESOURCE_LIMIT,
    EXECUTION_VALIDATION_TAMPERED,
    EXECUTION_VALIDATION_VALID,
    FAILURE_APPROVAL_DENIED,
    FAILURE_APPROVAL_EXPIRED,
    FAILURE_APPROVAL_MISMATCH,
    FAILURE_APPROVAL_MISSING,
    FAILURE_APPROVAL_PENDING,
    FAILURE_APPROVAL_REVOKED,
    FAILURE_EVIDENCE_INVALID,
    FAILURE_IDENTITY_MISMATCH,
    FAILURE_INPUT_INVALID,
    FAILURE_POLICY_DENIED,
    FAILURE_PRECONDITION_FAILED,
    FAILURE_READINESS_NOT_READY,
    FAILURE_RECOVERY_INCOMPLETE,
    FAILURE_REPORT_INVALID,
    FAILURE_REQUEST_PLAN_MISMATCH,
    FAILURE_RESOURCE_LIMIT,
    FAILURE_ROLLBACK_IRREVERSIBLE,
    FAILURE_ROLLBACK_UNVERIFIED,
    FAILURE_SAFETY_FLAG_MODIFIED,
    FAILURE_SIMULATION_CANCELLED,
    FAILURE_SIMULATION_FAILED,
    FAILURE_SIMULATION_TIMEOUT,
    FAILURE_STATE_ILLEGAL_TRANSITION,
    FAILURE_TRUST_CLAIM_FORBIDDEN,
    OUTCOME_AWAITING_APPROVAL,
    OUTCOME_EXPIRED,
    OUTCOME_INVALID_INPUT,
    OUTCOME_PRECONDITION_FAILED,
    OUTCOME_SIMULATED_CANCELLED,
    OUTCOME_SIMULATED_FAILURE,
    OUTCOME_SIMULATED_SUCCESS,
    OUTCOME_SIMULATED_TIMEOUT,
    RECOVERY_INCOMPLETE,
    RECOVERY_NOT_REQUIRED,
    RECOVERY_PROPOSED,
    REPORT_STATUS_INVALID,
    REPORT_STATUS_VALID,
    REVERSIBILITY_IRREVERSIBLE,
    SCENARIO_CANCELLED,
    SCENARIO_FAILURE,
    SCENARIO_SUCCESS,
    SCENARIO_TIMEOUT,
    STATE_AWAITING_APPROVAL,
    STATE_APPROVED,
    STATE_CANCELLED,
    STATE_COMPLETED,
    STATE_EXPIRED,
    STATE_FAILED,
    STATE_PRECONDITION_FAILED,
    STATE_PROPOSED,
    STATE_READY_FOR_SIMULATION,
    STATE_SIMULATED,
    STATE_SIMULATING,
    STATE_TIMED_OUT,
    DisabledRealExecutionBackend,
    ExecutionArchitectureInput,
    ExecutionBuildError,
    ExecutionLimits,
    ExecutionRequest,
    InvalidExecutionTransition,
    action_registry_to_dicts,
    build_execution_authorization,
    build_execution_plan,
    build_execution_request,
    compute_execution_report_digest,
    evaluate_controlled_execution,
    evaluate_execution_preconditions,
    execution_report_from_json,
    execution_report_id_for_digest,
    execution_report_to_json,
    execution_report_traceability,
    execution_request_from_json,
    execution_request_to_json,
    is_valid_transition,
    run_simulated_execution,
    seal_execution_authorization,
    seal_execution_plan,
    seal_execution_request,
    seal_rollback_plan,
    validate_disabled_execution_result,
    validate_execution_authorization,
    validate_execution_plan,
    validate_execution_report,
    validate_execution_request,
    validate_request_against_registry,
)
from batteryos.validation_readiness import assess_validation_readiness
from tests.test_acquisition_simulator_session import (
    LATER,
    NEXT,
    NOW,
    health_request,
    make_allowlist,
    make_policy,
    make_request,
)
from tests.test_validation_readiness import build_readiness_case
from tests.v03_trust_support import build_execution_provenance

CORE_FLAGS = (
    ("hardware_observed", False),
    ("hardware_validated", False),
    ("host_access_performed", False),
    ("trusted_host_observation", False),
    ("read_only", True),
    ("advisory_only", True),
    ("execution_performed", False),
)
ADDITIONAL_FLAGS = (
    ("simulated", True),
    ("offline_only", True),
    ("real_filesystem_access_performed", False),
    ("authenticity_verified", False),
    ("hardware_attestation_available", False),
    ("grants_hardware_access", False),
    ("real_execution_available", False),
)
ALL_FLAGS = CORE_FLAGS + ADDITIONAL_FLAGS

ACTION_DEFAULTS = {
    ACTION_PROPOSE_POWER_PROFILE: {
        "target_kind": "power_profile",
        "target_id": "synthetic-system",
        "scope": "system_profile",
        "parameters": {"profile": "balanced"},
    },
    ACTION_PROPOSE_BRIGHTNESS_CHANGE: {
        "target_kind": "display",
        "target_id": "synthetic-display",
        "scope": "display",
        "parameters": {"brightness_percent": 50},
    },
    ACTION_PROPOSE_THERMAL_PROFILE: {
        "target_kind": "thermal_policy",
        "target_id": "synthetic-thermal",
        "scope": "system_thermal",
        "parameters": {"mode": "cool"},
    },
    ACTION_PROPOSE_SAMPLING_ADJUSTMENT: {
        "target_kind": "telemetry_sampling",
        "target_id": "session-1",
        "scope": "session",
        "parameters": {"interval_seconds": 30},
    },
}


def _policy_decision_for(readiness_built):
    fallback = None
    for outcome in readiness_built["result"].outcomes:
        read_result = getattr(outcome, "read_result", None)
        decision = (
            getattr(read_result, "policy_decision", None)
            if read_result is not None
            else None
        )
        if decision is None:
            continue
        if fallback is None:
            fallback = decision
        if decision.allowed:
            return decision
    return fallback


def build_execution_case(
    *,
    action_id=ACTION_PROPOSE_POWER_PROFILE,
    readiness_built=None,
    readiness_assessment=None,
    evaluation_time=NOW,
    request_overrides=None,
    plan_overrides=None,
    authorization_overrides=None,
    authorization_status=APPROVAL_APPROVED,
):
    readiness_built = readiness_built or build_readiness_case()
    assessment = readiness_assessment or assess_validation_readiness(
        readiness_built["input"]
    )
    decision = _policy_decision_for(readiness_built)
    defaults = ACTION_DEFAULTS[action_id]
    request_kwargs = {
        "action_id": action_id,
        **defaults,
        "readiness_assessment_id": assessment.assessment_id,
        "readiness_assessment_digest": assessment.assessment_digest,
        "report_id": readiness_built["report"].report_id,
        "report_digest": readiness_built["report"].report_digest,
        "evidence_bundle_id": readiness_built["bundle"].bundle_id,
        "evidence_digest": readiness_built["bundle"].digest,
        "policy_request_id": decision.request_id,
        "policy_id": decision.policy_id,
        "policy_version": decision.policy_version,
        "created_at": NOW,
        "expires_at": LATER,
    }
    request_kwargs.update(request_overrides or {})
    request = build_execution_request(**request_kwargs)
    plan_kwargs = {"created_at": NOW}
    plan_kwargs.update(plan_overrides or {})
    plan = build_execution_plan(request, **plan_kwargs)
    auth_kwargs = {
        "status": authorization_status,
        "created_at": NOW,
        "valid_from": NOW,
        "expires_at": LATER,
    }
    auth_kwargs.update(authorization_overrides or {})
    authorization = build_execution_authorization(request, plan, **auth_kwargs)
    provenance = build_execution_provenance(
        assessment,
        readiness_built["report"],
        readiness_built["bundle"],
        issued_at=NOW,
        expires_at=LATER,
    )
    readiness_input = readiness_built["input"]
    input_value = ExecutionArchitectureInput(
        readiness_assessment=assessment,
        report=readiness_built["report"],
        evidence_validation=readiness_built["evidence_validation"],
        evidence_bundle=readiness_built["bundle"],
        policy_decision=decision,
        execution_request=request,
        execution_plan=plan,
        execution_authorization=authorization,
        evaluation_time=evaluation_time,
        acquisition_session=readiness_input.acquisition_session,
        session_result=readiness_input.session_result,
        policy=readiness_input.policy,
        allowlist=readiness_input.allowlist,
        approval=readiness_input.approval,
        trust_store=provenance["trust_store"],
        provenance_envelopes=provenance["provenance_envelopes"],
        trusted_time=provenance["trusted_time"],
        metadata={"simulated": True, "purpose": "r4-test"},
    )
    return {
        "readiness_built": readiness_built,
        "assessment": assessment,
        "policy_decision": decision,
        "request": request,
        "plan": plan,
        "authorization": authorization,
        "input": input_value,
        "provenance": provenance,
    }


class R40RequestRegistrySerializationTests(unittest.TestCase):
    def test_valid_request_plan_authorization_roundtrip_and_registry(self):
        built = build_execution_case()
        request = built["request"]
        plan = built["plan"]
        authorization = built["authorization"]
        self.assertTrue(request.request_id.startswith("execution_request_"))
        self.assertTrue(plan.plan_id.startswith("execution_plan_"))
        self.assertEqual(len(request.request_digest), 64)
        self.assertEqual(len(plan.plan_digest), 64)
        self.assertEqual(request.action_id, ACTION_PROPOSE_POWER_PROFILE)
        self.assertEqual(request.requested_mode, "simulated")
        self.assertFalse(request.real_execution_available)
        self.assertFalse(plan.real_execution_available)
        self.assertFalse(authorization.real_execution_available)
        self.assertFalse(authorization.grants_os_privileges)

        request_validation = validate_execution_request(request)
        plan_validation = validate_execution_plan(plan)
        auth_validation = validate_execution_authorization(authorization)
        self.assertTrue(request_validation.valid)
        self.assertTrue(plan_validation.valid)
        self.assertTrue(auth_validation.valid)
        self.assertEqual(request_validation.classification, EXECUTION_VALIDATION_VALID)
        self.assertEqual(plan_validation.classification, EXECUTION_VALIDATION_VALID)
        self.assertEqual(auth_validation.classification, EXECUTION_VALIDATION_VALID)

        request_text = execution_request_to_json(request)
        self.assertEqual(request_text, execution_request_to_json(request))
        self.assertTrue(request_text.endswith("\n"))
        loaded_request = execution_request_from_json(request_text)
        self.assertTrue(loaded_request.valid, [i.to_dict() for i in loaded_request.issues])
        self.assertEqual(loaded_request.artifact.to_dict(), request.to_dict())

        registry = action_registry_to_dicts()
        self.assertEqual(len(registry), 4)
        for item in registry:
            self.assertFalse(item["real_execution_allowed"])
            self.assertTrue(item["simulation_only"])
            self.assertTrue(item["rollback_steps"])
            self.assertTrue(item["verification_requirements"])

    def test_unknown_actions_invalid_parameters_and_request_tampering(self):
        base = {
            "readiness_assessment_id": "a",
            "readiness_assessment_digest": "0" * 64,
            "report_id": "r",
            "report_digest": "0" * 64,
            "evidence_bundle_id": "b",
            "evidence_digest": "0" * 64,
            "policy_request_id": "p",
            "policy_id": "policy",
            "policy_version": 1,
        }
        with self.assertRaises(ExecutionBuildError) as error:
            build_execution_request(
                action_id="run_shell_command",
                target_kind="system",
                target_id="synthetic",
                scope="system",
                parameters={"command": "whoami"},
                **base,
            )
        self.assertIn("execution.action_unknown", error.exception.reason_codes)

        defaults = ACTION_DEFAULTS[ACTION_PROPOSE_BRIGHTNESS_CHANGE]
        with self.assertRaises(ExecutionBuildError) as error:
            build_execution_request(
                action_id=ACTION_PROPOSE_BRIGHTNESS_CHANGE,
                target_kind="power_profile",
                target_id="synthetic-display",
                scope=defaults["scope"],
                parameters=defaults["parameters"],
                **base,
            )
        self.assertIn("execution.action_target_forbidden", error.exception.reason_codes)

        with self.assertRaises(ExecutionBuildError) as error:
            build_execution_request(
                action_id=ACTION_PROPOSE_BRIGHTNESS_CHANGE,
                target_kind="display",
                target_id="synthetic-display",
                scope="display",
                parameters={"brightness_percent": 51},
                **base,
            )
        self.assertIn("execution.action_parameter_forbidden", error.exception.reason_codes)

        with self.assertRaises(ExecutionBuildError) as error:
            build_execution_request(
                action_id=ACTION_PROPOSE_POWER_PROFILE,
                **ACTION_DEFAULTS[ACTION_PROPOSE_POWER_PROFILE],
                requested_mode="real",
                **base,
            )
        self.assertIn("execution.real_execution_forbidden", error.exception.reason_codes)

        registry_validation = validate_request_against_registry(
            "run_shell_command",
            "system",
            "synthetic",
            "system",
            {"command": "whoami"},
        )
        self.assertFalse(registry_validation.valid)
        self.assertIn("execution.action_unknown", registry_validation.reason_codes)

        built = build_execution_case()
        payload = built["request"].to_dict()
        payload["target_id"] = "other-system"
        self.assertEqual(
            validate_execution_request(payload).classification,
            EXECUTION_VALIDATION_TAMPERED,
        )
        unknown = built["request"].to_dict()
        unknown["unknown_request_field"] = True
        self.assertEqual(
            validate_execution_request(unknown).classification,
            EXECUTION_VALIDATION_INVALID,
        )
        forged = built["request"].to_dict()
        forged["hardware_observed"] = True
        self.assertEqual(
            validate_execution_request(forged).classification,
            EXECUTION_VALIDATION_FORGED_CLAIM,
        )
        bad_digest = built["request"].to_dict()
        bad_digest["request_digest"] = "0" * 64
        self.assertEqual(
            validate_execution_request(bad_digest).classification,
            EXECUTION_VALIDATION_TAMPERED,
        )
        malformed = execution_request_from_json("{bad json")
        self.assertFalse(malformed.valid)
        self.assertEqual(malformed.classification, EXECUTION_VALIDATION_INVALID)




class R40AuthorizationPreconditionTests(unittest.TestCase):
    def assert_report_valid(self, report):
        validation = validate_execution_report(report)
        self.assertTrue(validation.valid, [i.to_dict() for i in validation.issues])
        self.assertEqual(validation.classification, EXECUTION_VALIDATION_VALID)
        self.assertEqual(validation.report.to_dict(), report.to_dict())

    def test_missing_pending_denied_expired_revoked_and_mismatched_approvals(self):
        base = build_execution_case()
        cases = (
            (
                "missing",
                dataclasses.replace(base["input"], execution_authorization=None),
                OUTCOME_AWAITING_APPROVAL,
                STATE_AWAITING_APPROVAL,
                FAILURE_APPROVAL_MISSING,
            ),
            (
                "pending",
                build_execution_case(authorization_status=APPROVAL_PENDING)["input"],
                OUTCOME_AWAITING_APPROVAL,
                STATE_AWAITING_APPROVAL,
                FAILURE_APPROVAL_PENDING,
            ),
            (
                "denied",
                build_execution_case(authorization_status=APPROVAL_DENIED)["input"],
                OUTCOME_PRECONDITION_FAILED,
                STATE_PRECONDITION_FAILED,
                FAILURE_APPROVAL_DENIED,
            ),
            (
                "expired_status",
                build_execution_case(authorization_status=APPROVAL_EXPIRED)["input"],
                OUTCOME_EXPIRED,
                STATE_EXPIRED,
                FAILURE_APPROVAL_EXPIRED,
            ),
            (
                "revoked",
                build_execution_case(
                    authorization_status=APPROVAL_REVOKED,
                    authorization_overrides={
                        "revoked": True,
                        "revoked_at": NOW,
                        "revocation_reason": "synthetic revocation",
                    },
                )["input"],
                OUTCOME_PRECONDITION_FAILED,
                STATE_PRECONDITION_FAILED,
                FAILURE_APPROVAL_REVOKED,
            ),
            (
                "plan_digest_mismatch",
                dataclasses.replace(
                    base["input"],
                    execution_authorization=seal_execution_authorization(
                        dataclasses.replace(
                            base["authorization"], plan_digest="0" * 64
                        )
                    ),
                ),
                OUTCOME_PRECONDITION_FAILED,
                STATE_PRECONDITION_FAILED,
                FAILURE_APPROVAL_MISMATCH,
            ),
            (
                "action_scope_mismatch",
                dataclasses.replace(
                    base["input"],
                    execution_authorization=seal_execution_authorization(
                        dataclasses.replace(
                            base["authorization"], approved_action_ids=("other",)
                        )
                    ),
                ),
                OUTCOME_PRECONDITION_FAILED,
                STATE_PRECONDITION_FAILED,
                FAILURE_APPROVAL_MISMATCH,
            ),
            (
                "expired_by_time",
                dataclasses.replace(
                    base["input"],
                    evaluation_time="2026-10-22T13:00:01Z",
                ),
                OUTCOME_EXPIRED,
                STATE_EXPIRED,
                FAILURE_APPROVAL_EXPIRED,
            ),
        )
        for name, input_value, expected_outcome, expected_state, failure in cases:
            with self.subTest(case=name):
                report = evaluate_controlled_execution(input_value)
                self.assertEqual(report.report_status, REPORT_STATUS_VALID)
                self.assertEqual(report.outcome_classification, expected_outcome)
                self.assertEqual(report.state_history[-1].to_state, expected_state)
                self.assertIn(failure, report.precondition_result.failure_classifications)
                self.assertFalse(report.execution_performed)
                self.assertFalse(report.real_execution_available)
                self.assert_report_valid(report)

    def test_readiness_report_evidence_policy_and_identity_failures(self):
        base = build_execution_case()
        partial_built = build_readiness_case(
            requests=[make_request(), health_request()]
        )
        partial_case = build_execution_case(readiness_built=partial_built)
        report = evaluate_controlled_execution(partial_case["input"])
        self.assertEqual(report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_READINESS_NOT_READY,
            report.precondition_result.failure_classifications,
        )
        self.assert_report_valid(report)

        invalid_readiness = dataclasses.replace(
            base["assessment"], ready=False
        )
        report = evaluate_controlled_execution(
            dataclasses.replace(
                base["input"], readiness_assessment=invalid_readiness
            )
        )
        self.assertEqual(report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_READINESS_NOT_READY,
            report.precondition_result.failure_classifications,
        )

        invalid_report = dataclasses.replace(
            base["readiness_built"]["report"], report_digest="0" * 64
        )
        report = evaluate_controlled_execution(
            dataclasses.replace(base["input"], report=invalid_report)
        )
        self.assertEqual(report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_REPORT_INVALID,
            report.precondition_result.failure_classifications,
        )
        self.assert_report_valid(report)

        invalid_bundle = dataclasses.replace(
            base["readiness_built"]["bundle"], digest="0" * 64
        )
        report = evaluate_controlled_execution(
            dataclasses.replace(base["input"], evidence_bundle=invalid_bundle)
        )
        self.assertEqual(report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_EVIDENCE_INVALID,
            report.precondition_result.failure_classifications,
        )
        self.assertIn(
            FAILURE_IDENTITY_MISMATCH,
            report.precondition_result.failure_classifications,
        )

        denied_decision = dataclasses.replace(
            base["policy_decision"],
            decision="denied",
            allowed=False,
            reason_codes=("policy.interface_not_allowed",),
        )
        report = evaluate_controlled_execution(
            dataclasses.replace(
                base["input"], policy_decision=denied_decision
            )
        )
        self.assertEqual(report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_POLICY_DENIED,
            report.precondition_result.failure_classifications,
        )
        self.assert_report_valid(report)

        bad_request = build_execution_request(
            action_id=ACTION_PROPOSE_POWER_PROFILE,
            **ACTION_DEFAULTS[ACTION_PROPOSE_POWER_PROFILE],
            readiness_assessment_id=base["assessment"].assessment_id,
            readiness_assessment_digest=base["assessment"].assessment_digest,
            report_id="r3_report_" + "0" * 24,
            report_digest="0" * 64,
            evidence_bundle_id=base["request"].evidence_bundle_id,
            evidence_digest=base["request"].evidence_digest,
            policy_request_id=base["request"].policy_request_id,
            policy_id=base["request"].policy_id,
            policy_version=base["request"].policy_version,
            created_at=NOW,
            expires_at=LATER,
        )
        bad_plan = build_execution_plan(bad_request, created_at=NOW)
        bad_auth = build_execution_authorization(
            bad_request,
            bad_plan,
            status=APPROVAL_APPROVED,
            created_at=NOW,
            valid_from=NOW,
            expires_at=LATER,
        )
        report = evaluate_controlled_execution(
            dataclasses.replace(
                base["input"],
                execution_request=bad_request,
                execution_plan=bad_plan,
                execution_authorization=bad_auth,
            )
        )
        self.assertEqual(report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_IDENTITY_MISMATCH,
            report.precondition_result.failure_classifications,
        )

        other = build_execution_case(action_id=ACTION_PROPOSE_BRIGHTNESS_CHANGE)
        report = evaluate_controlled_execution(
            dataclasses.replace(
                base["input"],
                execution_plan=other["plan"],
                execution_authorization=other["authorization"],
            )
        )
        self.assertEqual(report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_REQUEST_PLAN_MISMATCH,
            report.precondition_result.failure_classifications,
        )
        self.assert_report_valid(report)

    def test_illegal_transitions_and_completed_real_state_rejection(self):
        valid = evaluate_controlled_execution(build_execution_case()["input"])
        self.assertTrue(is_valid_transition(STATE_PROPOSED, STATE_AWAITING_APPROVAL))
        self.assertFalse(is_valid_transition(STATE_SIMULATED, STATE_SIMULATING))
        self.assertFalse(is_valid_transition(STATE_SIMULATING, STATE_COMPLETED))
        with self.assertRaises(InvalidExecutionTransition) as error:
            from batteryos.execution import transition

            transition(STATE_SIMULATED, STATE_SIMULATING, sequence=1)
        self.assertEqual(error.exception.reason_code, "state.illegal_transition")
        self.assertEqual(
            error.exception.failure_classification,
            FAILURE_STATE_ILLEGAL_TRANSITION,
        )
        with self.assertRaises(InvalidExecutionTransition) as error:
            from batteryos.execution import transition

            transition(STATE_SIMULATING, STATE_COMPLETED, sequence=1)
        self.assertEqual(
            error.exception.reason_code,
            "state.real_execution_completion_disabled",
        )

        payload = valid.to_dict()
        payload["state_history"][-1]["to_state"] = STATE_APPROVED
        digest = compute_execution_report_digest(payload)
        payload["report_digest"] = digest
        payload["report_id"] = execution_report_id_for_digest(digest)
        validation = validate_execution_report(payload)
        self.assertFalse(validation.valid)
        self.assertIn(FAILURE_STATE_ILLEGAL_TRANSITION, validation.reason_codes)

    def test_forged_flags_privilege_claims_real_mode_and_disabled_executor(self):
        base = build_execution_case()
        mutated_request = base["request"]
        object.__setattr__(mutated_request, "hardware_observed", True)
        report = evaluate_controlled_execution(
            dataclasses.replace(base["input"], execution_request=mutated_request)
        )
        self.assertEqual(report.report_status, REPORT_STATUS_INVALID)
        self.assertEqual(report.outcome_classification, OUTCOME_INVALID_INPUT)
        self.assertIn(
            FAILURE_SAFETY_FLAG_MODIFIED,
            report.precondition_result.failure_classifications,
        )

        mutated_auth = base["authorization"]
        object.__setattr__(mutated_auth, "grants_os_privileges", True)
        report = evaluate_controlled_execution(
            dataclasses.replace(
                base["input"], execution_authorization=mutated_auth
            )
        )
        self.assertEqual(report.outcome_classification, OUTCOME_INVALID_INPUT)
        self.assertIn(
            FAILURE_TRUST_CLAIM_FORBIDDEN,
            report.precondition_result.failure_classifications,
        )

        report = evaluate_controlled_execution(
            dataclasses.replace(
                base["input"], metadata={"trusted": True}
            )
        )
        self.assertEqual(report.outcome_classification, OUTCOME_INVALID_INPUT)
        self.assertIn(
            FAILURE_TRUST_CLAIM_FORBIDDEN,
            report.precondition_result.failure_classifications,
        )

        real_request = seal_execution_request(
            dataclasses.replace(base["request"], requested_mode="real")
        )
        report = evaluate_controlled_execution(
            dataclasses.replace(base["input"], execution_request=real_request)
        )
        self.assertEqual(report.outcome_classification, OUTCOME_INVALID_INPUT)
        self.assertFalse(report.execution_performed)
        self.assertFalse(report.real_execution_available)

        backend = DisabledRealExecutionBackend()
        self.assertFalse(backend.real_execution_available)
        self.assertFalse(backend.backend_enabled)
        rejected = backend.execute(
            base["request"], base["plan"], base["authorization"]
        )
        self.assertTrue(rejected.rejected)
        self.assertFalse(rejected.accepted)
        self.assertFalse(rejected.execution_performed)
        self.assertFalse(rejected.real_execution_available)
        self.assertIn("execution.real_execution_disabled", rejected.reason_codes)
        self.assertTrue(validate_disabled_execution_result(rejected))
        self.assertFalse(DEFAULT_DISABLED_EXECUTOR.real_execution_available)
        with self.assertRaises(TypeError):
            DisabledRealExecutionBackend(True)




class R40SimulationRollbackAndAuditTests(unittest.TestCase):
    def test_successful_simulation_determinism_audit_traceability_and_json(self):
        built = build_execution_case()
        report = evaluate_controlled_execution(built["input"])
        self.assertEqual(report.report_status, REPORT_STATUS_VALID)
        self.assertEqual(report.outcome_classification, OUTCOME_SIMULATED_SUCCESS)
        self.assertTrue(report.precondition_result.passed)
        self.assertFalse(report.execution_performed)
        self.assertFalse(report.real_execution_available)
        self.assertFalse(report.grants_os_privileges)
        self.assertTrue(report.report_id.startswith("execution_report_"))
        self.assertEqual(len(report.report_digest), 64)
        self.assertEqual(
            report.report_digest, compute_execution_report_digest(report)
        )
        self.assertEqual(
            report.report_id,
            execution_report_id_for_digest(report.report_digest),
        )
        self.assertEqual(
            [item.to_state for item in report.state_history],
            [
                STATE_AWAITING_APPROVAL,
                STATE_APPROVED,
                STATE_READY_FOR_SIMULATION,
                STATE_SIMULATING,
                STATE_SIMULATED,
            ],
        )
        self.assertEqual(
            [item.sequence for item in report.state_history], [1, 2, 3, 4, 5]
        )
        self.assertIsNotNone(report.execution_result)
        self.assertEqual(report.execution_result.final_state, STATE_SIMULATED)
        self.assertEqual(
            report.execution_result.simulated_outcome.to_dict(),
            report.simulated_outcome.to_dict(),
        )
        self.assertEqual(
            report.simulated_outcome.outcome_status,
            "simulated_success",
        )
        self.assertTrue(report.simulated_outcome.success)
        self.assertEqual(report.recovery_proposal.status, RECOVERY_NOT_REQUIRED)
        self.assertIsNotNone(report.rollback_plan)
        self.assertTrue(report.rollback_plan.steps)
        self.assertTrue(report.rollback_plan.verification_requirements)

        self.assertEqual(
            [event.event_type for event in report.audit_events],
            [
                AUDIT_REQUEST_RECEIVED,
                AUDIT_PLAN_VALIDATED,
                AUDIT_STATE_TRANSITION,
                AUDIT_AUTHORIZATION_CHECKED,
                AUDIT_STATE_TRANSITION,
                AUDIT_PRECONDITION_EVALUATED,
                AUDIT_STATE_TRANSITION,
                AUDIT_STATE_TRANSITION,
                AUDIT_SIMULATION_STARTED,
                AUDIT_STATE_TRANSITION,
                AUDIT_SIMULATION_COMPLETED,
                AUDIT_RECOVERY_EVALUATED,
            ],
        )
        self.assertEqual(
            [event.sequence for event in report.audit_events],
            list(range(1, 13)),
        )
        for event in report.audit_events:
            self.assertTrue(event.event_id.startswith("execution_event_"))
            self.assertEqual(len(event.event_digest), 64)
            self.assertIn(event.event_type, AUDIT_EVENT_TYPES)
            for name, expected in ALL_FLAGS:
                self.assertIs(getattr(event, name), expected, name)

        for artifact in (
            report,
            report.precondition_result,
            report.execution_result,
            report.simulated_outcome,
            report.rollback_plan,
            *report.rollback_plan.steps,
            report.recovery_proposal,
            *report.state_history,
        ):
            for name, expected in ALL_FLAGS:
                self.assertIs(getattr(artifact, name), expected, name)
        self.assertFalse(report.precondition_result.execution_performed)

        trace = execution_report_traceability(report)
        self.assertEqual(trace["report_id"], report.report_id)
        self.assertEqual(trace["request_id"], built["request"].request_id)
        self.assertEqual(trace["plan_id"], built["plan"].plan_id)
        self.assertEqual(
            trace["readiness_assessment_id"], built["assessment"].assessment_id
        )
        self.assertEqual(
            trace["upstream_report_id"],
            built["readiness_built"]["report"].report_id,
        )
        self.assertEqual(trace["audit_event_count"], 12)
        self.assertTrue(trace["simulation_only"])
        self.assertFalse(trace["real_execution_available"])
        self.assertFalse(trace["execution_performed"])

        repeated = evaluate_controlled_execution(build_execution_case()["input"])
        self.assertEqual(repeated.to_dict(), report.to_dict())
        self.assertEqual(repeated.report_id, report.report_id)
        self.assertEqual(repeated.report_digest, report.report_digest)
        alias = run_simulated_execution(build_execution_case()["input"])
        self.assertEqual(alias.to_dict(), report.to_dict())

        text = execution_report_to_json(report)
        self.assertEqual(text, execution_report_to_json(report))
        self.assertTrue(text.endswith("\n"))
        loaded = execution_report_from_json(text)
        self.assertTrue(loaded.valid, [i.to_dict() for i in loaded.issues])
        self.assertEqual(loaded.report.to_dict(), report.to_dict())

    def test_failure_timeout_cancellation_and_cancel_requested(self):
        built = build_execution_case()
        cases = (
            (
                SCENARIO_FAILURE,
                False,
                OUTCOME_SIMULATED_FAILURE,
                STATE_FAILED,
                FAILURE_SIMULATION_FAILED,
            ),
            (
                SCENARIO_TIMEOUT,
                False,
                OUTCOME_SIMULATED_TIMEOUT,
                STATE_TIMED_OUT,
                FAILURE_SIMULATION_TIMEOUT,
            ),
            (
                SCENARIO_CANCELLED,
                False,
                OUTCOME_SIMULATED_CANCELLED,
                STATE_CANCELLED,
                FAILURE_SIMULATION_CANCELLED,
            ),
            (
                SCENARIO_SUCCESS,
                True,
                OUTCOME_SIMULATED_CANCELLED,
                STATE_CANCELLED,
                FAILURE_SIMULATION_CANCELLED,
            ),
        )
        for scenario, cancel_requested, outcome, state, failure in cases:
            with self.subTest(scenario=scenario, cancel=cancel_requested):
                report = evaluate_controlled_execution(
                    built["input"],
                    scenario=scenario,
                    cancellation_requested=cancel_requested,
                )
                self.assertEqual(report.report_status, REPORT_STATUS_VALID)
                self.assertEqual(report.outcome_classification, outcome)
                self.assertEqual(report.state_history[-1].to_state, state)
                self.assertEqual(report.execution_result.final_state, state)
                self.assertEqual(report.simulated_outcome.outcome_status, outcome)
                self.assertFalse(report.simulated_outcome.success)
                self.assertIn(failure, report.failure_classifications)
                self.assertEqual(
                    report.recovery_proposal.status, RECOVERY_PROPOSED
                )
                self.assertFalse(report.execution_performed)
                self.assertFalse(report.real_execution_available)
                validation = validate_execution_report(report)
                self.assertTrue(
                    validation.valid,
                    [issue.to_dict() for issue in validation.issues],
                )

    def test_rollback_recovery_incomplete_irreversible_and_unverified(self):
        thermal = build_execution_case(action_id=ACTION_PROPOSE_THERMAL_PROFILE)
        report = evaluate_controlled_execution(
            thermal["input"], scenario=SCENARIO_FAILURE
        )
        self.assertEqual(report.outcome_classification, OUTCOME_SIMULATED_FAILURE)
        self.assertEqual(report.recovery_proposal.status, RECOVERY_INCOMPLETE)
        self.assertIn(
            "manual_verification_required",
            report.recovery_proposal.verification_required,
        )
        self.assertIn(FAILURE_RECOVERY_INCOMPLETE, report.failure_classifications)
        self.assertIn(
            "recovery.incomplete_verification_required", report.reason_codes
        )
        self.assertTrue(
            any(
                issue.code == "recovery.incomplete_verification_required"
                for issue in report.issues
            )
        )
        self.assertTrue(validate_execution_report(report).valid)

        base = build_execution_case()
        irreversible_rollback = seal_rollback_plan(
            dataclasses.replace(
                base["plan"].rollback_plan,
                reversibility=REVERSIBILITY_IRREVERSIBLE,
            )
        )
        irreversible_plan = seal_execution_plan(
            dataclasses.replace(
                base["plan"], rollback_plan=irreversible_rollback
            )
        )
        irreversible_auth = build_execution_authorization(
            base["request"],
            irreversible_plan,
            status=APPROVAL_APPROVED,
            created_at=NOW,
            valid_from=NOW,
            expires_at=LATER,
        )
        report = evaluate_controlled_execution(
            dataclasses.replace(
                base["input"],
                execution_plan=irreversible_plan,
                execution_authorization=irreversible_auth,
            )
        )
        self.assertEqual(report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_ROLLBACK_IRREVERSIBLE,
            report.precondition_result.failure_classifications,
        )
        self.assertIsNone(report.simulated_outcome)
        self.assertFalse(report.execution_performed)
        self.assertTrue(validate_execution_report(report).valid)

        unverified_rollback = seal_rollback_plan(
            dataclasses.replace(
                base["plan"].rollback_plan, verification_requirements=()
            )
        )
        unverified_plan = seal_execution_plan(
            dataclasses.replace(base["plan"], rollback_plan=unverified_rollback)
        )
        unverified_auth = build_execution_authorization(
            base["request"],
            unverified_plan,
            status=APPROVAL_APPROVED,
            created_at=NOW,
            valid_from=NOW,
            expires_at=LATER,
        )
        report = evaluate_controlled_execution(
            dataclasses.replace(
                base["input"],
                execution_plan=unverified_plan,
                execution_authorization=unverified_auth,
            )
        )
        self.assertEqual(report.outcome_classification, OUTCOME_PRECONDITION_FAILED)
        self.assertIn(
            FAILURE_ROLLBACK_UNVERIFIED,
            report.precondition_result.failure_classifications,
        )
        self.assertTrue(validate_execution_report(report).valid)

        for step in base["plan"].rollback_plan.steps:
            for name, expected in ALL_FLAGS:
                self.assertIs(getattr(step, name), expected, name)

    def test_strict_report_serialization_unknown_fields_tamper_and_audit_checks(self):
        built = build_execution_case()
        report = evaluate_controlled_execution(built["input"])
        value = report.to_dict()

        unknown = copy.deepcopy(value)
        unknown["unknown_report_field"] = True
        result = validate_execution_report(unknown)
        self.assertFalse(result.valid)
        self.assertEqual(result.classification, EXECUTION_VALIDATION_INVALID)

        unknown_nested = copy.deepcopy(value)
        unknown_nested["audit_events"][0]["unknown_field"] = True
        result = validate_execution_report(unknown_nested)
        self.assertEqual(result.classification, EXECUTION_VALIDATION_INVALID)

        tampered = copy.deepcopy(value)
        tampered["outcome_classification"] = OUTCOME_SIMULATED_FAILURE
        result = validate_execution_report(tampered)
        self.assertEqual(result.classification, EXECUTION_VALIDATION_TAMPERED)

        bad_id = copy.deepcopy(value)
        bad_id["report_id"] = "execution_report_" + "0" * 24
        result = validate_execution_report(bad_id)
        self.assertEqual(result.classification, EXECUTION_VALIDATION_TAMPERED)

        forged = copy.deepcopy(value)
        forged["hardware_observed"] = True
        result = validate_execution_report(forged)
        self.assertEqual(result.classification, EXECUTION_VALIDATION_FORGED_CLAIM)

        event_tampered = copy.deepcopy(value)
        event_tampered["audit_events"][0]["message"] = "tampered event"
        digest = compute_execution_report_digest(event_tampered)
        event_tampered["report_digest"] = digest
        event_tampered["report_id"] = execution_report_id_for_digest(digest)
        result = validate_execution_report(event_tampered)
        self.assertEqual(result.classification, EXECUTION_VALIDATION_INVALID)

        for malformed in ("{bad json", "", '{"report_digest": NaN}'):
            with self.subTest(malformed=malformed):
                loaded = execution_report_from_json(malformed)
                self.assertFalse(loaded.valid)
                self.assertEqual(loaded.classification, EXECUTION_VALIDATION_INVALID)

        payload = built["plan"].to_dict()
        payload["target_id"] = "other-system"
        plan_result = validate_execution_plan(payload)
        self.assertEqual(plan_result.classification, EXECUTION_VALIDATION_TAMPERED)
        unknown_step = built["plan"].to_dict()
        unknown_step["rollback_plan"]["steps"][0]["unknown_step_field"] = True
        self.assertEqual(
            validate_execution_plan(unknown_step).classification,
            EXECUTION_VALIDATION_INVALID,
        )
        forged_auth = built["authorization"].to_dict()
        forged_auth["grants_os_privileges"] = True
        self.assertEqual(
            validate_execution_authorization(forged_auth).classification,
            EXECUTION_VALIDATION_FORGED_CLAIM,
        )

    def test_resource_limits_and_repeated_deterministic_run(self):
        built = build_execution_case()
        report = evaluate_controlled_execution(built["input"])
        limited = evaluate_controlled_execution(
            built["input"], limits=ExecutionLimits(max_report_bytes=10)
        )
        self.assertEqual(limited.report_status, REPORT_STATUS_INVALID)
        self.assertEqual(limited.outcome_classification, OUTCOME_INVALID_INPUT)
        self.assertIn(FAILURE_RESOURCE_LIMIT, limited.failure_classifications)

        metadata_limited = evaluate_controlled_execution(
            built["input"], limits=ExecutionLimits(max_metadata_size=5)
        )
        self.assertEqual(metadata_limited.outcome_classification, OUTCOME_INVALID_INPUT)
        self.assertIn(
            FAILURE_RESOURCE_LIMIT,
            metadata_limited.precondition_result.failure_classifications,
        )

        validation = validate_execution_report(
            report, limits=ExecutionLimits(max_report_bytes=10)
        )
        self.assertFalse(validation.valid)
        self.assertEqual(
            validation.classification, EXECUTION_VALIDATION_RESOURCE_LIMIT
        )
        metadata_validation = validate_execution_report(
            report, limits=ExecutionLimits(max_metadata_size=1)
        )
        self.assertEqual(
            metadata_validation.classification,
            EXECUTION_VALIDATION_RESOURCE_LIMIT,
        )
        oversized_json = execution_request_from_json(
            execution_request_to_json(built["request"]),
            limits=ExecutionLimits(max_input_bytes=10),
        )
        self.assertFalse(oversized_json.valid)
        self.assertEqual(
            oversized_json.classification, EXECUTION_VALIDATION_RESOURCE_LIMIT
        )

        first = evaluate_controlled_execution(build_execution_case()["input"])
        second = evaluate_controlled_execution(build_execution_case()["input"])
        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(first.report_id, second.report_id)
        self.assertEqual(first.report_digest, second.report_digest)

    def test_safety_flags_cannot_be_overridden_on_any_model(self):
        built = build_execution_case()
        report = evaluate_controlled_execution(built["input"])
        artifacts = (
            report,
            report.precondition_result,
            report.execution_result,
            report.simulated_outcome,
            report.rollback_plan,
            *report.rollback_plan.steps,
            report.recovery_proposal,
            *report.state_history,
            *report.audit_events,
            built["request"],
            built["plan"],
            built["authorization"],
        )
        for artifact in artifacts:
            for flag in (
                "execution_performed",
                "real_execution_available",
                "hardware_observed",
                "simulated",
            ):
                with self.subTest(artifact=type(artifact).__name__, flag=flag):
                    with self.assertRaises((TypeError, ValueError)):
                        dataclasses.replace(artifact, **{flag: True})
        with self.assertRaises((TypeError, ValueError)):
            dataclasses.replace(
                built["authorization"], grants_os_privileges=True
            )
        rejected = DisabledRealExecutionBackend().execute()
        with self.assertRaises((TypeError, ValueError)):
            dataclasses.replace(rejected, accepted=True)
        with self.assertRaises((TypeError, ValueError)):
            dataclasses.replace(rejected, rejected=False)
        with self.assertRaises((TypeError, ValueError)):
            dataclasses.replace(rejected, execution_performed=True)
        with self.assertRaises((TypeError, ValueError)):
            dataclasses.replace(rejected, real_execution_available=True)

    def test_invalid_simulation_scenario_fails_closed(self):
        built = build_execution_case()
        report = evaluate_controlled_execution(
            built["input"], scenario="execute_shell"
        )
        self.assertEqual(report.report_status, REPORT_STATUS_INVALID)
        self.assertEqual(report.outcome_classification, OUTCOME_INVALID_INPUT)
        self.assertIn(FAILURE_INPUT_INVALID, report.failure_classifications)
        self.assertIn("simulation.scenario_invalid", report.reason_codes)
        self.assertFalse(report.execution_performed)
        self.assertFalse(report.real_execution_available)
        validation = validate_execution_report(report)
        self.assertTrue(validation.valid, [i.to_dict() for i in validation.issues])
