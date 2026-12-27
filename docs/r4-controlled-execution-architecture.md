# R4.0 Controlled Execution Architecture

> R4.0 is an **architecture-only, offline, simulation-only controlled-execution layer**. It defines immutable execution proposals, a finite conceptual action registry, exact-binding offline authorization, fail-closed preconditions, a simulation-only state machine, deterministic in-memory simulation, rollback/recovery proposals, audit events and tamper-evident reports. It **does not execute real system or power-management controls**. The real execution backend remains unavailable, disabled and incapable of host operations.

## 1. Scope and safety boundary

R4.0 answers a narrower question than real execution:

1. Can a validated R3.1–R3.7 synthetic proposal be represented safely as an execution request/plan?
2. Is the conceptual action allowed by an explicit finite registry?
3. Is there a separate exact-binding authorization (never inferred from readiness)?
4. Do readiness, report/evidence integrity, policy, identity, resource, rollback and safety preconditions pass?
5. What would the simulation-only state machine do, including failure, timeout, cancellation and recovery proposals?
6. Can the outcome be audited and serialized strictly without ever claiming real execution?

Real host, filesystem acquisition, USB/device/hardware, OS, service, kernel, firmware, bootloader, network, subprocess, privilege, power-management and system-control operations are outside R4.0 and are not implemented by any hidden or alternate path.

## 2. Package architecture

`src/batteryos/execution/` is registered in `pyproject.toml`:

| Module | Responsibility |
| --- | --- |
| `models.py` | Immutable request, plan, authorization, precondition, transition, audit event, simulated outcome, result, rollback/recovery, report, disabled-executor and validation models with fixed safety flags. |
| `reasons.py` | States, outcomes, approval states, reversibility/risk classifications, precondition IDs, failure classifications, limitations and reason codes. |
| `registry.py` | Finite conceptual action allowlist, parameter/target/scope rules, risk/reversibility metadata, rollback templates and registry validation. |
| `limits.py` | `ExecutionLimits` bounds and limit validation. |
| `builders.py` | Deterministic request/plan/authorization/rollback builders and build-error semantics. |
| `authorization.py` | Exact-binding offline authorization state/scope/expiry/revocation evaluation. |
| `preconditions.py` | Fail-closed R3.7/R3.6/R3.5/R3.2 integration, identity, action, approval, resource, timeout, rollback, safety and real-execution-boundary checks. |
| `state_machine.py` | Explicit states, valid transition table, terminal detection and illegal-transition rejection. |
| `simulation.py` | Deterministic in-memory simulation backend for success/failure/timeout/cancelled scenarios. |
| `disabled_executor.py` | Non-operational real-executor protocol/backend that explicitly rejects every attempt. |
| `rollback.py` | Reversibility-aware recovery proposal construction and incomplete/failed recovery modelling; no real rollback. |
| `audit.py` | Deterministic audit-event types and construction/sealing helpers. |
| `canonical.py` | Canonical compact sorted ASCII JSON, SHA-256 digests and deterministic IDs for request/plan/result/report/audit/rollback artifacts. |
| `traceability.py` | Compact request/plan/authorization/report traceability references. |
| `evaluator.py` | `evaluate_controlled_execution()` deterministic precondition/state/simulation/recovery/audit/report orchestration. |
| `validation.py` | Strict schema/unknown-field/flag/claim checks, nested consistency, transition validation, digest/ID verification, resource checks and reconstruction. |
| `serialization.py` | Deterministic strict JSON output and size/constant/depth-checked JSON input for request/plan/authorization/report. |

The package reuses existing R3.7 readiness, R3.6 reporting, R3.5 evidence validation, R3.2 policy decisions, `TelemetryIssue`, metadata bounds, forbidden-claim scanning and nested immutability. No dependencies were added.

## 3. Lifecycle and public entry points

```python
from batteryos.execution import (
    ExecutionArchitectureInput,
    ExecutionLimits,
    build_execution_request,
    build_execution_plan,
    build_execution_authorization,
    evaluate_controlled_execution,
    validate_execution_report,
    execution_report_to_json,
    execution_report_from_json,
)
```

Normal flow:

1. Build and seal an immutable `ExecutionRequest` tied to exact R3.7 assessment, R3.6 report, R3.5 evidence bundle/digest, R3.2 policy decision fields and one conceptual action/target/scope/parameters.
2. Build and seal an immutable `ExecutionPlan` from that request with timeout, action limit and a descriptive `RollbackPlan`.
3. Supply a separate `ExecutionAuthorization` bound to the exact request/plan IDs and digests, action/target/scope, action limit, expiry and revocation state.
4. `evaluate_execution_preconditions()` validates all upstream and execution prerequisites fail-closed.
5. `evaluate_controlled_execution()` drives the state machine and, only after all preconditions pass, runs the deterministic simulation backend.
6. Recovery proposals, audit events, result and sealed `ExecutionReport` are produced. `execution_performed=False` and `real_execution_available=False` remain fixed throughout.

### Execution request and plan

- `ExecutionRequest` fields: deterministic ID/digest, action/target/scope, bounded parameters, timeout, max actions, simulated-only requested mode, requester label, R3.7 assessment ID/digest, R3.6 report ID/digest, R3.5 bundle ID/digest, R3.2 policy request/policy ID/version, timestamps, metadata, schema/kind and fixed safety flags.
- `ExecutionPlan` fields: deterministic ID/digest, exact request IDs/digests, action/target/scope/parameters, timeout, max actions, required rollback plan, prerequisite check IDs, timestamp, metadata and fixed flags.
- Request and plan digests are SHA-256 over canonical content excluding ID/digest. IDs are `execution_request_<24 hex>` and `execution_plan_<24 hex>`.
- Unknown fields, arbitrary executable fields, unrestricted parameter maps, schema/kind errors, tampered IDs/digests and invalid flags are rejected.

## 4. Finite conceptual action registry

R4.0 never maps an action ID to a command, executable path, shell string or OS hook. The registry contains four conceptual proposal actions with fixed target/scope/parameter rules:

| Action ID | Target kind / scope | Parameters | Risk | Reversibility |
| --- | --- | --- | --- | --- |
| `propose_power_profile` | `power_profile`; `system_profile` or `simulated_device` | `profile` in `{balanced, power_saver}` | low | fully reversible |
| `propose_brightness_change` | `display`; `display` | `brightness_percent` in `{30,40,50,60,70,80}` | low | fully reversible |
| `propose_thermal_profile` | `thermal_policy`; `system_thermal` | `mode` in `{cool, balanced}` | medium | partially reversible |
| `propose_sampling_adjustment` | `telemetry_sampling`; `session` | `interval_seconds` in `{5,10,30,60}` | low | fully reversible |

Every `ActionDefinition` fixes `real_execution_allowed=False` and `simulation_only=True`, records prerequisites, risk and reversibility, defines default timeout, and carries conceptual rollback-step and verification templates. Unknown action IDs, wrong target kinds/scopes, missing/extra/unlisted parameters, invalid types (including booleans for integer choices), action-limit violations and real-mode requests are rejected by `validate_request_against_registry()` and request/plan validation.

## 5. Authorization model

`ExecutionAuthorization` is separate from R3.7 readiness and R3.2 acquisition approval:

- Bound to exact `request_id`/`request_digest` and `plan_id`/`plan_digest`.
- Approved action IDs, target IDs and scopes must exactly equal the plan's single action/target/scope.
- Explicit maximum action limit must be at least the plan limit.
- Statuses: `not_requested`, `pending`, `approved`, `denied`, `expired`, `revoked`.
- Revocation state and revoked status must agree; revoked/expired/denied/pending/missing approvals fail closed.
- Valid-from/expiry timestamps are checked against an explicitly supplied `evaluation_time`; no live clock is read.
- Authorization scope, request/plan digests or action counts mismatching the plan fail with `execution.approval_mismatch`.
- All authorization objects fix `grants_os_privileges=False`, `grants_hardware_access=False`, `execution_performed=False` and `real_execution_available=False`.

A `ready_for_future_validation` R3.7 assessment never implies authorization. No approval object can grant OS privileges or enable a real backend.

## 6. Fail-closed precondition evaluator

`evaluate_execution_preconditions()` records 16 checked conditions:

1. `precondition.readiness_valid` — R3.7 assessment validates strictly.
2. `precondition.readiness_ready` — outcome is `ready_for_future_validation` and `ready=True`.
3. `precondition.report_integrity` — R3.6 report validates and has deterministic ID/digest.
4. `precondition.evidence_integrity` — R3.5 bundle validates as `valid_synthetic`, supplied validation agrees, integrity is verified, authenticity/hardware attestation remain false, and bundle ID/digest agree.
5. `precondition.policy_allowed` — R3.2 policy decision is allowed and not denied.
6. `precondition.identity_agreement` — exact assessment/report/evidence/policy references match request fields and R3.7 traceability; allowed report policy decision matches policy request.
7. `precondition.request_plan_match` — request/plan IDs, digests, action, target, scope, parameters, timeout and action limit match exactly.
8. `precondition.action_allowed` — action registry/target/scope/parameter/mode limits pass.
9. `precondition.approval_state` — approved non-revoked authorization exists.
10. `precondition.approval_binding` — exact request/plan digest, action/target/scope and limit binding.
11. `precondition.approval_expiry` — authorization valid at explicit evaluation time.
12. `precondition.resource_limits` — request/plan/input metadata/action/step/timeout bounds pass.
13. `precondition.timeout` — evaluation time valid; request created/expiry relationship passes.
14. `precondition.rollback_plan` — plan carries a valid rollback plan, matching action, allowed reversibility, conceptual steps and verification requirements.
15. `precondition.safety_invariants` — all fixed flags remain intact and unsupported trust claims are rejected.
16. `precondition.real_execution_boundary` — `real_execution_available`/`execution_performed`/`grants_os_privileges` remain false and requested mode is simulated.

Failures preserve precise classifications/reason codes/issues. Missing/invalid execution request, plan or authorization yields `input_valid=False`; upstream readiness/report/evidence/policy failures remain valid proposal inputs but `passed=False`. Any precondition failure prevents simulation.

## 7. Simulation-only state machine

States: `proposed`, `awaiting_approval`, `approved`, `precondition_failed`, `ready_for_simulation`, `simulating`, `simulated`, `cancelled`, `expired`, `failed`, `completed`.

Valid transitions:

- `proposed -> awaiting_approval | cancelled`
- `awaiting_approval -> approved | precondition_failed | cancelled | expired`
- `approved -> ready_for_simulation | precondition_failed | cancelled | expired`
- `ready_for_simulation -> simulating | cancelled | expired`
- `simulating -> simulated | failed | cancelled | expired`
- terminal states allow no outgoing transitions.

`completed` is defined only as a **reserved future real-execution completion state**. It is never produced by R4.0 because no real execution occurs. Trying to transition into `completed` is rejected with `state.real_execution_completion_disabled`; simulation success terminates at `simulated`. Illegal transitions raise `InvalidExecutionTransition` with `execution.state_invalid_transition`. Serialized reports containing illegal transitions, mismatched final states or reserved `completed` states are rejected.

## 8. Simulation backend

`SimulationBackend` is pure in-memory deterministic code with no host or filesystem calls. It accepts a validated request/plan plus one of four scenarios:

- `success` → `simulated_success` / final state `simulated`.
- `failure` → `simulated_failure` / final state `failed`.
- `timeout` → `simulated_timeout` / final state `expired`.
- `cancelled` → `simulated_cancelled` / final state `cancelled`.

`cancellation_requested=True` overrides success/failure/timeout to a simulated cancellation. Invalid scenarios fail closed as `simulation.scenario_invalid`. Outcome IDs are deterministic hashes over outcome content. Simulated outputs are synthetic only and always preserve `execution_performed=False`, `real_execution_available=False`, `simulated=True`, and every mandatory safety flag.

## 9. Disabled real executor

`ExecutionBackendProtocol` describes a backend shape, but the only implementation is `DisabledRealExecutionBackend`:

- Fixed class/instance attributes `real_execution_available=False`, `simulation_only=True`, `backend_enabled=False`.
- No constructor configuration parameters or enable switch.
- `execute(*args, **kwargs)` performs no inspection or host operation and returns `DisabledExecutionResult` with `rejected=True`, accepted fixed `False`, attempted-real-execution fixed `True`, reason `execution.real_execution_disabled`, `execution_performed=False`, `real_execution_available=False` and all safety flags fixed.

No code path invokes the disabled backend from the simulation evaluator; the evaluator records the execution backend as disabled/not invoked. There is no hidden or alternate route to real execution.

## 10. Rollback and recovery contracts

- Every action carries a reversibility classification: `fully_reversible`, `partially_reversible`, `irreversible`, `unknown`.
- `RollbackPlan` contains deterministic ID/digest, action ID, reversibility, conceptual preconditions, `RollbackStep` records, verification requirements, timeout and flags.
- Preconditions reject plans with irreversible/unknown reversibility, missing steps, missing verification requirements or mismatched rollback action.
- `build_recovery_proposal()` produces:
  - `not_required` for successful simulation (no real change occurred).
  - `proposed` for failure/cancellation/timeout of fully reversible simulation proposals.
  - `incomplete` for partially reversible proposals, with manual verification required and `execution.recovery_incomplete`.
  - `failed` if no usable rollback plan is available.
- Recovery steps are descriptive only. No rollback operation, host setting change, file write or system-control call is implemented.

## 11. Audit events and execution reports

Audit event types: `request_received`, `plan_validated`, `authorization_checked`, `precondition_evaluated`, `state_transition`, `simulation_started`, `simulation_completed`, `recovery_evaluated`, `input_rejected`. Every `ExecutionAuditEvent` has contiguous sequence, deterministic ID/digest, request/plan references, state, message, reason codes, timestamp, metadata and fixed flags.

A valid execution report includes:

- report ID/digest, status (`valid`/`invalid`) and outcome classification;
- request/plan/authorization IDs and digests;
- R3.7 assessment ID/digest, R3.6 report ID/digest, R3.5 evidence bundle/digest and R3.2 policy request/policy ID/version;
- authorization status and full `ExecutionPreconditionResult`;
- state history, optional simulation-only `ExecutionResult`, optional `SimulatedActionOutcome`;
- rollback plan and optional recovery proposal;
- ordered audit events, failure classifications, reason codes/issues and limitations;
- fixed safety flags and `grants_os_privileges=False`.

`ExecutionReport` is sealed with canonical sorted ASCII JSON digest excluding `report_id`/`report_digest`; ID is `execution_report_<24 hex>`. SHA-256 is unkeyed and proves only consistency/integrity of supplied canonical data, never cryptographic authenticity, trusted producer origin or hardware validity.

Result/outcome statuses for precondition failures and invalid inputs are explicit: awaiting approval remains `awaiting_approval`; expired approvals/requests become `expired`; other blocked conditions become `precondition_failed`; malformed/contradictory/tampered/forged configurations become `invalid_input` with `report_status="invalid"`. No report claims that simulation success is real completion.

## 12. Validation, determinism and resource limits

`ExecutionLimits` defaults: 4 actions/request, 16 parameters, 256-char parameter strings, 4,096 metadata bytes, 64 audit events, 16 transitions, 8 rollback steps, 128 issues, 0.1–300 s timeout, 65,536-byte report and 131,072-byte input JSON.

- Request, plan, authorization, rollback plan, nested result/outcome/recovery/audit/report fields use strict unknown-field checks.
- Request/plan/result/report/audit digests and deterministic IDs are recomputed and checked; tampered content classifies as `tampered`, malformed/unknown content as `invalid`, safety/trust flag or claim violations as `forged_trust_claim`, and configured bounds as `resource_limit_exceeded`.
- Transitions are checked against the state graph, contiguous sequences, chain continuity, final-state agreement and reserved-`completed` rejection.
- `execution_report_to_json` emits sorted-key ASCII strict JSON (`allow_nan=False`, trailing newline); `execution_report_from_json` enforces input byte limit before parsing and rejects malformed/non-finite/deep JSON, then applies full validation.
- Request/plan/authorization JSON round-trips use the same strict parser and validators.
- Identical inputs produce identical request/plan/auth/result/outcome/report IDs, digests and JSON.

## 13. Mandatory safety invariants

Every R4.0 model, nested record and serialized result preserves:

```text
hardware_observed=False
hardware_validated=False
host_access_performed=False
trusted_host_observation=False
read_only=True
advisory_only=True
execution_performed=False
simulated=True
offline_only=True
real_filesystem_access_performed=False
authenticity_verified=False
hardware_attestation_available=False
grants_hardware_access=False
real_execution_available=False
```

`ExecutionAuthorization` and `ExecutionReport` additionally fix `grants_os_privileges=False`; `DisabledExecutionResult` fixes `rejected=True`, `accepted=False`, `attempted_real_execution=True`, `execution_performed=False` and `real_execution_available=False`. Direct constructor/dataclass replacement cannot override fixed flags; validation rejects modified flags and unsupported truthy trust/privilege claims.

## 14. Security assumptions, limitations and future live execution

R4.0 is an architecture and executable simulation fixture, not a real execution system:

- R3.1–R3.7 inputs are synthetic/offline, and R4.0 adds no live Linux validation, hardware discovery, privileged helper, daemon, system service or control interface.
- Action IDs and rollback steps are conceptual labels; no command mapping, shell, executable path, sysfs/procfs/ACPI/cgroup/DBus handler, USB/device path, package manager or OS API exists.
- Approval/authorization models are offline metadata; they do not authenticate a human/authority, prove device existence, authorize OS permissions or guarantee rollback.
- SHA-256 digests/IDs are unkeyed integrity identifiers, not signatures or trusted-origin attestations.
- Simulation outcomes, recovery proposals and reports are synthetic advisory data only and must not be presented as observed or applied system state.
- Resource limits and bounded parsing reduce but do not eliminate denial-of-service or logic flaws in future implementations.

Why real execution remains unavailable: no operator-approved live hardware/Linux environment or privileged/control model exists in this phase, no rollback drill or security review has occurred, and earlier R3 gates intentionally kept all real acquisition and hardware validation unavailable. Enabling real execution would require, at minimum:

1. A separately reviewed threat model and capability allowlist with explicit dangerous-action exclusions.
2. A non-root/least-privilege backend design, proven filesystem/OS containment and explicit Gate A–E re-approval.
3. Keyed/producer-authenticated attestation and trusted host/hardware validation beyond unkeyed SHA-256.
4. Reviewed cancellation, timeout, partial-failure and rollback implementation with real rollback drills and verification.
5. Linux/hardware integration and soak testing on explicitly authorized devices, plus audit/incident response and documented recovery.
6. A separate configuration and deployment review; **R4.0 deliberately provides no enable switch or backend**.

Until then, all real execution remains unavailable, disabled and out of scope.

## 15. Tests and verification

`tests/test_execution.py` covers: valid request/plan/authorization round-trips; registry allowlisting/unknown actions/target/parameter/mode rejection; tampered request/plan IDs and digests; strict unknown-field and malformed JSON rejection; missing/pending/denied/expired/revoked/mismatched approvals and time expiry; R3.7 readiness/report/evidence/policy/identity failures; request-plan mismatch; illegal transitions and reserved `completed`; success/failure/timeout/cancellation simulation; incomplete/irreversible/unverified recovery; audit-event ordering/digests; resource limits; deterministic repeated runs; tampered/forged reports; real-executor rejection; and every fixed safety invariant including `real_execution_available=False` and `execution_performed=False`.

**Verification (R4.0):** focused R4.0 tests **13 tests, OK**, exit **0**; R3.1–R3.7 regression **74 tests, OK**, exit **0**; R2 regression **132 tests, OK**, exit **0**; full unittest suite **608 tests, OK (1 skipped on Windows)**, genuine exit **0**; Python compilation and `git diff --check`: exit **0**; AST/static safety audit: **0 findings**; documentation consistency and changed/staged secret audits: **0 findings**. No real host, filesystem acquisition, USB/device, hardware, privileged, network, subprocess, power-management or system-control access occurred. R4.0 stops here; no live execution or deployment/validation phase was started.
