# BatteryOS V0.1 — Architecture Closure and Pre-Validation Review

- **Review date:** 2026-12-28
- **Repository:** `P:\GBat` (branch `main`, remote `origin` → `https://github.com/singhgarv/BatteryOS`)
- **Reviewed baseline:** `9ef9b511ed6c538e7a39639b678c7bf69a2e84ed` (`Complete R4.0 controlled execution architecture`)
- **Review type:** documentation-first, read-only architecture review. This document is the only file created. No application source, test, configuration or dependency was modified; nothing was staged, committed, pushed, reset, stashed or discarded; no Linux host, internal drive, USB device, hardware interface, service or power management control was accessed or enabled.

> **Bottom line.** BatteryOS R0–R4.0 is internally consistent as an **offline, synthetic, read-only, simulation-only** architecture. No accidental live-acquisition, live-execution, privilege, network, subprocess or hardware path exists inside the `batteryos.*` R1–R4 packages, and every safety invariant is fixed at construction time and re-checked at validation time. The project is **not** validated on Linux or real hardware, is **not** production-ready, and cannot authorize or perform real execution. It **is** ready to *plan* a separately authorized, read-only Linux validation phase, provided the High-severity blockers in §8 are resolved first and the gated stages in §14 are respected. Several security assumptions (unkeyed digests, caller-supplied time, trusted-not-recomputed readiness, legacy unguarded controls) are **blockers**, not cosmetic issues.

---

## 1. Scope, method and evidence

### 1.1 What was reviewed

| Layer | Packages / artifacts inspected |
| --- | --- |
| R0 baseline / legacy | `battery-os-spec.md`, root legacy modules (`power/`, `thermal/`, `settings/`, `boot/`, `shell/`, `commands/`, `ui/`, `apps/`, `system/`, `config/`, `sensors/`), `main.py`, `runtime.py` |
| P1–P6 / R1–R2 | `batteryos.benchmark`, `batteryos.telemetry.linux_validation`, `batteryos.baseline`, `batteryos.telemetry.linux_acquisition`, `batteryos.intelligence`, `batteryos.policy`, `batteryos.simulation`, `batteryos.reporting`, `batteryos.integration`, `batteryos.cli` |
| R3.1–R3.7 | `batteryos.acquisition_contract`, `batteryos.acquisition_policy`, `batteryos.acquisition_simulator`, `batteryos.acquisition_session`, `batteryos.attestation`, `batteryos.reporting.r3_*`, `batteryos.validation_readiness` |
| R4.0 | `batteryos.execution` (18 modules), `docs/r4-controlled-execution-architecture.md` |
| Tests | all `tests/test_*.py` (37 files); execution and readiness test names inspected; full suite executed |
| Documentation | `README.md`, `docs/PROJECT_STATUS_AND_ARCHITECTURE.md`, `docs/r3-validation-readiness.md`, `docs/r4-controlled-execution-architecture.md`, `project_structure.txt`, `pyproject.toml`, `docs/mx-linux-v0.3-validation.md` |

### 1.2 Method and genuine evidence

All checks were read-only and are reproducible. Genuine Python process exit codes are recorded in §15.

- `git status --porcelain=v1 -uall` — clean; `git rev-parse HEAD` and `origin/main` both `9ef9b511…`.
- `python -m unittest discover` — **608 tests, OK (skipped=1), exit 0** (Windows, Python 3.14.3, `PYTHONPATH=src;repo`).
- AST import audit over the seven R3/R4 packages (54 files) — **0 imports** of `os`, `subprocess`, `socket`, `ssl`, `http`, `urllib`, `pathlib`, `shutil`, `ctypes`, `importlib`, `pickle`, `tempfile`; exit 0.
- Whole-`src` import grep — `subprocess` appears only in `batteryos.hardware.profile` (read-only `powerprofilesctl get`), `os` only in `benchmark/store.py`, `logging/events.py` and `telemetry/linux_acquisition/attributes.py`, `shutil` only in `hardware/profile.py`.
- Legacy reachability grep — `batteryos.telemetry.collector` imports `sensors.battery`, `sensors.telemetry`, `settings.backlight` and `thermal.monitor`; only `settings.backlight.BacklightController` carries a write method (`set_percent`), and the collector calls only `read_percent()`. `power/`, `boot/`, `shell/`, `commands/` and `thermal/manager.py` are imported only by the legacy tree and legacy tests.
- AST dependency extraction over `src/batteryos` for the dependency map in §3.
- Source inspection of every R4.0 module and the R3.6/R3.7 integration points, plus targeted inspection of legacy control code.
- `scripts/` inspection — `scripts/validate_linux_hardware.py` is a read-only inventory (reads `/sys` trees, writes only its own report with exclusive-create mode and states "no power settings or sysfs values are changed"); `scripts/run_policy_simulation.py` is synthetic-only; `scripts/build_ubuntu_live_image.py` invokes `lb` via `subprocess` to build the deferred Ubuntu live image and requires Linux — it was not run.

### 1.3 Classification convention used

Findings are labelled **Critical / High / Medium / Low / Informational** and marked as one of:

- **Confirmed** — verified directly from source, tests or command output in this repository.
- **Assumed** — plausible but not verifiable offline (needs a Linux host, real data or a future review).

No finding in this document was fixed. The task was review-only; findings are recorded rather than patched.

---

## 2. Overall architecture assessment

### 2.1 Strengths

1. **Hard offline boundary is real, not just documented.** The R3.1–R3.7 and R4.0 packages do not import `os`, `pathlib`, `subprocess`, `socket`, `shutil`, `ctypes` or any hardware/OS interface (AST-confirmed). The only execution backend in R4.0 is `DisabledRealExecutionBackend`, which accepts no configuration and rejects every call.
2. **Invariants are enforced by construction, not convention.** Safety flags are `field(..., init=False)` on every model across R3/R4 (311 fixed-flag declarations in the six R3/R4 model files; 15 R4.0 model classes), so callers cannot pass `execution_performed=True` or `read_only=False`. Validation additionally scans serialized payloads and rejects modified flags.
3. **Layered, fail-closed validation.** Each milestone re-validates its upstream artifact rather than trusting a boolean: R4.0 re-validates the execution request/plan/authorization, the R3.7 assessment, the R3.6 report, the R3.5 bundle and the R3.2 policy decision, then cross-checks identities, digests and timestamps. Component exceptions are caught and converted to `invalid` reports (no traceback leakage, no partial success).
4. **Explicit separation of concepts.** Readiness (R3.7), acquisition policy/approval (R3.2), execution authorization (R4.0), simulation and real execution are distinct objects with distinct reason codes. `ready_for_future_validation` never implies authorization; authorization never implies OS privilege.
5. **Determinism and strict serialization.** Canonical sorted-key ASCII JSON, SHA-256 digests, deterministic IDs, strict unknown-field and JSON parsing with byte/depth/non-finite limits, and repeated-run determinism tests.
6. **Honest capability claims in current documentation.** README, `docs/r4-controlled-execution-architecture.md` and §35–§36 of `docs/PROJECT_STATUS_AND_ARCHITECTURE.md` state simulation-only scope, unkeyed-digest limits and the absence of hardware/Linux validation.
7. **Executable threat model.** R3.3 models a virtual filesystem with symlinks, stable node identities/generations, replacement/removal races and containment/no-follow rules. It is a fixture, not production security, but it makes the intended real controls explicit and testable.

### 2.2 Weaknesses

1. **No producer authentication anywhere.** Every digest in R3.5–R4.0 is an unkeyed SHA-256 over canonical JSON. Anyone able to write files or construct objects can recompute a fully consistent chain. The chain proves internal consistency, not origin.
2. **Readiness is asserted, not recomputed, at the execution layer.** R4.0 validates the supplied R3.7 assessment's structure, outcome/requirement consistency and digest, and checks identity against the request; it does not re-run `assess_validation_readiness()` over the supplied R3.6 report / R3.5 bundle / R3.2 decision. A hand-built but self-consistent "all satisfied" assessment with matching identifiers would pass (H-3).
3. **Legacy state-changing controls remain in the repository, unguarded.** `power auto apply`, `thermal tune`, `settings display set|apply`, `sleep`, `shutdown` and the interactive shell's idle auto-suspend still exist and are not connected to any policy/readiness/authorization gate (H-1). They are documented as out of scope, but documentation is not a control on a real Linux host.
4. **The only "live host" gate that exists is a caller-supplied boolean.** Phase 4 `AcquisitionPolicy(allow_host_device_access=True, approval_reference="…")` is unrelated to R3.2/R3.7 objects and is not auditable (H-5).
5. **No real filesystem-security primitives.** Path containment/no-follow/TOCTOU handling is modelled only in the virtual filesystem. A real collector would need descriptor-based validation (`openat`, `O_NOFOLLOW`, `fstat` identity checks, per-component traversal), privilege separation and rate limits (H-4).
6. **Caller-controlled time.** Approval expiry and request expiry are checked against an `evaluation_time` string supplied in `ExecutionArchitectureInput`; no clock, monotonic source or trusted timestamp authority is involved (M-1).
7. **Authorization has no integrity digest.** `ExecutionAuthorization` is the only R4.0 top-level artifact without a content-derived digest; `authorization_id` is a caller-provided label (M-1).
8. **Test and static-guard coverage is uneven across milestones.** Static import-boundary tests exist for `integration`, `reporting` and the capture bundle, not for the seven R3/R4 packages (M-3). Everything was executed only on Windows (M-4).
9. **Historical documentation contains stale statements.** `docs/PROJECT_STATUS_AND_ARCHITECTURE.md` §1–§14 still describe four commits, 389 tests, uncommitted Phase 2–6 files and "Phase 7 does not exist". This is intentional append-only history but is confusing without reading §15–§36 (L-6).

---

## 3. Component inventory and dependency map

### 3.1 Package inventory (source files, AST-extracted)

| Package | Files | Role | Live/host capability |
| --- | ---: | --- | --- |
| `batteryos.acquisition_contract` | 4 | R3.1 identities, sessions, measurements, states | None (AST-confirmed) |
| `batteryos.acquisition_policy` | 5 | R3.2 allowlist/policy/approval + deterministic evaluator | None |
| `batteryos.acquisition_simulator` | 5 | R3.3 virtual filesystem + simulated reader | In-memory only |
| `batteryos.acquisition_session` | 5 | R3.4 simulated session orchestrator | In-memory only |
| `batteryos.attestation` | 6 | R3.5 synthetic evidence, digests, integrity-only validation | None |
| `batteryos.reporting` | 12 | R1/R2 reporting + R3.6 bridge + R2.3 `provenance_trust` | Explicit files only in CLIs |
| `batteryos.validation_readiness` | 11 | R3.7 10-requirement readiness assessment | None |
| `batteryos.execution` | 18 | R4.0 contracts, registry, authorization, preconditions, state machine, simulation, disabled executor, rollback, audit, report | None; real backend disabled |
| `batteryos.integration` | 8 | R2.1–R2.6 capture contract, canonical evaluation, bridges | None |
| `batteryos.benchmark` / `baseline` / `intelligence` / `policy` / `simulation` | 6/8/9/6/3 | P1/P3/P5/P6 + simulation runner | `os` in `benchmark/store.py` (file store only) |
| `batteryos.telemetry` (+ `linux_validation`, `linux_acquisition`) | 2 (+ modules) | P2 fixture validation, P4 gated read-only acquisition | `open(..., "rb")` in Phase 4 reader; blocked host trees by default |
| `batteryos.hardware` | 2 | Profile inspection | `subprocess` → `powerprofilesctl get` (read-only) |
| `batteryos.cli` / `batteryos.daemon` / `batteryos.logging` | 6/2/2 | `battery-d`, `batteryctl`, `battery-report`, `battery-capture` | Read-only host telemetry; explicit-file CLIs |
| Legacy root packages | `apps, boot, commands, config, power, sensors, settings, system, thermal, ui` | Original prototype | **State-changing commands present** (H-1) |

### 3.2 Dependency map — R3/R4 layers (AST-extracted, `batteryos.*` imports only)

```text
batteryos.execution (R4.0)
  ├─ validation_readiness (+ .models)          R3.7 assessment validation/outcome
  ├─ reporting.r3_models, reporting.r3_validation   R3.6 report re-validation
  ├─ attestation.models, attestation.validation    R3.5 bundle re-validation
  ├─ acquisition_policy.models, .validation        R3.2 decision + _timestamp_moment
  ├─ reporting.provenance_trust                    forbidden-claim checks
  ├─ immutability, telemetry.linux_validation      nested freeze, TelemetryIssue

batteryos.validation_readiness (R3.7)
  ├─ acquisition_contract, acquisition_policy, acquisition_session,
  │  acquisition_simulator.sim_models, attestation
  ├─ reporting.r3_models, reporting.r3_validation, reporting.provenance_trust
  ├─ integration.mappings, integration.validation, immutability

batteryos.reporting (R3.6 bridge modules)
  ├─ acquisition_contract, acquisition_policy.validation, acquisition_session,
  │  attestation
  └─ R1/R2 deps: baseline, benchmark.*, intelligence, policy, integration.*, immutability

batteryos.attestation (R3.5)
  ├─ acquisition_contract, acquisition_policy.validation, acquisition_session.models
  └─ integration.mappings, integration.validation, reporting.provenance_trust

batteryos.acquisition_session (R3.4)
  └─ acquisition_contract, acquisition_policy, acquisition_simulator, integration.validation

batteryos.acquisition_simulator (R3.3)
  └─ acquisition_contract, acquisition_policy

batteryos.acquisition_policy (R3.2)
  └─ acquisition_contract.validation, integration.mappings, integration.validation

batteryos.acquisition_contract (R3.1)
  └─ integration.mappings, integration.validation, reporting.provenance_trust
```

- **No cycles** were found among the `batteryos.*` packages.
- One layering wrinkle: R3.1/R3.2 contract packages import `batteryos.reporting.provenance_trust`, so a reporting module is a dependency of the contract layer (L-3).
- `pyproject.toml` registers all packages including `batteryos.execution`; `dependencies = []`; `requires-python = ">=3.10"`.

### 3.3 Test inventory relevant to R3/R4 (37 test files, 608 tests total)

| Area | Test file(s) | Focused count |
| --- | --- | ---: |
| R3.1–R3.5 | `test_acquisition_contract.py`, `test_acquisition_policy.py`, `test_acquisition_simulator.py`, `test_acquisition_simulator_session.py`, `test_attestation_evidence.py` | 15 / 11 / 12 / 9 / 8 |
| R3.6 | `test_r3_reporting_integration.py` | 7 |
| R3.7 | `test_validation_readiness.py` | 12 |
| R4.0 | `test_execution.py` | 13 |
| R2 closure / hardening | `test_r2_architecture_closure.py`, `test_integration_boundary_hardening.py`, `test_capture_bundle.py`, `test_canonical_evaluation.py`, `test_trust_aware_analysis.py`, `test_provenance_trust_boundary.py` | 102 combined (R2-family; verified exit 0 in this review) |
| Legacy / core | remaining `test_*.py` (benchmark, telemetry, policy, reporting, apps, boot, idle, etc.) | remainder of 608 |

### 3.4 Documentation inventory

`docs/` holds 27 files: milestone records (`r2-architecture-closure.md`, `r3-acquisition-contract.md`, `r3-acquisition-policy.md`, `r3-simulated-reader.md`, `r3-simulated-acquisition-sessions.md`, `r3-attestation-evidence.md`, `r3-reporting-integration.md`, `r3-validation-readiness.md`, `r4-controlled-execution-architecture.md`), design records (`r3-acquisition-readiness.md`, `linux-read-only-integration-design.md`, `transport-neutral-telemetry-architecture.md`), trust/hardening records (`provenance-trust-boundary.md`, `integration-boundary-hardening.md`, `trust-aware-analysis-apis.md`) and the append-only `PROJECT_STATUS_AND_ARCHITECTURE.md`. This review adds `architecture-closure-review.md`.

---

## 4. Data-flow overview

### 4.1 Fixture / reporting path (P1–P6, R1, R2)

```text
explicit JSON files (benchmark manifest, linux_telemetry_fixture wrapper,
capture bundle)                         [user-supplied, untrusted input]
        │
        ▼
batteryos.integration  ──► validation, provenance-trust quarantine
        │                   (rejects host_observed/trust/validation claims)
        ▼
batteryos.reporting / trust-aware analysis  ──► R1 advisory report
        │
        └─ explicit-file CLIs: battery-report, battery-capture
           (read only the named files; no discovery, no live acquisition)
```

### 4.2 Offline synthetic acquisition → readiness → execution path (R3.1–R4.0)

```text
R3.1 acquisition_contract        immutable identities/sessions/measurements
        │
R3.2 acquisition_policy          allowlist + scoped approval + decision
        │
R3.3 acquisition_simulator       in-memory virtual filesystem + reader
        │
R3.4 acquisition_session         deterministic orchestrator (cancel/deadline/partial)
        │
R3.5 attestation                 synthetic evidence bundle + SHA-256 digest +
        │                        integrity-only validation (authenticity=False)
        │
R3.6 reporting.r3_bridge         R3AcquisitionReport (report_id/report_digest)
        │
R3.7 validation_readiness        ValidationReadinessAssessment
        │                        (10 requirements → ready/not_ready/blocked/invalid)
        ▼
R4.0 execution
   ExecutionArchitectureInput {
       readiness_assessment, report, evidence_bundle, evidence_validation,
       policy_decision, execution_request, execution_plan,
       execution_authorization, evaluation_time, metadata }
        │
        ├─ validate request/plan/authorization (schema, registry, digests, claims)
        ├─ 16 preconditions  (readiness → report → evidence → policy → identity →
        │                     request/plan → action → approval → limits → timeout →
        │                     rollback → safety → real-execution boundary)
        ├─ state machine: proposed → awaiting_approval → approved →
        │                 ready_for_simulation → simulating → simulated/failed/
        │                 cancelled/expired   (or precondition_failed / cancelled /
        │                 expired earlier; `completed` explicitly unreachable)
        ├─ SimulationBackend (in-memory success/failure/timeout/cancelled)
        ├─ recovery proposal (rollback steps only; no real rollback)
        └─ sealed ExecutionReport (audit events, transitions, outcome, flags)
```

### 4.3 Execution entry-point behaviour (confirmed in `evaluator.py`)

- `evaluate_execution_preconditions()` returns `input_valid=False` for malformed input and `passed=False` for any failed precondition; `passed=True` only when input is valid and no failure classification exists.
- `evaluate_controlled_execution()` branches to: invalid report, precondition-failure report, invalid-scenario report, or the simulation report. All exceptions inside evaluation are caught and converted into an `invalid` report (`precondition.component_error`).
- The disabled real backend is never invoked on any path; the report metadata records `execution_backend: "disabled_not_invoked"` and `real_execution_performed: False`.
- The simulation backend receives only the `ExecutionRequest` and `ExecutionPlan` objects and returns a synthetic outcome. It never resolves the action ID to a command, path or OS call.

---

## 5. Trust boundaries

| ID | Boundary | What crosses it | Current enforcement | Residual risk |
| --- | --- | --- | --- | --- |
| TB-0 | Caller ↔ library API | In-memory objects / dicts | Strict schema, unknown-field rejection, nested validation, flag checks | Caller is inside the trust boundary: a Python caller can build objects directly. Not a security boundary. |
| TB-1 | Supplied artifacts ↔ `batteryos.*` | JSON/text/objects from files or callers | R2.3 claim scanning, R2.1/R2.6 hardening, R3/R4 re-validation, `max_input_bytes` before parsing | Inputs are untrusted data, but **unkeyed** digests can be recomputed by any producer (H-2). |
| TB-2 | Readiness ↔ authorization | R3.7 outcome → R4.0 precondition | Explicit separation; authorization is a distinct object bound to request+plan IDs/digests and scope | R4.0 does not recompute readiness from artifacts (H-3). |
| TB-3 | Authorization ↔ simulation | `ExecutionAuthorization` → preconditions | Status/expiry/revocation/scope/limit checks against `evaluation_time` | No content digest on the authorization (M-1); time is caller-supplied (M-1). |
| TB-4 | Simulation ↔ real execution | `SimulationBackend` / `DisabledRealExecutionBackend` | Disabled backend rejects every call; no configuration; no enable switch; `real_execution_available=False` | None inside R4.0. The boundary is process-local; importing legacy modules is a separate boundary (TB-6). |
| TB-5 | Phase 4 live gate | `/sys`, `/proc`, `/dev`, `/run` paths | `AcquisitionPolicy(allow_host_device_access, approval_reference)`; default disabled | Gate is a plain in-process dataclass unrelated to R3.2/R3.7 (H-5). |
| TB-6 | R4.0/`batteryos.*` ↔ legacy prototype | Shell/CLI commands | Documentation only | Legacy state-changing commands are reachable and unguarded (H-1); one legacy write-capable class (`settings.backlight.BacklightController`) is imported by the telemetry collector, which calls only its read method. |
| TB-7 | Repository ↔ operating system | Files, subprocess, devices | Only `batteryos.cli`/`daemon` read-only telemetry, `hardware.profile` (`powerprofilesctl get`), Phase 4 reader (gated), explicit-file CLIs | Real Linux behaviour, permissions and kernel interfaces are **unverified** (M-4). |

---

## 6. Safety invariant verification

### 6.1 Required invariants and where they are fixed

| Invariant | Required value | Enforcement mechanism (confirmed) |
| --- | --- | --- |
| `hardware_observed` | `False` | `field(default=False, init=False)` on every R3/R4 model; `_fixed_flags_json` emits it; validation scans payloads |
| `hardware_validated` | `False` | Same |
| `host_access_performed` | `False` | Same |
| `trusted_host_observation` | `False` | Same; R2.3 provenance-trust boundary rejects any `host_observed`/`trusted` claim |
| `read_only` | `True` | Same |
| `advisory_only` | `True` | Same |
| `execution_performed` | `False` | Same; R4.0 additionally re-checks via `_fixed_model_flags_valid` and the boundary precondition |
| `simulated` | `True` | Same |
| `offline_only` | `True` | Same |
| `authenticity_verified` | `False` | Same; R3.5/R3.6/R3.7/R4.0 never set it true |
| `hardware_attestation_available` | `False` | Same |
| `grants_hardware_access` | `False` | Same |
| `real_execution_available` | `False` (R4.0) | Fixed on all 15 R4.0 model classes; boundary precondition rejects any non-`False`; `DisabledRealExecutionBackend.real_execution_available` is the module constant |
| `grants_os_privileges` | `False` (R4.0) | Fixed on `ExecutionAuthorization` and `ExecutionReport`; boundary precondition rejects non-`False` |
| `real_filesystem_access_performed` | `False` | Fixed on all R4.0 models and R3.5–R3.7 report/assessment models |
| `software_readiness_only`, `separate_validation_authorization_required`, `hardware_validation_phase_authorized` | `True`, `True`, `False` respectively | Fixed on R3.7 assessment/result models |

### 6.2 Construction-time immutability evidence

- `init=False` flag declarations counted across `validation_readiness/models.py`, `attestation/models.py`, `acquisition_session/models.py`, `acquisition_simulator/sim_models.py`, `acquisition_policy/models.py`, `acquisition_contract/models.py`: **311**; **15 model classes** in `execution/models.py` declare the full flag set.
- Focused tests that explicitly attempt to override flags at construction: `test_execution.py::test_safety_flags_cannot_be_overridden_on_any_model`, `test_validation_readiness.py::test_fixed_safety_flags_cannot_be_overridden_at_construction`.
- Focused tests that reject forged/truthy trust claims: `test_execution.py::test_forged_flags_privilege_claims_real_mode_and_disabled_executor`, `test_validation_readiness.py::test_forged_safety_authenticity_and_hardware_claims_fail_closed`, plus R2.3/R2.6 tests.

### 6.3 Invariant gaps found

- **No invariant was found to be mutable through any public API.** Dataclass fields with `init=False` still allow `object.__setattr__` from Python code; a caller with arbitrary code execution can subvert any in-process check. This is inherent to a library, not a defect, but it means R4.0's boundary is a *design* boundary, not a sandbox (TB-0).
- **Serialized-output preservation is tested** for request, plan, report and the R3.7 assessment; the remaining `*_to_json` helpers are thin `json.dumps` wrappers over `to_dict()` and inherit the flags.

### 6.4 Real-execution boundary verification (Confirmed)

- `disabled_executor.py` defines `ExecutionBackendProtocol` and `DisabledRealExecutionBackend` only. The class has no `__init__` parameters, no environment lookup, no `enable`/`dry_run`/`allow_real` field, and `execute(*args, **kwargs)` ignores its arguments and returns a rejection.
- `evaluator.py` never imports or calls any executor; metadata records `"execution_backend": "disabled_not_invoked"`.
- `state_machine.py` rejects `completed` with `state.real_execution_completion_disabled` before consulting the transition table, and `completed` has no inbound edge.
- AST audit: no `os`, `subprocess`, `socket`, `ssl`, `http`, `urllib`, `pathlib`, `shutil`, `ctypes`, `importlib`, `pickle` or `tempfile` import in any R3/R4 module (54 files, 0 hits).

---

## 7. Confirmed capabilities versus simulated capabilities

### 7.1 Confirmed capabilities (executable today, offline)

| Capability | Package | Evidence |
| --- | --- | --- |
| Immutable acquisition schema, strict validation, canonical JSON | R3.1 | 15 focused tests |
| Policy allowlist, denied interfaces, scoped approval, deterministic decisions | R3.2 | 11 focused tests |
| Virtual filesystem with symlink/race/generation semantics and containment rules | R3.3 | 12 focused tests |
| Deterministic session orchestration with cancellation, deadline, partial/empty states | R3.4 | 9 focused tests |
| Synthetic evidence bundles, SHA-256 integrity digests, claim-to-evidence traceability | R3.5 | 8 focused tests |
| Deterministic R3 report with IDs/digests and strict unknown-field validation | R3.6 | 7 focused tests |
| 10-requirement readiness assessment over R3.1–R3.6 artifacts | R3.7 | 12 focused tests |
| R4.0 request/plan/authorization contracts, action registry, 16 preconditions, state machine, deterministic simulation, recovery proposals, audit events, sealed reports | R4.0 | 13 focused tests |
| Fixture-only capture bundle, canonical evaluation, trust-aware analysis, explicit-file CLIs | R2 | 102 tests (exit 0, verified in this review) |
| Read-only telemetry collection/benchmarking on Linux hosts (`battery-d`/`batteryctl`) | P1, legacy core | software-tested only; Linux behaviour unverified |

### 7.2 Simulated or modelled only (not real)

| Modelled capability | Reality |
| --- | --- |
| Secure file reads, symlink/TOCTOU handling | Virtual filesystem only; no `openat`/`O_NOFOLLOW`/`fstat` implementation |
| Attestation | Integrity digest comparison only; `authenticity_verified=False`; no keys, TPM, CA or signatures |
| Host observation | Always `False`; no collector feeds R3 artifacts |
| Execution | Simulation outcomes only; `execution_performed=False`; `completed` unreachable |
| Rollback/recovery | Descriptive steps and proposals; no rollback executed, no post-rollback verification performed |
| Approval / authorization | Offline metadata objects; no identity verification, no signature, no trusted clock |
| Time | Caller-supplied ISO-8601 strings; no wall clock read |
| Resource limits | Enforced in-process on sizes/counts; no OS resource isolation |

---

## 8. Findings by severity

### 8.1 Critical

**None confirmed inside the reviewed R0–R4.0 code.** No live acquisition, execution, privilege, network, subprocess or hardware path was found in the `batteryos.*` R1–R4 packages, and no safety invariant is mutable through any public constructor or validator.

The legacy controls in H-1 are rated **High** rather than Critical only because they live in the legacy prototype, are documented as out of scope, and no `batteryos.*` code path invokes their write operations. One nuance keeps this below Critical but must be recorded: `batteryos.telemetry.collector` imports the legacy `settings.backlight.BacklightController` and calls only its `read_percent()` method, so the class that also contains `set_percent()` (a `/sys/class/backlight` write) is loaded into the read-only telemetry process. They become Critical the moment a validation image or operator session can invoke the legacy shell/CLI (`shell/main.py`) or the legacy command registry on a real Linux host. No such session was run or authorized in this review.

### 8.2 High

#### H-1 — Legacy state-changing commands remain present and unguarded (Confirmed)

**Evidence**

- `boot/sleep.py` runs `["systemctl", "suspend"]`; `boot/shutdown.py` runs `["systemctl", "poweroff"]` through `subprocess.run`.
- `thermal/manager.py` invokes `powerprofilesctl` (write path) via its runner; `settings/backlight.py` writes `brightness_path.write_text(...)` under `/sys/class/backlight/<device>/brightness`.
- `shell/commands.py` registers handlers (`handle_shutdown`, power/thermal/display/idle commands); `commands/registry.py` maps `"shutdown"`; `shell/help.py` advertises `power auto apply`, `thermal tune`, `settings display set|apply`, `shutdown`.
- `shell/main.py:56-59` auto-sleeps when the interactive idle timeout expires.
- No `batteryos.*` code calls the legacy write operations, and nothing gates them. **Nuance (confirmed):** `src/batteryos/telemetry/collector.py:8` imports `BacklightController` from `settings/backlight.py` and only calls `read_percent()`; the same class holds `set_percent()`, which writes brightness. `sensors/battery.py`, `sensors/telemetry.py` and `thermal/monitor.py` (also imported by the collector) contain no write or subprocess operations.

**Impact**

On a real Linux host, the legacy entry points can change power profiles, write sysfs brightness, suspend or power off with no R3/R4 gate. Documentation is not an enforcement mechanism.

**Recommendation before any live validation**

1. Quarantine the legacy state-changing modules in validation builds (e.g., move them behind a non-installed namespace or refuse to run when a validation environment marker is present), or exclude legacy entry points from the validation image and checklist.
2. Add a test that fails if legacy write paths (`/sys/class/backlight` writes, `systemctl suspend|poweroff`, `powerprofilesctl set`) are importable from any installed console script used during validation.
3. Record in the validation plan that the only permitted entry points are the explicitly listed read-only commands.

#### H-2 — No authenticated provenance; all digests are unkeyed (Confirmed, documented limitation)

**Evidence**

- `batteryos/execution/canonical.py` `_digest()` = SHA-256 over canonical compact JSON; the same construction is used by `reporting/r3_canonical.py`, `validation_readiness/canonical.py`, `attestation` and `acquisition_*`.
- R3.5 validation verifies `actual_digest == expected_digest` and sets `authenticity_verified=False`; R4.0 validation recomputes digests from content.
- No key, HMAC, signature, certificate, TPM or producer identity exists anywhere in the repository.

**Impact**

Any actor able to create or modify artifacts can recompute every digest and produce a fully consistent chain, including a `ready_for_future_validation` assessment and an `approved` authorization. Digest verification detects accidental corruption and naive edits only. It cannot establish who produced the evidence, report, readiness assessment or approval.

**Recommendation**

Define a producer-authentication envelope (HMAC-SHA-256 or detached signature over the canonical digest) with keys held outside the artifact directory; bind producer identity, key ID and algorithm into the artifact; specify rotation, revocation and verification failure semantics; verify at ingestion in every consumer. Until then, no report should be described as "trusted" or "authenticated".

#### H-3 — R4.0 accepts asserted readiness without recomputing it (Confirmed)

**Evidence**

- `execution/preconditions.py` imports `validate_validation_readiness_assessment`, `ValidationReadinessAssessment` and `OUTCOME_READY`; it validates the assessment, then checks `readiness_model.outcome == OUTCOME_READY and readiness_model.ready is True`.
- `validation_readiness/validation.py::validate_validation_readiness_assessment()` re-checks internal consistency (for example `determine_outcome(statuses, failures)` must match the recorded `outcome`; `ready` must match `outcome`; `component_ready` must match `ready`) and recomputes the assessment digest, but it never calls `assess_validation_readiness()` and therefore never re-derives the ten requirement statuses from the supplied R3.6 report, R3.5 bundle/validation, R3.4 result, R3.2 decision or R3.1 session.
- R4.0 does not call `assess_validation_readiness()` either.
- R3.7's own report↔evidence cross-check (`validation_readiness/adapters.py:1938-1961`, comparing `report.evidence_summary` against supplied evidence artifacts and claim traces) therefore does not run at R4.0 evaluation time.

**Impact**

A hand-constructed `ValidationReadinessAssessment` whose ten requirements are all `satisfied`, whose `outcome`/`ready` are consistent and whose identifiers/digest match the request would satisfy the readiness preconditions, provided the supplied R3.6 report is structurally valid, the R3.5 bundle re-validates, and the R3.2 decision says allowed. The "fail-closed over real R3.1–R3.6 artifacts" property holds only if the assessment was produced by the R3.7 evaluator; it is not independently enforced by R4.0.

**Recommendation**

In R4.0 precondition `precondition.readiness_ready` (or in a hardening milestone before live validation), re-run `assess_validation_readiness()` over the supplied artifacts and require the recomputed `outcome` and `assessment_digest` to equal the supplied assessment, or drop the assessment as an input and compute it inside R4.0. Add an adversarial test with a synthesized self-consistent assessment over inconsistent or non-ready artifacts.

#### H-4 — Real filesystem-security controls are modelled, not implemented (Confirmed)

**Evidence**

- R3.3 (`acquisition_simulator`) implements path containment, no-follow and race semantics on an in-memory virtual filesystem only.
- The only real reader, `telemetry/linux_acquisition/attributes.py`, gates on `posixpath.normpath`-style path prefixes and `os.path.realpath`/`os.path.commonpath`, then opens with `open(candidate_real, "rb")`. There is no `os.open` with `O_NOFOLLOW`, no per-component `openat` traversal, no `fstat` inode/device comparison between the validated path and the opened descriptor, and no privilege separation.

**Impact**

A TOCTOU window exists between `realpath` containment verification and `open()`, and symlink substitution after validation is not defended. This is acceptable for a disabled Phase 4 path on a development machine, but it is not safe for live acquisition of `/sys` on the target laptop.

**Recommendation**

Before any live acquisition: implement descriptor-based traversal (`openat`/`O_NOFOLLOW|O_CLOEXEC` per component, `fstat` identity checks against the approved root), read only from the already-open descriptor with byte bounds, run the collector as a separate least-privilege process, and add race tests against a real read-only fixture tree.

#### H-5 — The existing live-host gate is a caller-supplied boolean (Confirmed)

**Evidence**

- `telemetry/linux_acquisition/config.py` defines `AcquisitionPolicy(allow_host_device_access: bool = False, approval_reference: str | None = None)`; `host_access_approved()` returns `True` when the flag is `True` and `approval_reference` is a non-empty string.
- `attributes.py` blocks `/sys`, `/proc`, `/dev`, `/run`, `/var/run` only when `host_access_approved()` is `False`; `capture_once(..., policy: AcquisitionPolicy | None = None)` accepts this object directly.
- No code links this object to R3.2 `Approval`/`AcquisitionPolicyDecision`, R3.7 readiness or any R4.0 authorization.

**Impact**

If a later milestone reuses Phase 4 for live acquisition, one constructor argument plus any non-empty string unlocks protected host trees, bypassing the entire R3.2/R3.7/R4.0 chain.

**Recommendation**

Do not reuse the Phase 4 boolean gate for live acquisition. Define a live-acquisition authorization object derived from the (reviewed) R3.2 policy decision and R3.7 readiness, requiring recorded approval identity, scope and expiry, and make the gate's evaluation auditable.

### 8.3 Medium

#### M-1 — `ExecutionAuthorization` has no content digest, and time is entirely caller-supplied (Confirmed)

**Evidence**

- `execution/models.py::ExecutionAuthorization` carries `authorization_id`, request/plan bindings, scope, `max_actions`, status, `issued_by`, `created_at`, `valid_from`, `expires_at`, revocation fields and metadata — but no digest. `builders.build_execution_authorization()` accepts `authorization_id` as a caller string; `validation.py` validates it as an identifier only. `canonical.py` defines digests for request, plan, rollback plan, result, report and audit event, but not for authorization.
- `authorization.py` compares `valid_from`/`expires_at` with `_timestamp_moment(evaluation_time)` where `evaluation_time` comes from `ExecutionArchitectureInput`. `preconditions.py` compares `evaluation_time` with `request.created_at` and `request.expires_at`. `authorization.created_at` (issue time) is never compared with `evaluation_time`, and no clock is read.

**Impact**

Approval content (scope, limits, status, revocation) can be edited or created without any integrity signal, and an approval can be evaluated at whatever "now" the caller supplies (including a future-dated issue time or a time before revocation). For an offline simulation this is acceptable; for any future enforcement it is not.

**Recommendation**

Seal `ExecutionAuthorization` with a canonical digest/ID like request/plan/report; require `authorization.created_at <= evaluation_time`; obtain `evaluation_time` from a single trusted source per evaluation and record its provenance in the report; require an approval-consumption record in any future live phase.

#### M-2 — R4.0 does not directly cross-check the R3.6 report's evidence/session summaries against the supplied R3.5/R3.4 artifacts (Confirmed)

**Evidence**

- `preconditions.py` compares request↔readiness traceability, request↔report, request↔bundle, request↔policy decision, and checks that the report's `policy_summary.decisions` contains an allowed decision for `request.policy_request_id`.
- It does not inspect `report.evidence_summary.bundle_id`, `.actual_digest`, `.integrity_verified`, `report.session_summary` or `report.measurement_summaries` against the supplied `evidence_bundle`, `evidence_validation` or session artifacts. Those checks exist only inside the R3.7 adapter (`adapters.py:1938-1961`) and R3.6 report validation, and therefore apply transitively only if the R3.7 assessment was honestly produced (see H-3).

**Impact**

A report whose evidence summary or session summary disagrees with the supplied artifacts is not rejected by R4.0 itself, weakening the "traceable through every layer" claim at the execution boundary.

**Recommendation**

Add precondition checks comparing `report.evidence_summary` (bundle id, expected/actual digest, integrity/classification) and `report.session_summary` with the supplied R3.5 bundle/validation and R3.4 session, or resolve H-3 by re-running R3.7.

#### M-3 — No automated static import-boundary test for the R3/R4 packages (Confirmed)

**Evidence**

- AST-based static boundary tests exist in `tests/test_capture_bundle.py` (line ~951), `tests/test_integration_boundary_hardening.py` (`test_static_no_host_control_or_network_imports_in_new_helpers`, line 996) and `tests/test_r2_architecture_closure.py` (`test_static_architecture_boundaries_remain_closed`, line 270). All three cover only `batteryos.integration` / `batteryos.reporting` (and the capture-bundle helpers).
- No committed test performs this check for `acquisition_contract`, `acquisition_policy`, `acquisition_simulator`, `acquisition_session`, `attestation`, `validation_readiness` or `execution`. Their boundary evidence is the per-milestone ad-hoc audit recorded in documentation.

**Impact**

A future change importing `os`/`pathlib`/`subprocess` into an R3/R4 module would not fail the test suite.

**Recommendation**

Add one AST test covering all seven packages against a forbidden-import set (`os`, `subprocess`, `socket`, `ssl`, `http`, `urllib`, `pathlib`, `shutil`, `ctypes`, `importlib`, `pickle`, `tempfile`) plus legacy root packages. This review's one-off audit (54 files, 0 hits) can serve as the specification.

#### M-4 — All verification ran on Windows with one Python version; POSIX/Linux semantics unverified (Confirmed environment, Assumed risk)

**Evidence**

- `python -m unittest discover` was executed on Windows with Python 3.14.3; result `OK (skipped=1)`, where the skipped test is symlink creation. `pyproject.toml` declares `requires-python = ">=3.10"`; no other interpreter or OS was exercised.
- POSIX-sensitive code exists: `posixpath.normpath` host-path gating, `os.path.realpath`/`commonpath`/`normcase` containment, symlink handling in Phase 4, `powerprofilesctl` availability in `batteryos.hardware.profile`, `/sys` and `/proc` readers in the telemetry collector, and file-permission assumptions for logs.

**Impact**

Linux-specific behaviour — path canonicalisation, case sensitivity, symlink race handling, permission-denied errors, missing sysfs attributes, `powerprofilesctl` absence — has never been executed. The single skipped test path is unexercised everywhere.

**Recommendation**

Before relying on any live result, run the suite on the target Linux distribution under the declared Python versions, exercise the symlink test, and record interpreter/OS in the validation report.

#### M-5 — No temporal binding between upstream artifacts and the request (Confirmed)

**Evidence**

- R4.0 checks `evaluation_time` against `request.created_at`/`request.expires_at` and `authorization.valid_from`/`expires_at`. It does not compare R3.7/R3.6/R3.5/R3.2 artifact timestamps with the request, nor require that the R3.7 assessment and R3.6 report predate the request.
- R3.7 itself checks timestamp consistency among its inputs, but that result is carried as an assessment outcome rather than re-derived at R4.0.

**Impact**

An execution request can reference an assessment/report whose creation time is after the request, or approvals issued before the evidence existed; nothing at the execution layer flags this.

**Recommendation**

Add ordering preconditions (evidence ≤ report ≤ readiness ≤ request `created_at` ≤ authorization `created_at` ≤ `evaluation_time`) with explicit reason codes, after fixing H-3 and M-1.

### 8.4 Low

| ID | Finding | Evidence | Recommendation | Status |
| --- | --- | --- | --- | --- |
| L-1 | Unreachable statement in precondition evaluator | `execution/preconditions.py:594` has `return True` after the function's final `return ExecutionPreconditionResult(...)`; the validated result object is returned earlier | Remove the dead line; cosmetic only | Confirmed |
| L-2 | `expired` state is overloaded | Simulation timeout maps to `STATE_EXPIRED`, the same terminal state used for approval/request expiry (`evaluator.py` `_simulation_report` mapping; `state_machine.VALID_TRANSITIONS`); only `outcome_classification`/reason codes distinguish them | Add a dedicated `timed_out` state or document the overload in the state-machine table | Confirmed |
| L-3 | Contract layer depends on the reporting package | R3.1/R3.2 modules import `batteryos.reporting.provenance_trust`; R3.6 modules live inside `batteryos.reporting`, which also imports R3.1–R3.5 (no cycle, but uneven layering) | Consider moving `provenance_trust` to a neutral module, or document the dependency direction | Confirmed |
| L-4 | `DisabledExecutionResult.attempted_real_execution` is a constant marker | `models.py:919` fixes it `True` for every `execute()` call regardless of arguments | Rename or document as a static rejection marker; no behavioural impact | Confirmed |
| L-5 | Two different `AcquisitionPolicy` classes | R3.2 `batteryos.acquisition_policy.models.AcquisitionPolicy` (allowlist/policy data) vs Phase 4 `batteryos.telemetry.linux_acquisition.config.AcquisitionPolicy` (live-host gate) | Rename one (e.g. `Phase4HostAccessPolicy`) before any integration work | Confirmed |
| L-6 | Stale historical statements in status document and README | `PROJECT_STATUS_AND_ARCHITECTURE.md` §1–§14 report 389 tests, four commits, uncommitted Phases 2–6 and "Phase 7 does not exist"; README line 43 quotes the R3.1 count (536) before the current 608 | Add a visible "historical snapshot" banner at §1 and cross-reference §36 (append-only history must not be rewritten) | Confirmed |
| L-7 | Repository hygiene gaps | No `LICENSE`, no CI workflow (`.github/` absent), no lint/type configuration; `requires-python>=3.10` but only 3.14.3 exercised; read-only `subprocess` (`powerprofilesctl get`) exists in `batteryos.hardware.profile`, so "no subprocess" claims must be scoped to the R3/R4 packages | Add a licence, CI matrix on Linux/Windows, and state the subprocess scope in the audit claim | Confirmed |
| L-8 | R3.7/R4.0 have no CLI entry point | Only library APIs (`assess_validation_readiness`, `evaluate_controlled_execution`) | For the future validation phase, add explicit, approval-gated CLI wrappers that only read named artifacts and write reports, never execute | Confirmed |

### 8.5 Informational

| ID | Observation |
| --- | --- |
| I-1 | Full suite: **608 tests, OK (skipped=1), exit 0** on the reviewed baseline; R4.0 focused 13 tests; R3.7 focused 12 tests; R2-family six files 102 tests, exit 0. |
| I-2 | Static boundary evidence: AST audit of 54 R3/R4 modules → 0 forbidden imports; whole-`src` grep confirms `subprocess` only in `hardware/profile.py` and `os` only in `benchmark/store.py`, `logging/events.py`, `telemetry/linux_acquisition/attributes.py`. |
| I-3 | Determinism is covered by repeated-run tests (`test_execution.py::test_resource_limits_and_repeated_deterministic_run`, `test_validation_readiness.py::test_fully_consistent_real_r31_r36_ready_serialization_and_determinism`). No non-deterministic ordering (dict/set iteration, timestamps) was found in canonical payloads; `created_at` is an explicit input. |
| I-4 | R4.0 action registry is finite (4 conceptual actions) with fixed targets, scopes, discrete parameters, risk and reversibility; no action maps to a command, path or OS hook. |
| I-5 | `state_machine.transition_table_to_dict()` exposes the transition table for inspection; `InvalidExecutionTransition` carries a reason code and classification. |
| I-6 | `project_structure.txt` includes `execution/` and `r4-controlled-execution-architecture.md`; the header records "Reconciled through R2.7; current milestone R4.0". |
| I-7 | Documentation is consistent on the central claim: R3.7 readiness is software-only and R4.0 is simulation-only with `real_execution_available=False`; no document claims production readiness or Linux/hardware validation. |
| I-8 | Resource limits are declared and validated: `ExecutionLimits` (4 actions/request, 16 parameters, 256-char parameter strings, 4096 metadata bytes, 64 audit events, 16 transitions, 8 rollback steps, 128 issues, 0.1–300 s timeout, 65,536 report bytes, 131,072 input bytes) and R3.7/R3.6 equivalents. |

---

## 9. Confirmed findings versus unverified offline assumptions

### 9.1 Confirmed from the repository (reproducible offline)

- Repository state, clean tree, baseline `9ef9b511…`, `main` == `origin/main`.
- Full test suite result and counts; focused test names and coverage areas.
- Absence of forbidden imports in the seven R3/R4 packages; presence of `subprocess`/`os`/sysfs writes only in the locations listed in §1.2 and H-1.
- Fixed safety flags across all R3/R4 models; validation-side flag and claim checks.
- State machine transition table; `completed` unreachability; illegal-transition behaviour.
- Precondition list and evaluation order; behaviour on missing/pending/denied/expired/revoked/mismatched approvals; failure classification mapping.
- Absence of execution authorisation digest; absence of trusted clock; `evaluation_time` provenance.
- R4.0 does not call `assess_validation_readiness()`; R3.7 validation does not re-derive requirement statuses.
- Legacy state-changing code paths and their reachability from the legacy shell/CLI.
- Phase 4 live-host gate implementation (`AcquisitionPolicy` boolean + `approval_reference`).
- Documentation claims and their consistency with code for the reviewed scope.

### 9.2 Assumed — cannot be verified offline

| Assumption | Why unverifiable here | What would verify it |
| --- | --- | --- |
| Linux sysfs/procfs interface names, units and availability on the target laptop | No Linux host was accessed | Read-only inventory on the target Linux machine |
| `powerprofilesctl` presence and read-only `get` behaviour on target | No Linux host accessed | Read-only command capture on target |
| Path canonicalisation and symlink behaviour of `/sys/class/power_supply` on target | Windows-only testing | Linux run of path-gating and containment tests |
| Real-time behaviour of absence/permission errors on sysfs reads | Requires Linux permissions | Linux read-only probe with unprivileged user |
| Behaviour under the declared minimum Python (3.10/3.11/3.12/3.13) | Only 3.14.3 exercised | CI matrix |
| Real-world timing/energy behaviour of any proposed policy | All outcomes synthetic | Controlled measurement, explicitly out of R4.0 scope |
| Whether the operator's validation image contains legacy entry points | Not inspected (no image built/run) | Image manifest review |
| Resistance of any future real collector to hostile local filesystem state | No real collector exists | Dedicated security review and race tests on Linux |

---

## 10. Linux compatibility questions (to answer on a real, separately authorized host)

These are questions, not findings. None was tested; no Linux host was accessed.

### 10.1 Environment and interpreter

1. Which Python minor version is installed (3.10–3.14)? Does the full 608-test suite pass, including the symlink test that is skipped on Windows?
2. Does `python -m unittest discover` pass with an unprivileged user and with `/sys` restrictions in place?
3. Are there locale/encoding differences in reading sysfs text files (UTF-8 expectations, trailing newlines, `\x00` padding)?
4. Does `batteryctl profile` behave acceptably when `powerprofilesctl` is absent, present but restricted, or returns an error?

### 10.2 Telemetry interfaces

5. Which `/sys/class/power_supply/*` entries exist (battery, AC), and do `type`, `status`, `capacity`, `energy_now`, `power_now`, `voltage_now` expose the units the collector assumes?
6. Are `energy_full`/`charge_full` present; what happens when only charge-based units exist (µAh/µV) rather than energy-based?
7. Which `/sys/devices/system/cpu/...` and `/sys/class/thermal/thermal_zone*` nodes are readable without root; which are permission-denied?
8. Are Wi-Fi/backlight attributes present and readable, and do they require privileges?
9. Does the collector emit explicit `null`/unavailable states with per-source errors on a real host, as tests assume?

### 10.3 Path, permission and symlink behaviour

10. Does the Phase 4 host-path normalisation (`posixpath.normpath` + prefix list) block all intended host trees under Linux, including `/sys` symlink aliases and `/dev/disk/by-*` style paths?
11. Do `os.path.realpath` and `os.path.commonpath` behave as expected on `/sys` (which contains symlinks and device links)? Confirm the comparison remains valid when the source root itself is a symlink.
12. What errors occur on unreadable attributes, and are they reported as unavailable rather than crashing collection?
13. Does the benchmark/state directory respect `XDG_STATE_HOME` and create files with acceptable permissions?

### 10.4 Platform assumptions in R3/R4 (expected platform-independent, unverified on Linux)

14. Do all R3/R4 canonical payloads serialise identically on Linux (no locale-dependent float formatting, no filesystem-dependent ordering)? The code uses `json.dumps(..., sort_keys=True, ensure_ascii=True)`, so this is expected but untested.
15. Is there any accidental dependency on Windows path handling or case-insensitive comparison in R3/R4 (`os`/`pathlib` are not imported there, so this is expected to be clean)?
16. Do the explicit-file CLIs (`battery-report`, `battery-capture`) resolve relative paths and reject protected paths as tested on Windows?

### 10.5 Image and packaging

17. What exactly is installed in the validation environment (console scripts, legacy modules)? Are legacy state-changing modules present and importable?
18. Does the MX USB persistence/boot configuration remain unmodified as required?

---

## 11. Requirements for future authenticated evidence

The current chain proves arithmetic consistency only. Any future evidence allowed to influence a real decision must add:

1. **Producer identity and signing.** HMAC-SHA-256 (shared key, symmetric deployments) or detached Ed25519/RSA signatures over the canonical digest. Key identifier and algorithm recorded inside the artifact; keys held outside the artifact directory and never shipped in artifacts.
2. **Trust store and key lifecycle.** Explicit list of trusted producer keys/identities, rotation and revocation procedure, and fail-closed behaviour on unknown, expired or revoked keys.
3. **Binding to the evaluated context.** Signed artifacts bind session ID, device/source identity, measurement window, host identity (where permitted), tool/version, and the digest of all inputs. Replay across sessions must be detectable (nonce/session binding).
4. **Integrity plus authenticity separation in the schema.** Keep `integrity_verified` and `authenticity_verified` distinct; only a verified signature may set authenticity true, and only a reviewed policy may set `trusted_host_observation`.
5. **Attestation of the acquisition path.** For hardware-trust claims: measured boot / TPM quote or equivalent, plus a stated threat model describing what an attacker with root on the host could still forge.
6. **Verification on ingestion and on re-validation.** Every consumer (R3.6 report, R3.7 readiness, R4.0 preconditions) verifies signatures before schema checks, and a verification failure is classified separately from a structural error.
7. **Explicit downgrade policy.** A deployment unable to verify signatures fails closed for decisions, or marks evidence `unauthenticated` and refuses readiness/authorization.
8. **Clock and timestamp authority.** Signed timestamps from a trusted source, or a documented trusted local clock model, to support expiry and ordering checks (see M-1/M-5).

---

## 12. Requirements for any future execution backend

R4.0 correctly provides no real backend. If a separately authorized live-execution phase is ever proposed, a new design and review must supply at least:

1. **Explicit decision on scope.** What may change (power profile, brightness, sampling interval, thermal policy), on which exact target, through which reviewed interface, and what is permanently out of scope (firmware, bootloader, kernel parameters, services, battery charging limits).
2. **Least privilege and separation.** A small privileged helper (or narrowly scoped polkit/D-Bus interface) that accepts only validated, enumerated requests; the decision engine runs unprivileged and cannot invoke arbitrary commands.
3. **No executable/command/shell parameter anywhere.** Action IDs map to closed implementations; parameters are discrete and range-checked; no user-supplied strings reach an exec, path or config write.
4. **Pre-execution re-verification.** Re-check readiness, policy, authorization, approval state (including fresh revocation check), target identity, resource limits and current system state immediately before acting, not only at request time.
5. **Trusted time and authorization freshness.** Daemon clock, bounded approval lifetime, single-use approval consumption, explicit denial on clock anomalies.
6. **Real rollback with verification.** Implement, test and drill the actual reversal for each action; record pre-state, post-state and verification result; define failure semantics when rollback itself fails (and refuse irreversible actions outright).
7. **Transactional behaviour and idempotence.** Detect partial application; retry or roll back deterministically; never report success without post-condition confirmation.
8. **Human approval separated from readiness.** No automatic transition from "ready" to "executed"; approvals bound to exact plan digest and target state.
9. **Audit with authenticated records.** Append-only, signed audit log outside the control of the unprivileged component; record who approved, what was checked, what changed, and verification results.
10. **Containment and blast-radius limits.** Rate limits, per-session caps, target allowlist enforced in the privileged component (not only in the Python layer), and a documented kill switch.
11. **Adversarial testing on the target OS.** Permission errors, missing interfaces, concurrent modification, interrupted execution, and a rehearsal plan on a non-critical machine.
12. **Removal or quarantine of the legacy unguarded controls** (or a guarantee that they are absent from the validation/execution image, H-1).

---

## 13. Prioritized blockers before real-world validation

Ordered by "what must be true before the next step can be safely attempted". Each blocker maps to a gated stage in §14.

| Priority | Blocker | Finding | Required action | Gate it blocks |
| --- | --- | --- | --- | --- |
| 1 | Legacy state-changing commands are present and unguarded | H-1 | Quarantine/exclude legacy modules (or at minimum split read-only readers from write methods such as `BacklightController.set_percent`); add a test that they are unreachable from validation entry points; list permitted commands in the validation plan | Gate 1 (any live host session) |
| 2 | Linux behaviour never executed | M-4, M-3 | Run the suite on the target Linux/Python versions (including symlink test); add the automated R3/R4 static import-boundary test | Gate 1 (inventory) and Gate 2 |
| 3 | Digests are unkeyed; no producer identity | H-2 | Design and implement signed/HMAC-authenticated evidence envelope with key management; fail-closed on unverifiable artifacts | Gate 3 (any evidence that influences a decision) |
| 4 | Readiness accepted without recomputation; report↔bundle summaries not re-checked | H-3, M-2 | Re-run `assess_validation_readiness()` at the execution boundary (or drop the supplied assessment); add summary cross-checks; add adversarial test | Gate 3 / Gate 4 |
| 5 | Phase 4 live-host gate is a boolean | H-5 | Replace with an authorization object derived from reviewed policy/approval and readiness; do not accept a caller boolean | Gate 2 (if Phase 4 is reused) |
| 6 | No real filesystem-security primitives | H-4 | Descriptor-based traversal, no-follow, identity checks, privilege separation, race tests | Gate 3 (live acquisition implementation) |
| 7 | Authorization unsigned; time caller-supplied; no upstream/request ordering | M-1, M-5 | Seal authorization; trusted clock/evaluation-time provenance; ordering preconditions | Gate 4 (execution-enforcement design) |
| 8 | Documentation hygiene and repository metadata | L-6, L-7 | Historical banner in status doc; licence; CI matrix | Parallel / non-blocking (Gate 1 quality criteria) |

No blocker requires modifying R0–R4.0 code as part of this review; each is a follow-up milestone. Items 1 and 2 should be closed before any Linux host session at all, even a read-only inventory, because the legacy controls are reachable on that host.

---

## 14. Staged, approval-gated future validation plan

Nothing in this plan is authorized by this review. Each gate requires a separate explicit human approval recorded in the repository before the next stage starts. No stage may be skipped. The default state for every stage is "not authorized".

### Stage 0 — Offline closure (the current state)

- **Scope:** offline only; no host access.
- **Allowed:** code/test/doc work on the existing fixture and synthetic layers; running the offline suite.
- **Forbidden:** Linux host access, hardware access, USB/devices, any power/system control, enabling any executor.
- **Entry:** none (complete for R0–R4.0 as of this review).
- **Exit criteria:** this review accepted; blockers 1 and 2 scheduled.

### Gate 1 — Approval to prepare a read-only environment inventory

- **Preconditions:** H-1 quarantine plan approved and implemented, or explicitly scoped out by an approved image manifest; Linux test run performed (M-4) and the R3/R4 static boundary test added (M-3); named approver and target machine identified; confirmation that the machine has a recovery path.
- **Stage 1 actions (read-only, no writes):** record OS/kernel/arch and Python version; list `/sys/class/power_supply`; dump named attributes read-only; `powerprofilesctl get`; list thermal zones; note permissions; run the offline test suite on that machine. The existing `scripts/validate_linux_hardware.py` (read-only inventory, refuses to overwrite an existing output file) is the candidate tool and must be reviewed as part of this gate.
- **Explicitly forbidden:** any write to sysfs/procfs/dev; any `systemctl`; any profile/brightness change; any legacy shell command; any network access; device enumeration beyond the named paths.
- **Outputs:** inventory record with tool versions, commands run, observed values and errors; answers to the §10 questions.
- **Exit criteria:** inventory reviewed; no unexpected interfaces; no writes occurred (verified by before/after comparison of the named paths).

### Gate 2 — Approval for a bounded, read-only telemetry session (no acquisition contract, no execution)

- **Preconditions:** Gate 1 closed; `battery-d`/`batteryctl` read-only path verified on that machine; legacy controls confirmed unreachable; explicit time box and command list approved.
- **Stage 2 actions:** run only the named read-only telemetry/benchmark commands for a bounded period; capture outputs; stop on any anomaly.
- **Forbidden:** all state-changing commands; any R3/R4 evaluation claiming host observation; any execution.
- **Outputs:** telemetry samples/report clearly labelled as collected by an unprivileged read-only process; discrepancies versus fixture expectations.
- **Exit criteria:** telemetry is complete and honest (missing values reported as missing); no unexpected writes; platform questions answered.

### Gate 3 — Approval to design (not implement) a gated live acquisition path

- **Preconditions:** Gate 2 closed; designs for H-2 (authentication), H-4 (real filesystem protections) and H-5 (gate replacement) reviewed and accepted; explicit statement of which paths will be read and why.
- **Stage 3 actions:** produce a design document for the real collector: descriptor-based traversal, least-privilege process, signed evidence, denial semantics, rate limits, test plan against a disposable read-only fixture.
- **Forbidden:** implementing or running any collector against `/sys`; writing outside the repository; any execution.
- **Outputs:** reviewed design + threat model + test plan.
- **Exit criteria:** design approved by a named reviewer; no live-path code merged yet.

### Gate 4 — Approval to implement and test the gated live read-only collector (no execution)

- **Preconditions:** Gate 3 closed; H-3/M-2 (readiness recomputation) and M-1/M-5 (authorization sealing/time) scheduled; authenticated-evidence implementation available; test machine identified as non-critical with a recovery path.
- **Stage 4 actions:** implement collector and evidence signing; run race/negative tests; execute a bounded read-only acquisition producing signed evidence whose host-origin semantics are declared by policy (not silently promoted).
- **Forbidden:** any power/system control; any execution backend work; any hardware-validation claim from a single run.
- **Outputs:** signed evidence bundle, report, readiness assessment, and a review of differences from fixtures.
- **Exit criteria:** evidence verifies with the trust store; failures fail closed; no unexpected host change.

### Gate 5 — Approval to design a live execution backend (design only)

- **Preconditions:** Gate 4 closed; all High/Medium findings closed or explicitly accepted with rationale; a new threat model and least-privilege architecture approved; rollback implementation and drill plan approved.
- **Stage 5 actions:** design review only, covering §12 requirements; no implementation against the host.
- **Forbidden:** implementing/executing real controls; enabling anything in R4.0.
- **Exit criteria:** design approved; separate implementation and rehearsal approvals required before any real control change.

### Gate 6 — Rehearsal on a non-critical machine (only if Gate 5 approved)

- Requires a separate plan and approval; out of scope for this review and for the current roadmap.

**Stop rule:** if any stage observes an unexpected change to host state, an unverifiable artifact, or a legacy command executing, the stage halts immediately, the observation is recorded, and no further gate is requested until the cause is understood.

---

## 15. Readiness verdict, verification log and safety confirmation

### 15.1 Is the project ready to plan a separately authorized validation phase?

**Yes — for planning only, and only a read-only phase, and only after blockers 1 and 2 (H-1 legacy quarantine, M-4/M-3 Linux test run and static boundary test) are closed.** Specifically:

- The **architecture** is closed: R0–R4.0 form a consistent, deterministic, offline chain with explicit safety invariants, strict validation and no accidental live path. It can support planning of a read-only Linux inventory/telemetry phase (Gates 1–2).
- The project is **not** ready to implement or run live acquisition (Gates 3–4) until H-2 (authenticated evidence), H-4 (real filesystem protections), H-5 (gate replacement) and H-3/M-2 (readiness recomputation) are resolved.
- The project is **not** ready to design a live execution backend (Gate 5) until all High/Medium findings are closed or explicitly accepted, and M-1/M-5 (authorization sealing, trusted time, ordering) are addressed.
- No execution phase is authorized, planned in detail, or started. R4.0 remains simulation-only by design.

### 15.2 Verification log (read-only commands, genuine exit codes)

| Check | Command (summarised) | Result | Exit |
| --- | --- | --- | ---: |
| Repository state | `git branch --show-current`; `git status --porcelain=v1 -uall`; `git rev-parse HEAD` | `main`; clean tree; `9ef9b511ed6c538e7a39639b678c7bf69a2e84ed` | 0 |
| Origin alignment | `git rev-parse origin/main` | same commit | 0 |
| Full test suite | `python -m unittest discover` (PYTHONPATH=src;repo) | **608 tests, OK (skipped=1)** | 0 |
| R2-family regression subset | `python -m unittest tests.test_r2_architecture_closure tests.test_integration_boundary_hardening tests.test_capture_bundle tests.test_canonical_evaluation tests.test_trust_aware_analysis tests.test_provenance_trust_boundary` | **102 tests, OK** | 0 |
| R3/R4 static import audit | AST scan of 54 modules in seven R3/R4 packages for `os, subprocess, socket, ssl, http, urllib, pathlib, shutil, ctypes, importlib, pickle, tempfile` | **0 hits** | 0 |
| R4 precondition set | `len(reasons.PRECONDITION_IDS)` | **16** | 0 |
| Dependency extraction | AST scan of `batteryos.*` imports | map in §3.2; no cycles | 0 |
| Documentation consistency | Cross-check of README / status doc / `project_structure.txt` / milestone docs | current claims consistent (§7, I-6, I-7); historical §1–§14 stale (L-6) | — |

No command in this review read `/sys`, `/proc`, `/dev`, USB devices, network resources or any power-management interface; no test altered host state; no source, test, dependency or configuration file was modified; only this document was created.

### 15.3 Explicit safety confirmation

- No real host, filesystem acquisition, USB/device, hardware, privileged, network, subprocess, service, kernel, firmware, bootloader, power-management or system-control action was performed or enabled during this review.
- The R4.0 real execution backend remains unavailable and disabled; nothing was changed to enable it.
- All safety invariants remain as documented: `hardware_observed=False`, `hardware_validated=False`, `host_access_performed=False`, `trusted_host_observation=False`, `read_only=True`, `advisory_only=True`, `execution_performed=False`, plus `simulated=True`, `offline_only=True`, `authenticity_verified=False`, `hardware_attestation_available=False`, `grants_hardware_access=False`, `real_execution_available=False`.
- No production-readiness claim is made, and no Linux hardware validation has occurred.

### 15.4 What this review did not change

Per the task restrictions, no application source, test, dependency or configuration was modified and no finding was fixed. The findings above (H-1 … H-5, M-1 … M-5, L-1 … L-8) are recorded for separate, authorized follow-up milestones. The only change delivered here is `docs/architecture-closure-review.md`.

---

*End of V0.1 architecture closure review.*

---

## V0.2 Addendum — Safety Boundary Hardening

- **Addendum date:** 2026-12-28
- **Addendum baseline:** `dd05da55bb3e0196f35e2180afb73eaa4f34a072` (`Complete V0.1 architecture closure review`)
- **Delivered milestone:** `Complete V0.2 safety boundary hardening` (see `docs/v0.2-safety-boundary-hardening.md`)
- **Preservation:** This addendum is appended only. The V0.1 findings, evidence, dates, baseline, verdict and historical text above are preserved unchanged.

### V0.2 changes

1. **H-1 legacy control quarantine implemented.** Legacy state-changing paths for suspend, shutdown, power-profile writes, backlight writes and shell idle auto-suspend now reject with `LegacyControlDisabledError` and stable `legacy.control.*.disabled` reason codes before any command runner, session transition, device discovery, backend or write call. There is no enable switch, environment override or configuration bypass. Legacy shell routes return the explicit rejection message; the interactive idle loop no longer attempts suspend.
2. **Read-only telemetry separated from write-capable controls.** `sensors/backlight.py::BacklightSensor` provides the read-only surface. `batteryos.telemetry.collector`, `scripts/validate_linux_hardware.py` and `settings/display.py` use the read-only sensor and no longer import `settings.backlight.BacklightController`. `BacklightController` remains only as a compatibility reader whose `set_percent()` always rejects.
3. **M-3 closed.** `tests/test_v02_import_boundaries.py` uses AST import resolution and a transitive local-module graph for all eight R3/R4 packages (`acquisition_contract`, `acquisition_policy`, `acquisition_simulator`, `acquisition_session`, `attestation`, `reporting`, `validation_readiness`, `execution`). It detects prohibited direct/indirect imports and execution/write call interfaces with module/location/line/chain diagnostics; synthetic tests prove newly introduced violations fail. The sole `importlib` use in `batteryos.reporting.__init__.__getattr__` is explicitly constrained and tested.
4. **M-4 automation added, not yet executed.** `.github/workflows/software-validation.yml` provides Ubuntu `ubuntu-latest` software tests for Python 3.10–3.14, compilation, focused V0.2 tests, full unittest discovery and `git diff --check`. It uses no third-party Python dependencies and does not run hardware, privilege, deployment or real control paths. The workflow was not executed from this Windows workspace, so no Linux test result is claimed.
5. **Documentation and regression coverage added.** Added `docs/v0.2-safety-boundary-hardening.md`, updated current README/legacy wording and `project_structure.txt`, and added/updated focused quarantine, telemetry-separation, static-audit and import-boundary tests. Local Windows verification: 12 focused legacy-control tests, 7 import-boundary tests, 102 R2 regression tests, 87 R3.1–R4.0 tests and 628 full-suite tests passed with genuine exit code 0 (one existing Windows symlink skip); compilation, `git diff --check`, static forbidden-execution, secret and documentation-consistency audits passed.

### Finding status after V0.2

- **Closed:** M-3.
- **Quarantined at the software boundary:** H-1 (no real-host/image validation was performed; Python-level quarantine is not an OS sandbox).
- **Partially addressed / execution pending:** M-4 (Linux CI workflow exists but has not run), L-7 (CI added; LICENSE/lint/type/actual Linux run remain absent).
- **Unresolved and unchanged:** H-2, H-3, H-4, H-5, M-1, M-2, M-5, L-1, L-2, L-3, L-4, L-5, L-6, L-8.

No live acquisition, real execution backend, hardware, USB, `/sys`, `/proc`, `/dev`, network, privileged, deployment, system-configuration or real power-management action was performed or enabled by V0.2. R4.0 remains simulation-only with `real_execution_available=False`.

*End of V0.1 review and V0.2 addendum.*

---

## V0.3 Addendum — Trust Chain and Authorization Integrity

- **Addendum date:** 2026-12-28
- **Addendum baseline:** `a6e8aff5a6b8b70ea52860a85c63b82720a2cf8c` (`Complete V0.2 safety boundary hardening`)
- **Delivered milestone:** `Complete V0.3 trust chain and authorization integrity` (see `docs/v0.3-trust-chain-authorization-integrity.md`)
- **Preservation:** Appended only. The V0.1 findings and V0.2 addendum above are preserved unchanged.

### V0.3 changes

1. **H-2 authenticated software provenance implemented.** Added `batteryos.trust` with canonical signature envelopes, independently configured `TrustedKeyStore`, trusted key identity/status/validity checks, HMAC-SHA-256 synthetic signer/verifier abstraction, evidence bundle provenance and signed trusted-time records. Unknown, untrusted, revoked, malformed, modified, mismatched and missing-key cases fail closed. Envelope content never supplies trusted key material; checks separate SHA-256 integrity, software signature authenticity and authorization (`authorization_granted=False`).
2. **H-3 and M-2 independent readiness recomputation implemented.** R4.0 now builds `ValidationReadinessInput` from the actual supplied R3.1–R3.6 artifacts, invokes the real R3.7 `assess_validation_readiness()` logic, validates the recomputed assessment and compares outcome, ready flag, digest, requirement/traceability content, identifiers and safety flags with the caller-provided assessment. Forged, stale, incomplete, report/evidence/session-mismatched and missing-artifact cases fail closed.
3. **H-5 explicit host authorization contract implemented.** Added `HostAccessAuthorization` and independent verifier binding request, operation/scope, policy identity/version, verified approval identity, evidence/readiness identities, validity interval, revocation and signed time source. The legacy Phase 4 `AcquisitionPolicy.host_access_approved()` now always returns false; caller booleans cannot authorize host access and no live host path is enabled.
4. **M-1 and M-5 strengthened execution authorization and temporal binding.** `ExecutionAuthorization` now binds canonical content digest, request/plan/report/evidence/readiness/policy identities, issuance/validity/expiry fields and `signed_trusted_time_required` clock assumption. R4.0 rejects modified/resealed mismatches, request reuse, upstream mismatch, future-dated/inconsistent records, expired/revoked approvals, and missing/tampered/mismatched signed trusted-time evidence.
5. **Documentation and regression coverage added.** Added `docs/v0.3-trust-chain-authorization-integrity.md`, appended this addendum, updated README/status/structure references, added `tests/v03_trust_support.py`, `tests/test_v03_trust_provenance.py` and `tests/test_v03_readiness_authorization.py`, and extended the R4 test fixture with synthetic trust anchors, signed provenance, signed time and upstream artifacts. Local Windows verification: 31 V0.3 focused tests, 102 R2 tests, 87 R3.1–R4.0 tests, 19 V0.2 quarantine/import-boundary tests and 659 full-suite tests passed with genuine exit code 0 (one existing Windows symlink skip); compilation, static audits, `git diff --check`, documentation consistency and secret audits passed.

### Finding status after V0.3

- **Closed at offline software boundary:** H-2 (synthetic/independent trust-anchor verification; production key custody unavailable), H-3, H-5, M-1, M-2, M-5 and M-3.
- **Previously quarantined at software boundary:** H-1 from V0.2; unchanged.
- **Partially addressed / execution pending:** M-4 (Linux CI workflow exists but has not run), L-7 (CI added; LICENSE/lint/type/real Linux run remain absent).
- **Unresolved and unchanged:** H-4, L-1, L-2, L-3, L-4, L-5, L-6, L-8.

V0.3 uses synthetic deterministic HMAC-SHA-256 keys confined to tests and signed synthetic time records; it does not claim production key custody, trusted wall-clock authority, hardware authenticity, host trust, OS privilege, Linux/hardware validation or real-world authorization. No live acquisition, real execution backend, hardware, USB, `/sys`, `/proc`, `/dev`, network, privileged, deployment, system-configuration or real power-management action was performed or enabled. R4.0 remains simulation-only with `real_execution_available=False`.

*End of V0.1 review, V0.2 addendum and V0.3 addendum.*

---

## V0.4 Addendum — Secure Acquisition Boundary and Linux Validation

- **Addendum date:** 2026-12-28
- **Addendum baseline:** `24f0f0e12d07e0a34117bfe3443d1a3d197c5258` (`Complete V0.3 trust chain and authorization integrity`)
- **Delivered milestone:** `Complete V0.4 secure acquisition and Linux validation` (see `docs/v0.4-secure-acquisition-linux-validation.md`)
- **Preservation:** Appended only. All V0.1, V0.2 and V0.3 findings/addenda above are preserved unchanged.

### V0.4 changes

1. **H-4 secure filesystem design and offline contract.** Added `batteryos.acquisition_security` with simulated device/inode identity, descriptor registration, descriptor-relative resolution, mandatory no-follow semantics, containment, owner/mode checks, path-node identity snapshots, content-digest verification, deterministic race hooks, resource limits, cancellation and failure isolation. Extended `VirtualFilesystem` identity metadata without real filesystem calls. Added the Linux/POSIX design for `openat`, `O_NOFOLLOW`, `O_DIRECTORY`, `O_CLOEXEC`, `fstat`, optional `statx` mount identity and optional `openat2`, with TOCTOU and platform limitations explicitly documented. H-4 is closed only at the architecture/simulated-contract boundary; no real filesystem security is claimed.
2. **Trust-anchor/key-management architecture.** Documented HMAC test-only vs asymmetric production recommendations, independently provisioned anchors, private-key isolation/custody, distribution, rotation/revocation/compromise recovery, algorithm agility and trusted time. Added public auditable `TrustedKeyStore` `store_id`/`version`/`configuration_digest` metadata and tests for version changes, rotation/expiry, unknown/disabled/revoked keys and no-secret exposure. Trust-store version is explicitly not cryptographically bound by V0.3 envelope schema; no production trust or secrets are introduced.
3. **Linux CI execution diagnosis.** Observed public runs `52163249438` (V0.2 commit), `52169670883` (V0.3 commit) and initial V0.4 run `52175441879`: Python 3.14 succeeded, while Python 3.10–3.13 failed in full-unittest/focused V0.3 steps. A follow-up fixed an `Iterable` annotation import masked by Python 3.14 lazy annotations and cross-version `dataclasses.replace` exception assertions; Python 3.10.11 and 3.12.10 temporary full suites then passed 671 tests. Updated `.github/workflows/software-validation.yml` with V0.4/V0.3/V0.2/R2/R3.1–R4.0/full-suite steps, verbose output, per-test `::error` annotations, compilation and diff checks, plus updated checkout/setup-python actions. The corrective push-triggered matrix result is recorded in the final delivery report; M-4 remains open until all five jobs pass.
4. **Engineering hygiene (L-7).** Added `docs/engineering-hygiene.md` and `docs/licensing.md`; documented Python compatibility, dependency-free tooling, exact subprocess scope, CI checks and the deferred license decision. No third-party lint/type dependency stack was added; no `LICENSE` or open-source license is claimed without owner decision.
5. **Tests and regression.** Added `tests/test_v04_secure_acquisition.py` and `tests/test_v04_trust_anchor_management.py`; retained and re-ran V0.2, V0.3, R2 and R3.1–R4.0 regressions plus full discovery, compilation, static audits, documentation consistency, secret audit and diff checks.

### Finding status after V0.4

- **Closed at offline architecture/simulated-contract boundary:** H-4 (real filesystem adapter remains unimplemented and requires independent Linux review/validation).
- **Partially addressed:** M-4 (CI workflow exists and prior failures were observed; V0.4 matrix result pending), L-7 (hygiene documentation/workflow improved; license choice remains owner decision, lint/type stack deferred).
- **Previously closed/quarantined at offline software boundary:** H-1 (V0.2 quarantine), H-2/H-3/H-5/M-1/M-2/M-5 (V0.3 trust chain), M-3 (V0.2/V0.3 AST boundaries).
- **Unresolved:** real Linux hardware/filesystem validation, production trust-anchor/key custody/trusted clock, H-4 live-adapter implementation, L-1–L-6/L-8.

No real host, filesystem acquisition, `openat`/device/descriptor access, USB, `/sys`, `/proc`, `/dev`, network application access, subprocess application path, privilege, service, kernel, firmware, bootloader, deployment or real power-management action was performed or enabled. R4.0 remains simulation-only with `real_execution_available=False`.

*End of V0.1 review and V0.2–V0.4 addenda.*

---

## V0.5 Addendum — Production Trust Architecture and Remaining Hardening

- **Addendum date:** 2026-12-28
- **Addendum baseline:** `7415196ecb616c08d65baeafc6030997db3ab39a` (`Fix V0.4 CI compatibility for Python 3.10-3.13`)
- **Delivered milestone:** `Complete V0.5 production trust architecture` (see `docs/v0.5-production-trust-architecture.md`)
- **Preservation:** Appended only. All V0.1 findings and V0.2–V0.4 addenda above are preserved unchanged. Production trust, production trusted time, real filesystem access, real execution and deployment remain unavailable and fail-closed.

### V0.5 changes

1. **Production trust-provider architecture.** Added `batteryos.trust.provider` with explicit `TrustSigningProvider`/`TrustVerificationProvider` protocols, provider descriptors and selection, algorithm policy, synthetic HMAC verification provider and fail-closed `UnavailableProductionTrustProvider`. HMAC-SHA-256 remains synthetic-test-only; Ed25519/ECDSA-P256 are production-planned but unavailable. Production selection, production HMAC and missing/invalid/ambiguous provider configuration fail closed. No cryptographic dependency, custom algorithm or private key was added.
2. **Trust-anchor lifecycle and rollback protection.** Added `batteryos.trust.lifecycle`, key lifecycle/version metadata, `TrustStoreSnapshot`, integrity/chain digest verification, register/activate/deactivate/rotate/revoke/compromise/expire transitions, rollback/fork/configuration-modification rejection and archived-store historical verification. Artifact-supplied key material never establishes trust.
3. **Trusted-time architecture.** Added `batteryos.trust.time_authority` with independent authority store, signed synthetic assertions, authority validity, freshness, sequence/nonce replay state, clock rollback/drift policies, authority rotation/revocation/compromise and unavailable production-time provider. Caller/local/unsigned/artifact timestamps are never treated as trusted; no clock or network access exists.
4. **Configuration/deployment and adapter boundaries.** Added `batteryos.deployment_policy` with fail-closed development/synthetic/software-validation/production modes, fixed non-operational flags and rejection of unknown config, environment and CLI bypass attempts. Documented future read-only Linux adapter interface requirements without implementing an adapter or accessing `/sys`, `/proc`, `/dev`, USB or hardware.
5. **Audit and hygiene.** Added deterministic trust audit events; removed L-1 dead return; added historical-snapshot notice for L-6; retained explicit open licensing decision (L-7) and dependency-free tooling evaluation. Added V0.5 focused tests, extended GitHub Actions V0.5 step, updated README/project status/project structure and created `docs/v0.5-production-trust-architecture.md` with the complete V0.1–V0.5 finding register including new V05-N1–N7 findings.

### Finding status after V0.5

- **Closed at offline software boundary:** H-3, H-5, M-1, M-2, M-3, M-5 (from V0.2–V0.3 code/tests, regressed in V0.5); L-1 (V0.5 dead-code removal).
- **Quarantined at software boundary:** H-1 (V0.2; no live OS/image validation).
- **Partially addressed / production dependency open:** H-2 (synthetic provenance + provider/lifecycle architecture implemented; production asymmetric trust/custody unavailable — V05-N1); H-4 (offline design/simulation + adapter interface; real Linux adapter and validation open); M-4 (CI matrix exists; current matrix result recorded in delivery report; target Linux semantics unverified); L-6 (historical notice added; historical text preserved); L-7 (hygiene/CI improved; license choice remains explicit owner decision, tooling dependency-free).
- **Open offline hygiene items:** L-2, L-3, L-4, L-5, L-8.
- **New V0.5 findings:** V05-N1 production provider/custody, V05-N2 production trusted time/durable replay state, V05-N3 envelope store-version cryptographic binding, V05-N4 production provisioning/deployment, V05-N5 durable tamper-evident replay state, V05-N6 append-only authenticated audit sink, V05-N7 signed trust-store updates.

Local verification: V0.5 focused 18 tests, V0.4 12, V0.3 31, V0.2 19, R2 102, R3.1–R4.0 87, full discovery 689 tests (skipped=1), compilation OK, static/secret/documentation/diff audits recorded in the delivery report. No real host, filesystem acquisition, USB/device, hardware, `/sys`, `/proc`, `/dev`, network application access, subprocess application path, privilege, service, kernel, firmware, bootloader, deployment or real power-management action was performed or enabled. Production trust and production time remain unavailable and fail-closed; R4.0 remains simulation-only with `real_execution_available=False`.

*End of V0.1 review and V0.2–V0.5 addenda.*

---

## V0.6 Addendum — Trust Integrity, Durable State and Audit Architecture

- **Addendum date:** 2026-12-28
- **Addendum baseline:** `ab0c0cc3cf632e2038582d6126a45a3cff9ee018` (`Complete V0.5 production trust architecture`)
- **Delivered milestone:** `Complete V0.6 trust integrity and durable state architecture` (see `docs/v0.6-trust-integrity-durable-state.md`)
- **Preservation:** Appended only. All prior findings and addenda are preserved. Production asymmetric trust/custody, production trusted time, durable host-backed state, real Linux acquisition/validation, deployment and real execution remain unavailable/fail-closed.

### V0.6 changes

1. **Signed trust-store updates (N3/N7).** Added `batteryos.trust.store_updates` with canonical `SignedTrustStoreUpdate`, `TrustStoreUpdatePolicy`, `BootstrapTrustPolicy`, signing/verification and replay integration. Statements bind update/nonce, policy, store ID/version/configuration/chain, candidate snapshot digest, key ID/version, signer/algorithm/schema and time. Candidate stores cannot introduce their own signing anchor; bootstrap requires external root authority/policy; rollback, replay, fork, same-version modification, invalid signatures, untrusted/revoked/compromised signers and digest mismatches fail closed.
2. **Durable replay/trusted-time state (N2/N5).** Added `batteryos.trust.replay_state` with immutable `ReplayState`, monotonic watermark/sequence/nonce checking, duplicate/nonce/event rejection, atomic in-memory commit, crash-before-commit and lost-response simulation, version conflict, corrupted-state/rollback restore rejection, legacy-state migration and `verify_time_assertion_with_durable_replay`. Production trusted-time authority and host durable storage remain unavailable; no file-backed state exists.
3. **Authenticated audit chain (N6).** Added `batteryos.trust.audit_chain` with signed append-only events/checkpoints, sequence/link/digest/signature verification, missing/reordered/modified/truncated detection, checkpoint verification, key rotation/historical trust-store verification, current key-status reporting and in-memory backend. In-memory state is explicitly not tamper-proof against a privileged process attacker; durable `AuditSink` remains a future interface.
4. **Production provider/custody/provisioning boundaries (N1/N4).** Added fail-closed `batteryos.trust.production` readiness assessment; no dependency, custom crypto, production key or activation path added. Documented production custody/signing-service/public-key distribution/rotation/revocation/recovery/lifecycle and ten explicit production blockers.
5. **Offline hygiene (L-2/L-3/L-4/L-5).** Added distinct `STATE_TIMED_OUT` and preserved approval/request `expired`; moved provenance-trust implementation to neutral `batteryos.provenance_trust` with reporting compatibility shim and updated imports; added explicit `real_execution_rejection_marker` compatibility alias; added `Phase4HostAccessPolicy` canonical class with `AcquisitionPolicy` compatibility alias. L-6 remains mitigated historical archive; L-7 license remains explicit owner decision; L-8 remains deferred/approval-gated.
6. **Tests/docs/CI.** Added `tests/test_v06_signed_store_updates.py`, `test_v06_replay_state.py`, `test_v06_audit_chain.py`, `test_v06_hygiene_production.py`; added V0.6 focused CI step; created V0.6 architecture document with updated N/L register, blockers, limitations and safety confirmation; updated README/status/structure/hygiene/licensing and historical banner scope.

### Finding status after V0.6

- **V05-N1:** offline fail-closed readiness contract implemented; production provider/custody remains open.
- **V05-N2:** durable replay contract implemented offline; production independent time authority remains unavailable.
- **V05-N3:** closed for signed update contracts (artifact canonical digest, store identity/version/config/chain, key/version, algorithm/schema, policy bound); production asymmetric deployment remains tied to N1.
- **V05-N4:** provisioning lifecycle documented and production remains blocked; actual provisioning/deployment not implemented.
- **V05-N5:** closed at deterministic in-memory replay abstraction; production durable storage adapter open.
- **V05-N6:** closed at deterministic in-memory authenticated audit chain/checkpoint boundary; production durable sink open.
- **V05-N7:** closed at offline signed-update/rollback/fork/replay contract boundary; production signing uses N1.
- **L-1:** closed V0.5, preserved. **L-2/L-3/L-4/L-5:** closed V0.6 with regression tests. **L-6:** mitigated/historical archive policy. **L-7:** partially addressed; license open owner decision, dependency-free tooling. **L-8:** open/deferred for separately approved validation CLI.
- **H-1/H-2/H-4/H-5/M-1–M-5 status:** preserved; H-2 production trust and H-4 real Linux adapter remain open production/live blockers; M-4 CI automation passes locally designed matrix, actual V0.6 matrix result recorded in delivery report.

Local verification: V0.6 focused 18 tests, V0.5 18, V0.4 12, V0.3 31, V0.2 19, R2 102, R3.1–R4.0 87, full discovery 707 tests (skipped=1), compilation OK, static audit 17 files/0 violations, secret/documentation/diff audits recorded in delivery report. No real host, filesystem acquisition, USB/device, hardware, `/sys`, `/proc`, `/dev`, network application access, subprocess application path, privilege, service, kernel, firmware, bootloader, deployment, production key custody, persistent application-state write or real power-management action was performed or enabled. Production trust/time and real execution remain unavailable/fail-closed.

*End of V0.1 review and V0.2–V0.6 addenda.*

---

## V0.7 Addendum — Production Trust Decisions and Adapter Architecture

- **Addendum date:** 2026-12-28
- **Addendum baseline:** `7c8cffd9a36858df88f3b3561f96046c72900bf8` (`Complete V0.6 trust integrity and durable state architecture`)
- **Delivered milestone:** `Complete V0.7 production trust decisions and adapter architecture` (see `docs/v0.7-production-trust-decisions-and-adapter-architecture.md`)
- **Preservation:** Appended only. No prior findings/addenda rewritten. **V0.7 is documentation/decision-preparation only:** no source, tests, dependency manifest, CI workflow, keys, deployment/provisioning script or license was changed.

### V0.7 design/decision package

1. **Cryptographic dependency package (N1):** compared Ed25519, ECDSA P-256, RSA-PSS and synthetic-only HMAC plus `cryptography`, `PyNaCl`/libsodium, pure-Python `ecdsa` and OpenSSL CLI across standards, Python 3.10–3.14 support, maintenance, footprint, supply chain, licensing, interoperability, HSM options, testing and migration. Recommended for owner review only: `cryptography` with pinned versions/wheels if production signing is pursued, Ed25519 primary/ECDSA compatibility, HMAC never production. No dependency installed/added.
2. **Custody/signing-service architecture (N1):** specified root/intermediate responsibilities, private-key isolation, signing-service request/response contract, workload/operator identity, key creation/registration/public distribution, rotation, revocation/compromise, backup/recovery, audit/separation of duties, offline/failure behavior and custody threat model. Production readiness remains false.
3. **Trusted-time production architecture (N2):** specified independent authority trust/transport, signed assertion verification, identity/rotation, freshness/sequence/nonce/drift semantics, replay coordination, outage/recovery and threats; explicitly separated synthetic assertions, offline verification and unavailable production service.
4. **Durable replay storage specification (N5):** defined `DurableReplayBackend` proposal, data model, atomic/CAS/transaction/crash/backup/migration semantics, threat model, failure matrix, acceptance criteria, adversarial tests and limitations. Only `InMemoryReplayStateBackend` exists; no persistent adapter written.
5. **Authenticated audit storage specification (N6):** defined `DurableAuditSink` proposal, event/checkpoint model, append-only atomic/CAS/ordering/key-rotation semantics, threat model, failure matrix, acceptance criteria, adversarial tests and limitations. Only `InMemoryAuditBackend` exists; no durable/WORM sink written.
6. **Linux read-only adapter design (H-4):** specified explicit allowlist, source/device/filesystem identity, descriptor-relative traversal/no-follow/TOCTOU, permissions/privilege minimization, limits/timeouts, validation/provenance, partial/error states, platform compatibility, legacy isolation, required properties/acceptance tests and limitations. No adapter/syscall/host access exists.
7. **Provisioning/deployment architecture (N4):** defined full future lifecycle and independent responsibilities (root, HSM/signer, public-key distribution, time authority, replay/audit storage/admin/off-box verifier, deployment approval, host/execution authorization, incident/decommissioning). No scripts, images or activation utilities created.
8. **Authorization/safety review (H-1/H-5/R4.0):** reviewed readiness/acquisition/execution/host/production-trust/real-execution separation, identified remaining caller-controlled time, durable approval-consumption, common decision-context and packaging/OS-containment gaps, and recommended future corrections without implementing any live mechanism.
9. **Owner decision register:** D-01 cryptographic dependency/algorithm policy; D-02 repository license; D-03 custody model; D-04 trusted-time authority; D-05 durable replay storage; D-06 durable audit storage; D-07 Linux adapter implementation; D-08 deployment/provisioning model; D-09 future live-host/hardware validation. Each includes options, recommendation if supported, tradeoffs, security/maintenance/cost implications, required approval and dependent milestone. **No decision is made by V0.7.**

### Finding/blocker status after V0.7

- **N1/H-2, N2, N4, N5, N6:** design specifications/decision packages complete; production implementation blockers remain open pending owner decisions D-01–D-09.
- **N3/N7:** remain closed at V0.6 offline signed-update boundary; production asymmetric implementation depends on N1/D-01/D-03.
- **H-1/H-4/H-5:** software quarantine/offline contracts preserved; image/OS containment, real read-only adapter and production authorization decision context remain unimplemented and approval-gated.
- **L-6/L-7/L-8:** historical archive policy retained; license/tooling owner decisions pending; validation CLI deferred.
- **Safety:** no dependencies, license, production keys/custody, live Linux/hardware/filesystem access, network/subprocess application path, persistent state, deployment or real execution introduced; all V0.2–V0.6 fail-closed controls preserved.

Local documentation-only verification: full unittest discovery **707 tests, OK (skipped=1)**, exit 0; Python compilation exit 0; static audit 17 files/0 violations; secret audit 0 hits; documentation consistency OK; `git diff --check` exit 0. No source/test/CI/dependency changes were made; no CI rerun was required for V0.7 (push-triggered workflow result, if available, is recorded in the delivery report).

*End of V0.1 review and V0.2–V0.7 addenda.*
