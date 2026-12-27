# R3.4 Simulated Acquisition Session Orchestrator

> R3.4 is a **deterministic, fixture-only orchestration milestone**. It coordinates multiple R3.3 in-memory simulated reads into bounded simulated sessions without accessing real filesystems, `/sys`, `/proc`, `/dev`, `/run`, USB/devices, hardware, host telemetry, subprocesses, networking, daemons or system controls. It is not a real acquisition daemon or Linux adapter.

## 1. Scope and package architecture

The implementation lives in `src/batteryos/acquisition_session/` and integrates only with R3.1 contracts, R3.2 policy/approval validation and R3.3 simulated reads.

| File | Responsibility |
| --- | --- |
| `models.py` | Immutable session request, configuration, per-request outcome, session result and validation-result models plus lifecycle/status constants and fixed safety invariants. |
| `validation.py` | Strict request/config validation, duplicate and conflicting identity detection, bounded limits, embedded R3.2 request validation, R3.2 policy/allowlist/approval validation and consistency checks. |
| `orchestrator.py` | Deterministic sequential orchestration over `SimulatedAcquisitionReader`, ordering, cancellation/deadline handling, per-session resource limits, failure isolation, synthetic measurement collection and R3.1 contract-session construction. |
| `serialization.py` | Deterministic strict JSON output and strict JSON decoding for session request/config/result artifacts. |
| `__init__.py` | Public exports and aliases (`orchestrate_simulated_session`, `run_simulated_session`, `run_simulated_acquisition_session`). |

The package is registered in `pyproject.toml`. It has no `os`, `pathlib`, `open`, descriptor, subprocess, network, device or hardware dependencies.

## 2. Safety invariants and simulation marking

Every externally visible session result, per-request outcome, embedded synthetic session and request/config model preserves:

```text
hardware_observed=False
hardware_validated=False
host_access_performed=False
trusted_host_observation=False
read_only=True
advisory_only=True
execution_performed=False
```

Session results and outcomes additionally fix `simulated=True`, `offline_only=True`, `real_filesystem_access_performed=False` and `grants_hardware_access=False`. Direct construction cannot override these fields. Session metadata carries an explicit simulation limitation note and orchestration marker.

No orchestrator path promotes a synthetic measurement to trusted hardware observation, and no result claims real acquisition, hardware validation, host observation or filesystem access.

## 3. Session request and configuration models

### Session request
`SimulatedSessionRequest` contains:

- `kind="batteryos_simulated_session_request"` and exact `schema_version=1`
- `session_id` (bounded opaque identifier)
- `requests`: bounded ordered collection of valid R3.2 acquisition requests
- bounded metadata, immutable nested values and fixed safety flags

Strict request validation rejects malformed collections, unknown fields, invalid embedded acquisition requests, metadata/claim violations and:

- duplicate `request_id` (`session.duplicate_request_id`)
- duplicate `(device_id, source_id, interface_id, metric, request_timestamp)` identity (`session.duplicate_request_identity`)
- conflicting source↔device mappings across requests (`session.conflicting_source_identity`)

### Session configuration
`SimulatedSessionConfig` contains validated R3.2 policy, allowlist and optional approval objects plus explicit limits:

| Field | Meaning |
| --- | --- |
| `policy`, `allowlist`, `approval` | Required policy/allowlist and optional scoped approval; validated with R3.2 and policy-to-allowlist consistency checks. |
| `max_requests` | Maximum requests accepted for a session; exceeding it fails closed before reads. |
| `max_measurements` | Maximum successful measurements accepted; remaining requests receive `resource_limit_exceeded`. |
| `max_total_bytes` | Maximum cumulative synthetic content bytes returned; limits are checked before and after reads. |
| `max_metadata_size` | Maximum configuration/session/request metadata representation size. |
| `order_by` | `request_id` (deterministic canonical order, default) or `input_order`. |
| `evaluated_at` | Optional caller-supplied deterministic timestamp passed to R3.2/R3.3; no wall clock is read. |
| `cancel_after_requests` | Optional non-negative deterministic cancellation threshold after N processed requests. |
| `deadline_after_requests` | Optional non-negative deterministic simulated deadline after N processed requests. |

Limits require positive bounded integers (deadline/cancellation thresholds non-negative); invalid values, unsupported ordering, invalid timestamps, unknown fields and forged safety/metadata claims fail validation. Policy/approval mismatches fail closed as invalid configuration.

## 4. Orchestration pipeline and lifecycle

`SimulatedSessionOrchestrator(reader, config).run(session_request)` executes sequentially in a fixed order:

1. Validate session request and configuration; invalid input returns `status="invalid"` with structured issues and no reads.
2. Check empty sessions -> `status="empty"` (valid no-op, no reads).
3. Check request metadata/request-count limits -> fail closed before reads.
4. Order requests deterministically by `request_id` or input order.
5. For each request:
   - apply cancellation/deadline thresholds before execution;
   - enforce session measurement/byte limits before execution;
   - call the R3.3 simulated reader, which performs R3.2 policy/approval evaluation and all virtual containment/race checks;
   - verify read-result safety invariants;
   - reject failed reads without measurement/session promotion;
   - verify successful reads carry only valid synthetic R3.1 measurements and valid contract sessions;
   - enforce session byte limits before accepting a successful measurement.
6. Aggregate only accepted successful synthetic measurements into one R3.1 `AcquisitionSession`, validate through R3.1, and return the immutable session result.

Final session statuses include `empty`, `complete`, `partial`, `failed`, `cancelled`, `deadline_expired` and `invalid` (`pending`/`running` are lifecycle constants). `complete`/`empty` are successful; partial/failed/cancelled/deadline/invalid are not.

### Partial success, total failure and control outcomes
- **Partial success:** unrelated successful requests are preserved when another request fails, is denied, is malformed, or is rejected; the session status is `partial` and measurements include only successful synthetic reads.
- **Total failure:** all requests failed/denied/malformed -> `status="failed"`, zero measurements and no acquisition session.
- **Empty session:** zero requests -> `status="empty"`, zero counts and no acquisition session.
- **Cancellation:** after the configured processed threshold, remaining requests receive `cancelled` outcomes with no measurements; prior successes remain, result status is `cancelled`, R3.1 session status is `interrupted` when measurements exist.
- **Deadline:** analogous to cancellation with `deadline_expired` outcomes and status `deadline_expired`.
- **Session-wide resource exhaustion:** remaining requests are not executed and receive `resource_limit_exceeded`; prior accepted successes remain (status partial) unless none succeeded (failed).
- **Session-wide safety violation:** an unsafe read result invalidates result exposure, stops remaining requests with `not_executed`, clears measurements/session and returns `failed` with `session.safety_invariant_violation`.

## 5. Policy, approval and measurement protection

- Configuration validation delegates policy, allowlist and approval validation to R3.2, including policy-to-allowlist consistency, approval status/scope/timestamps and safety flags.
- Each simulated read invokes R3.3, which evaluates R3.2 policy/allowlist/approval **before** any virtual filesystem access. Missing, invalid, pending, expired, revoked, out-of-scope or mismatched approvals/policies return denied/expired/revoked decisions and no measurements.
- A failed R3.3 read is never allowed to contribute a measurement/session. If a tampered reader returns a failed result carrying measurement/session data, the orchestrator strips the nested result/measurement and records `session.failed_read_measurement_rejected`.
- A successful result is accepted only when it carries a valid R3.1 `AcquisitionMeasurement` with `provenance="synthetic"`, status `valid`, matching device/source/metric identity, explicit simulated metadata and a matching valid R3.1 contract session. Non-synthetic provenance (for example `kernel_reported`), missing contracts, identity mismatches or invalid R3.1 sessions are rejected without promotion.
- Unsafe read-result safety flags trigger session-wide safety failure; no measurements or contract session are exposed.

## 6. Session result, counts and serialization

`SimulatedSessionResult` records `session_id`, final `status`, success, request/processed/success/failure/cancelled/deadline/resource/not-executed counts, ordered `outcomes`, accepted synthetic `measurements`, optional R3.1 `acquisition_session`, structured `issues`, deduplicated `reason_codes`, policy/approval identifiers, `evaluated_at`, control flags and immutable metadata. Per-request outcomes include status, success, reason codes/issues, sanitized read result, accepted measurement (success only), device/source/metric/interface and simulation/safety flags.

Successful sessions build and validate an R3.1 `AcquisitionSession` with `capture_origin="synthetic"`, status `complete`/`partial`/`interrupted`, deduplicated device/source identities from successful synthetic reads and only accepted measurements. Failed/empty sessions expose no contract session; failed reads never appear as measurements.

`simulated_session_request_to_json`, `simulated_session_config_to_json` and `simulated_session_result_to_json` emit sorted-key, ASCII, `allow_nan=False`, newline-terminated JSON. Request/config `*_from_json` helpers reject malformed, empty, non-finite and deeply nested JSON through structured validation results.

## 7. Threat and edge-case coverage

`tests/test_acquisition_simulator_session.py` covers:

- empty, single-request and multiple-request sessions;
- partial success (mixed valid/malformed reads), total failure and session-level counts;
- deterministic ordering by `request_id` and input order, plus repeated-run serialization equality;
- duplicate request IDs, duplicate request identities and conflicting device/source mappings;
- malformed request collections, invalid embedded requests, adversarial mappings and malformed config/validation cases;
- missing, invalid, expired, revoked and scope-mismatched approvals, policy expiry, policy/allowlist scope mismatch and policy `require_approval=False`;
- deterministic cancellation and deadline thresholds at zero and non-zero boundaries;
- request-count, measurement-count, total-byte, config-metadata and request-metadata resource limits;
- failed-read measurement promotion attempts, non-synthetic provenance promotion attempts and session-wide safety-invariant violations;
- immutable metadata, defensive serialization, strict validation and all safety invariants.

All fixtures are deterministic in-memory objects; no test accesses a real host path, device, hardware or control.

## 8. Trust limitations and deferred functionality

- R3.4 is a deterministic simulator orchestrator, not a production acquisition daemon, scheduler or Linux adapter. It performs no asynchronous/concurrent execution, background loop, service installation or real time scheduling; cancellation and deadlines are deterministic caller-supplied thresholds.
- It does not implement real filesystem primitives, OS containment/symlink/TOCTOU enforcement, R3.3 production reader (still simulated), USB/device discovery, live acquisition, R3.5 attestation or R3.6 R2.4/R1 reporting bridge integration.
- A successful simulated session, valid policy/approval and synthetic measurements never prove device existence, hardware observation, hardware validation, trusted host provenance or production filesystem security. Trust remains unavailable until separately reviewed attestation/validation milestones and explicit approval gates.
- No OS permission, privilege, power-management, network, subprocess or system-control capability exists. R3.4 stops here; R3.5 is not started.

## 9. Verification

- Focused R3.4 tests (`test_acquisition_simulator_session`): **9 tests, OK**, genuine process exit **0**.
- R3.1 acquisition contract tests: **15 tests, OK**, exit **0**.
- R3.2 policy tests: **11 tests, OK**, exit **0**.
- R3.3 simulator tests: **12 tests, OK**, exit **0**.
- R2 regression tests: **132 tests, OK**, exit **0**.
- Full unittest suite: **568 tests, OK (1 skipped on Windows)**, genuine process exit **0**.
- `py_compile`, `git diff --check`, static safety audit (no forbidden filesystem/device/network/subprocess/control imports or calls; no R2 source changes), documentation consistency and staged secret checks: exit **0** / **0 findings**.

No real filesystem, host, USB, device, hardware, privileged, network, subprocess, power-management or system-control access occurred.
