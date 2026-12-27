# R3.2 Acquisition Policy, Allowlist and Approval Contract

> R3.2 is an **offline software-contract milestone**. It defines immutable policy, allowlist, request, approval and decision models plus a deterministic in-memory evaluator. It does not read files or paths, resolve symlinks, access `/sys`, `/proc`, `/dev`, `/run` or any host interface, discover or touch USB/devices, perform acquisition, execute controls, mint trusted host observation, or authorize operating-system permissions.

## 1. Scope and package layout

The implementation lives in `src/batteryos/acquisition_policy/` and builds on the R3.1 acquisition contract package (`batteryos.acquisition_contract`) and R2 validation/immutability/trust boundaries.

| File | Responsibility |
| --- | --- |
| `models.py` | Immutable policy, allowlist, allowlist entry, request, approval, decision, result and validation-result models with fixed safety invariants. |
| `validation.py` | Strict mapping/model validation, bounded identifiers/limits, allowlist scope checks, policy-to-allowlist consistency, metadata and forbidden-claim checks. |
| `evaluator.py` | Pure deterministic request evaluation returning explicit allow/deny/approval-required/expired/revoked/invalid decisions and reason codes. |
| `serialization.py` | Deterministic strict JSON serialization and deserialization for policy, allowlist, approval, request and decision artifacts. |
| `__init__.py` | Public exports, including compatibility aliases (`evaluate_acquisition_policy`, `evaluate_policy_request`, `validate_policy_allowlist`, `validate_acquisition_policy_set`). |

`batteryos.acquisition_policy` is listed in `pyproject.toml`. It has no filesystem, network, subprocess, device or hardware dependencies.

## 2. Safety invariants

Every policy, allowlist, request, approval, validation-result and decision artifact exposes the same invariant fields wherever represented:

```text
hardware_observed=False
hardware_validated=False
host_access_performed=False
trusted_host_observation=False
read_only=True
advisory_only=True
execution_performed=False
```

Policy/allowlist/request/approval/decision artifacts additionally expose `grants_hardware_access=False`; validation-result artifacts do not claim hardware access. Direct construction and validation reject any attempt to set those flags to a different value. Decisions set `offline_only=True`.

These flags mean **offline policy representation only**:

- A valid schema, request/policy identifier, approval record or caller-supplied boolean does not prove a device exists, a source is physically accessible, or a host observation occurred.
- An approved offline decision does not grant filesystem, USB, hardware, root or OS permissions and does not authorize acquisition execution.
- Trust assignment remains inside the reviewed R2.3/R2.4/R2.6 boundaries; R3.2 does not mint `trusted_host_observation` or any trusted provenance.
- Source paths/roots in allowlist/policy models are descriptive metadata only, never proof of containment or permission.

## 3. Acquisition policy schema

`AcquisitionPolicy` is a versioned immutable model validated from a mapping with strict unknown-field rejection, or constructed directly. Required keys:

| Field | Type/constraint |
| --- | --- |
| `kind` | Exact `batteryos_acquisition_policy`. |
| `schema_version` | Exact integer `1`; unknown schema versions fail with `schema.unsupported_version`. |
| `policy_id` | Bounded opaque identifier (`[A-Za-z0-9._:-]{1,128}`). |
| `policy_version` | Positive integer; R3.2 supports only `policy_version=1` (`policy.unsupported_version` otherwise). |
| `allowed_modes` | Non-empty unique subset of `fixture`, `simulated`, `read_only`, `live_read_only`, `live`. |
| `allowed_device_kinds` | Non-empty unique identifiers. |
| `allowed_source_kinds` | Non-empty unique identifiers. |
| `allowed_metrics` | Non-empty unique bounded metric names (`[a-z][a-z0-9_]*`). |
| `allowed_interfaces` | Non-empty unique bounded interface IDs (`[a-zA-Z0-9][a-zA-Z0-9._:-]*`). |
| `min_sampling_interval_seconds` | Explicit positive finite number `>= 0.001`, bounded by a maximum. |
| `max_sampling_interval_seconds` | Explicit positive finite number `<= 86400`; must be `>= min_sampling_interval_seconds`. |
| `max_session_duration_seconds` | Explicit positive finite number `<= 604800`. |
| `max_measurements` | Explicit positive integer `<= 10000`. |
| `max_payload_bytes` | Explicit positive integer `<= 1048576` (non-boolean). |
| `require_approval` | Explicit boolean (defaults to `True` when constructed directly). |

Optional keys:

- `allowlist_ids`: bounded identifier tuple (empty is allowed; when non-empty the allowlist ID must be listed).
- `allowed_source_roots`: bounded descriptive path metadata tuple; traversal segments, broad roots (`/`, `\`, `.`), wildcards and control characters are rejected lexically. This is **descriptive policy data only** and is not filesystem enforcement.
- `valid_from` / `expires_at`: optional timezone-aware ISO-8601 timestamps with ordered validity (`valid_from <= expires_at`).
- `metadata`: bounded JSON-native metadata, immutable at nested levels.

Missing required fields, unknown fields, duplicate/ambiguous permission entries, invalid limits, invalid modes/kinds/metrics/interfaces and non-finite numbers fail closed. Validity is evaluated against the request timestamp or explicit `evaluated_at`; when validity metadata exists and no trustworthy evaluation time is supplied, evaluation denies with `policy.evaluation_time_missing`.

## 4. Allowlist semantics

`AcquisitionAllowlist` contains an explicit allowlist ID/version and bounded entries. Each entry (`AcquisitionAllowlistEntry`) supports:

- `interface_id` (named source-interface identifier), `metric` (expected telemetry field), `device_scope` and `source_scope` (non-empty identifier tuples for active entries).
- `expected_format`: `decimal`, `integer`, `boolean` or `status`.
- `expected_unit`: optional known unit name (`percent`, `V`, `A`, `W`, `Wh`, `degC`, `s`, `Hz`, `count`, `status`, `bool`); absent for unitless/status.
- `source_root` / `source_paths`: optional descriptive path metadata; bounded and lexically filtered, never resolved or opened.
- `denied`: boolean; a denied entry explicitly blacklists its interface for this allowlist.
- `metadata`: bounded JSON-native metadata.

Top-level `denied_interfaces` names explicitly denied interfaces. Deny wins: an active entry conflicting with a denied interface, or duplicate active `(interface_id, metric)` entries, fails validation (`allowlist.denied_conflict`, `allowlist.duplicate_entry`). `has_interface()`, `entry_for()`, `denied_interface()` and the `allowed_interfaces`/`allowed_metrics` properties provide deterministic lookups without filesystem access.

Policy-to-allowlist consistency (`validate_policy_allowlist_consistency` / `validate_acquisition_policy_set` / `validate_policy_allowlist`) verifies:

1. When the policy lists `allowlist_ids`, the allowlist ID is permitted.
2. Every active entry interface and metric is allowed by the policy.
3. Every declared descriptive source path/root is in `policy.allowed_source_roots` when that policy field is non-empty.

Mismatches produce `allowlist.policy_id_mismatch`, `allowlist.interface_not_allowed`, `allowlist.metric_not_allowed` or `allowlist.source_root_not_allowed` and fail closed.

**Filesystem limitation:** paths and roots are policy descriptors only. Lexical checks are not filesystem security, cannot establish containment, do not resolve symlinks, and do not prevent TOCTOU races. R3.2 performs no canonicalization, `realpath`, `open`, `stat` or descriptor operations. Actual safe filesystem enforcement is deferred to R3.3 and requires separately reviewed descriptor-relative/no-follow mechanisms.

## 5. Approval lifecycle and scope

`AcquisitionApproval` represents an explicit, scoped approval record with:

- `approval_id`, `requested_operation` (allowlist: `read_snapshot`, `read_sample`, `read_session`), `policy_id` and applicable `policy_version`.
- `issuing_authority` (bounded label only; not authenticated), `created_at`, optional `expires_at` (ordered).
- `target_device_ids`, `target_source_ids`, optional `target_metrics` and `target_interfaces` (scoped, non-empty target device/source scope for any status other than `not_requested`).
- `status`: one of `not_requested`, `pending`, `approved`, `denied`, `expired`, `revoked`.
- Revocation state: `revoked`, optional `revoked_at`, optional `revocation_reason`; `revocation_state` is derived (`revoked`/`not_revoked`) and conflicting combinations fail validation (`approval.state_conflict`, `approval.revocation_state_conflict`).
- `metadata`: bounded JSON-native metadata.

A minimal `{"approval_id": ..., "status": "not_requested"}` record is valid. Any other status requires the operation/policy/authority/timestamp/scope fields. Approval is bounded and non-transferable: evaluation rejects policy-ID/version mismatch, operation mismatch, and device/source/metric/interface scope mismatch. Expired or revoked approvals fail closed even when status is still `approved`.

Approval records are **offline representations only**: they do not authenticate the issuing authority, create a real authorization mechanism, grant OS permissions, transfer across policy scopes, or authorize hardware access. Caller-provided JSON/booleans and ordinary constructors cannot establish trust or hardware authorization.

## 6. Synthetic acquisition request

`AcquisitionRequest` describes a synthetic operation for policy evaluation. It carries `request_id`, `operation`, `mode`, `device_id`, `source_id`, `device_kind`, `source_kind`, `metric`, `interface_id`, explicit requested sampling interval/session duration/measurement count/payload bytes, optional expected format/unit, optional `policy_id`/`policy_version`, optional timezone-aware `request_timestamp`, and bounded metadata.

```json
{
  "kind": "batteryos_acquisition_request",
  "request_id": "request-fixture-1",
  "operation": "read_snapshot",
  "mode": "simulated",
  "device_id": "battery-device-1",
  "source_id": "battery-1",
  "device_kind": "battery",
  "source_kind": "battery",
  "metric": "battery_percent",
  "interface_id": "battery.capacity",
  "requested_sampling_interval_seconds": 10.0,
  "requested_session_duration_seconds": 60.0,
  "requested_measurement_count": 10,
  "requested_payload_bytes": 1000,
  "expected_format": "decimal",
  "expected_unit": "percent",
  "policy_id": "policy-fixture-1",
  "policy_version": 1,
  "request_timestamp": "2026-10-22T12:00:00Z"
}
```

Requests are validated with the same bounded identifier, metric/interface, finite-limit, timestamp and strict-key rules. Request validation failure yields a structured `invalid_request` decision rather than an exception; malformed objects (including adversarial mappings) fail closed.

## 7. Deterministic offline evaluation

`evaluate_acquisition_request(request, policy, allowlist, approval=None, *, evaluated_at=None)` (aliases `evaluate_acquisition_policy`, `evaluate_policy_request`) is pure and deterministic. It performs no filesystem, network, device or host access and requires no approval when the policy explicitly sets `require_approval=False`, except that any `live_*`/`live` mode always requires an approval unless denied earlier.

Decision values (`AcquisitionPolicyDecision.decision`):

| Decision | Meaning |
| --- | --- |
| `allowed` | Offline policy checks passed (`allowed=True`; still `grants_hardware_access=False`, `offline_only=True`). |
| `denied` | Policy/allowlist/limit/scope/policy-validity/approval-scope or approval-denied failure. |
| `approval_required` | Policy or live mode requires approval, or approval is missing/pending/not requested. |
| `invalid_request` | Request or evaluation timestamp is malformed/invalid; no permission is granted. |
| `approval_expired` | Approval status expired or approval `expires_at` is past evaluation time. |
| `approval_revoked` | Approval is revoked (`revoked=True` or status `revoked`). |

Evaluation order and fail-closed behavior:

1. Validate request -> `invalid_request` with `request.invalid` plus validation issue codes.
2. Validate policy -> `denied` with `policy.invalid`; validate allowlist -> `denied` with `allowlist.invalid`; validate policy/allowlist consistency -> `denied` with `allowlist.policy_mismatch` plus consistency codes.
3. Validate evaluation timestamp (explicit `evaluated_at`, else request timestamp when policy/approval timestamps are needed) -> `invalid_request` for malformed timestamp or `policy.evaluation_time_missing`.
4. Check policy validity window, policy ID/version references, permitted mode/device kind/source kind/metric/interface, sampling/duration/measurement/payload limits, then allowlist deny/interface/metric/scope/format/unit rules. Any failure returns `denied` with explicit reason codes and never broadens permissions.
5. Evaluate approval: invalid approval fails closed; revoked/expired/denied/pending/approved are handled explicitly; approval expiry/missing evaluation time and policy-ID/version/operation/device/source/metric/interface scope mismatches fail closed.
6. Only after all checks pass return `allowed`.

Representative reason codes include: `request.invalid`, `policy.invalid`, `policy.id_mismatch`, `policy.version_mismatch`, `policy.mode_not_allowed`, `policy.device_kind_not_allowed`, `policy.source_kind_not_allowed`, `policy.metric_not_allowed`, `policy.interface_not_allowed`, `policy.not_yet_valid`, `policy.expired`, `policy.evaluation_time_missing`, `limits.interval_below_min`, `limits.interval_above_max`, `limits.duration_exceeded`, `limits.measurements_exceeded`, `limits.payload_exceeded`, `allowlist.invalid`, `allowlist.policy_mismatch`, `allowlist.interface_denied`, `allowlist.interface_not_allowed`, `allowlist.metric_not_allowed`, `allowlist.device_scope_mismatch`, `allowlist.source_scope_mismatch`, `allowlist.format_mismatch`, `allowlist.unit_mismatch`, `approval.invalid`, `approval.required`, `approval.pending`, `approval.not_requested`, `approval.denied`, `approval.expired`, `approval.revoked`, `approval.evaluation_time_missing`, `approval.policy_id_mismatch`, `approval.policy_version_mismatch`, `approval.operation_mismatch`, `approval.device_scope_mismatch`, `approval.source_scope_mismatch`, `approval.metric_scope_mismatch`, `approval.interface_scope_mismatch`, and `policy.allowed` on success.

`AcquisitionPolicyDecision` exposes `decision`, `allowed`, `reason_codes`, `issues`, `policy_id`, `policy_version`, `request_id`, `approval_id`, `approval_status`, `evaluated_at`, `offline_only=True`, and all safety invariants; it is immutable and serializes deterministically.

## 8. Validation, metadata and serialization guarantees

- **Strict keys:** unknown fields are rejected; required fields are explicit; non-mapping structures fail closed.
- **Bounded values:** identifiers/strings, scope/entry counts (max 256), metadata depth (8), metadata nodes (1024), metadata string length (512), metadata key length (128), integer bounds and list size limits are enforced. Non-finite floats, unsupported metadata values, sets, arbitrary objects, cycles and deeply nested structures are rejected.
- **Canonical output:** immutable models freeze nested tuples/dicts and return defensive copies from `to_dict`; attempts to mutate nested metadata fail.
- **Metadata trust:** R2 metadata validation and external-claim scanning are reused; metadata claiming `trusted_host_observation`, `host_observed`, hardware/kernel/attestation/host-origin trust, or validation is rejected (`provenance.attestation_claim_forbidden`, `safety.claim_forbidden`). No arbitrary Python object enters serialized metadata.
- **Strict JSON:** `acquisition_policy_to_json`, `acquisition_allowlist_to_json`, `acquisition_approval_to_json`, `acquisition_request_to_json` and `acquisition_policy_decision_to_json` emit sorted-key, `allow_nan=False`, ASCII, newline-terminated JSON. `*_from_json` functions reject empty/non-string inputs, malformed JSON, non-finite JSON constants (`NaN`, `Infinity`) and excessive nesting, then apply full schema validation. JSON parsing is not claimed to be cryptographic integrity.
- **Validation results:** `AcquisitionPolicyValidationResult`, `AcquisitionAllowlistValidationResult`, `AcquisitionApprovalValidationResult`, `AcquisitionRequestValidationResult` and `AcquisitionPolicySetValidationResult` return structured `TelemetryIssue` tuples and safety invariants, never silently trust invalid/incomplete data.

## 9. Trust limitations and deferred functionality

R3.2 deliberately does **not** implement:

- R3.3 secure filesystem readers, descriptor-relative open/stat, symlink/no-follow policy, canonical containment checks or TOCTOU mitigation.
- R3.4 acquisition sessions/executors, daemon integration, device discovery, USB access or any live/simulated reader.
- R3.5 attestation/trusted host-observation design.
- R3.6 bridge integration into R2.4/R1 reporting or transport-support expansion.
- OS privilege management, permission granting, power-management or any system control.

R3.2 remains fixture-only and performs no acquisition or hardware access. A future live implementation must satisfy the R3.0 threat model, Gate A–E approvals, isolated/simulated testing and separately reviewed filesystem/attestation mechanisms before any trusted host observation or live hardware claim is possible.

## 10. Tests and verification

`tests/test_acquisition_policy.py` contains 11 focused offline tests covering valid construction/round trips, all seven safety invariants, unknown schema/policy versions and fields, invalid identifiers/limits/formats/units, policy/allowlist consistency, allowlisted/denied interfaces, scope and limit mismatches, approval states/expiry/revocation/state conflicts, policy-version/scope mismatches, malformed/deep/oversized/cyclic metadata, nested immutability, malformed/non-finite JSON, fail-closed evaluation, deterministic decisions and descriptive source-root metadata. No test accesses real devices, host paths or telemetry.
