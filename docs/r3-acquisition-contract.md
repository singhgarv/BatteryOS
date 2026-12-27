# BatteryOS R3.1 — Acquisition Schema, Session and Identity Contract

## 1. Status and Scope

**Milestone:** R3.1 — acquisition schema, session, and identity contract.

**Status:** Pure software-contract milestone; fixture/synthetic data only. This
package defines immutable models, strict validation, and deterministic JSON
serialization/deserialization for future acquisition. It performs no live
acquisition, filesystem/device/hardware access, USB/device discovery, sysfs/
procfs/dev/run access, subprocess, network, privileged operation, power control,
attestation, or execution.

**Package:** `src/batteryos/acquisition_contract/`

- `models.py` — constants and immutable identity/session/measurement/freshness models
- `validation.py` — strict schema/identity/reference validation and issue results
- `serialization.py` — deterministic strict JSON encoding/decoding
- `__init__.py` — public API exports

R3.1 implements only the foundational contract described in
`docs/r3-acquisition-readiness.md`. R3.2 policy enforcement, R3.3 secure readers,
R3.4 acquisition execution, R3.5 attestation, R3.6 bridge integration, live
acquisition, and hardware validation are deferred and not implemented.

## 2. Versioning and Public Contract

- Session kind: `batteryos_acquisition_session`
- Acquisition contract kind constant: `batteryos_acquisition_contract`
- Schema version: exact integer `1` (`schema_version`); unsupported/wrong versions
  fail safely with structured issues.
- Public models: `AcquisitionSessionIdentity`, `AcquisitionDeviceIdentity`,
  `AcquisitionSourceIdentity`, `AcquisitionFreshness`, `AcquisitionMeasurement`,
  `AcquisitionSession`.
- Validation/result: `validate_acquisition_session()`,
  `validate_acquisition_contract()`, `acquisition_session_from_dict()`,
  `AcquisitionContractValidationResult` (aliases `AcquisitionValidationResult`,
  `AcquisitionSessionValidationResult`), with `valid`, `session`, `issues`, and
  invariant safety flags.
- JSON API: `acquisition_session_to_json()`, `acquisition_contract_to_json()`,
  `acquisition_session_from_json()`, `acquisition_contract_from_json()`,
  `validate_acquisition_session_json()`.

## 3. Identity Semantics

All identifiers are bounded opaque strings matching the R2 identifier pattern
(`[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}` unless otherwise stated); empty, whitespace,
path-like, control, oversized, duplicate, or conflicting values are rejected.

### 3.1 Device identity

`AcquisitionDeviceIdentity` records `device_id`, `device_kind`, `transport`,
optional `vendor_id`/`product_id`/`model`, and bounded metadata. Transport and
device kind are preserved verbatim as descriptive labels; no transport relabeling
or compatibility inference occurs. Device identity strings never prove physical
identity, hardware compatibility, or trusted host origin.

### 3.2 Source identity

`AcquisitionSourceIdentity` records `source_id`, required declared `device_id`,
`role`, `status`, `provenance`, optional lexical `source_root` metadata, and
bounded metadata. Roles align with R2 (`battery`, `ac`, `thermal`,
`thermal_primary`, `environment`, `other`); source statuses are `supplied`,
`unsupported`, `unavailable`, or `invalid`. `source_root` is descriptive metadata
only; R3.1 never opens, lists, stats, or resolves it. Broad roots, traversal,
wildcards, and control characters are rejected lexically.

### 3.3 Session identity

`AcquisitionSessionIdentity` records an opaque `session_id`, `capture_origin`
(`synthetic`, `fixture`, `replay`, `unknown`), and bounded metadata. The full
`AcquisitionSession` exposes `identity` returning this representation. A session
ID is an identifier, not authentication or a trusted-origin capability.

## 4. Measurement Contract

`AcquisitionMeasurement` records `metric` (bounded identifier beginning with a
letter), `value` (JSON scalar or null; finite numbers, no boolean-as-number or
string coercion), `unit` (known R2 unit name if supplied; valid measurements
require a unit), `timestamp` (ISO-8601 with explicit timezone; required for
`valid`), `source_id`, `device_id`, `status`, `provenance` (external
classification label only), bounded optional quality/diagnostic `metadata`, and
R2-compatible structured `issues`.

Status vocabulary preserves distinctions:

- `valid`: non-null scalar, known unit/type compatibility, valid timestamp
- `missing`: observation/field missing; value must be `null`
- `unavailable`: known unavailable/null observation; value must be `null`
- `invalid`: malformed/out-of-range observation; bounded raw scalar may be preserved
  for diagnosis, never promoted to valid
- `malformed`: explicit malformed-label state with same non-promotion semantics
- `partial`: partial observation; value may be null or a validated scalar; no zero fill

Non-finite floats, huge integers, unsupported Python objects/containers, invalid
units, malformed/naive timestamps, and conflicting value/status combinations are
rejected. Missing values remain `None`; no telemetry is fabricated.

## 5. Session, Timing, Freshness, and References

`AcquisitionSession` is a frozen value object containing `session_id`,
`schema_version`, `capture_origin`, optional start/end timestamps and sampling
interval, session `status` (`complete`, `partial`, `interrupted`, `invalid`),
bounded device/source/measurement collections, optional `freshness`, bounded
metadata, and structured issues.

- Device and source identities are unique; duplicate IDs are rejected.
- Every source must reference a declared device; every measurement must reference
  a declared source and matching device; unknown/mismatched references fail.
- Valid/partial measurements cannot come from a non-`supplied` source.
- Duplicate measurements for the same `(source_id, device_id, metric, timestamp)`
  are rejected; the same metric at distinct timestamps is allowed.
- Collections are bounded: max 64 devices, 64 sources, 10,000 measurements.
  A `complete` session requires at least one declared device/source/measurement;
  partial/interrupted/invalid sessions may be empty.
- Start/end timestamps are validated and ordered; sampling interval must be finite
  and greater than zero.
- `AcquisitionFreshness` records `status` (`fresh`, `stale`, `unknown`,
  `unavailable`, `unverified`), finite non-negative `max_age_seconds`/`age_seconds`,
  optional assessed timestamp, and bounded metadata. A `fresh` status cannot have
  age exceeding max age. No clock is read; callers supply deterministic values.

## 6. Validation and Serialization Guarantees

- Strict top-level and nested keys; unknown fields and non-string keys rejected.
- Exact schema version/kind validation; missing required fields rejected.
- Reuses R2 metadata bounds/validation: JSON-native values only, finite numbers,
  integer bounds, depth ≤8, nodes ≤2,000, string ≤2,048, key ≤128, no arbitrary
  Python objects/sets/bytes/dataclasses; cyclic/deep metadata fails safely.
- R2 external-claim scan rejects forged host-observation/attestation/validation
  claims in nested metadata; `host_observed` provenance is rejected; external
  `kernel_reported` labels remain untrusted classification only.
- Serialization is deterministic strict JSON: sorted keys, ASCII, `allow_nan=False`,
  trailing newline, defensive plain exports. Deserialization rejects malformed JSON,
  non-finite JSON constants, deep nesting, invalid schema, and invalid values
  through a structured result rather than raising for ordinary bad input.
- Frozen models and deep-freeze metadata reject nested mutation attempts; exported
  `to_dict()` values are defensive copies. This is in-process immutability, not
  cryptographic integrity.

## 7. Trust Boundary and Safety Flags

R3.1 never assigns trusted host observation, hardware observation, or hardware
validation. `AcquisitionSession` and validation results expose invariant flags:
`read_only=True`, `advisory_only=True`, `execution_performed=False`,
`hardware_validated=False`, `host_access_performed=False`,
`hardware_observed=False`, `trusted_host_observation=False`. Trusted flags are
`init=False`; caller JSON/metadata claiming trusted/host/validation values is
rejected or safely quarantined by the R2 scanner. Trust assignment remains owned by
future reviewed R2/R3 attestation boundaries, not these ordinary constructors or
identifiers.

## 8. Deferred Functionality and Verification

**Deferred/not implemented:** discovery, allowlist/policy enforcement, secure
filesystem readers, simulated/live acquisition execution, session daemon,
attestation, hardware validation, R2.4/R1 live bridge integration, transport
support expansion, power/system control, and R3.2–R3.6 work. No live Linux/USB/
hardware/host-filesystem access or system change occurs.

**Verification (R3.1):** focused tests `tests/test_acquisition_contract.py` —
**15 tests, OK**, exit **0**; R2/R3 regression **132 tests, OK**, exit **0**;
Phase 2/4 **96 tests, OK (1 skipped)**, exit **0**; full suite **536 tests, OK
(1 skipped)**, genuine exit **0**; compile, diff, static safety, and documentation
consistency checks pass. R3.1 stops here; R3.2 is not started.
