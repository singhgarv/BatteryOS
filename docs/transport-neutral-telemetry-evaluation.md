# BatteryOS R2.5 — Transport-Neutral Canonical Telemetry Evaluation Boundary

## 1. Status and Scope

**Milestone:** R2.5 fixture-only transport-neutral canonical telemetry evaluation.

This milestone separates canonical telemetry interpretation from Phase 2's USB-specific
eligibility rules. It adds a small canonical evaluator that consumes validated R2.1 fixture
capture bundles and reuses existing canonical field mappings, unit conversion, range
validation, timestamp normalization, and sampling analysis without invoking Phase 2's USB
gate.

**Not implemented:** no live acquisition, Linux host access, `/sys`/`/proc`/`/dev`/`/run`
access, hardware access, filesystem collector, subprocess, network, privilege escalation,
power/thermal/brightness/suspend/shutdown control, legacy collector integration, hardware
validation, trusted host attestation, dependencies, or R2.6/R3 work.

## 2. Architecture

```text
validated R2.1 CaptureBundle / capture mapping
        |
        v
canonical_evaluation.evaluate_canonical_capture(payload, source_id=None)
  - R2.1 validate_capture_bundle() (structure, strict fields, units, provenance)
  - preserve transport/role/source identity and provenance as diagnostics
  - convert canonical fields/raw aliases with mappings.convert_record_measurements()
  - validate numeric/schema ranges through existing FIELD_SPECS/mapping rules
  - normalize timestamps to UTC and compute per-source sampling via analyze_sampling()
  - classify evaluated / partial / invalid / unsupported / unavailable outcomes
  - NEVER call Phase 2 check_device_eligibility() or evaluate_fixture_telemetry()
        |
        +--> canonical result / JSON diagnostics
        +--> to_benchmark_manifest(...) with explicit run/test/workload metadata
                  |
                  v
           R2.4 trust-aware analysis APIs (baseline / intelligence / policy)
                  |
                  v
           R2.1 canonical bridge branch for platform/ACPI battery captures -> R1 trust-aware report
```

### 2.1 Public API

From `batteryos.integration` or `batteryos.integration.canonical_evaluation`:

- `evaluate_canonical_capture(payload, *, source_id=None)` (alias
  `evaluate_transport_neutral_capture`)
- `CanonicalEvaluationResult`, `CanonicalSourceEvaluation`, `CanonicalRecordEvaluation`
- `canonical_result_to_json(result)`
- constants: `CANONICAL_EVALUATION_KIND`, `CANONICAL_SCHEMA_VERSION`,
  `CANONICAL_BOUNDARY`, `CANONICAL_EVALUATION_STATUSES`, `CANONICAL_RECORD_STATUSES`,
  `KNOWN_TRANSPORT_LABELS`, `CANONICAL_SUPPORT_NOTE`

Supported inputs in R2.5 are **validated fixture/synthetic/replay capture bundles or
mappings** following the R2.1 schema (including CaptureBundle instances). No arbitrary live
system paths, readers, collectors, or host APIs are accepted.

## 3. Transport Identity Versus Telemetry Semantics

Transport identity is preserved verbatim (`transport` field) and reported as diagnostics:

- `source.transport` is never rewritten to `usb` and never used to alter canonical values.
- `source.transport_support` is always `"not_claimed"` in R2.5; transport labels do not
  assert acquisition or hardware support.
- Known fixture transport labels (`usb`, `platform`, `acpi`, `internal`, `pci`, `i2c`,
  `bluetooth`, `fixture`, `synthetic`, `replay`, `unknown`) are recognized as documented
  labels; any other label is preserved with a `canonical.transport_unrecognized` warning
  rather than relabelled or rejected solely for its name.
- Transport-neutral evaluation means **canonical telemetry interpretation is independent
  of a transport-label allowlist**. It does **not** mean every transport is supported for
  acquisition, hardware validation, or future live integration.

`source.provenance`, `record.provenance`, `field_provenance`, `source_root` (capture/audit
diagnostic), source/record issues, `unsupported_fields`, conversion metadata, and original
`raw_timestamp` are preserved.

## 4. Relationship to Phase 2 USB-Specific Evaluation

Phase 2 remains unchanged and authoritative for its specialized USB-battery fixture path:

- `check_device_eligibility()` still accepts only case-folded transport `usb` and
  `device_kind` `battery`; non-USB/platform/ACPI/I2C/etc sources still fail Phase 2 with
  `device.transport_not_usb` (or `device.kind_unsupported`).
- `evaluate_fixture_telemetry()` still enforces USB-only eligibility and
  `usb_only_eligibility_enforced=True`; `validate_telemetry()` is untouched.
- The canonical evaluator reuses only pure canonical primitives: R2.1
  `convert_record_measurements()`, `PHASE2_FIELD_UNITS`/`FIELD_SPECS` range rules,
  `is_known_measurement_key()`, `analyze_sampling()`, and R2.1 validation. It does not call
  or fork `check_device_eligibility()`, `validate_telemetry()`, or
  `evaluate_fixture_telemetry()`.
- R2.1 `adapt_capture_to_phase2()` still rejects non-USB platform/ACPI/other battery
  sources and preserves their transport verbatim; no USB relabeling was added.

Canonical evaluated values may therefore be identical for `usb`, `platform`, `acpi`, `i2c`,
`fixture`, etc., while only the USB path can pass Phase 2's specialized eligibility gate.

## 5. Canonical Fields, Units, and Provenance

### 5.1 Fields and units

The canonical evaluator reuses R2.1's canonical field table and aliases:

- Canonical fields: `battery_percent`, `battery_health_percent`, `energy_now_wh`,
  `energy_full_wh`, `energy_design_wh`, `voltage_v`, `current_a`, `power_w`,
  `temperature_c`, `cpu_utilization_percent`, `backlight_percent`, `charging`,
  `ac_connected`, `wifi_connected`.
- Raw aliases: `capacity`, `energy_now`, `energy_full`, `energy_design`,
  `energy_full_design`, `voltage_now`, `current_now`, `power_now`, `temp`, `status`,
  `online`, with the same explicit-unit and divisor rules as `mappings.py`.
- No unit is inferred from magnitude. Raw aliases require explicit declared units;
  canonical fields require schema-defined units or exact matching declared units.
- Conversions preserve `source_key`, raw value, source/target units, divisor, absolute flag,
  method, and converted value.
- Missing/unavailable values remain `None` and have `measurement_states` `"unavailable"`;
  values are never zero-filled. Invalid attributes remain explicit issues; unknown keys are
  diagnosed by the validator (`record.unknown_measurement`) or listed in
  `unsupported_fields` for defensive direct calls.

### 5.2 Record/source statuses

- Record statuses: `evaluated`, `partial`, `invalid`, `unsupported`, `unavailable`.
- Source statuses follow source binding status when not supplied; supplied sources are
  `evaluated` when all records evaluate, `partial` when any record is partial/invalid/
  unavailable, `invalid` when all invalid, or `unavailable` when there are no evaluable
  records.
- Result statuses: `evaluated`, `partial`, `invalid`, `unsupported`, `unavailable`.
  Invalid R2.1 bundles return `valid=False`, `status="invalid"`, no sources/records, and
  structured validation issues.
- `source_id` selection evaluates one explicitly selected source; unknown IDs reject with
  `canonical.source_not_found`. Evaluating all sources does not merge or average them.

### 5.3 Provenance and trust limitations

- Every source/record preserves its original provenance label and field provenance.
- `result.provenance_trust` is built with the R2.3 external-claim trust boundary; it always
  reports `trusted_host_observation=False`, `attestation_status="unavailable"`,
  `hardware_observed=False`, `hardware_validated=False`, and
  `host_access_performed=False`.
- A nested `kernel_reported` claim is preserved as an unverified claim diagnostic
  (`claimed_kernel_reported=True`) but never becomes host evidence; a nested
  `host_observed`/trust/validation claim is rejected by R2.1 validation with structured
  issues.
- No transport label, provenance string, timestamp, or caller metadata can establish trusted
  host observation.

## 6. Failure and Partial-Data Behavior

- Invalid bundle/schema/safety flags -> `valid=False`, `status="invalid"`, structured
  `issues`, no evaluated records.
- Partial capture/source/records -> `status="partial"`; missing and unavailable fields
  remain explicit; no records are silently fabricated.
- Unsupported source status -> source/result status `"unsupported"`; no record evaluation.
- Unavailable source with no records -> status `"unavailable"`; sampling is `None`.
- Per-source sampling is computed only for evaluated/partial records with valid timestamps;
  top-level `sampling` is the single-source sampling when exactly one source is evaluated
  and `None` for multi-source results (details remain in `sampling_by_source`).
- Malformed R2.1 input is rejected before canonical evaluation; unknown/malformed
  measurement issues remain diagnosable through the returned issues.

## 7. R1 and R2.1 Integration

### 7.1 Safe additive R2.1 bridge path

For a fixture capture with exactly one supplied `role="battery"`, `device_kind="battery"`
source whose transport label is `platform` or `acpi`, `bridge_capture_to_report()` uses the
canonical evaluator and converts the canonical single-battery result into a benchmark
manifest using explicit `run_id`/`test_name`/`workload` metadata, then calls the R2.4
trust-aware `analyze_trust_aware_report()`.

- Existing USB battery fixture captures continue through `adapt_capture_to_phase2()` and the
  existing Phase 2 bridge path unchanged.
- Non-USB labels such as `fixture` that previously reached the Phase 2 rejection path keep
  that existing compatibility behavior; R2.5 only adds the explicit platform/ACPI canonical
  bridge branch. Other transports remain deferred for bridge integration.
- Canonical bridge results include `CaptureBridgeResult.canonical_evaluation` and
  `integration_metadata["canonical_evaluation"]` summaries, while preserving capture/source/
  record issues and trust diagnostics.
- R1 report schema version, CLI behavior, and existing report fields are unchanged; trust
  metadata remains additive and `hardware_validated`/`host_access_performed` remain false.
- No live transport support is claimed by the bridge.

### 7.2 Direct R1/R2.4 path

`CanonicalEvaluationResult.to_benchmark_manifest(run_id=..., test_name=..., workload=...,
environment=...)` requires explicit metadata and produces a benchmark manifest for R2.4
trust-aware APIs or R1 benchmark-manifest input. It never fabricates workloads or
baselines, never routes through Phase 2 USB eligibility, and rejects conversion when the
result is invalid/unsupported/unavailable or has multiple battery sources without selection.
R2.4 trust-aware baseline/intelligence/policy APIs consume the result conservatively;
`require_hardware_observation` and kernel-only policy safety remain denied for unverified
fixture/synthetic/replay/unknown evidence.

## 8. Deferred and Unsupported Work

- Live Linux/ACPI/platform/thermal/AC acquisition and sysfs/procfs access are not
  implemented.
- Other non-USB transport labels are preserved and diagnostically evaluable at the canonical
  layer, but are not integrated into the R1 bridge in R2.5; no transport is claimed supported.
- Signed current direction, charge-to-energy/health derivation, multi-zone thermal modeling,
  backlight ratio, stateful CPU utilization, and other deferred mapping decisions from R2.2
  remain deferred.
- Trusted host-observation attestation and hardware validation remain unavailable.

## 9. Safety and Verification

Implemented paths:

- `src/batteryos/integration/canonical_evaluation.py` — canonical evaluator, result models,
  manifest conversion, JSON serialization.
- `src/batteryos/integration/__init__.py` — additive exports.
- `src/batteryos/integration/report_bridge.py` — platform/ACPI canonical bridge branch.
- `src/batteryos/integration/models.py` — optional `canonical_evaluation` result field.
- `src/batteryos/reporting/trust_aware_analysis.py` — deep immutability fix for nested
  trust-state claim mappings/sequences requested by R2.5.
- `tests/test_canonical_evaluation.py` — focused R2.5 tests.

Safety invariants:

- No live host/device/filesystem collector/subprocess/network/control access was added.
- Phase 2 `check_device_eligibility()` USB-only gate remains intact and is never called by
  the canonical evaluator.
- Canonical result and bridge outputs keep `read_only=True`, `advisory_only=True`,
  `execution_performed=False`, `hardware_validated=False`, `host_access_performed=False`,
  `hardware_observed=False`, `trusted_host_observation=False`.
- Caller input bundles are not mutated; result serialization is deterministic strict JSON.
- Nested claim mappings/sequences in `AnalysisTrustState` are deeply frozen/read-only; tests
  verify caller mutation attempts cannot alter retained trust diagnostics. This is ordinary
  in-process Python immutability, not cryptographic security.

Focused R2.5 tests: **13 tests, OK** (implementation run). Full-suite, regression, compile,
diff, and static audit results are recorded in the R2.5 status addendum and final report.

**Document status:** R2.5 canonical transport-neutral telemetry evaluation boundary complete.
R2.6/R3/live acquisition were not started.
