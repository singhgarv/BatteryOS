# BatteryOS R2.6 — End-to-End Integration Boundary Hardening

## 1. Status and Scope

**Milestone:** R2.6 end-to-end integration boundary hardening (fixture-only,
software-integrity milestone).

This milestone adversarially reviews and hardens the complete integration path across
R2.1 capture validation and USB fixture adaptation, R2.3 provenance trust scanning,
R2.4 trust-aware analysis APIs, R2.5 canonical telemetry evaluation, and R1 reporting,
serialization, and CLI entry points. It does not expand transport or hardware support.

**Not implemented:** no live Linux/USB/ACPI/platform acquisition, `/sys`, `/proc`,
`/dev`, `/run`, `/var/run`, device-node, filesystem discovery, hardware access, sysfs
writes, subprocess, network, privilege escalation, system-control action, legacy
power-management change, new dependency, trusted host attestation, hardware validation,
or execution adapter. All tests use synthetic fixture objects or temporary fixture JSON
files.

## 2. End-to-End Paths Reviewed

1. R2.1 capture validation and deserialization (`validate_capture_bundle`,
   `capture_bundle_from_dict`, `CaptureBundle` / source / record / result models).
2. R2.1 USB fixture adapter (`adapt_capture_to_phase2`) and existing Phase 2 USB
   eligibility/normalization (`evaluate_fixture_telemetry`, unchanged).
3. R2.5 canonical evaluator (`evaluate_canonical_capture`, result models, JSON
   serialization, `to_benchmark_manifest`).
4. R2.1 report bridge and route selection (`bridge_capture_to_report`, canonical
   platform/ACPI branch, USB Phase 2 branch, unsupported/deferred behavior).
5. R2.3 provenance scanning, trust summaries, kernel claim quarantine/sanitization, and
   report/baseline/core propagation.
6. R2.4 trust-aware baseline/comparison/intelligence/policy APIs and output gating.
7. R1 `prepare_evidence`, reporting pipeline, report serialization, `battery-report`,
   and R2.1 `battery-capture`.

## 3. Confirmed Issues and Fixes

The following defects were confirmed with source inspection and focused probes before
implementation; fixes are additive and preserve valid fixture workflows.

| Confirmed issue | Fix | Regression coverage |
| --- | --- | --- |
| A mapping or dataclass field named `kernel_reported` was missed by `inspect_external_claims`; trust diagnostics could report `claimed_kernel_reported=False` while sanitization renamed the key. | Scanner detects `kernel_reported` mapping keys and dataclass fields; sanitizer handles dataclass values and renames forged dataclass fields to mapping-safe `unknown` output. | `test_nested_forged_claims_and_kernel_key_sanitization`, R2.3 tests |
| Forbidden host/attestation/validation claims nested outside `capture_metadata` (for example source `attributes`) were not rejected by R2.1 validation. | Capture validation scans the full capture payload for forbidden tokens/claims while retaining structured issue paths/codes; conservative descriptive-token rejection is documented. | `test_nested_forged_claims_and_kernel_key_sanitization`, R2.1 tests |
| `report_metadata` overrides were not JSON-native/bounded validated or scanned for forbidden claims, and report-metadata kernel claims were absent from bridge integration trust diagnostics. | `report_metadata` values use capture metadata bounds/type validation with `report.metadata_invalid_value`; forbidden claims return `invalid_input`; kernel claims are included in bridge/report trust diagnostics. | `test_report_metadata_validation_and_metadata_claims` |
| Canonical evaluation ignored capture-level `partial`, `interrupted`, and `invalid` statuses when all records looked evaluable, reporting `evaluated`/`valid=True` for non-complete/invalid captures. | `invalid` capture status returns `valid=False`, `status="invalid"` with `capture.invalid_status` and no sources/records; `partial`/`interrupted` captures downgrade an otherwise evaluated result to `partial`. | `test_partial_invalid_and_capture_status_propagation` |

| Nested mappings/sequences retained by frozen result models were mutable after validation/analysis (capture bundle metadata/units/records, Phase 2 evaluation, canonical result/source/record fields and trust/sampling blocks, bridge metadata, and R1 report sections). | Added `batteryos.immutability` defensive containers (`ImmutableDict`, `ImmutableList`) and recursive `freeze_value`; models freeze retained nested structures in `__post_init__`; `to_dict`/trust-state exports return defensive mutable copies. Mutation attempts raise `TypeError`. | `test_mutation_attempts_fail_and_exports_are_defensive_copies` |
| Canonical benchmark conversion accepted arbitrary workload mapping keys/unknown workload names and explicit environment metadata containing forbidden host/attestation/validation claims. | `to_benchmark_manifest` normalizes workload mappings through `describe_workload` (known names, description, optional start/end timestamps only) and rejects forbidden claims in explicit workload/environment metadata with `ValueError`. | `test_canonical_manifest_metadata_is_normalized_and_claim_checked` |
| Fixture CLI protected-path checks were lexical only and could be bypassed with traversal/repeated separators (for example `/tmp/../sys/...`); `battery-report` had no protected live-host input-path guard. | Shared `batteryos.cli._path_guard` lexically normalizes paths and rejects protected prefixes and traversal segments before any file read/stat; both `battery-capture` and `battery-report` use it. | `test_cli_success_error_and_protected_paths` |
| Safety-flag exposure was incomplete on some bridge/report/capture outputs (`hardware_observed`/`trusted_host_observation` missing in some serialized outputs). | Invariant flags are now exposed on capture, validation, Phase 2 adaptation, bridge, and R1 report outputs/models and `integration_metadata`; R2.1 schema accepts optional `hardware_observed=False`/`trusted_host_observation=False` (truthy values remain rejected as `safety.flag_invalid`). | `test_safety_flags_are_invariant_across_public_outputs` |

No defect was fixed speculatively: R2.1 Phase 2 USB eligibility
(`check_device_eligibility`, `validate_telemetry`, `evaluate_fixture_telemetry`) and
existing Phase 2/4 source were not changed.

## 4. Supported Fixture Workflows

- **USB battery fixture:** R2.1 capture validation -> `adapt_capture_to_phase2` ->
  existing Phase 2 USB eligibility/normalization -> R2.1 fixture wrapper ->
  `analyze_trust_aware_report`; `capture_cli` returns strict JSON and flags.
- **Platform/ACPI battery fixture:** R2.1 capture validation -> `evaluate_canonical_capture`
  (exactly one supplied battery source, `transport` case-folded to `platform` or `acpi`,
  `device_kind="battery"`) -> `to_benchmark_manifest` with explicit run/test/workload
  metadata -> R2.4 trust-aware reporting; no Phase 2 USB eligibility call and no transport
  support claim.
- **Partial/unavailable/invalid/unsupported fixtures:** statuses remain explicit;
  missing values stay `None` with unavailable state; invalid/unavailable records are not
  promoted to usable Phase 2/canonical evidence; bridge status is conservative
  (`partial_analysis`/`invalid_input`/`unavailable_evidence`/`deferred_evaluation`).
- **Multiple battery/mixed-device sources:** multiple supplied battery sources require
  explicit selection for direct canonical/Phase 2 APIs and defer in the bridge; mixed
  AC/thermal/unsupported sources stay in capture/integration metadata and never merge
  into the battery candidate.
- **Explicit metadata:** workload/run/test/environment metadata is required or optional
  as documented; no workload, baseline, environment, or measurement is fabricated.

## 5. Deferred Routes and Remaining Limitations

- Other non-USB transport labels are canonical-evaluable directly with
  `transport_support="not_claimed"` and `canonical.transport_unrecognized` warnings, but
  are not integrated into the R1 bridge; they continue to fail/defer through the existing
  Phase 2 compatibility path and never imply transport support.
- Live Linux/ACPI/platform/thermal/AC acquisition, allowlisted host readers, session
  attestation, freshness, redaction, TOCTOU hardening, hardware validation, and execution
  remain unimplemented. `hardware_validated=False`, `hardware_observed=False`,
  `host_access_performed=False`, and `trusted_host_observation=False` remain invariant on
  fixture outputs.
- Trusted host observation remains unavailable; R2.3–R2.6 trust diagnostics are
  in-process defensive classification, not cryptographic attestation.
- R2.1 bridge/validation conservatively rejects exact forbidden tokens/claims anywhere in
  captured fixture metadata/evidence, including descriptive text that literally uses
  those tokens; this is intentional defense and can limit unusual fixture metadata.
- R2.2 deferred mapping limitations (signed current direction, charge/health derivation,
  multi-zone thermal modeling, backlight ratio, stateful CPU utilization) remain deferred.
- R1 report schema remains version `1`; additive invariant flags and trust sections are
  documented; capture-level diagnostics beyond schema v1 remain in integration metadata.

## 6. Verification

- R2.6 focused suite (`tests/test_integration_boundary_hardening.py`): **15 tests, OK**,
  exit **0**.
- Combined R2.6 + R2.1–R2.5/R1 focused tests: **128 tests, OK**, exit **0**.
- Phase 2/4 regression (`test_linux_telemetry_validation`,
  `test_linux_telemetry_acquisition`): **96 tests, OK (1 skipped)**, exit **0**.
- Full unittest suite: **517 tests, OK (1 skipped)**, genuine Python process exit **0**.
- `py_compile` on changed Python files: exit **0**; `git diff --check`: exit **0**.
- Static audit: no Phase 1–6 source changes; Phase 2 USB eligibility gate unchanged;
  integration reporting uses `analyze_trust_aware_report` with no legacy `analyze_report`
  fallback; no live-host/control/subprocess/network imports or calls in changed fixture
  paths; no hardware validation or execution claim.

**Document status:** R2.6 integration boundary hardening complete. R2.7/R3, live
acquisition, hardware validation, and transport-support expansion were not started.
