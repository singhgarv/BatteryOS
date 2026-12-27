# BatteryOS R2 — Final Architecture Audit and Closure

## 1. Status, Scope, and Closure Decision

**Milestone:** R2.7 — final R2 architecture audit, verification, and closure
(fixture-only, software-integrity milestone).

**Closure decision:** R2 is closed as a fixture-only, read-only integration,
canonical telemetry, provenance-trust, trust-aware analysis, reporting, and CLI
architecture. R2.0–R2.6 are internally consistent within the documented boundaries,
their targeted and full regression suites pass, and no live host or hardware
capability is claimed or implemented.

**Not implemented:** no live Linux/USB/ACPI/platform acquisition, `/sys`, `/proc`,
`/dev`, `/run`, `/var/run`, device-node access, device enumeration, filesystem
collection, hardware access, sysfs writes, subprocess, network, privilege escalation,
system-control action, legacy power-management changes, new dependencies, trusted
host attestation, hardware validation, or execution adapter.

No R3 or live acquisition work was started. Historical milestone entries are preserved
and were not rewritten; this document is the R2 closure summary and reconciles current
status where earlier R2.1-era wording was superseded by R2.3–R2.6.

## 2. Final R2 Architecture and Data Flow

```text
Explicit fixture JSON / mapping / validated capture bundle
        |
        v
R2.1 capture validation (strict schema, units, ranges, source identity, safety flags)
        |
        +---- USB battery fixture ----+
        |                             |
        |                    R2.1 phase2_adapter
        |                    -> existing Phase 2 USB eligibility/normalization
        |                    -> R1 fixture wrapper
        |                             |
        +---- platform/ACPI battery --+
        |                             |
        |                    R2.5 evaluate_canonical_capture
        |                    -> canonical result + transport diagnostics
        |                    -> to_benchmark_manifest (explicit metadata)
        |                             |
        +---- unsupported/ambiguous --+--> explicit invalid/deferred result
                                      |
                                      v
                         R1 reporting / R2.3 external-claim trust scan
                         R2.4 trust-aware Phase 3 baseline/comparison
                         R2.4 trust-aware Phase 5 intelligence
                         R2.4 trust-aware Phase 6 advisory policy
                                      |
                                      v
                    deterministic R1 BatteryOSReport / strict JSON
                                      |
                    battery-capture / battery-report CLIs
```

The R2.6 deep-read-only result containers (`batteryos.immutability`) protect
retained nested capture, Phase 2, canonical, bridge, and report structures from
post-validation mutation while keeping serialization exports as defensive copies.

## 3. Completed R2.0–R2.7 Milestones

- **R2.0:** read-only Linux integration design, threat model, allowlist/privacy
  requirements, failure behavior, and explicit host-access blockers. Design only.
- **R2.1:** fixture-only capture bundle contract (`batteryos.integration`), strict
  validation/serialization, immutable models, Phase 2 USB adapter, R1 report bridge,
  and explicit-file `battery-capture` CLI.
- **R2.2:** transport-neutral architecture review, Phase 2/4 USB-only constraint audit,
  mapping/unit review, and deferred canonical architecture.
- **R2.3:** provenance trust boundary (`batteryos.reporting.provenance_trust`):
  external-claim vs validated-classification vs unavailable trusted-host attestation,
  recursive forbidden-claim scanning, unverified `kernel_reported` quarantine, and
  additive trust diagnostics through R1/R2.1.
- **R2.4:** immutable `AnalysisTrustState`, trust-aware Phase 3/5/6 APIs, output
  gating, and R1 pipeline integration; legacy lower-level APIs remain compatibility-only.
- **R2.5:** transport-neutral canonical evaluator (`evaluate_canonical_capture`),
  canonical result models, strict JSON serialization, explicit manifest conversion,
  and platform/ACPI canonical bridge branch.
- **R2.6:** end-to-end boundary hardening: key/dataclass kernel-claim detection,
  full-capture forbidden-claim scanning, report-metadata validation, capture-status
  propagation, deep nested immutability, canonical metadata hardening, and shared
  traversal-resistant CLI path guards.
- **R2.7:** final architecture audit and closure. Confirmed and fixed one remaining
  canonical manifest metadata defect: `to_benchmark_manifest()` now validates explicit
  environment metadata as JSON-native/bounded and validates workload description/timestamp
  metadata before emitting a manifest. Added closure regression tests and this document;
  appended the R2.7 status addendum and updated current-status counts/links without
  rewriting historical milestone entries.

## 4. Supported Fixture-Only Workflows

- **USB battery fixture:** validated R2.1 capture -> `adapt_capture_to_phase2()` ->
  existing Phase 2 USB eligibility/validation/normalization -> R1 fixture wrapper ->
  `analyze_trust_aware_report()`; `battery-capture` emits strict JSON.
- **Platform/ACPI battery fixture:** validated R2.1 capture with exactly one supplied
  battery source (`transport` case-folded to `platform` or `acpi`, `device_kind`
  `battery`) -> `evaluate_canonical_capture()` -> `to_benchmark_manifest()` with
  explicit run/test/workload/environment metadata -> trust-aware R1 reporting.
- **Direct canonical/R2.4 use:** canonical result/manifest may be consumed by
  `analyze_trust_aware_report()`, `build_trust_aware_baseline_dataset()`,
  `compare_trust_aware_run_to_baseline()`, `analyze_trust_aware_battery_run()`, and
  `evaluate_trust_aware_policy()`; no baseline or workload is fabricated.
- **Partial/unavailable/invalid/unsupported fixtures:** statuses remain explicit;
  missing values remain `None`; invalid/unavailable records are excluded from usable
  evidence; bridge and report statuses are conservative and deterministic.
- **Multiple battery/mixed-device fixtures:** multiple supplied battery sources require
  explicit selection in direct APIs and defer in the bridge; AC/thermal/unsupported
  auxiliary sources remain metadata and never merge into the battery candidate.
- **CLI fixture files:** `battery-capture` and `battery-report` read explicit JSON files
  only; protected live-interface paths and traversal segments are rejected before reads
  or stat calls, with structured errors and deterministic exit codes.

## 5. USB-Specific Versus Transport-Neutral Evaluation

- Phase 2 remains unchanged and authoritative for its specialized USB battery fixture
  path: `check_device_eligibility()` accepts only case-folded `transport="usb"` and
  `device_kind="battery"`; `validate_telemetry()` and `evaluate_fixture_telemetry()`
  retain USB-only enforcement and `usb_only_eligibility_enforced=True`.
- The R2.5 canonical evaluator interprets canonical telemetry independently of transport
  labels and never calls Phase 2's USB eligibility gate. It preserves transport labels,
  warns on unrecognized labels, and always reports `transport_support="not_claimed"`.
- Transport-neutral canonical evaluation does **not** mean transport support: only USB
  and the explicit platform/ACPI fixture bridge branch are integrated end to end; other
  transport labels remain canonical-evaluable diagnostics and are not claimed as live or
  hardware-supported acquisition paths.

## 6. Trust, Provenance, and Safety Boundaries

- Every public fixture path treats supplied provenance as an unverified external claim.
  `AnalysisTrustState` and trust summaries keep `trust_level` at `external_claim` or
  `unavailable`; reserved `trusted_host_observation` is unavailable and no public path
  can set it true.
- Host-observation, trusted-attestation, and hardware-validation claims are rejected
  (including nested metadata and dataclass fields); unverified `kernel_reported` claims
  are diagnosed and quarantined to `unknown` in effective analysis copies. Nested
  claim keys/fields are detected and sanitized consistently.
- R1/R2.1 integration paths use trust-aware reporting and downstream wrappers, not
  legacy metadata-trusting fallbacks. Direct legacy Phase 1–6 APIs retain their
  historical compatibility behavior and must not be used as trust boundaries for
  untrusted fixture evidence.
- All seven safety flags remain consistent wherever exposed:
  `hardware_observed=False`, `hardware_validated=False`,
  `host_access_performed=False`, `trusted_host_observation=False`,
  `read_only=True`, `advisory_only=True`, and `execution_performed=False`.
- **Actual limitations:** these are in-process defensive classifications and
  non-cryptographic immutability/validation controls, not attestation or security
  certification. A future trusted producer requires independent attestation, session
  allowlist/binding, freshness, redaction, TOCTOU hardening, and authorization.

## 7. Legacy Compatibility Caveats and Deferred Work

- Legacy Phase 1–6 APIs (`build_baseline_dataset`, `analyze_battery_run`,
  `evaluate_policy`, and lower-level telemetry helpers) remain compatibility-only and
  metadata-trusting by design; integration/reporting callers must use trust-aware APIs.
- Legacy prototype controls under `power/`, `thermal/`, `settings/`, `boot/`, `shell/`,
  and related modules are outside R2 and are not imported or executed by the R2
  integration/reporting paths.
- Deferred mappings remain deferred: signed current direction, charge-to-energy/health
  derivation, multi-zone thermal modeling, backlight ratio, stateful CPU utilization,
  and other R2.2 decisions. Unsupported transports are not integrated into the bridge.
- R1 report schema remains version `1`; additive trust and invariant fields are
  documented, while capture-level diagnostics beyond schema v1 remain in bridge
  metadata.

## 8. Future Acquisition Prerequisites (Not Implemented)

Before any live acquisition milestone (R3 or later) can begin, it must have separately
reviewed and approved: a sealed trusted producer/attestation mechanism; explicit session
approval/allowlist and source-root binding; read-only bounded readers with no discovery,
subprocess, network, privilege escalation, or control action; replay/freshness/origin
and redaction rules; per-field trusted-origin propagation through Phase 2/3/5/6/R1;
truthful live-versus-fixture reporting; adversarial fixture-to-host forgery tests; and
separate Stage E authorization. `hardware_validated` remains false until an independent
validation/calibration milestone.

## 9. R2.7 Verification Summary

- Focused R2.7 tests: **4 tests, OK**, genuine exit **0**.
- Combined focused R2.7 + R2.0–R2.6/R1 tests: **132 tests, OK**, genuine exit **0**.
- Phase 2/4 regression tests: **96 tests, OK (1 skipped)**, genuine exit **0**.
- Full unittest suite: **521 tests, OK (1 skipped)**, genuine Python process exit **0**.
- `py_compile`, `git diff --check`, staged secret audit, static safety audit, USB
  eligibility audit, trust-aware routing audit, and documentation/project-structure
  consistency checks passed with genuine exit **0**.
- No Phase 1–6 source, Phase 2 USB gate, dependency, live-host, hardware, execution,
  transport-support, or R3 change was made.

**Document status:** R2.7 audit complete; R2 closed. No live acquisition, hardware
validation, execution support, or R3 work exists in this repository state.
