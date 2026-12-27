# BatteryOS R2.4 — Trust-Aware Analysis APIs and Downstream Evidence Gating

## 1. Status and Scope

**Milestone:** R2.4 trust-aware analysis APIs and downstream evidence gating.

This milestone closes the direct lower-level API gap identified in R2.3: callers could bypass
`batteryos.reporting`/`batteryos.integration` and invoke Phase 3/5/6 functions with
externally supplied `kernel_reported` metadata. R2.4 adds an additive, immutable,
trust-aware analysis boundary in `batteryos.reporting.trust_aware_analysis` and makes R1/R2.1
use it, while preserving legacy Phase 1–6 API behavior and existing tests.

**Not implemented:** live host observation, Linux collector, `/sys`/`/proc`/`/dev`/`/run`
access, hardware access, subprocess/network, privilege escalation, power/thermal/brightness/
suspend/shutdown controls, trusted host attestation, Phase 1–6 source changes, dependencies,
or R2.5+ work.

## 2. Legacy Versus Trust-Aware Entry Points

### 2.1 Legacy compatibility entry points (warning: metadata-trusting)

These public Phase 1–6 functions retain their historical behavior for backward compatibility:

- `batteryos.baseline.build_baseline_dataset()`, `compare_run_to_baseline()`, and related
  baseline helpers (`evaluate_eligibility()`, `extract_conditions()`).
- `batteryos.intelligence.analyze_battery_run()`, `assess_run()`,
  `classify_evidence_quality()`, and report assembly helpers.
- `batteryos.policy.evaluate_policy()` and `evaluate_policy_context()`.
- Phase 1 `batteryos.benchmark` validation/quality helpers.

**Legacy direct APIs do not authenticate provenance.** Caller-supplied `kernel_reported`
metadata can still produce `measurement_class="kernel_reported"`,
`hardware_observed=True`, kernel evidence-quality levels, and (with legacy constraints)
kernel-only policy safety behavior. They are compatibility-only entry points; new
integrations and trust-aware paths must not use them directly for untrusted external data.

### 2.2 Trust-aware entry points (new, R2.4)

Importable from `batteryos.reporting` or `batteryos.reporting.trust_aware_analysis`:

- `AnalysisTrustState` — immutable trust state.
- `TrustBoundaryError` — structured rejection raised by secure entry points.
- `TrustAwareBaselineResult` — baseline dataset + trust state + trust limitations.
- `TrustAwareComparisonResult` — comparison + trust state + trust limitations.
- `TrustAwareIntelligenceResult` — intelligence report + trust state + trust limitations.
- `TrustAwarePolicyResult` — policy report + trust state + limitations + trust-gate state.
- `build_trust_aware_baseline_dataset(...)` — trust-aware Phase 3 baseline builder.
- `compare_trust_aware_run_to_baseline(...)` — trust-aware baseline comparison.
- `analyze_trust_aware_battery_run(...)` — trust-aware Phase 5 intelligence analysis.
- `evaluate_trust_aware_policy(...)` — trust-aware Phase 6 policy evaluation.
- `analyze_trust_aware_report(...)` — explicit trust-aware R1 reporting entry point.

R1 reporting (`analyze_report`, `build_report_from_request`, and the report CLI) composes
these trust-aware wrappers internally. The R2.1 capture bridge calls
`analyze_trust_aware_report` and propagates capture-level trust diagnostics. No trust-aware
entry point silently falls back to legacy metadata-based evaluation.

## 3. Trust-State Model

`AnalysisTrustState` is a frozen, slotted value object. It records:

- `trust_level`: `external_claim` or `unavailable` in R2.4; constructing it with
  `trusted_host_observation` raises `ValueError`.
- `classification_status`: `validated_classification` (or `unavailable` for invalid data).
- `attestation_status`: always `unavailable`.
- `trusted_host_observation`, `hardware_observed`, `host_access_performed`,
  `hardware_access_performed`, `host_access_verified`, `hardware_validated`, and
  `trusted_host_attestation_available`: all `init=False`, fixed `False`.
- claim diagnostics: `claimed_kernel_reported`, `original_claimed_provenance_classes`,
  bounded `unverified_claims`, `unverified_claim_count`, `unverified_claims_truncated`.
- `source_note`, optional `input_kind`/`reason`, and `analysis_boundary`.

Protection properties:

- There is no public `trusted=True`, `hardware_observed=True`, or attestation override
  constructor parameter.
- Caller attempts to assign frozen fields raise `FrozenInstanceError`; claim mappings are
  read-only `MappingProxyType` entries; `to_dict()` returns defensive copies.
- Other guards reject forged/mutated states whose fields or attestation status claim
  unavailable host trust (`TrustBoundaryError` code `trust.invalid_state`).
- `AnalysisTrustState.external_evidence()` always produces an untrusted state, even if a
  supplied summary contains a truthy `trusted_host_observation` or `attestation_status`
  value.
- `AnalysisTrustState.combine()` aggregates multiple untrusted states and preserves claim
  diagnostics; it never creates trusted host observation.
- `trusted_host_observation`/attestation remains unavailable in R2.4; no producer can grant
  it.

## 4. Trust-Aware Input Sanitization

Before calling any legacy Phase 3/5/6 calculation, each trust-aware entry point:

1. Scans the supplied evidence with `inspect_external_claims()` for forbidden claims:
   - `host_observed`/host-observation/access claims or tokens;
   - `trusted`/attestation claims;
   - truthy `hardware_validated` claims.
   Forbidden claims raise `TrustBoundaryError` with the corresponding code/path
   (`provenance.host_observed_forbidden`, `provenance.attestation_claim_forbidden`,
   `provenance.validation_claim_forbidden`).
2. Preserves a deep copy of the original caller input for immutability.
3. Creates a defensive sanitized manifest where externally supplied `kernel_reported`
   values are replaced with `unknown`, preserving the original claim paths/values in
   `AnalysisTrustState.unverified_claims` and `claimed_kernel_reported=True`.
4. Calls the existing legacy Phase 1/3/5/6 calculations only on the sanitized copy, with
   output guards that reject `hardware_observed=True`, `measurement_class="kernel_reported"`,
   or kernel-level evidence quality under an untrusted state.

Nested provenance claims anywhere in the supplied manifest are covered by the recursive
scanner/sanitizer. Unknown, fixture, replay, synthetic, and mixed claims remain untrusted
and cannot be promoted.

## 5. Phase 3 — Trust-Aware Baseline Gating

`build_trust_aware_baseline_dataset(runs, ..., trust_states=None)`:

- Validates structural/sampling/quality behavior through the existing Phase 3 builder on
  sanitized copies. It does not duplicate or replace baseline calculations.
- Returns `TrustAwareBaselineResult(dataset, trust_state, trust_limitations)`.
- Unverified `kernel_reported` metadata becomes `unknown` (or remains synthetic/mixed by
  existing precedence); `dataset.hardware_observed` and
  `dataset.eligibility.hardware_observed` are false.
- `BaselineRequirements(require_hardware_observation=True)` cannot be satisfied by an
  external `kernel_reported` claim: the existing eligibility rule reports hardware
  observation not satisfied, and `TrustAwareBaselineResult.hardware_observed` is false.
- Useful fixture-based baseline analysis remains available when the caller does not require
  hardware observation; the result clearly reports that hardware observation is unverified
  through `trust_limitations` and the trust state.
- `TrustAwareBaselineResult.to_dict()` forces `hardware_observed=False`,
  `hardware_validated=False`, and includes `provenance_trust`, `trust_limitations`,
  `analysis_boundary`, and fixed read-only/advisory/execution flags.
- Missing/invalid baseline evidence remains missing/invalid; no baseline is fabricated.

`compare_trust_aware_run_to_baseline(run, baseline, ..., trust_state=None)` requires a
`TrustAwareBaselineResult` (legacy `BaselineDataset` is rejected with
`trust.invalid_baseline`), sanitizes the candidate, aggregates both trust states, and returns
`TrustAwareComparisonResult`. Existing comparison calculations are preserved.

## 6. Phase 5 — Trust-Aware Intelligence Gating

`analyze_trust_aware_battery_run(run, ..., baseline=None, comparison=None, trust_state=None)`:

- Requires trust-aware baseline/comparison wrappers when supplied (legacy objects are
  rejected with `trust.invalid_baseline`/`trust.invalid_comparison`).
- Sanitizes the candidate manifest, propagates baseline/comparison trust claims into the
  aggregate trust state, and calls the existing Phase 5 calculations.
- Rejects results that would expose `hardware_observed=True`,
  `measurement_class="kernel_reported"`, or high/medium kernel evidence quality under an
  untrusted state.
- Preserves existing metric calculations, runtime estimates, condition indicators,
  anomalies/insights, and missing/unavailable values; no heuristic calculation was changed.
- Returns `TrustAwareIntelligenceResult(report, trust_state, trust_limitations)`. The wrapped
  report keeps conservative non-kernel classification and `hardware_observed=False`;
  `to_dict()` adds explicit trust metadata and limitations.

## 7. Phase 6 — Trust-Aware Policy Gating

`evaluate_trust_aware_policy(intelligence, ...)`:

- Requires a `TrustAwareIntelligenceResult`; a legacy `BatteryIntelligenceReport` is
  rejected with `trust.invalid_intelligence`, preventing metadata-only policy bypass.
- Rejects untrusted intelligence results that claim kernel-reported/host-observed or
  kernel-level evidence (`trust.host_observation_unavailable`).
- Enforces `OperatingConstraints(require_kernel_reported_for_safety=True)` even when the
  caller supplied `False`; the result records both
  `requested_require_kernel_reported_for_safety` and
  `effective_require_kernel_reported_for_safety=True`, plus `trust_gate_enforced=True`.
- Preserves existing policy thresholds, profiles, hysteresis, persistence, conflicts,
  stability behavior, and advisory-only semantics on the sanitized evidence.
- Returns `TrustAwarePolicyResult`; `report.execution_performed` is always false,
  `read_only=True`, `advisory_only=True`, `hardware_observed=False`,
  `hardware_validated=False`.
- Adds explicit trust limitations: kernel-only safety requires trusted host observation;
  trusted attestation is unavailable; unverified/fixture/synthetic/replay evidence cannot
  satisfy kernel-only safety gates. Existing policy rejection/defer reasons remain visible.
- Fixture/synthetic advisory recommendations (for example battery-saver advice) remain
  available where existing policy gates allow them, without presenting fixture evidence as
  host-observed fact.

## 8. Evidence Eligibility Matrix

| Evidence / claim | Trust-aware classification | Baseline hardware requirement | Intelligence kernel quality/host flag | Policy kernel-only safety |
| --- | --- | --- | --- | --- |
| External `kernel_reported` metadata | `external_claim`; claim quarantined as `unknown`, path preserved | Denied (cannot satisfy `require_hardware_observation`) | Conservative non-kernel; `hardware_observed=False`; low/insufficient | Denied; explicit trust gate + existing non-kernel rejection/defer |
| `synthetic_fixture` / fixture | `external_claim` untrusted | Denied for hardware observation; fixture baseline allowed when requirement not set | Fixture calculations preserved; `hardware_observed=False` | Fixture advisory may proceed where existing policy allows; no kernel safety |
| Replay | `external_claim` untrusted; original claims preserved | Denied for host observation | Replay stays non-kernel; no current host observation | Denied for kernel-only safety |
| Unknown | `external_claim` untrusted or unavailable | Denied | Missing/invalid treatment preserved; no host | Denied/deferred |
| Mixed fixture/synthetic + kernel claim | Conservative mixed/synthetic; kernel claim quarantined | Denied | Non-kernel/low; trust diagnostics preserved | Denied for kernel-only safety |
| Externally supplied `host_observed` | Rejected (`provenance.host_observed_forbidden`) | Not evaluated | Not evaluated | Not evaluated |
| Trust/attestation/validation claim | Rejected (`provenance.attestation_claim_forbidden` / `validation_claim_forbidden`) | Not evaluated | Not evaluated | Not evaluated |
| Trusted host-observation attestation | Unavailable; no R2.4 producer | Not available | Not available | Not available |

## 9. R1 and R2.1 Integration

- **R1 reporting:** `batteryos.reporting.pipeline` calls trust-aware wrappers for baseline
  construction/comparison, intelligence analysis, and policy evaluation. Existing
  `analyze_report`/`build_report_from_request`/`battery-report` behavior and report schema
  version 1 remain compatible; sections gain additive `provenance_trust`,
  `trust_limitations`, and trust-gate diagnostics.
- **Explicit reporting entry point:** `analyze_trust_aware_report(...)` is an explicit
  alias/entry point used by the R2.1 bridge and available to new callers; it validates any
  supplied `AnalysisTrustState` and combines it with reporting evidence trust state.
- **R2.1 capture bridge:** `bridge_capture_to_report()` calls
  `analyze_trust_aware_report(wrapper, trust_state=capture_trust_state)`. Capture fixture/
  replay provenance and nested capture metadata kernel claims remain untrusted diagnostics,
  propagate into report provenance metadata, and cannot reach trusted host state.
- **No fallback:** trust-aware wrappers validate wrapper types and reject legacy
  `BaselineDataset`, `BaselineComparison`, `BatteryIntelligenceReport`, and forged wrapper
  states; they never fall back to unsanitized metadata-based evaluation.
- **Compatibility:** existing report JSON sections, capture serialization, CLI exit behavior,
  and valid fixture workflows continue to pass; no Phase 1–6 source or existing test was
  modified.

## 10. Safety and Compatibility Guarantees

- `read_only=True`, `advisory_only=True`, `execution_performed=False`,
  `hardware_validated=False`, `hardware_access_performed=False`,
  `host_access_performed=False`, and `trusted_host_observation=False` remain invariant for
  R2.4 trusted-boundary outputs.
- No live host observation, Linux collection, hardware access, filesystem collector,
  subprocess, network, privilege escalation, or control action was added.
- No dependency or package installation occurred.
- Legacy Phase 1–6 APIs and existing tests are preserved; their metadata-trusting behavior is
  explicitly documented above as a compatibility limitation.
- No parallel intelligence/policy engine was created: wrappers sanitize evidence and delegate
  calculations to the existing Phase 3/5/6 functions.

## 11. Known Limitations

1. **Legacy direct APIs remain metadata-trusting.** Calling
   `batteryos.baseline.build_baseline_dataset()`, `batteryos.intelligence.analyze_battery_run()`,
   or `batteryos.policy.evaluate_policy()` directly with supplied `kernel_reported` metadata
   still preserves historical behavior. New integrations must use trust-aware entry points or
   `batteryos.reporting`. This is intentional backward compatibility, not a trusted path.
2. **Trusted host attestation is unavailable.** `trusted_host_observation` cannot become true;
   `hardware_observed` remains false for all R2.4 evidence.
3. **Trust metadata is not cryptographic proof.** `AnalysisTrustState` and result wrappers
   provide immutable in-process classification/diagnostics, not signatures or external
   authenticity guarantees; secure entry points reject forged/mutated trust states and legacy
   wrappers passed as substitutes.
4. **R1 additive metadata:** report schema version remains 1 with additive trust fields;
   external consumers ignoring them still receive conservative non-kernel classes and cannot
   obtain trusted host observation from R1.
5. **No live producer/hardware validation:** future producer attestation, session/allowlist
   binding, freshness, redaction, TOCTOU hardening, and separate validation/calibration remain
   required.

## 12. Future Attestation Requirements (Not Implemented)

A future producer must provide:

- A separate sealed capability/issuer not constructible from fixture JSON, ordinary metadata,
  or public boolean arguments; fixture deserialization must reject host-origin/attestation
  fields.
- Session/allowlist binding and per-record read evidence; replay retains original capture
  context but current origin replay, never current host observation.
- Propagation of trusted origin through canonical capture, Phase 3/5/6 baseline/intelligence/
  policy trust states, and R1 report schema/wordings; derived/estimated fields never inherit
  direct host observation; mixed aggregation stays conservative.
- Truthful live-vs-replay reporting, freshness/issue metadata, and explicit
  `hardware_observed`/access state only from producer-attested results.
- Adversarial fixture-forgery/replay/tamper tests and separate explicit Stage E authorization
  before live host use; `hardware_validated` stays false until a separate validation milestone.

## 13. Verification and Implementation References

Implemented paths:

- `src/batteryos/reporting/trust_aware_analysis.py` — immutable `AnalysisTrustState`, result
  wrappers, `TrustBoundaryError`, sanitized trust-aware Phase 3/5/6 entry points.
- `src/batteryos/reporting/pipeline.py` — R1 baseline/comparison/intelligence/policy use of
  trust-aware wrappers; `analyze_trust_aware_report`; trust diagnostics in report sections.
- `src/batteryos/reporting/__init__.py` — additive public exports for trust-aware APIs.
- `src/batteryos/integration/report_bridge.py` — R2.1 bridge uses trust-aware report entry
  point and propagates capture trust state.
- `tests/test_trust_aware_analysis.py` — R2.4 direct-API, gating, bypass, immutability,
  R1/R2.1, serialization, and legacy-compatibility tests (18 tests).

Verification results:

- Focused R2.4 tests: **18 tests, OK**, genuine exit **0**.
- Combined focused R2.4 + R2.3/R1/R2.1 tests: **100 tests, OK**, genuine exit **0**.
- Phase 3/5/6 regressions: **122 tests, OK**, genuine exit **0**.
- Full unittest suite: **489 tests, OK (1 skipped)**, genuine Python process exit **0**.
- Compile checks, `git diff --check`, static legacy-fallback/provenance-promotion audit, and
  scope checks passed as recorded in the status addendum and final report.

**Document status:** R2.4 trust-aware analysis API and downstream gating deliverable complete.
Trusted host attestation remains unavailable; legacy direct APIs remain compatibility-only and
metadata-trusting; live host acquisition, R2.5, and R3 are not started.
