# BatteryOS R2.3 — Provenance Trust Boundary and Reporting Integrity

## 1. Status, Scope, and Summary

**Milestone:** R2.3 provenance trust boundary and reporting integrity (fixture-only,
software-integrity milestone).

**Objective:** close the documented gap where externally supplied `kernel_reported`
metadata could flow through R1/Phase 2 into Phase 3/5/6 and be presented as trusted
host-observed evidence without any attestation of a genuine host read.

**What R2.3 implements:**

- Explicit trust levels in `batteryos.reporting.provenance_trust`:
  `external_claim`, `validated_classification`, and reserved
  `trusted_host_observation` (unavailable in R2.3).
- A deterministic external-claim scanner and quarantine boundary used by
  `batteryos.reporting` and `batteryos.integration`.
- Rejection of externally supplied `host_observed`, trusted-attestation, and
  hardware-validation claims in fixture/API/CLI evidence, including nested metadata and
  dataclass records.
- Preservation of original `kernel_reported` claims as diagnostics while quarantining them
  to `unknown` **only in the effective analysis copy** before Phase 3/5/6.
- Additive reporting trust metadata (`evidence_provenance["provenance_trust"]`, candidate,
  baseline, and overall trust fields) with visible warnings for quarantined claims.
- R2.1 capture/validation/report-bridge trust metadata and nested-metadata host-claim
  rejection without weakening schema v1 or its safety invariants.

**What R2.3 does not implement:**

- No live host observation, Linux collection, `/sys`/`/proc`/`/dev`/`/run` access,
  hardware access, subprocess, network, privilege escalation, or power/thermal/brightness
  control.
- No trusted host-observation producer or attestation implementation. Trusted
  host-observed status remains **unavailable**.
- No Phase 1–6 source or existing test changes, no R1 wholesale rewrite, no dependency
  installation, and no historical-report mutation.
- No R2.4 or later milestone.

**Core result:** no fixture-only path tested in R2.3 can create trusted host-observed
evidence. Externally supplied `kernel_reported` is an unverified external claim, is
quarantined to `unknown` for analysis, and cannot satisfy Phase 6 kernel-only evidence or
safety gates through the R1 pipeline.

## 2. Trust Levels

Implemented in `src/batteryos/reporting/provenance_trust.py` and exported by
`batteryos.reporting`.

| Trust level | Meaning | Assignment / availability | Downstream treatment |
| --- | --- | --- | --- |
| `unavailable` | No usable trust assessment (invalid/unavailable evidence). | Used for invalid evidence/reports. | No host observation; no hardware validation. |
| `external_claim` | A provenance label supplied by external data, a caller, a fixture wrapper, or a JSON file. It is a claim, not evidence of authenticity or live access. | Assigned to all R2.3 ingested evidence (`trust_level`). | Label may be classified for diagnostics, but kernel-only claims are quarantined and cannot satisfy host-observation gates. |
| `validated_classification` | The integration/reporting layer validated the claim's structure/units/types and classified it conservatively. Validation does **not** authenticate origin. | Reported as `classification_status` for processed external evidence. | Effective classification is visible, but `trusted_host_observation` stays `False`. |
| `trusted_host_observation` | Reserved for a future independently attested trusted host producer. | **Unavailable in R2.3**. No fixture/API/JSON value can set it. | None in R2.3; future producer requirements are in §8. |

### 2.1 No forgeable switch

- There is no public `trusted=True` parameter or ordinary metadata field that grants host
  observation.
- `build_external_trust_summary()` always emits `trusted_host_observation=False`,
  `attestation_status="unavailable"`, `hardware_observed=False`,
  `host_access_performed=False`, `hardware_access_performed=False`, and
  `hardware_validated=False`.
- Explicit trust/attestation/validation claims (`trusted`, `trusted_host_observation`,
  `trusted_host_attestation`, `attestation_verified`, `host_trusted`, `hardware_validated`,
  `hardware_observed`, `host_observed`, access-performed flags with truthy values) are
  rejected as forbidden claims rather than honored.
- String tokens `host_observed`, `trusted_host_observation`, and
  `trusted_host_attestation` in external evidence are rejected as forbidden claims.
- No constant or metadata value can substitute for a future producer attestation.

## 3. External Claims Versus Validated Classifications

- **External claim:** the raw provenance strings in a manifest/fixture/capture bundle
  (`measurement_provenance`, `record_source`, `source.acquisition`, `provenance`, nested
  metadata, etc.). They are treated as untrusted input labels.
- **Validated classification:** the integration/reporting boundary parses, validates,
  scans, preserves diagnostics, and computes the effective conservative analysis copy. A
  validated classification does not prove that a host was read; it means the trust boundary
  examined the claim and applied this policy.
- **Trusted host-observation attestation:** reserved for a future live producer with an
  independently verifiable session/allowlist/read evidence mechanism. It is not present in
  R2.3, so all live-host trust queries remain false/unavailable.

`inspect_external_claims()` finds:
- `provenance.host_observed_forbidden` for host-observation/access claims and tokens;
- `provenance.attestation_claim_forbidden` for trusted/attestation claims;
- `provenance.validation_claim_forbidden` for truthy `hardware_validated` claims;
- `provenance.unverified_kernel_reported` for externally supplied `kernel_reported`
  values (diagnostic/quarantine, not authentication).

The scanner is deterministic, bounded by depth/node limits, handles cycles defensively, and
traverses mappings, sequences, and dataclasses (so direct `RawTelemetryRecord`/`DeviceIdentity`
API inputs are inspected too).

## 4. Fixture Ingestion Restrictions

### 4.1 R1 `battery-report` / `analyze_report` / `build_report_from_request`

`batteryos.reporting.inputs.prepare_evidence()` scans every evidence item before analysis:

- Host-observation, attestation, and hardware-validation claims are rejected. The evidence
  is returned as invalid input with a structured error path such as
  `candidate: host-observation/attestation token is forbidden in external evidence at
  candidate.telemetry_samples[0].source.record_source`; no Phase 3/5/6 analysis is run.
- This applies to both direct API inputs and `battery-report` CLI JSON inputs, including
  nested metadata (for example `environment.nested = {"host_observed": true}` or
  `source.acquisition.hardware_observed = true`).
- `kernel_reported` is **not** rejected merely for being present in legacy fixture input;
  it is preserved as an unverified external claim and quarantined in the effective
  analysis manifest (`unknown`). Original claim paths/values remain in
  `evidence_provenance["provenance_trust"]["unverified_claims"]` and original claimed
  classes.
- Input objects are never mutated; scanning and sanitization operate on defensive copies.
- Valid synthetic/fixture/replay/unknown/mixed workflows remain accepted and continue to
  use the existing Phase 1–6/R1 analysis semantics.

### 4.2 R2.1 capture validation and bridge

- `validate_capture_bundle()` retains schema version 1 strict validation and all existing
  safety flags. Structured `host_observed` claims at capture/source/record/field levels
  remain rejected with `provenance.host_observed_forbidden`.
- Structured `kernel_reported` is not a valid R2.1 fixture provenance class and remains
  rejected with `provenance.invalid_class`; it can never enter the fixture capture's
  Phase 2 adapter as a kernel claim.
- `capture_metadata` is recursively inspected for forbidden host/attestation/validation
  claims. Nested claims are rejected with the same structured issue codes; for example
  `capture_metadata.nested.host_observed=true` produces
  `provenance.host_observed_forbidden` at that path.
- Nested metadata mentioning `kernel_reported` does not become provenance evidence. The
  bridge records it in `integration_metadata["provenance_trust"]` as an unverified claim
  with `claimed_kernel_reported=true` and `trusted_host_observation=false`; it does not
  enter the Phase 2 battery record fields or R1 measurement provenance.
- `phase2_adapter` acquisition metadata carries a `provenance_trust` block with
  `trust_level=external_claim`, `attestation_status=unavailable`,
  `trusted_host_observation=false`, and `hardware_validated=false`.
- `capture_cli` continues to emit deterministic strict JSON and structured results; nested
  host claims produce an invalid result with exit code 2, while nested kernel text is
  retained as unverified metadata diagnostics.

## 5. Reporting Semantics

R1 report processing now produces an additive, backward-compatible `provenance_trust` block.
The report schema version remains `1`; existing sections/fields and valid fixture results are
preserved.

### 5.1 Trust block shape

`report.evidence_provenance["provenance_trust"]` (and serialized JSON) contains:

- `trust_level`: `"external_claim"` (or `"unavailable"` for invalid evidence);
- `classification_status`: `"validated_classification"` (or `"unavailable"`);
- `attestation_status`: `"unavailable"`;
- `trusted_host_observation`: `False`;
- `hardware_observed`: `False`;
- `host_access_performed`: `False`;
- `hardware_access_performed`: `False`;
- `hardware_validated`: `False`;
- `trusted_host_attestation_available`: `False`;
- `source_note`: explicit statement that external claims are unverified and no trusted
  producer attestation is available;
- `claimed_kernel_reported`: whether any external `kernel_reported` claim was found;
- `quarantined_kernel_reported`: same boolean, indicating quarantine as `unknown`;
- `original_claimed_provenance_classes`: preserved claimed class list (e.g.
  `["kernel_reported"]`);
- `unverified_claim_count` / `unverified_claims_truncated`;
- `unverified_claims`: bounded deterministic diagnostics with `path`,
  `claimed_provenance` (e.g. `"kernel_reported"`), and `treatment`
  (`"quarantined_as_unknown"`);
- `evidence_item_count` when aggregated across candidate/baseline evidence.

Candidate and baseline provenance blocks also expose `provenance_trust`,
`trusted_host_observation=False`, `claimed_kernel_reported`, and original/unverified claim
diagnostics. Overall provenance carries `trusted_host_observation=False`,
`hardware_observed=False`, `hardware_access_performed=False`, `hardware_validated=False`,
and the combined trust block.

### 5.2 Visible warnings and preserved diagnostics

- If any external evidence contains a `kernel_reported` claim, the report adds a visible
  warning such as: `candidate: externally supplied kernel_reported provenance claim was
  quarantined as unknown because no trusted host-observation attestation is available; it
  cannot satisfy kernel-only evidence or policy gates.`
- Original claims remain available in the trust diagnostics and in the error path for
  rejected host/attestation/validation claims.
- Existing report status classification is used; a sanitized kernel-only manifest may
  produce partial/deferred/unavailable rather than a successful high-confidence analysis.
- Serialization uses the existing deterministic strict JSON path (`report_to_json`,
  `capture_to_json`); the trust block round-trips and never serializes
  `trusted_host_observation=True`.
- Existing reports stored elsewhere are not rewritten; new analyses expose the trust block.

## 6. Downstream Propagation

### 6.1 Effective analysis manifest

Before Phase 1/3/5/6 processing, the reporting boundary deep-copies the prepared manifest and
replaces exact externally supplied `kernel_reported` string values (including keys) with
`unknown`. This affects sample `measurement_provenance`, `record_source`, initial/final
battery state provenance, and nested metadata uniformly. The original caller input is
unmodified.

Consequences through existing phases without modifying Phase 1–6 source:

- **Phase 3 baseline/conditions:** `classify_measurement()` sees `unknown` (or
  `synthetic_fixture`/`mixed` where other classes exist), never `kernel_reported` from the
  untrusted claim. `hardware_observed` in `BaselineDatasetBuilder` is false; a baseline
  requiring hardware observation cannot treat the claim as satisfying that requirement.
- **Phase 5 intelligence:** `measurement_class` is the conservative effective class
  (`unknown`, `synthetic_fixture`, `mixed`, etc.), evidence quality is capped accordingly,
  and `hardware_observed` is false. The report boundary additionally requires its own
  `trusted_host_observation is True` before exposing `hardware_observed=True`, which is
  never true in R2.3.
- **Phase 6 policy:** hard-safety and performance gates that require
  `kernel_reported`/`hardware_observed` receive the sanitized non-kernel class and remain
  unsatisfied/deferred; derived/estimated/mixed/fixture/replay data cannot become hard-safety
  evidence.
- **R1 report:** `evidence_provenance`, `battery_intelligence`, `policy_evaluation`, and
  warnings visibly reflect the unverified claim/quarantine; `hardware_validated` stays
  false.
- **R2.1 bridge:** capture fixture provenance maps conservatively to `synthetic_fixture`
  in Phase 2 as before; integration metadata and report trust block record fixture/replay
  origin and any unverified metadata claims. Capture origin is preserved; replay never
  becomes current host observation.

### 6.2 Replay and mixed data

- **Replay:** replay origin remains replay/fixture; any original `kernel_reported` claim
  (for example in original capture metadata) is preserved as unverified diagnostic and
  quarantined; it is never current `host_observed`.
- **Mixed:** if synthetic/fixture/replay and external kernel claims coexist, existing
  conservative precedence is retained (synthetic wins in Phase 3 classification) and
  reported `hardware_observed` remains false; claim diagnostics remain visible.
- **Unknown/unavailable:** remain unknown/unavailable; missing provenance is not converted
  into host observation.

## 7. Backward Compatibility

- **Phase 1–6 source and existing tests:** unchanged. Direct calls to Phase 1–6 lower-level
  APIs retain their historical supplied-metadata semantics (see §8 limitations).
- **R1 valid workflows:** existing benchmark manifests and `linux_telemetry_fixture`
  wrappers with normal synthetic/fixture/unknown provenance still produce valid reports and
  unchanged status behavior; the trust block is additive.
- **R1 report schema version:** remains `1`. New trust fields are additive within
  `evidence_provenance`; existing keys/values expected by current consumers remain present.
  This is intentionally not a wholesale report rewrite.
- **R2.1 capture schema version 1:** unchanged; strict validation, bounded metadata,
  safety flags, provenance mapping, CLI exit behavior, and `host_observed` rejection remain.
- **R2.1 bridge:** continues to require explicit workload/UUID run metadata, preserves
  capture issues/metadata, and adds `provenance_trust` diagnostics without changing capture
  origin/status behavior.
- **No Phase 1–6 modifications were needed** to close the R1 trust gap. Existing downstream
  gates were preserved by feeding them a conservatively sanitized effective manifest rather
  than changing their source or tests.
- **No historical report mutation:** existing serialized reports are not rewritten; new
  analyses carry explicit trust metadata.

## 8. Security Limitations and Unresolved Decisions

1. **Direct lower-level Phase APIs remain metadata-trusting by compatibility design.**
   `batteryos.telemetry.linux_validation.evaluate_fixture_telemetry()`,
   `batteryos.baseline` helpers, `batteryos.intelligence.analyze_battery_run()`, and
   `batteryos.policy.evaluate_policy()` still accept caller-supplied `kernel_reported`
   metadata and preserve existing Phase 1–6 tests. R2.3 protects the `batteryos.reporting`
   and `batteryos.integration` ingestion/reporting boundary, not arbitrary direct calls to
   those lower-level libraries. A future milestone should add an optional trusted-origin
   envelope/parameter in Phase 3/5/6 while preserving existing default behavior; R2.3
   intentionally did not change them per the backward-compatibility restriction.
2. **No cryptographic attestation:** `trusted_host_observation` is unavailable; the trust
   block is an honest reporting classification, not a cryptographic signature. External
   consumers can ignore it; no authenticity guarantee is claimed.
3. **R1 direct manifest/fixture metadata:** externally supplied `kernel_reported` is
   quarantined in the effective analysis copy, but the original input itself is preserved
   unchanged for immutability; callers should not treat the raw input as trusted evidence.
4. **Capture metadata text scanning is conservative:** exact forbidden tokens/keys in
   nested fixture metadata are rejected; this is intentional defense against bypass but can
   reject descriptive metadata that literally uses those tokens. R2.1 schema v1 strictness
   is not weakened.
5. **No live/prod producer:** no actual host-observation producer exists; all host-observed
   claims are unavailable. Future producer attestation, allowlist/session binding, freshness,
   redaction, and TOCTOU hardening remain required (see R2.2/R2.5 design).
6. **No hardware validation:** `hardware_validated=False` remains invariant; live observation
   would still not prove compatibility, calibration, health, or battery-life improvement.
7. **Existing uncommitted work:** preserved; no staging/commit/push or history mutation was
   performed.

## 9. Trusted Producer Requirements (Future; Not Implemented)

A future live host-observation producer must satisfy all of the following before any
trusted-host status can exist:

1. **Separate sealed ingress:** a producer/issuer capability not constructible from fixture
   JSON, caller booleans, ordinary metadata, or public dataclass constructors; fixture
   deserialization must reject host-origin/attestation fields.
2. **Session/allowlist binding:** explicit session ID, approval reference, bound source
   roots/bindings, allowed relative attributes, and read-only mode; no discovery/crawling,
   writes, subprocess, network, or privilege escalation.
3. **Per-record evidence:** current-session evidence tying each direct field to an
   allowlisted read, conversion/unit declaration, timestamp, and source binding; replay must
   carry original capture metadata but current origin replay, never current host access.
4. **Origin separation:** distinguish `host_live`/`host_observed` from `fixture`, `replay`,
   `synthetic`, `estimated`, `derived`, `unknown`, `mixed`; derived/estimated fields never
   inherit direct host provenance; mixed aggregation stays conservative.
5. **Propagation:** trustworthy origin must survive canonical capture -> Phase 2/3/5/6 ->
   R1/report serialization; Phase 3/5/6 would need an explicitly reviewed trusted-origin gate
   while preserving existing legacy metadata semantics by default.
6. **Truthful reporting:** R1 report schema/words must distinguish live host access from
   fixture/replay and include capture issues/freshness; `hardware_observed`/access may only
   be set from producer-attested result; `hardware_validated` remains false until a separate
   validation/calibration milestone.
7. **Adversarial tests:** fixture-to-host forgery, nested metadata, replay, mixed, stale,
   serialization tampering, and producer-attestation isolation tests must pass before live
   use; live host access still requires separate explicit Stage E authorization.

## 10. Verification and Implementation References

Implemented paths:

- `src/batteryos/reporting/provenance_trust.py` — trust levels, scanner, sanitizer, trust
  summaries, aggregation, forbidden/unverified claim codes.
- `src/batteryos/reporting/inputs.py` — external claim scanning/rejection, defensive-copy
  sanitization, `PreparedEvidence.provenance_trust`, invalid-evidence trust status.
- `src/batteryos/reporting/pipeline.py` — trust metadata in candidate/baseline/overall/
  evidence provenance, conservative host flag gating, visible quarantine warnings.
- `src/batteryos/reporting/__init__.py` — trust-level/helper exports.
- `src/batteryos/integration/validation.py` — nested `capture_metadata` forbidden-claim scan.
- `src/batteryos/integration/phase2_adapter.py` — trust block in acquisition metadata.
- `src/batteryos/integration/report_bridge.py` — trust block in integration metadata and
  capture-metadata unverified kernel diagnostics.
- `tests/test_provenance_trust_boundary.py` — R2.3 adversarial/regression tests (16 tests).

Verification performed:

- Focused R2.3 tests: **16 tests, OK**, genuine exit **0**.
- Focused R1/R2.1 tests (existing `test_reporting`, `test_capture_bundle`): **66 tests, OK**,
  genuine exit **0**; combined focused R2.3+R1/R2.1: **82 tests, OK**, exit **0**.
- Full unittest suite: **471 tests, OK (1 skipped)**, genuine Python exit **0**.
- Compile checks, `git diff --check`, static safety/provenance audit, and final scope checks
  are recorded in the final R2.3 report and status addendum.
- No Phase 1–6 source, existing test, dependency, live host path, or R2.1 schema behavior was
  changed. No fixture-only path tested can produce `trusted_host_observation=True`.

**Document status:** R2.3 provenance trust boundary and reporting integrity deliverable
complete. Trusted host-observation attestation remains unavailable; live host acquisition and
R2.4+ are not started.
