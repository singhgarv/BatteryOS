# R3.6 Reporting and Integration Bridge

> R3.6 is an **offline-only reporting integration layer** over the R3.1–R3.5 synthetic acquisition stack. It builds deterministic immutable reports from validated R3.4 simulated session results and R3.5 evidence-validation results without real filesystem, host, USB, device, hardware, network, subprocess, privilege, daemon or system-control access. It does not authorize or perform acquisition or execution.

## 1. Scope and package layout

R3.6 extends the existing `batteryos.reporting` package rather than replacing its R1/R2 reporting functionality. New modules are:

| File | Responsibility |
| --- | --- |
| `r3_models.py` | Immutable R3 report, session/policy/outcome/measurement/evidence/claim summaries, data states, failure classifications and report validation results. |
| `r3_canonical.py` | Deterministic canonical report JSON, report digest and deterministic report ID helpers. |
| `r3_bridge.py` | Single public builder `build_r3_acquisition_report(session_result, evidence_validation, bundle=...)` integrating R3.1–R3.5. |
| `r3_validation.py` | Strict report schema/unknown-field validation, nested consistency, identity/traceability checks, tamper/ID/digest verification and limits. |
| `r3_serialization.py` | Deterministic strict JSON output and strict deserialization/validation. |

`batteryos.reporting.__init__` exposes the R3.6 API through lazy `__getattr__` exports so importing existing R1/R2 reporting modules does not introduce import cycles or alter R2 behavior.

## 2. Public entry point and integration flow

```python
report = build_r3_acquisition_report(
    session_result,          # R3.4 SimulatedSessionResult
    evidence_validation,     # R3.5 EvidenceValidationResult
    bundle=evidence_bundle,  # optional R3.5 EvidenceBundle
    limits=R3ReportLimits(),
    created_at=None,
)
```

The builder:
1. Requires a `SimulatedSessionResult` and `EvidenceValidationResult` and optional `EvidenceBundle`.
2. Verifies invariant safety/simulation flags and rejects forged/trust claims in session, validation or bundle inputs.
3. Validates R3.4 session outcome/measurement/count consistency, synthetic provenance, status/unit/value completeness and optional R3.1 contract session.
4. Requires evidence classification compatible with session status (`complete`↔`valid_synthetic`; `partial`/`cancelled`/`deadline_expired`/`empty`↔`incomplete`; `failed`/`invalid`↔`invalid_malformed`); contradictory combinations produce an invalid report.
5. Revalidates supplied bundles and checks bundle/session identity agreement.
6. Traces every accepted measurement to a unique synthetic evidence record and claim-to-evidence reference. Missing/ambiguous/duplicate evidence or mismatches fail closed with an invalid report and no measurement summaries.
7. Preserves R3.4 policy decision summaries and failure classifications, produces outcome/data-state summaries, and seals the report.

An invalid report still carries explicit failure classifications/reason codes/issues and preserves diagnosis; it never exposes measurement summaries or promotes synthetic data.

## 3. Report models and schema

### `R3AcquisitionReport`
Immutable report with:
- `report_id` (deterministic `r3_report_<24 hex>`), `report_digest` (SHA-256), exact `schema_version=1`, kind `batteryos_r3_acquisition_report`
- `report_status` (`valid`/`invalid`), `outcome_classification`
- `session_summary`, `policy_summary`, `evidence_summary`
- `measurement_summaries`, `outcome_summaries`, `claim_references`
- `data_state_counts`, `failure_classifications`, `reason_codes`, `issues`, bounded `metadata`, optional `created_at`
- fixed safety flags: `hardware_observed=False`, `hardware_validated=False`, `host_access_performed=False`, `trusted_host_observation=False`, `read_only=True`, `advisory_only=True`, `execution_performed=False`, plus `simulated=True`, `offline_only=True`, `real_filesystem_access_performed=False`, `authenticity_verified=False`, `hardware_attestation_available=False`, `grants_hardware_access=False`

### Summaries
- **Session:** session ID/status/success, request/processed/success/failure/cancelled/deadline/resource/not-executed counts, reason codes/issues, optional R3.1 contract session ID/status/capture origin, bounded metadata.
- **Policy:** policy ID/version, approval ID, original R3.2 decision summaries (decision, allowed, policy/approval IDs/status, reason codes/issues), allowed/denial/approval-failure counts.
- **Measurement:** required `evidence_id`, claim IDs, session/request/device/source/interface/metric/timestamp/value/unit/measurement status, `provenance="synthetic"`, `data_state="reported"`, evidence integrity flag, traceability status.
- **Outcome:** request ID/index/status/success, explicit `data_state`, reason codes/issues, device/source/metric/interface, traced evidence IDs, original policy decision/allowed, measurement/failed-read-promotion markers.
- **Evidence:** bundle/session ID, R3.5 classification, validation/integrity flags, digest algorithm/expected/actual digest, record/claim counts, reason codes/issues, claim-to-evidence references, metadata. `authenticity_verified` and `hardware_attestation_available` remain permanently false.
- **Claim reference:** claim ID/type/subject ID, evidence IDs, completeness flag and metadata.

## 4. Data states, failures and session consistency

Data states distinguish:
- `reported`: accepted synthetic measurement traced to evidence and claim.
- `absent`: successful outcome with no measurement.
- `unavailable`: success outcome whose measurement cannot be exposed in an invalid report.
- `invalid`: malformed/invalid content or a failed read carrying a measurement.
- `failed`: denied, policy/approval, permission, containment, race, resource or other read failure.
- `not_executed`: cancelled/deadline/not-executed outcomes.

`failure_classifications` preserves session failure (`session.partial`, `session.failed`, `session.cancelled`, `session.deadline_expired`, `session.empty`, `session.invalid`), policy/approval failures (`policy.denied`, `approval.failure`), evidence failures (`evidence.incomplete`, `evidence.invalid`, `evidence.missing`, `evidence.digest_mismatch`, `evidence.forged_trust_claim`, `evidence.conflicting_identity`, `evidence.invalid_provenance`, `evidence.stale_or_inconsistent`, `evidence.unverifiable`), measurement failures (`measurement.missing`, `measurement.invalid`, `measurement.unit_invalid`, `measurement.failed_read_promoted`) and report failures.

`outcome_classification` includes `complete_valid_evidence`, `complete_evidence_issue`, `partial`, `failed`, `cancelled`, `deadline_expired`, `empty`, `invalid_session`, `invalid_report`. `report_status="valid"` means the report accurately represents a consistent R3.4/R3.5 state (including failed/partial/cancelled/empty/invalid sessions); `report_status="invalid"` means report construction rejected inconsistent/tampered/forged inputs or missing evidence and exposes no measurement summaries.

## 5. Traceability and identity rules

- Every `R3MeasurementSummary` has a required `evidence_id` and claim IDs; it is created only after matching the R3.4 measurement against one unique R3.5 evidence record (session/device/source/metric/timestamp/value/unit/status/synthetic provenance) and finding a completed claim reference.
- When no bundle is supplied, tracing uses R3.5 claim traces (`synthetic_measurement` claim subject/request ID → evidence ID); ambiguous/missing traces fail closed.
- Bundle/session IDs and record session identities must match; duplicate records/evidence IDs, mismatched measurements, failed-read measurements in failed outcomes, successful outcomes missing measurements, and inconsistent session counts fail closed.
- R3.4 policy decisions are preserved per request in the policy summary; denial/approval failure counts and reason codes are retained, not collapsed or silently dropped.
- R3.5 digest mismatch/forgery/missing/conflict/provenance/stale/unverifiable classifications are preserved; complete sessions require `valid_synthetic`, partial/cancelled/deadline/empty sessions require `incomplete`, and failed/invalid sessions require `invalid_malformed`. Any other combination produces an invalid report.

## 6. Deterministic IDs, canonical JSON and serialization

- `canonical_r3_report_text(report)` produces compact sorted-key ASCII JSON over report content excluding `report_id` and `report_digest`.
- `report_digest` is the SHA-256 hex digest of that canonical content; `report_id` is `r3_report_<first 24 hex>` derived from the same digest. Repeated runs over identical inputs produce identical report IDs, digests and JSON.
- `r3_acquisition_report_to_json(report)` emits sorted-key ASCII strict JSON (`allow_nan=False`) with trailing newline.
- `r3_acquisition_report_from_json(text)` strictly parses JSON (rejecting malformed/non-finite/deep input) and validates schema/digest/ID/nested consistency; `validate_r3_acquisition_report(report)` returns `R3ReportValidationResult` with classifications `valid`, `invalid`, `tampered`, `forged_trust_claim` or `resource_limit_exceeded`.
- Report IDs/digests are deterministic integrity identifiers, not cryptographic authenticity or trusted-origin attestations.

## 7. Resource limits and strict validation

`R3ReportLimits` defaults: max 256 outcomes, 256 measurements, 256 evidence records, 256 claim references, 4,096 metadata bytes, 65,536 canonical report bytes. Builder input exceeding record/measurement/claim limits or the final report byte limit raises `R3ReportLimitError`; report validation with explicit limits returns `resource_limit_exceeded`. Unknown top-level or nested fields, wrong types, forged flags/claims, digest/ID mismatches, inconsistent counts/data states, untraced measurements, invalid units/provenance, incomplete claims and nested evidence/session contradictions are rejected. Direct constructors reject trusted/safety flag overrides; metadata is deep-frozen and exports are defensive copies.

## 8. Safety invariants and limitations

Every report and nested summary preserves:

```text
hardware_observed=False
hardware_validated=False
host_access_performed=False
trusted_host_observation=False
read_only=True
advisory_only=True
execution_performed=False
```

Artifacts also fix `simulated=True`, `offline_only=True`, `real_filesystem_access_performed=False`, `authenticity_verified=False`, `hardware_attestation_available=False` and `grants_hardware_access=False` (nested summaries without a real-filesystem field omit only that non-applicable field). Reports cannot grant hardware access, execution permission or policy approval, and synthetic measurements/evidence never become hardware observations or trusted host evidence.

R3.6 is offline report composition only: no real filesystem/Linux/USB/device/hardware access, live acquisition daemon, background service, network, subprocess, privilege escalation, power-management or system-control execution. SHA-256 digest matching establishes integrity only; authenticity/hardware attestation remains unavailable and future-gated. R2 behavior is unchanged; R3.7/R4.0 are not started.

## 9. Tests and verification

`tests/test_r3_reporting_integration.py` covers: successful report traceability/integrity/IDs/JSON and safety invariants; partial/failed/cancelled/empty/invalid sessions; missing/invalid/mismatched/digest-tampered/untraced evidence; policy denial and approval failure; failed-read promotion/missing measurement/invalid unit/forged claims; report tampering, unknown fields, oversized metadata/report/input limits; nested inconsistencies; immutability; deterministic IDs/serialization; and R3.1–R3.5 end-to-end integration.

- Focused R3.6 tests (`test_r3_reporting_integration`): **7 tests, OK**, genuine process exit **0**.
- R3.1: **15 tests, OK**, exit **0**; R3.2: **11 tests, OK**, exit **0**; R3.3: **12 tests, OK**, exit **0**; R3.4: **9 tests, OK**, exit **0**; R3.5: **8 tests, OK**, exit **0**; R2 regression: **132 tests, OK**, exit **0**.
- Full unittest suite: **583 tests, OK (1 skipped on Windows)**, genuine exit **0**.
- `py_compile`, `git diff --check`, static safety audit (no forbidden filesystem/device/network/subprocess/control imports or calls; no R2 behavior changes), documentation consistency and staged secret audits: exit **0** / **0 findings**.

No real filesystem, host, USB, device, hardware, privileged, network, subprocess, power-management or system-control access occurred.
