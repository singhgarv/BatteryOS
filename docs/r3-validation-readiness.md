# R3.7 Validation Readiness and Safety Gates

> R3.7 is an **offline, synthetic, advisory software-readiness assessment**. It consolidates the existing R3.1–R3.6 contracts, policy model, simulated reader, session orchestrator, evidence integrity layer and reporting bridge into one deterministic fail-closed assessment. It performs no live host, filesystem, USB/device/hardware, network, subprocess, privileged, service, kernel, firmware, bootloader, power-management or system-control access.

## 1. Scope and purpose

R3.7 answers whether the supplied offline R3.1–R3.6 artifacts are ready for a **separately authorized future validation phase**:

- Are the required software contracts structurally valid?
- Are policy, allowlist, approval and simulated session decisions consistent?
- Are simulated reader results consistent with their session outcomes?
- Is the session orchestration complete and internally consistent?
- Is synthetic evidence integrity valid and classified honestly?
- Is R3.6 report traceability complete and untampered?
- Are all mandatory safety invariants preserved?
- Are unsupported trust, authenticity or hardware claims rejected?
- Are missing, unavailable, invalid, failed or incomplete prerequisites explicit?
- Are structural and resource limits enforced before excessive processing?

A successful result means only that the supplied offline software artifacts satisfy the defined readiness checks. **A READY result never means hardware was observed or validated, a Linux host or evidence origin is trusted, hardware access is approved, authenticity was verified, or execution is authorized.**

## 2. Package architecture

`src/batteryos/validation_readiness/` is registered in `pyproject.toml`:

| Module | Responsibility |
| --- | --- |
| `models.py` | Immutable `ValidationReadinessInput`, requirement result, summary, traceability, assessment and validation-result models with fixed safety flags. |
| `reasons.py` | Outcomes, prerequisite/requirement statuses, failure classifications, invalid-input failure set, limitations and deterministic outcome precedence. |
| `requirements.py` | Immutable prerequisite and 10-requirement definitions with component mapping. |
| `limits.py` | `ReadinessLimits` and strict validation of configured bounds. |
| `adapters.py` | R3.1–R3.6 integration adapters, safety/trust scanning, identity/timestamp/evidence/report consistency checks and cross-checks. |
| `traceability.py` | Artifact identifier, input, requirement and component link construction. |
| `evaluator.py` | `assess_validation_readiness()` deterministic input coercion, preflight resource enforcement, adapter orchestration, summary/outcome construction and fail-closed error handling. |
| `canonical.py` | Canonical sorted ASCII JSON, SHA-256 readiness digest, deterministic `r3_readiness_<hex>` ID and sealing. |
| `validation.py` | Strict result schema/unknown-field validation, nested consistency, digest/ID tamper checks, safety/forgery scans, resource checks and reconstruction. |
| `serialization.py` | Deterministic strict JSON output and size/constant/depth-checked strict JSON input. |

The package reuses existing R3.1–R3.6 models, validators, canonical digest semantics, `TelemetryIssue`, metadata bounds, forbidden-claim scanning and nested immutability. It adds no dependencies and changes no R1/R2/R3.1–R3.6 behavior.

### Public entry points

```python
from batteryos.validation_readiness import (
    ValidationReadinessInput,
    ReadinessLimits,
    assess_validation_readiness,
    validate_validation_readiness_assessment,
    validation_readiness_to_json,
    validation_readiness_from_json,
)

assessment = assess_validation_readiness(input_value, limits=ReadinessLimits())
text = validation_readiness_to_json(assessment)
validation = validation_readiness_from_json(text)
```

## 3. Required prerequisites

All eight artifacts are required unless a terminal R3.4 result legitimately has no R3.1 contract session (`failed`, `empty`, `invalid`, or no-measurement `cancelled`/`deadline_expired`):

1. `acquisition_session` — R3.1 synthetic `AcquisitionSession` contract.
2. `policy` — R3.2 `AcquisitionPolicy`.
3. `allowlist` — R3.2 `AcquisitionAllowlist`.
4. `approval` — R3.2 `AcquisitionApproval` scoped approval representation.
5. `session_result` — R3.4 `SimulatedSessionResult`, including R3.3 read results.
6. `evidence_bundle` — R3.5 sealed `EvidenceBundle`.
7. `evidence_validation` — R3.5 `EvidenceValidationResult`.
8. `report` — R3.6 sealed `R3AcquisitionReport`.

Mappings are accepted where the corresponding R3 validator supports them; session/evidence-validation values must be their real immutable models. Unknown top-level or nested fields are rejected.

## 4. Assessment requirements and integration checks

| Requirement ID | Component | Check |
| --- | --- | --- |
| `readiness.prerequisites` | `prerequisites` | All required artifacts present; missing artifacts are explicit and block readiness. |
| `r3_1.contract_integrity` | `r3.1` | R3.1 schema/contract validity, synthetic origin, complete status, valid synthetic measurements, identity consistency and measurement timestamp bounds. |
| `r3_2.policy_consistency` | `r3.2` | Policy, allowlist and approval validity; policy/allowlist consistency; explicit approved non-revoked scoped approval; validity/expiry windows; session identity agreement; recorded policy-decision consistency and denial/approval-failure preservation. |
| `r3_3.reader_consistency` | `r3.3` | Present `SimulatedReadResult` safety flags, status/success consistency, session/request/device/source/metric/interface identity, measurement/session attachment, policy-decision consistency and failed-read promotion rejection. |
| `r3_4.session_consistency` | `r3.4` | Session model/status/count/outcome/measurement consistency, deterministic ordering, contract-session identity/status/measurement agreement and terminal-status invariants. |
| `r3_5.evidence_integrity` | `r3.5` | Revalidated evidence bundle, supplied-validation agreement, digest/integrity classification, session/source identity, synthetic provenance, claim-to-evidence completeness, unique measurement-to-record tracing and no failed/invalid promotion. |
| `r3_6.report_traceability` | `r3.6` | Strict R3.6 report validation, digest/ID integrity, session/policy/evidence summary agreement, claim-reference agreement, unique measurement/outcome/evidence traceability, expected outcome classification and failure classifications. |
| `safety.invariants_preserved` | `safety` | Recursive checks for modified safety, simulated, offline, read-only, advisory, non-execution, non-authenticity, no-hardware-attestation and no-access flags. |
| `trust.no_unsupported_claims` | `trust` | Rejects forged host/attestation/validation claims, truthy authenticity/hardware-trust claims and unavailable authenticity attestation claims. |
| `limits.structural_validation` | `resources` | Limits validity, top-level structure/metadata/created-at validation, preflight count/metadata limits and sealed-size enforcement. |

## 5. Readiness outcome semantics

| Outcome | Semantics |
| --- | --- |
| `ready_for_future_validation` | All required offline software artifacts are present, structurally valid, mutually consistent and complete; evidence integrity and report traceability pass; safety invariants are preserved; unsupported claims are absent; all 10 requirements are `satisfied`. Only offline software readiness is asserted. |
| `not_ready` | All required prerequisites are present and structurally trustworthy, but one or more readiness conditions are `failed` or `incomplete`: policy denial/approval failure, failed/partial/cancelled/deadline-expired/empty/invalid session, incomplete/invalid evidence consistent with that session, report representing a non-ready state, or a terminal no-contract session whose contract check is not applicable. |
| `blocked` | One or more required prerequisites are `missing` or `unavailable`. Missing artifacts are never silently treated as successful. |
| `invalid_input` | Input cannot be trusted for assessment: malformed/unknown fields, invalid schemas or limits, tampered/invalid digests or report IDs, broken traceability, duplicated/mismatched evidence, contradictory identities/timestamps/measurements/decisions, modified safety flags, forged trust/authenticity/hardware claims, structural contradictions or configured resource-limit violations. |

Outcome precedence is deterministic: `invalid_input` over forged/malformed/tampered/contradictory/over-limit input; then `blocked` for absent prerequisites; then `not_ready` for failed/incomplete conditions; otherwise `ready_for_future_validation`. A terminal no-contract R3.1 result is reported as `contract.not_applicable_no_contract_session` and does not masquerade as a valid contract or a satisfied readiness state.

### Failure classifications and preservation

Failures are explicit namespaced classifications (for example `prerequisite.missing`, `policy.denied`, `approval.failure`, `session.partial`, `session.failed`, `evidence.incomplete`, `evidence.digest_mismatch`, `evidence.conflicting_identity`, `evidence.duplicate`, `evidence.untraced`, `report.tampered`, `report.traceability_broken`, `report.identity_mismatch`, `safety.flag_modified`, `trust.unsupported_claim`, `identity.conflict`, `timestamp.conflict`, `resource.limit_exceeded`, `structure.unknown_field`). Requirement results carry failure classifications, reason codes, structured issues (bounded by `max_requirement_issues`), affected inputs, missing inputs and metadata. Result summaries retain component statuses, affected/failed components, missing prerequisites and failure classifications; traceability links requirement IDs, components and artifact identifiers. Underlying R3.2 denied/approval-failure decision reason codes are preserved.

## 6. Determinism, serialization and resource limits

- Canonical JSON is compact sorted-key ASCII over assessment content excluding `assessment_id`/`assessment_digest`; `assessment_digest` is its SHA-256 hex digest and `assessment_id` is `r3_readiness_<first 24 hex>`.
- `validation_readiness_to_json` emits sorted-key ASCII strict JSON (`allow_nan=False`, trailing newline). `validation_readiness_from_json` enforces `max_input_bytes` before parsing, rejects empty/malformed/non-finite/deep JSON and then applies full strict validation.
- `validate_validation_readiness_assessment` rejects unknown/missing fields, wrong types, inconsistent counts/components/outcomes, nested summary/traceability disagreement, digest/ID mismatch, modified flags, forged claims, metadata/issue/size limit violations and resource-limit violations (`valid`, `invalid`, `tampered`, `forged_trust_claim`, `resource_limit_exceeded`).
- `ReadinessLimits` defaults: 256 session outcomes/measurements, 64 contract devices/sources, 256 evidence records/claims, 256 report measurements/outcomes/claims, 64 requirement issues, 4,096 metadata bytes, 65,536 assessment bytes and 131,072 input JSON bytes. Preflight count/metadata checks run before deep R3.5/R3.6 validation; canonical size is checked after sealing.

## 7. Safety invariants

All models, nested results and serialized output preserve:

```text
hardware_observed=False
hardware_validated=False
host_access_performed=False
trusted_host_observation=False
read_only=True
advisory_only=True
execution_performed=False
```

They also preserve:

```text
simulated=True
offline_only=True
real_filesystem_access_performed=False
authenticity_verified=False
hardware_attestation_available=False
grants_hardware_access=False
```

Assessment results additionally fix `software_readiness_only=True`, `separate_validation_authorization_required=True` and `hardware_validation_phase_authorized=False`. Constructors reject overrides; validation rejects modified flags and forged claims. No readiness outcome grants access, permission or execution.

## 8. Synthetic/offline limitations and software vs actual validation

R3.7 is strictly offline, synthetic and advisory. SHA-256 integrity digests and deterministic readiness IDs prove only consistency of supplied canonical data; they do not prove authenticity, trusted host origin, hardware observation or hardware validation. R3.3 simulated filesystem/reader security remains an executable threat-model fixture, not production filesystem security. R3.4/R3.5/R3.6 outputs are synthetic and unaffected by R3.7.

Software readiness is not Linux or hardware validation: it does not inspect a Linux host, kernel, sysfs/procfs/dev/run, USB devices, batteries, thermal zones, firmware, bootloader, services or power settings, does not execute acquisition and does not validate physical device compatibility or battery-life behavior.

## 9. What remains separately gated after R3.7

- R4.0 has **not** started.
- Any future live validation phase, real Linux host inspection, allowlisted read-only filesystem acquisition, USB/device/hardware access, hardware attestation/authenticity, privileged actions, execution adapters, power-management control or OS permission grant remains separately reviewed, explicitly approved and gated by the R3.0 A–E stages.
- Prepared synthetic artifacts satisfying R3.7 do not satisfy Gate A–E, authorize hardware access, mint trusted host observation or establish hardware validation.

## 10. Tests and verification

`tests/test_validation_readiness.py` covers consistent real R3.1–R3.6 synthetic integration, deterministic repeated assessment and JSON round trip, all seven core plus additional offline safety flags and constructor immutability, every missing individual prerequisite, invalid/contradictory contracts, policy denial and approval failure, partial/cancelled/deadline/empty/failed sessions, missing/duplicate/mismatched/tampered evidence, invalid evidence digests, report ID/digest tampering, broken claim/evidence traceability, identity and timestamp conflicts, forged safety/authenticity/hardware-trust claims, unknown fields and malformed serialization, pre-parse/size/metadata resource limits, and precise failure/component traceability.

**Verification (R3.7):** focused R3.7 tests **12 tests, OK**, exit **0**; R3.1–R3.6 regression **62 tests, OK**, exit **0**; R2 regression **132 tests, OK**, exit **0**; full unittest suite **595 tests, OK (1 skipped on Windows)**, genuine exit **0**. Python compilation and `git diff --check` pass; static safety audit, documentation consistency and changed/untracked-file secret audits show no prohibited host/filesystem/USB/hardware/network/subprocess/privilege/control code, no unrelated modifications and no secrets. No live host, filesystem acquisition, USB, hardware or power control was accessed. R3.7 stops here; R4.0 is not started.
