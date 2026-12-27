# R3.5 Attestation and Evidence Validation

> R3.5 is a **deterministic, fixture-only evidence and integrity-attestation framework**. It validates synthetic evidence produced by R3.1–R3.4 without accessing real filesystems, `/sys`, `/proc`, `/dev`, `/run`, USB/devices, hardware, host telemetry, subprocesses, networking, daemons or system controls. It uses SHA-256 only as a canonical synthetic integrity digest; it does not implement real cryptographic key management, hardware-backed attestation, TPM access, certificate authorities or trusted-host authenticity claims.

## 1. Scope and package architecture

The implementation lives in `src/batteryos/attestation/` and integrates only with R3.1 acquisition contracts, R3.2 policy/validation boundaries, R3.3 synthetic evidence semantics and R3.4 simulated session results.

| File | Responsibility |
| --- | --- |
| `models.py` | Immutable evidence record, claim, bundle, integrity-attestation, claim-trace and validation-result models, classifications, limits and fixed safety invariants. |
| `canonicalization.py` | Deterministic compact canonical JSON, canonical bytes, SHA-256 digest computation and bundle sealing. |
| `evidence.py` | Evidence collection from R3.4 `SimulatedSessionResult` or R3.1 `AcquisitionSession`, bundle construction, synthetic claims/traceability and integrity-only attestation creation. |
| `validation.py` | Strict bundle/record/claim/attestation validation, identity/provenance/completeness/consistency checks, tamper/missing/duplicate/conflict detection and classification. |
| `serialization.py` | Deterministic strict JSON output and strict JSON decoding/validation for evidence bundles. |
| `__init__.py` | Public exports. |

The package is registered in `pyproject.toml`. It has no filesystem, path, device, hardware, network, subprocess or privileged-operation dependencies.

## 2. Safety invariants and synthetic marking

Every evidence record, claim, claim trace, bundle, integrity attestation and validation result preserves:

```text
hardware_observed=False
hardware_validated=False
host_access_performed=False
trusted_host_observation=False
read_only=True
advisory_only=True
execution_performed=False
```

Artifacts additionally expose `simulated=True`, `offline_only=True`, `real_filesystem_access_performed=False`, `authenticity_verified=False`, `hardware_attestation_available=False` and `grants_hardware_access=False`. Direct constructors cannot override these fields. Attestations have `integrity_only=True`.

R3.5 evidence never grants hardware access, execution permission or policy approval and never promotes synthetic evidence into trusted hardware evidence.

## 3. What SHA-256 integrity verification proves — and does not prove

**What it proves:**
- The supplied canonical synthetic evidence data matches the recorded lowercase 64-character SHA-256 digest.
- If an expected/attested digest is supplied, that digest matches the computed canonical evidence digest.
- No canonical evidence fields were modified after digest creation, assuming the supplied digest was not recomputed by an untrusted party.

**What it does not prove:**
- Hardware authenticity, physical device identity or hardware validation.
- Trusted host observation, trusted origin, attestation by an authenticated authority or kernel/host integrity.
- That a device exists or a source is physically accessible.
- Execution permission, policy approval, OS permissions or production filesystem security.
- That a party could not recompute a digest over modified synthetic evidence. SHA-256 is an unkeyed integrity checksum here; there is no secret key, TPM, CA or trusted producer capability. Re-sealed evidence is still synthetic untrusted data, and an attestation carrying an older expected digest detects the change.

A matching digest is therefore always reported with `integrity_verified=True` only where applicable while `authenticity_verified=False` and `hardware_attestation_available=False` remain invariant.

## 4. Evidence, claim and bundle models

### Evidence record
`SyntheticEvidenceRecord` captures one synthetic measurement:

- `evidence_id`, `session_id`, optional `request_id` and `interface_id`
- `device_id`, `source_id`, `metric`, `timestamp`, `value`, `unit`
- measurement `status` and `provenance` (valid evidence requires `provenance="synthetic"`)
- bounded metadata and fixed synthetic/safety flags

### Claim traceability
`EvidenceClaim` links a claim to one or more evidence records:

- `claim_id`, `claim_type` (`synthetic_measurement`, `synthetic_session_outcome`, `synthetic_completeness`)
- `subject_id`, `evidence_ids`, bounded descriptive `statement`, bounded metadata
- Validation produces `EvidenceClaimTrace` objects indicating whether all referenced evidence exists (`complete`).

### Bundle
`EvidenceBundle` records:

- `bundle_id`, `session_id`, ordered `records`, ordered `claims`
- `digest_algorithm="sha256"`, `canonicalization="batteryos_canonical_json_v1"`, optional `digest`
- source state: `source_kind`, `source_session_status`, `source_session_success`, `source_simulated`, `source_collection_valid`, `collection_issue_codes`
- expected completeness metadata: `expected_record_count`, `expected_record_ids`
- optional deterministic `session_start_timestamp`, `session_end_timestamp`, `created_at`, bounded metadata
- fixed synthetic/safety flags and immutable nested metadata

Bundles are sealed through `seal_evidence_bundle()`/`build_evidence_bundle()` using canonical JSON over all bundle data except the digest field.

### Integrity-only attestation
`EvidenceAttestation` records `attestation_id`, `bundle_id`, `evidence_digest`, `digest_algorithm="sha256"`, `scope="synthetic_integrity_only"`, `issuer_label` (bounded label only, not authenticated), optional `created_at` and bounded metadata. It has `integrity_only=True` and permanently false authenticity/hardware-attestation flags.

## 5. Evidence collection, completeness and traceability

`collect_evidence_from_session(source, bundle_id=..., limits=..., created_at=...)` accepts only:

- an R3.4 `SimulatedSessionResult`, or
- an R3.1 `AcquisitionSession`.

Collection behavior:
- R3.4 source: collects records only from successful outcomes carrying valid synthetic measurements; claims map each request/measurement to its evidence record; complete sessions add a synthetic completeness claim. Failed outcomes never contribute measurements; tampered failed outcomes containing measurements are rejected and recorded as collection issues; source measurement/outcome inconsistencies fail closed.
- R3.1 source: validates the acquisition session through R3.1; only a valid synthetic (`capture_origin="synthetic"`) session yields records/claims. Invalid or non-synthetic sources yield no promoted records and collection issue codes.
- Non-simulated or safety-violating sources are never collected into valid evidence.
- `expected_record_count` and `expected_record_ids` capture the collected set so later record removal or unexpected insertion is detected.
- Session bounds, if supplied, constrain record timestamps; out-of-bounds records classify as stale/inconsistent.

## 6. Validation, classifications and resource bounds

`validate_evidence_bundle(payload, expected_digest=None, limits=None, require_authenticity=False)` and `validate_evidence_attestation(attestation, bundle, ...)` fail closed with structured `EvidenceValidationResult`s. Classifications:

| Classification | Meaning |
| --- | --- |
| `valid_synthetic` | Syntactically valid, complete, consistent synthetic evidence with matching SHA-256 integrity digest; authenticity remains unverified. |
| `invalid_malformed` | Invalid structure/types/schema/unknown fields, malformed source/session facts, invalid digest format/algorithm or malformed JSON. |
| `incomplete` | Empty/partial/cancelled/deadline source session, missing records, non-valid record status or incomplete evidence set. |
| `conflicting_identity` | Source↔device conflicts, record/bundle session mismatch, conflicting measurement identity or attestation bundle-ID mismatch. |
| `stale_or_inconsistent` | Out-of-bounds/invalid session timestamps, unexpected records, source success/status inconsistency or stale content. |
| `unverifiable` | Missing digest, insufficient verification material or integrity not verifiable. |
| `digest_mismatch` | Recorded or expected digest does not match canonical evidence data. |
| `missing_record` | Expected record/claim evidence ID or required completeness record is absent. |
| `duplicate_record` | Duplicate evidence ID/measurement or duplicate claim ID. |
| `forged_trust_claim` | Host/trusted/attestation/validation claim detected by R2 claim scanning or forged flag. |
| `invalid_provenance` | Non-synthetic provenance or non-synthetic/non-simulated source. |
| `resource_limit_exceeded` | Record/claim count, bundle byte size, metadata size or value/limit bound exceeded. |
| `future_hardware_attestation_required` | Caller requested hardware authenticity; integrity may verify but hardware/trusted attestation is unavailable and future-gated. |

`EvidenceLimits` bounds records (256), claims (256), canonical bundle bytes (65,536), metadata size (4,096) and per-value strings (512) by default; oversized inputs are rejected before acceptance. `build_evidence_bundle` raises `EvidenceLimitError` when collection exceeds configured limits. Strict unknown-field rejection, duplicate/missing checks, metadata bounds, R2 forbidden-claim scanning and deterministic ordering apply throughout.

## 7. Deterministic serialization and deserialization

`evidence_bundle_to_json`, `evidence_record_to_json`, `evidence_claim_to_json`, `evidence_attestation_to_json` and `evidence_validation_result_to_json` emit sorted-key, ASCII, `allow_nan=False`, newline-terminated JSON. Canonical compact JSON (`canonical_json_text` / `canonical_evidence_bytes`) excludes the digest field and is the sole input to SHA-256 sealing.

`evidence_bundle_from_json(text, expected_digest=..., limits=..., require_authenticity=...)` rejects empty/non-string input, malformed JSON, non-finite constants and excessive nesting through structured `invalid_malformed` results, then applies full bundle validation. Serialization is not cryptographic authenticity or key management.

## 8. Threat coverage and limitations

`tests/test_attestation_evidence.py` covers:

- valid R3.4/R3.1 synthetic collection, claim traceability, canonical digest determinism and strict round trips;
- partial/failed/empty/cancelled/incomplete sessions and invalid/non-synthetic R3.1 sessions;
- evidence tampering, digest mismatch, missing digest, expected-digest mismatch and attestation expected-digest mismatch;
- missing/duplicate records, claims, evidence IDs and measurements; unknown fields;
- conflicting source/device/measurement identities and stale/out-of-bounds timestamps;
- invalid provenance, forged bundle/record/attestation metadata and forged safety flags;
- oversized record/claim/bundle/metadata limits and malformed JSON;
- failed-read measurement promotion and non-simulated source collection guards;
- integrity-only attestation validation, bundle mismatch, invalid scope, forged attestation claims and `require_authenticity` future-hardware classification;
- metadata immutability, defensive exports, repeated-run determinism and all safety invariants.

Limitations:
- R3.5 is an offline synthetic evidence/integrity framework only. It cannot prove hardware authenticity or trusted host origin; unkeyed SHA-256 digests can always be recomputed by an untrusted party. Expected/attested digests establish only consistency with a previously recorded digest.
- No real cryptographic key management, signing keys, TPM, hardware-backed attestation, certificate authority, trusted producer capability, trusted host observation or hardware validation exists.
- No real filesystem/host/USB/device/hardware access, network, subprocess, privileged operation, daemon, system control or R3.6 reporting-bridge integration exists.
- Future real implementations require a separately reviewed producer attestation design, trusted key/capability boundary, hardware validation, security review and explicit Gate A–E approvals. R3.5 stops here; R3.6 is not started.

## 9. Verification

- Focused R3.5 tests (`test_attestation_evidence`): **8 tests, OK**, genuine process exit **0**.
- R3.1 acquisition contract tests: **15 tests, OK**, exit **0**.
- R3.2 policy tests: **11 tests, OK**, exit **0**.
- R3.3 simulator tests: **12 tests, OK**, exit **0**.
- R3.4 session orchestrator tests: **9 tests, OK**, exit **0**.
- R2 regression tests: **132 tests, OK**, exit **0**.
- Full unittest suite: **576 tests, OK (1 skipped on Windows)**, genuine process exit **0**.
- `py_compile`, `git diff --check`, static safety audit (no forbidden filesystem/device/network/subprocess/control/real-crypto imports or calls; no R2 source changes), documentation consistency and staged secret checks: exit **0** / **0 findings**.

No real filesystem, host, USB, device, hardware, privileged, network, subprocess, power-management or system-control access occurred.
