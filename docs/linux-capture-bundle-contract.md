# BatteryOS Fixture-Only Linux Capture Bundle Contract (R2.1)

## Status and Scope

This document defines the versioned fixture-only capture-bundle contract under
`src/batteryos/integration/` and its fixture reporting CLI (`battery-capture`). R2.1 is a
**fixture-only integration milestone** based on
`docs/linux-read-only-integration-design.md` (R2.0).

It establishes a reliable boundary between a future multi-source Linux read-only acquisition
adapter and the existing Phase 2–6 analysis and R1/R1.1 reporting pipeline:

```text
explicit fixture JSON capture bundle
          |
          v
batteryos.integration.validation
  strict schema/type/unit/provenance/range/size validation
          |
          +--> batteryos.integration.phase2_adapter
          |      selected battery source -> Phase 2 RawTelemetryRecord/DeviceIdentity
          |      -> evaluate_fixture_telemetry() (existing Phase 2 validation/normalization)
          |
          +--> batteryos.integration.report_bridge
                 -> R1 linux_telemetry_fixture wrapper -> analyze_report()
                 -> CaptureBridgeResult (report + preserved integration metadata/issues)
```

**Fixture-only limitation:** no live acquisition adapter, filesystem collection, host-interface
inspection, device enumeration, subprocess execution, network access, privilege escalation,
system control, or execution functionality is implemented or authorized. The contract accepts
only explicitly supplied fixture data. `host_observed` provenance is rejected at the ingestion
boundary. All outputs keep `read_only=True`, `advisory_only=True`, `execution_performed=False`,
`hardware_validated=False`, and `host_access_performed=False`.

## Package and Public API

Package: `src/batteryos/integration/`

| Module | Responsibility |
| --- | --- |
| `models.py` | Immutable capture models, constants, JSON-native conversion; reuses Phase 2 `TelemetryIssue` |
| `validation.py` | Strict capture-bundle validation and conservative provenance aggregation |
| `mappings.py` | Safe canonical/raw unit mapping and range checking using Phase 2 `FIELD_SPECS` |
| `phase2_adapter.py` | Adapts one explicitly selected battery source to Phase 2 fixture models and calls existing Phase 2 evaluation |
| `report_bridge.py` | Builds an explicit R1 fixture wrapper and bridges to existing R1 `analyze_report()` |
| `serialization.py` | Deterministic strict JSON with sorted keys, `allow_nan=False`, trailing newline |
| `cli/capture_cli.py` | `battery-capture` CLI reading one explicit fixture JSON file only |

Public exports from `batteryos.integration` include:

- Constants: `CAPTURE_KIND`, `SCHEMA_VERSION`, `ORIGINS`, `PROVENANCE_VALUES`,
  `FIXTURE_PROVENANCE`, `SOURCE_ROLES`, `SOURCE_STATUSES`, `RECORD_STATUSES`,
  `CAPTURE_STATUSES`, `ISSUE_SEVERITIES`.
- Models: `CaptureSource`, `CaptureRecord`, `CaptureBundle`, `CaptureValidationResult`,
  `CapturePhase2Result`, `CaptureBridgeResult`.
- Validation: `validate_capture_bundle()`, `capture_bundle_from_dict()`,
  `classify_capture_provenance()`.
- Adaptation/reporting: `adapt_capture_to_phase2()`, `bridge_capture_to_report()`,
  `adapt_capture_to_report` (alias), `capture_bundle_to_json()`, `capture_to_json()`.

No existing Phase 1–6 or R1/R1.1 implementation was modified. Capture-level issues reuse the
existing Phase 2 `TelemetryIssue` dataclass instead of introducing a competing issue type.

## Schema

### Top-level object

`kind` must be `"batteryos_linux_capture"` and `schema_version` must be the exact integer `1`.
All objects use strict keys; unknown fields are validation errors.

| Field | Required | Meaning / rules |
| --- | --- | --- |
| `kind` | yes | Exactly `batteryos_linux_capture` |
| `schema_version` | yes | Exact integer `1`; booleans, floats, strings and other versions rejected |
| `capture_id` | yes | Opaque bounded identifier (`[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}`); no path separators |
| `capture_origin` | yes | `synthetic`, `fixture`, `replay`, or `unknown`; `host_observed` explicitly rejected |
| `provenance` | optional when omitted | Capture-level provenance. If omitted, computed conservatively from supplied evidence. If supplied, must equal the aggregate or be explicit `mixed`; `host_observed` is rejected. Emitted in serialization. |
| `status` | yes | `complete`, `partial`, `interrupted`, or `invalid` |
| `capture_metadata` | optional | JSON-native bounded metadata (depth ≤8, nodes ≤2000, string ≤2048); arbitrary string keys; used for explicit run/workload/environment metadata; never collected from host |
| `sampling_interval_seconds` | optional | Finite number >0 or null; no automatic expected cadence inference |
| `sources` | yes | List of source-binding objects; up to 64 |
| `records` | yes | List of telemetry record objects; up to 10,000 |
| `capture_issues` | optional | List of issue objects |
| `read_only` | optional (fixed output) | Must be exactly `true` when supplied; fixed `true` in outputs/models |
| `advisory_only` | optional (fixed output) | Must be exactly `true` when supplied |
| `execution_performed` | optional (fixed output) | Must be exactly `false` when supplied |
| `hardware_validated` | optional (fixed output) | Must be exactly `false` when supplied |
| `host_access_performed` | optional (fixed output) | Must be exactly `false` when supplied |

### Source-binding object

| Field | Required | Meaning / rules |
| --- | --- | --- |
| `source_id` | yes | Unique opaque bounded identifier; duplicates rejected (`source.duplicate_id`) |
| `role` | yes | `battery`, `ac`, `thermal`, `thermal_primary`, `environment`, or `other` |
| `status` | yes | `supplied`, `unsupported`, `unavailable`, or `invalid` |
| `provenance` | yes | Fixture-safe provenance (see provenance section); `host_observed` rejected |
| `transport` | optional | Default `fixture`; explicit string preserved verbatim; never reinterpreted by Phase 2 adapter |
| `device_kind` | optional | Defaults from role (`battery`, `ac`, `thermal`, `environment`, `other`); explicit string preserved |
| `source_root` | optional | Explicit path metadata or null. Multiple independent roots are supported; no filesystem access. Rejects broad `/` or `.`, traversal segments, wildcards, control characters |
| `units` | optional | Object of bounded key → known unit name; validation rejects unknown units |
| `attributes` | optional | Logical attribute → safe relative source attribute path; rejects absolute/traversal/wildcard names |
| `issues` | optional | List of issue objects |

`source_root` is descriptive metadata only. The integration package never opens, lists, stats,
or resolves it. Multiple sources may declare different roots; no shared-root assumption exists.

### Record object

| Field | Required | Meaning / rules |
| --- | --- | --- |
| `source_id` | yes | Must reference a supplied source binding; unknown IDs rejected |
| `status` | yes | `valid`, `unavailable`, `invalid`, or `partial` |
| `provenance` | yes | Fixture-safe provenance; `host_observed` rejected |
| `timestamp` | required for `valid` | ISO-8601 string with explicit UTC offset or `Z`; naive/invalid/missing rejected when required; valid values preserved verbatim |
| `measurements` | yes | Object of canonical Phase 2 field names or supported raw aliases; unknown keys rejected |
| `units` | optional | Object of measurement key → declared unit; overrides/conflicts with source units checked |
| `field_provenance` | optional | Object of supplied measurement key or canonical target field → fixture-safe provenance; can express mixed/derived/estimated fields explicitly; `host_observed` rejected |
| `issues` | optional | List of issue objects |

A `valid` record requires at least one non-null adapted measurement. `invalid` records cannot
be adapted into valid evidence. Records belonging to a source whose status is not `supplied`
cannot be `valid`.

### Issue object

Issues reuse `batteryos.telemetry.linux_validation.model.TelemetryIssue`; JSON shape is exactly
`{"code": str, "severity": "info"|"warning"|"error", "path": str, "message": str}`. Unknown
issue fields, invalid severities, non-string values, excessive counts, and oversized text are
structured validation errors. No traceback or exception escapes for ordinary malformed input.

### Minimal bundle example

```json
{
  "kind": "batteryos_linux_capture",
  "schema_version": 1,
  "capture_id": "44444444-4444-4444-8444-444444444444",
  "capture_origin": "fixture",
  "provenance": "fixture",
  "status": "partial",
  "capture_metadata": {
    "test_name": "idle-fixture",
    "workload": "idle"
  },
  "sampling_interval_seconds": 10.0,
  "sources": [
    {
      "source_id": "battery-1",
      "role": "battery",
      "status": "supplied",
      "provenance": "fixture",
      "transport": "usb",
      "device_kind": "battery",
      "source_root": "/fixture/root/battery-1",
      "units": {"capacity": "percent"},
      "attributes": {"capacity": "capacity"},
      "issues": []
    },
    {
      "source_id": "ac-1",
      "role": "ac",
      "status": "unavailable",
      "provenance": "unavailable",
      "transport": "fixture",
      "device_kind": "ac",
      "source_root": "/fixture/root/ac-1",
      "issues": [
        {
          "code": "attribute.missing",
          "severity": "warning",
          "path": "sources[1]",
          "message": "fixture AC online attribute was not supplied"
        }
      ]
    }
  ],
  "records": [
    {
      "source_id": "battery-1",
      "status": "valid",
      "provenance": "fixture",
      "timestamp": "2026-10-22T12:00:00Z",
      "measurements": {
        "battery_percent": 80,
        "energy_now_wh": 20.0,
        "energy_full_wh": 24.0,
        "energy_design_wh": 37.8,
        "power_w": 12.0,
        "temperature_c": 40.0,
        "charging": false,
        "ac_connected": false
      },
      "units": {},
      "field_provenance": {},
      "issues": []
    }
  ],
  "capture_issues": [],
  "read_only": true,
  "advisory_only": true,
  "execution_performed": false,
  "hardware_validated": false,
  "host_access_performed": false
}
```

The example shows multiple independent roots, an unavailable auxiliary source, and explicit
safety flags. `status` should be `"partial"` whenever required evidence is missing or partial;
the bridge independently computes a conservative `bridge_partial`/status so a mislabeled
capture is not promoted to complete analysis.

## Provenance Rules

### Vocabulary

The full vocabulary is:

`synthetic`, `fixture`, `replay`, `host_observed`, `estimated`, `derived`, `unknown`,
`unavailable`, `mixed`.

For fixture-only ingestion:

- `capture_origin` accepts only `synthetic`, `fixture`, `replay`, `unknown`.
- Top-level provenance, source provenance, record provenance, and field provenance accept
  `synthetic`, `fixture`, `replay`, `estimated`, `derived`, `unknown`, `unavailable`, `mixed`.
- **`host_observed` is rejected at every level** with code
  `provenance.host_observed_forbidden`. No fixture-only API can claim live host observation.
- `mixed` must be explicit when supplied evidence has multiple provenance classes. If top-level
  `provenance` is omitted, `classify_capture_provenance()` computes a conservative aggregate:
  - supplied sources and records/field provenance values are included;
  - unavailable/unsupported/invalid source provenance is not treated as evidence;
  - one unique class yields that class;
  - more than one class yields `mixed`;
  - no supplied evidence uses `capture_origin` (or `unknown`), except an all-`unavailable`
    source set yields `unavailable`.
- If top-level `provenance` is supplied, it must equal the computed aggregate or be explicit
  `mixed`; a concrete mismatch (for example `fixture` when evidence is `synthetic + fixture`)
  is rejected as `provenance.capture_mismatch`.
- `unavailable` provenance cannot accompany a non-null measurement (`provenance.value_conflict`).

### Source-level, record-level, and field-level provenance

`CaptureSource.provenance`, `CaptureRecord.provenance`, and
`CaptureRecord.field_provenance` preserve their original values through capture validation and
serialization. `field_provenance` may be keyed by an original measurement key (for example
`energy_now`) or its canonical Phase 2 target (for example `energy_now_wh`).

### Phase 2 compatibility mapping

Phase 2 normalization has a limited class vocabulary (`synthetic_fixture`, `kernel_reported`,
`calculated_estimate`, `mixed`) and does not have a separate `fixture`/`replay` class. R2.1 does
not modify Phase 2; the adapter maps conservatively:

| R2.1 provenance | Phase 2 field provenance | Notes |
| --- | --- | --- |
| `synthetic` | `synthetic_fixture` | No host claim |
| `fixture` | `synthetic_fixture` | Conservative compatibility collapse; original `fixture` remains in `source.acquisition.original_provenance` and integration metadata |
| `replay` | `synthetic_fixture` | Same conservative collapse; original `replay` remains in acquisition/integration metadata |
| `estimated` | `calculated_estimate` | Preserves estimate class |
| `derived` | `calculated_estimate` | Preserves derivation metadata separately |
| `unknown` | `mixed` | Conservative; never becomes `synthetic_fixture` or `kernel_reported` |
| `mixed` | `mixed` | Explicit mixed |
| `unavailable` | `mixed` | Only when no non-null value should be used; unavailable values remain `None` |

`host_observed` is never mapped into Phase 2 by this fixture adapter; it is rejected before
adaptation. `record_source` in the raw record remains the original supplied provenance string,
and `source.acquisition` carries `original_provenance`, `source_binding_provenance`,
`capture_origin`, `capture_provenance`, `capture_status`, source ID/role, units, conversions,
and original field provenance. `source_root` is deliberately **not** copied into Phase 2
records/reports; it remains in capture/integration metadata.

### Non-promotion guarantees

- No fixture, replay, synthetic, unknown, mixed, estimated, or derived data becomes
  `host_observed`/`kernel_reported` in Phase 2, Phase 5, Phase 6, or R1.
- R1 `evidence_provenance` for this fixture path reports `synthetic_fixture` for fixture/
  replay/synthetic inputs and `hardware_observed=False`; this is a conservative limitation,
  not evidence of host access.
- `hardware_validated=False`, `execution_performed=False`, `host_access_performed=False`,
  `read_only=True`, and `advisory_only=True` are invariant in every capture, validation,
  adaptation, bridge, model serialization, and R1 report.
- R1 schema version 1 cannot natively represent capture origin, replay/fixture distinction,
  session metadata, freshness, or capture-level issues. R2.1 preserves these in
  `CaptureBridgeResult.integration_metadata` and in manifest `data_errors`; it does not modify
  R1 to hide the mismatch.

## Validation Behavior

### Strict validation

`validate_capture_bundle(payload)` accepts a mapping or `CaptureBundle` and returns
`CaptureValidationResult`, never raising for ordinary malformed input. It validates:

- **Schema/type:** kind, exact integer schema version, required fields, strict keys (unknown
  fields rejected), non-string mapping keys, field types, safety flags.
- **Capture identity/status:** bounded opaque `capture_id`; allowed `capture_origin`/`status`.
- **Source bindings:** allowed roles/statuses/provenance, duplicate `source_id`, safe
  `source_root` metadata (no broad root/traversal/wildcard/control characters), relative safe
  `attributes`, bounded units, issue schema.
- **Record references:** unknown `source_id`; valid record on non-supplied source; invalid
  record status; timestamp syntax/timezone/required-on-valid.
- **Measurements:** unknown measurement keys, incorrect types, non-finite/overflow values,
  Phase 2 range checks, unknown/invalid/missing units, unit conflicts, duplicate target
  mappings after alias conversion, empty `valid` record, `unavailable` provenance/value
  conflicts.
- **Metadata/resources:** `capture_metadata` must be JSON-native with finite numbers and
  bounded depth (8), node count (2000), string length (2048), integer bit length (256);
  source/field counts bounded (64 sources, 10,000 records, 64 fields, 1,000 issues per
  collection). Oversized/deeply nested inputs return structured issues.
- **Provenance:** `host_observed` forbidden everywhere; invalid provenance classes; top-level
  aggregate mismatch; `provenance.value_conflict`.
- **Issues:** strict keys, allowed severity, bounded code/path/message.

Validation issues use the existing `TelemetryIssue` representation and are deterministic in
record/source order. A validation result is valid only when it has no `error` issue; warnings/
info issues may accompany a valid bundle. Inputs are copied/constructed into frozen models and
are not mutated; serialization is deterministic.

### Timestamps and sampling

- Timestamps are preserved as supplied valid ISO-8601 strings and must include an explicit
  timezone offset or `Z` (`timestamp.timezone_required` for naive values). `valid` records
  require a timestamp; `partial`/`invalid`/`unavailable` may have `null`.
- `sampling_interval_seconds` must be a finite number > 0 or `null`; booleans, zero, negative,
  NaN/infinity are rejected.
- Expected cadence is never inferred from observed samples. Duplicate/out-of-order sampling and
  cadence sufficiency remain Phase 2/Phase 1 responsibilities; R2.1 does not reorder or drop
  records to make sampling look valid.

### Missing/unavailable/unsupported/invalid semantics

- **Not supplied:** a source is simply absent from `sources` (or capture has no source entry
  for it). No implicit default source/root is created.
- **Unsupported:** source entry with `status: "unsupported"`; preserved as metadata, never
  treated as evidence.
- **Unavailable:** source/record status `unavailable` or measurement `null`; stays `None`/
  unavailable, never zero-filled. An all-unavailable source set may classify provenance as
  `unavailable`.
- **Supplied but invalid:** validation errors or an `invalid` record; invalid records are never
  adapted into Phase 2 evidence.
- **Metric not measured:** measurement key absent from a record; Phase 2 treats it unavailable;
  no synthetic value is generated. A `valid` record must contain at least one measured value.

## Units and Safe Mapping

### Canonical Phase 2 field names

Records may provide the existing Phase 2 field names directly. Their expected units are fixed
by `mappings.PHASE2_FIELD_UNITS`:

| Field | Expected unit |
| --- | --- |
| `battery_percent`, `battery_health_percent` | `percent` |
| `energy_now_wh`, `energy_full_wh`, `energy_design_wh` | `Wh` |
| `voltage_v` | `V` |
| `current_a` | `A` (magnitude) |
| `power_w` | `W` |
| `temperature_c` | `C` |
| `cpu_utilization_percent`, `backlight_percent` | `percent` |
| `charging`, `ac_connected`, `wifi_connected` | boolean (no unit; optional `bool`/`boolean`) |

For canonical numeric fields, omitting units means the Phase 2 schema-defined unit above; if a
unit is supplied it must match exactly. For raw aliases, units **must** be declared either in
`record.units` or the binding's `source.units`.

### Supported raw aliases

| Raw measurement key | Target Phase 2 field | Accepted source units → target | Notes |
| --- | --- | --- | --- |
| `capacity` | `battery_percent` | `percent` | identity |
| `energy_now` | `energy_now_wh` | `watt_hour`, `milliwatt_hour`, `microwatt_hour` | divide by 1/1,000/1,000,000 |
| `energy_full` | `energy_full_wh` | same | same |
| `energy_design`, `energy_full_design` | `energy_design_wh` | same | both map to one target; supplying both is a duplicate-target error |
| `voltage_now` | `voltage_v` | `volt`, `millivolt`, `microvolt` | divide by 1/1,000/1,000,000 |
| `current_now` | `current_a` | `ampere`, `milliampere`, `microampere` | absolute magnitude; raw signed value preserved in conversion metadata; direction via `status`/AC |
| `power_now` | `power_w` | `watt`, `milliwatt`, `microwatt` | divide by 1/1,000/1,000,000 |
| `temp` | `temperature_c` | `degree_celsius`, `tenth_degree_celsius`, `millidegree_celsius` | no magnitude auto-scaling; range checked −40…150 °C |
| `status` | `charging` | optional `status`/`text`/`enum` | `Charging`→true; `Discharging`/`Full`/`Not charging`→false; `Unknown`/empty→unavailable; other→invalid |
| `online` | `ac_connected` | optional `flag`/`status`/`boolean`/`bool` | `1`/true→true, `0`/false→false, null→unavailable; other→invalid |

Conversion metadata is preserved in `source.acquisition.conversions` (source key/unit,
target unit, divisor, absolute flag, raw value, converted value, method). Values are never
coerced from numeric strings; booleans are not accepted as numbers; non-finite/overflow values
and out-of-range results are rejected.

### Mapping limitations (documented, not silently hidden)

- Phase 2 only supports one `temperature_c` field and one battery/model path; multiple thermal
  zones/backlight/CPU metrics cannot be merged into one candidate without a future schema
  decision. Auxiliary/non-battery sources stay in capture/integration metadata.
- `charge_now`/`charge_full`/`charge_full_design` are **not** converted to energy/percentage
  automatically in R2.1; charge→energy requires voltage and an explicit provenance-preserving
  derivation policy. Unsupported keys are rejected rather than guessed.
- `battery_health_percent` has no raw alias in R2.1; if supplied canonically it must be explicit
  fixture data. It is not derived from energy ratios by this contract.
- `current_now` magnitude conversion loses sign in the canonical Phase 2 field; raw sign remains
  in conversion metadata and direction must come from explicit power-state fields. Do not infer
  direction from magnitude heuristics.
- Phase 2 eligibility is USB-only; a source must declare `transport: "usb"` and
  `device_kind: "battery"` to pass current Phase 2 eligibility. Other transports are preserved
  verbatim and fail Phase 2 validation rather than being relabeled.
- Source `source_root`, attributes, and run/session metadata are not written into Phase 2
  sample records (except explicitly copied non-path provenance/capture metadata); R1 cannot
  represent all capture distinctions natively and bridge metadata preserves them.

## Phase 2 Integration Boundary

`adapt_capture_to_phase2(payload, *, source_id=None)` validates the bundle and adapts **one**
explicitly selected battery source to existing Phase 2 fixture models:

1. Select the battery source: if `source_id` is given it must exist and have role `battery`;
   otherwise there must be exactly one battery source. Multiple battery sources require an
   explicit `source_id`; there is no automatic selection or averaging.
2. Reject/refuse adaptation when the selected source status is not `supplied`; preserve issue
   `phase2.source_not_supplied`.
3. For each record of the selected source:
   - exclude `invalid`/`unavailable` records with structured warnings (they never become
     valid evidence);
   - exclude records without a usable timestamp or adapted measurements;
   - convert units/aliases and validate values/ranges using `mappings.py`;
   - build a Phase 2 `RawTelemetryRecord` with `DeviceIdentity(source_id, transport,
     device_kind)` preserved verbatim.
4. The record's `source` metadata contains original/record provenance, Phase 2-compatible
   field provenance, backend `batteryos.integration.fixture_only_capture`, `read_only=True`,
   `hardware_observed=False`, capture ID/origin/provenance/status, source ID/role, units,
   conversion metadata, original field provenance, issue counts, and
   `host_access_performed=False`. It does **not** include `source_root`.
5. Call existing `evaluate_fixture_telemetry(raw_records, expected_interval_seconds=...)`.
   Phase 2 parsing, validation, sampling, eligibility, and normalization are reused unchanged.

`CapturePhase2Result` contains the selected source ID, Phase 2 evaluation/summary,
`phase2_valid`, included/excluded counts, aux source IDs, mapping notes, raw records, and
issues. Auxiliary sources are never merged into the battery candidate.

**Existing model limitation:** Phase 2 eligibility remains USB-only; a non-USB battery source
fails Phase 2 validation with `device.transport_not_usb` and is not relabeled. Fixture/replay/
synthetic provenance is conservatively represented in Phase 2 as `synthetic_fixture`, with the
original value retained in acquisition/integration metadata.

## R1 Reporting Bridge

`bridge_capture_to_report(payload, *, report_metadata=None)`:

1. Validates the capture bundle. Invalid bundles return `CaptureBridgeResult` with
   `status="invalid_input"`, `report=None`, structured issues, and safety flags; no exception
   escapes.
2. Rejects bundles whose explicit `status` is `"invalid"` without analysis.
3. Calls `adapt_capture_to_phase2()`. If adaptation/Phase 2 fails, returns a clear
   invalid/unavailable/deferred result with `phase2_evaluation` and issues, no fabricated report.
4. Requires explicit run metadata in `capture_metadata` (or `report_metadata` override):
   - `workload` is required; no workload is fabricated. Missing workload →
     `deferred_evaluation` with `report.workload_missing`.
   - R1 requires a UUID `run_id`; use explicit `capture_metadata.run_id` (or
     `report_metadata.run_id`) or a UUID `capture_id`. A non-UUID ID is not replaced with a
     fabricated UUID; bridge returns deferred `report.run_id_missing`.
   - `test_name` defaults to `capture_id` if not supplied; explicit invalid test name defers.
   - optional `description` and `environment` are copied explicitly; absent environment is not
     filled from the host.
5. Builds an explicit `linux_telemetry_fixture` wrapper with `run_id`, `test_name`,
   `workload`, adapted battery records, `interval_seconds` (only when supplied), optional
   `environment`/`description`, and manifest `data_errors` derived from capture/source/record/
   adapter issues (bounded to 1,000 with a truncation warning entry).
6. Calls existing `analyze_report(wrapper)` with no baseline. No baseline or candidate history
   is created.
7. Returns `CaptureBridgeResult` with:
   - `status` (R1 pipeline vocabulary), `report`, `validated_capture`, `phase2_evaluation`,
     structured `issues`, and `integration_metadata`;
   - invariant flags (`read_only=True`, `advisory_only=True`, `execution_performed=False`,
     `hardware_validated=False`, `host_access_performed=False`).

### Partial capture behavior

`capture_partial` is computed conservatively from the capture itself, independent of the
declared status or R1 result:

- capture status is not `complete`, or
- any source status is not `supplied`, or
- any record status is not `valid`, or
- Phase 2 adapter excluded at least one record.

When a report is produced and capture evidence is partial, bridge status is
`partial_analysis` (unless the R1 report itself is invalid/unavailable). The embedded R1 report
keeps its own status (for example policy deferral due conservative fixture evidence); bridge
status/metadata explicitly preserve partiality. `bridge_partial` and reason fields remain in
`integration_metadata`.

### Bridge metadata and R1 limitations

`integration_metadata` preserves: capture ID/origin/provenance/status, capture metadata,
sampling interval, source summaries, supplied/unsupported/unavailable/invalid source IDs,
original provenance by source, capture issues, selected battery source ID, auxiliary source IDs,
Phase 2 included/excluded counts, Phase 2 issue count/mapping notes, R1 report status, bridge
issues, limitations, and safety flags. R1 schema version 1 itself does not represent capture
origin/replay distinction, capture session metadata, freshness, or capture-level issues; this
is documented explicitly rather than hidden by modifying R1. Bridge result adds a warning
issue `report.capture_metadata_limited` when a report is produced.

## CLI

`battery-capture --input PATH` (also `python -m batteryos.cli.capture_cli --input PATH`) reads
one explicit fixture JSON capture file, bridges it, and prints deterministic strict JSON to
stdout. It accepts no live Linux path: input strings under `/sys`, `/proc`, `/dev`, `/run`, or
`/var/run` are rejected **before** any file read/stat. There is no discovery, glob, legacy
collector fallback, or host query. Input files are bounded to 5,000,000 bytes.

Exit codes:

- `0`: `successful_analysis`, `partial_analysis`, or `deferred_evaluation` bridge result.
- `2`: `invalid_input`/`unavailable_evidence` bridge result, or argument/file/encoding/JSON/
  protected-path input errors (structured JSON `{"error": ...}` on stderr for input errors;
  structured bridge JSON on stdout for invalid bundles).
- `1`: unexpected internal processing failure (structured stderr JSON, no traceback).

Machine-readable output never includes tracebacks for ordinary user errors. Existing
`battery-report`, `battery-d`, and `batteryctl` behavior is unchanged.

## Testing and Verification

`tests/test_capture_bundle.py` covers valid single/multi-source bundles, fixture/synthetic/
replay/unknown/mixed provenance, rejection of `host_observed` at every level, missing and
unavailable sources, duplicate source IDs, invalid bindings/units/units conflicts, invalid
timestamps/intervals, non-finite/out-of-range/oversized values, deeply nested malformed input,
input immutability, deterministic serialization/round-trip, Phase 2 compatibility and raw alias
conversion, invalid record exclusion, partial capture reporting, R1 bridge deferred/partial/
invalid behavior, metadata/issue traceability, safety flags, provenance non-promotion, CLI
input/error behavior, and static AST checks for forbidden imports/calls/legacy modules/live
paths. The full existing suite continues to run with no Phase 1–6 or R1/R1.1 changes.

## Explicit Fixture-Only Limitation and Future Live Acquisition Requirements

R2.1 does **not** read any host filesystem or device. Before a future live adapter can produce
bundles for this contract it requires separate design approval and must at minimum:

1. Resolve the R2.0 blockers: host transport/eligibility policy for platform sources, explicit
   multi-root bindings, capture origin/replay distinction, session/freshness metadata, and
   Phase 2/4 compatibility without weakening USB-only fixture behavior.
2. Read only the R2.0 allowlisted sources through explicit approved roots/attributes; no
   enumeration, writes, subprocesses, network, privilege escalation, or legacy fallback.
3. Emit this versioned capture contract (or a reviewed schema version) with real host-observed
   provenance only inside an explicitly authorized session; fixture-only ingestion APIs must
   continue rejecting `host_observed`.
4. Propagate capture issues/freshness/session metadata into a reviewed bridge/report schema
   rather than silently dropping them.
5. Pass static/safety/adversarial tests and then a separately authorized Stage E read-only
   host validation; `hardware_validated=False` remains until a separate validation milestone.

## Known Unresolved Issues

- Phase 2/4 USB-only eligibility still prevents host platform battery/AC sources from passing
  Phase 2 validation; R2.1 preserves transport/device kind and reports the failure rather than
  changing earlier phases.
- R1 schema version 1 cannot natively carry capture origin/replay/session/freshness/capture
  issues; R2.1 keeps them in bridge metadata and manifest `data_errors`.
- Phase 2 normalization conservatively collapses fixture/replay/synthetic to `synthetic_fixture`;
  original provenance is preserved in integration/acquisition metadata.
- Multiple battery sources require explicit selection; multi-source merging/aggregation is not
  implemented.
- Raw charge/health/backlight/CPU/multi-zone mappings are intentionally deferred/unsupported;
  unit conversion is limited to the documented safe table.
- Runtime validation enforces structural/type/range/size checks; Phase 2 remains responsible
  for sampling cadence/sequence semantics.
- No live host validation, hardware compatibility, calibrated confidence, or battery-life
  claim is made.
