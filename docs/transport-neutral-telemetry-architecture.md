# BatteryOS R2.2 — Transport-Neutral Telemetry Architecture and Compatibility Review

## 1. Status, Scope, and Decision Summary

**Milestone:** R2.2 architecture review only. This document resolves the transport-neutral
architecture questions raised by R2.0/R2.1 without implementing live acquisition, changing
Phase 1–6 or R1/R1.1, weakening R2.1 provenance validation, or accessing Linux host interfaces.

**Scope:** code-grounded review of Phase 2 validation/normalization, Phase 4 read-only Linux
acquisition, R2.1 capture models/validation/mappings/adapters, Phase 1/3/5/6 provenance flow,
and R1 reporting inputs/pipeline. All findings below were checked against source and tests, not
against design documents alone. No `/sys`, `/proc`, `/dev`, `/run`, filesystem collector,
hardware, subprocess, network, or privileged path was used.

**Recommendation:** adopt **Option B — a transport-neutral canonical integration model with
Phase 2 retained as a specialized adapter** — with one explicit addition from Option C: the
live host path must be a separately controlled **trusted host-observation producer** that
constructs sealed host-origin canonical records; fixture ingestion must never be able to enter
that producer or manufacture its origin marker. Phase 2 remains an unchanged, USB-only fixture
compatibility adapter. Non-USB/platform sources must use a reviewed transport-neutral canonical
evaluation/manifest bridge that does not force them through Phase 2 eligibility and does not
mislabel them as USB.

**Non-goals / not implemented here:** no transport-policy change, no host adapter, no new
capture schema implementation, no R1 schema change, no Phase 1–6/R1 edits, no new
dependencies, no live validation, and no `hardware_validated=True` claim.

## 2. Current Architecture Findings

### 2.1 Verified call paths

**A. Existing R2.1 fixture capture path**

```text
explicit fixture JSON
  -> batteryos.integration.validate_capture_bundle()
       schema/type/unit/provenance/source/record validation
       host_observed rejected at capture/source/record/field levels
  -> batteryos.integration.adapt_capture_to_phase2()
       select exactly one battery source (or explicit source_id)
       exclude invalid/unavailable records
       convert safe aliases/units
       DeviceIdentity(source_id, transport, device_kind) preserved verbatim
  -> Phase 2 evaluate_fixture_telemetry()
       parse_raw_record -> validate_telemetry -> normalize_records
       check_device_eligibility() still requires transport == usb,
       device_kind == battery
  -> batteryos.integration.bridge_capture_to_report()
       build explicit linux_telemetry_fixture wrapper
       call existing R1 analyze_report() (no baseline fabrication)
       preserve capture metadata/issues in integration_metadata and
       manifest data_errors
```

**B. Existing Phase 4 read-only acquisition path**

```text
LinuxSourceConfig (one device, one source_root, attributes, transport/kind,
                   source_provenance synthetic_fixture|kernel_reported)
  -> capture_once()
       check_device_eligibility(DeviceIdentity)  [USB-only, checked first]
       AcquisitionPolicy approval check
       provenance class check; kernel_reported requires approval
       resolve_mappings()/validate_mappings()
       resolve_source_root() [explicit absolute root, protected host paths gated]
       ReadOnlyAttributeReader.read() [relative path <=4 segments, containment]
       convert_attribute_value()/derive_power_from_voltage_current()
       build_raw_record() -> RawTelemetryRecord with source/acquisition metadata
```

**C. Existing R1 fixture/manifest path**

```text
R1 prepare_evidence()
  kind == benchmark_manifest:
    -> validate_run / analyze_run / Phase 3 / Phase 5 / Phase 6 / R1 report
  kind == linux_telemetry_fixture:
    -> _raw_record() preserves device/source
    -> evaluate_fixture_telemetry() [USB-only Phase 2 validation]
    -> _fixture_manifest() (telemetry_samples, data_errors, environment, ...)
    -> validate_run / Phase 3 / Phase 5 / Phase 6 / R1 report
```

### 2.2 Phase 2 findings

Source: `src/batteryos/telemetry/linux_validation/`.

- `DeviceIdentity` has descriptive fields `device_id`, `transport`, `device_kind`,
  `vendor_id`, `product_id`, `model`. It has no explicit root binding, session ID, zone name,
  relationship, primary/secondary marker, or source-origin field.
- `check_device_eligibility()` is the single eligibility gate. It requires a non-empty
  identifier and `transport` whose trimmed case-folded value equals `usb`; any other transport
  produces `device.transport_not_usb` as an error. `device_kind` must case-fold to `battery`;
  missing metadata produces errors; other kinds produce `device.kind_unsupported`. Vendor/
  product/model format issues are warnings only. Identification never proves compatibility.
- `validate_telemetry()` calls `check_device_eligibility()` for every parsed record and counts
  rejected records. It returns `usb_only_eligibility_enforced: True`, and an error on any
  ineligible record makes validation invalid and blocks usable-record accounting. Platform
  battery/AC/thermal records therefore cannot pass Phase 2 validation.
- `parser.py` defines 14 fixed Phase 2 fields: `battery_percent`,
  `battery_health_percent`, `energy_now_wh`, `energy_full_wh`, `energy_design_wh`,
  `voltage_v`, `current_a`, `power_w`, `temperature_c`, `cpu_utilization_percent`,
  `backlight_percent`, `charging`, `ac_connected`, `wifi_connected`. It validates numeric
  values/ranges and timestamps; it has no transport-aware field or multi-source grouping.
- `normalize.py` emits one normalized sample per raw record with one `battery` object, one
  `thermal` object (`hottest_temperature_c` and one synthetic zone), one CPU and one devices
  block. It preserves source device ID/transport/kind, `record_source`, and acquisition
  metadata, but no source-role graph or multiple thermal zones. Accepted provenance classes are
  `synthetic_fixture`, `kernel_reported`, `calculated_estimate`, `mixed`; unknown/unrecognized
  values are not an origin model.
- `evaluate_fixture_telemetry()` always emits `read_only=True`,
  `usb_only_eligibility_enforced=True`, and `hardware_validated=False`. Existing tests enforce
  USB-only eligibility and rejection of `internal`, `pci`, `platform`, `i2c`, and `bluetooth`
  batteries.
- Phase 2 has no trusted host-origin attestation: `validate_telemetry()` checks metadata
  eligibility but does not prove whether a caller-supplied fixture record labeled
  `kernel_reported` came from a live host read. R2.1 excludes that class from its fixture
  adapter, but direct Phase 2/R1 fixture inputs are a separate existing ingress path (see
  §2.6).

### 2.3 Phase 4 findings

Source: `src/batteryos/telemetry/linux_acquisition/`.

- `LinuxSourceConfig` represents one source: one `source_root`, one attributes map, one
  `transport` string, one `device_kind`, optional vendor/product/model, and a
  `source_provenance` from `ALLOWED_SOURCE_PROVENANCE = ("synthetic_fixture",
  "kernel_reported")`. There is no multi-root binding, AC/thermal source role, relationship
  graph, session reference, or per-binding unit declaration beyond the mapping tables.
- `AcquisitionPolicy` is a caller-controlled frozen dataclass with
  `allow_host_device_access=False` and optional `approval_reference`. Host access is approved
  only when the flag is exactly `True` and the reference is a non-empty string. This is a gate,
  not an attested session boundary: there is no session token, allowlist binding, host-access
  evidence, or independent verification tying an approved capture to a specific host source.
- `capture_once()` evaluates USB-only eligibility **before** checking policy/provenance and
  before resolving a root. Even with an approved policy, a platform/internal battery fails
  `check_device_eligibility()` and no read occurs. A source labeled `synthetic_fixture` with an
  approved policy could still reach the reader (subject to root approval); provenance is
  caller-supplied rather than inferred from an origin record. `hardware_observed` is computed
  as `source_provenance == "kernel_reported" and approved`.
- Path handling is explicit and bounded: absolute explicit root, protected `/sys`, `/proc`,
  `/dev`, `/run`, `/var/run` paths blocked unless approved; relative attribute path limited to
  four segments; `realpath` containment; regular-file and 4096-byte cap; binary read only. It
  does not discover devices, enumerate sources, or crawl roots. The existing realpath/stat/open
  sequence is still subject to TOCTOU considerations documented in R2.0 Q11.
- Default mappings cover one battery source: `capacity`->`battery_percent`,
  `energy_now`/`energy_full`/`energy_design` (not `energy_full_design` by default),
  `voltage_now`, `current_now` (absolute), `power_now`, `temp` as tenths °C,
  `status`->`charging`, and `ac_online`->`ac_connected`. Supplementary mappings preserve
  charge and status text metadata but do not enter Phase 2 fields. `KNOWN_UNIT_DIVISORS`
  supports explicit micro/milli/base units and tenth/degree/millidegree Celsius, but the
  default `temp` mapping is tenths °C; an explicit custom mapping is required for other
  scales. Unknown unit pairs are accepted only with an explicit divisor and a warning.
- Derived power (`derive_missing_power=True`) uses `abs(voltage_v × current_a)` and labels the
  field `calculated_estimate` with derivation metadata. Direct power is not replaced.
- `AcquisitionCapture` carries `source_root`, issue lists, attributes, observations,
  supplementary values, measurements, raw records, `hardware_observed`, and
  `host_access_approved`; it has no origin/replay dimension or capture-session metadata
  contract.

### 2.4 R2.1 capture/integration findings

Source: `src/batteryos/integration/`.

- The R2.1 capture contract is already **transport-neutral as a data model**: `CaptureSource`
  has explicit `source_id`, `role` (`battery`, `ac`, `thermal`, `thermal_primary`,
  `environment`, `other`), `status` (`supplied`, `unsupported`, `unavailable`, `invalid`),
  `provenance`, `transport`, `device_kind`, `source_root`, `units`, `attributes`, and issues.
  Multiple sources can declare independent roots; no shared-root assumption is made.
- Capture validation accepts transport strings such as `platform`, `acpi`, `i2c`, or
  `bluetooth` as descriptive metadata and preserves them; it deliberately does not relabel
  them as `usb`. It accepts AC/thermal sources and records for validation, including canonical
  `ac_connected`/`temperature_c` and explicit units.
- `adapt_capture_to_phase2()` selects one battery source (or an explicit `source_id`), excludes
  invalid/unavailable records, converts aliases, constructs `RawTelemetryRecord` with the
  original transport/device_kind verbatim, and calls Phase 2. Consequently, a valid capture
  with a platform battery passes R2.1 capture validation but fails Phase 2 with
  `device.transport_not_usb`; no silent relabeling occurs. Auxiliary AC/thermal sources are
  preserved in integration metadata and never merged into the battery candidate.
- R2.1 validation/provenance is fixture-only: `ORIGINS = ("synthetic", "fixture", "replay",
  "unknown")`; `host_observed` is rejected at capture, source, record, and field levels;
  provenance is aggregated conservatively (single class or `mixed`); capture/source/record
  issues and safety flags are invariant (`read_only=True`, `advisory_only=True`,
  `execution_performed=False`, `hardware_validated=False`, `host_access_performed=False`).
- `phase2_adapter.py` maps fixture/synthetic/replay to `synthetic_fixture` for Phase 2 field
  provenance, estimated/derived to `calculated_estimate`, unknown/mixed/unavailable to `mixed`;
  original provenance remains in `source.acquisition` and integration metadata. It never
  creates `kernel_reported` or `host_observed`.
- `report_bridge.py` builds an explicit `linux_telemetry_fixture` wrapper, requires explicit
  workload and UUID run ID (no fabricated values), calls existing R1 unchanged, preserves
  capture metadata/issues in `integration_metadata` and manifest `data_errors`, and returns
  deferred/partial results when R1 cannot represent capture distinctions. It adds no new R1
  input kind and has no host-observation bypass.
- Gaps for R2.2: source relationships are not explicit (no battery↔AC link, no zone name/ID
  beyond source ID/role, no primary source selection field except the role name
  `thermal_primary`), multiple battery sources require explicit Phase 2 selection and have no
  merge policy, AC/thermal records cannot contribute to the R1 candidate, and schema v1 has
  no trusted host-origin/session representation by design.

### 2.5 R1 and Phase 1/3/5/6 findings

- **R1 inputs:** `reporting/inputs.py` recognizes only `benchmark_manifest` and
  `linux_telemetry_fixture`. A fixture wrapper requires explicit `run_id`, `test_name`,
  `workload`, and `records`; `_raw_record()` preserves device identity and source metadata;
  `_prepare_fixture()` calls `evaluate_fixture_telemetry()` (USB-only). R1 has no capture
  bundle input kind; the R2.1 bridge is a sidecar wrapper. R1 report schema version 1 has no
  capture origin/replay distinction, session/access field, freshness, or capture-level issue
  section.
- **R1 provenance:** `reporting/pipeline.py` records candidate `record_sources`,
  `field_provenance_classes`, and `acquisition_hardware_observed_flags` from supplied sample
  metadata. Candidate `measurement_class`/`hardware_observed` comes from Phase 5; overall
  `hardware_validated` and `hardware_access_performed` are always `False`; R1 fixture and
  benchmark manifests both flow through the same supplied-metadata provenance path. R1's
  `GLOBAL_LIMITATIONS` text currently states that no live host telemetry was accessed.
- **Direct R1 fixture risk:** because R1 accepts arbitrary supplied sample `record_source`/
  `measurement_provenance` and Phase 2 normalization preserves recognized classes, a direct
  `linux_telemetry_fixture` or manifest can claim `kernel_reported` without an attested host
  read. This is pre-existing behavior and is explicitly metadata-only; R2.1's capture path
  prevents it by rejecting `host_observed` and only mapping fixture-safe classes. R2.2 must
  not weaken that R2.1 protection, and future live/report schema work must close the direct R1
  ingress gap without changing existing R1 fixture semantics accidentally.
- **Phase 1:** `benchmark/validation.py` validates telemetry sample structure, numeric ranges,
  provenance dict shape, and timestamps, but does not enforce transport allowlists, origin
  attestation, multi-root relationships, or source-role graphs. Device metadata inside a
  normalized sample is not a transport gate.
- **Phase 3:** `baseline/conditions.py::classify_measurement()` gives `synthetic_fixture` a
  precedence; `kernel_reported` requires the combined classes/sources to be exactly
  `kernel_reported`; other combinations become `mixed`/`unknown`. `extract_conditions()`
  preserves `device_kind`, `device_id`, and `record_source` from sample metadata, but not
  transport/root/zone/session. `baseline/builder.py` sets `hardware_observed` solely from
  `measurement_class == "kernel_reported"`; `baseline/quality.py` can require hardware
  observation via the same class. Metadata can therefore affect policy eligibility without
  trusted origin attestation.
- **Phase 5:** `intelligence/assessment.py` derives measurement class from Phase 3 conditions;
  `classify_evidence_quality()` grants high/medium only to `kernel_reported`; non-kernel is
  capped at low/insufficient. `intelligence/report.py` sets `hardware_observed =
  (measurement_class == "kernel_reported")`, keeps `hardware_validated=False`, and records
  limitations. Derived/estimated power is tracked separately for limitations but does not
  become direct observation.
- **Phase 6:** policy hard-safety paths check `report.measurement_class ==
  "kernel_reported"` when `OperatingConstraints.require_kernel_reported_for_safety` is true;
  derived/estimated/non-kernel provenance cannot satisfy safety reliability. Policy reports
  carry `hardware_observed` and fixed `hardware_validated=False`; policy never verifies actual
  host access.

### 2.6 Test enforcement observed in source

The following existing test behaviors constrain any change and must remain green:

- `tests/test_linux_telemetry_validation.py::DeviceEligibilityTests` asserts USB battery
  eligibility, rejection of non-USB transports (including `platform`, `internal`, `pci`,
  `i2c`, `bluetooth`), rejection of non-battery kinds, metadata warnings, and validation
  flags (`usb_only_eligibility_enforced=True`, `hardware_validated=False`).
- `tests/test_linux_telemetry_acquisition.py::EligibilityAndGatingTests` asserts non-USB/HID/
  storage devices are rejected without reads, protected host paths are blocked by default,
  host access requires both policy fields, and `kernel_reported` is refused without approval.
- `tests/test_capture_bundle.py` asserts R2.1 `host_observed` rejection at all levels,
  fixture-only safety flags, partial/unknown/mixed provenance behavior, no fabricated
  workload/run ID, and static absence of host I/O/subprocess/legacy imports in integration and
  capture CLI.
- `tests/test_reporting.py` asserts R1 supplied-metadata provenance, `hardware_observed=False`
  for fixture flows, `hardware_validated=False`, and existing explicit-file CLI behavior.
- Phase 3/5/6 tests (`test_baseline_engine.py`, `test_battery_intelligence.py`,
  `test_battery_policy.py`) exercise `kernel_reported` as a supplied-metadata class for
  high-confidence/hard-safety behavior; R2.2 must not change their semantics.

## 3. Transport Compatibility Matrix

| Source category | Current model representation | Phase 2 validation | Phase 4 acquisition | R2.1 / fixture testability | Safely mappable metrics/units | Unsupported, deferred, or requiring changes |
| --- | --- | --- | --- | --- | --- | --- |
| **USB-connected battery** | `DeviceIdentity` (`transport="usb"`, `device_kind="battery"`, optional vendor/product/model); R2.1 `CaptureSource` with transport/device_kind/units/provenance/root | **Accepted** (case-insensitive `usb` + `battery` only) | **Supported** through explicit single-root `LinuxSourceConfig`; protected host paths still gated; default mappings | **Fully fixture-testable** end-to-end through R2.1 capture -> Phase 2 -> R1 bridge | `battery_percent` (`percent`), `energy_now_wh`/`energy_full_wh`/`energy_design_wh` (`Wh`, explicit energy units), `voltage_v` (`V`), `current_a` (`A`, absolute magnitude), `power_w` (`W`), `temperature_c` (`C`, explicit tenths/degree/millidegree declaration), `charging`/`ac_connected` booleans; charge/status text supplementary in Phase 4 | Raw `battery_health_percent` has no reliable standard kernel attribute; charge-to-energy/health derivation deferred; signed current direction not preserved in `current_a`; USB-only rule must remain default for existing fixtures |
| **Platform/ACPI-backed laptop battery** (also `platform`, `acpi`, `internal`, `i2c`, etc.) | `DeviceIdentity` preserves arbitrary transport/kind strings; R2.1 `CaptureSource` preserves transport/kind/root/units/provenance | **Rejected even for battery**: `device.transport_not_usb`; validation invalid; no usable records | **Rejected before any read** by `check_device_eligibility()` even with approved policy; single-root config also lacks multi-root session model | **Fixture metadata/validation testable** in R2.1; Phase 2 adapter intentionally rejects; no R1 analysis candidate today | Same canonical battery fields as above when explicit units are supplied; unit `energy_full_design` alias exists in R2.1 capture (not Phase 4 default); explicit safe unit conversions only | **Never label as `usb`**. Requires an approved transport eligibility profile and transport-neutral canonical evaluation/manifest bridge; multi-root/AC relationship; driver unit declaration; no magnitude guessing |
| **AC adapter / mains online** | `DeviceIdentity` can hold `device_kind`/`transport`; Phase 4 maps battery-source logical `ac_online` to `ac_connected`; R2.1 supports separate `role="ac"` source and canonical/raw `ac_connected`/`online` | **Rejected as a source**: kind must be `battery`, transport `usb`; AC record can only appear as boolean field inside an eligible USB battery stream | Default battery capture reads an explicitly configured `ac_online` relative attribute on the battery source; no separate AC source or enumeration | **R2.1 validation testable** as a separate source; R2.1 Phase 2/R1 candidate ignores AC source records; bridge preserves only metadata | Boolean `ac_connected` from explicit `0/1`/true/false flag mapping; no numeric unit; charging remains battery `status` value | Separate AC source requires explicit battery↔AC relationship and deterministic merge/conflict rule; multiple/ambiguous AC sources must remain unresolved; never infer AC from charging alone or discover adapters |
| **Thermal zones** | `DeviceIdentity` can preserve transport/kind strings; Phase 2 has one `temperature_c` and normalizes one synthetic thermal zone; R2.1 supports multiple `role="thermal"`/`thermal_primary` sources with independent roots | **Rejected as sources** by USB/battery gate; only `temperature_c` on an eligible battery record reaches Phase 2 | Default battery capture maps one `temp` attribute with tenths-°C default; explicit custom mapping can declare millidegrees; no thermal-zone source/root config | **R2.1 capture validation testable** for multiple thermal sources and explicit units; Phase 2/R1 analysis not multi-zone aware | Explicit `temperature_c` (`C`) and explicit `millidegree_celsius`/`degree_celsius`/`tenth_degree_celsius` conversion; no magnitude-based scale guessing | Multiple thermal zones require schema/model change (zone ID/name, primary zone selection, per-zone output); no averaging/maximum inference or automatic single-zone assumption; zone labeling deferred |
| **Other power-supply devices** (UPS, peripherals, unknown/hub/charger etc.) | `DeviceIdentity` can store arbitrary strings; R2.1 `role="other"` and `status="unsupported"`/`"unavailable"` preserve metadata | **Rejected** (`device.kind_unsupported`/`device.transport_not_usb`) | **Rejected without reads** | **Metadata-only fixture testable**; must not be silently mapped to battery | None promoted to battery fields; preserve IDs/status/issues for audit only | No automatic classification as battery/AC/thermal; unsupported or ambiguous relationships preserved as unsupported; no enumeration or generic probing |

**Identity/relationship conclusions from the matrix:** R2.1 can *describe* all five
categories and hold multiple roots safely, but only the USB-battery category can currently
traverse Phase 2 into R1 analysis. Platform/ACPI batteries and AC/thermal sources are not
blocked by an inability to represent scalar values; they are blocked by (a) the USB-only
eligibility gate, (b) the single-source/single-root Phase 4 configuration, (c) the single
battery/temperature Phase 2 shape, and (d) the absence of trusted session origin and
source-relationship rules. Those are separate problems that cannot be solved by relabeling a
transport string.

## 4. Architectural Options Comparison

### 4.1 Option definitions

- **Option A — Extend existing Phase 2/4 models to support explicit transport types.**
  Add transport-aware eligibility/profile handling and transport fields directly in Phase 2
  validation/normalization and Phase 4 configuration/acquisition.
- **Option B — Introduce a transport-neutral canonical integration model, retaining Phase 2
  as a specialized adapter.** Make a canonical multi-source capture model (building on R2.1)
  the transport-neutral authority for source identity, bindings, units, provenance, and
  relationships; keep Phase 2 as the specialized USB-fixture battery adapter and feed other
  transport profiles through a reviewed canonical evaluation/manifest bridge.
- **Option C — Introduce a separate host-observation model and bridge into
  intelligence/reporting without forcing every source through Phase 2.** Keep Phase 2/4
  fixture paths unchanged and add an independent host capture model with its own bridge into
  Phase 1/3/5/6/R1 (or a new report path).

### 4.2 Comparison matrix

| Criterion | A: extend Phase 2/4 transport types | B: canonical integration model + specialized Phase 2 | C: separate host model + direct intelligence/report bridge |
| --- | --- | --- | --- |
| Backward compatibility | **Poor/risky**: changes eligibility in paths tested to reject non-USB; alters Phase 2 summary/schema behavior and likely R1 inputs | **Strong**: new schema/version and adapters; existing Phase 2/4/R1 fixture behavior untouched; USB defaults remain authoritative | **Strong for Phase 2/4**, but R1 report wording/schema and direct manifest ingestion still need changes for truthful live-host reporting |
| Provenance safety | **Medium**: explicit transport helps identity, but `kernel_reported`/origin gap remains; metadata can still imply host observation | **Strong**: canonical origin/session boundary separate from fixture ingestion; Phase 2 receives only safe mapped classes; `mixed`/derived rules preserved | **Strong separation if trusted producer enforced**, but duplicate provenance mapping must independently close the R1 metadata-only gap |
| Complexity | **High across existing modules** (Phase 2 device/validation/normalizer/summary, Phase 4 config/acquisition/mapping, Phase 1/R1 assumptions, tests) | **Medium-high but localized**: extend R2.1 schema/validator/mappings; add canonical evaluator/manifest bridge and future host producer | **High**: new host model, validation/normalization, evaluation/bridge, report integration; risks two parallel architectures |
| Testability | Good fixture unit tests, but every USB-only regression must be re-audited; transport policy interacts with R1 flags | **High**: fixture-only schema v2, golden matrix, parity tests, explicit no-USB-relabel tests; Phase 2 suite stays green | **High fixture testing**, but parity/behavior duplication needs cross-tests |
| Multi-source representation | **Weak**: Phase 2 normalizes one battery sequence and one thermal field; Phase 4 is one source/one root; transport flag does not represent graphs | **Strong**: canonical model already has roles/multiple roots; add relationships/primary selection; adapters select one battery or auxiliary views deterministically | **Strong in new model**, but bridge into single-run Phase 1/3/5/6/R1 still needs selection/aggregation rules |
| Preserve device identity | Medium: `DeviceIdentity` can hold transport/kind, but no root/session/zone/relationship fields | **Strong**: extend canonical source identity/bindings/session/zone/relationship; preserve transport verbatim; redact host paths | Strong in host model; R1 manifest/conditions lack transport/root/zone/session fields, so identity is partially lost unless R1 schema changes |
| Future Linux integration effort | High: still need multi-root session adapter, origin boundary, provenance bridge, R1 changes after touching Phase 2/4 | **Medium**: adapter emits canonical schema v2; canonical evaluation/manifest bridge and future R1 version are bounded; Phase 2 USB path reused unchanged | Medium-high: adapter emits host model, but must build/report a second path and evolve R1 for truthful live-host wording |
| Risk of duplicating existing logic | Low immediate duplication, but parallel transport branches inside validation/normalization risk divergent rules | **Medium**: canonical non-USB evaluation could duplicate Phase 2 range/timestamp/sampling logic; mitigate by reusing pure specs/parser/sampling helpers and parity tests | **High**: independent host model/validation/bridge can drift from Phase 2/1/3 semantics; likely a second validation/normalization implementation and R1 schema fork |
| Suitable as R2.2 recommendation? | **No** (too invasive; solves only one dimension) | **Yes** (best balance; aligns with R2.1 boundary) | **No as primary** (use its trusted-producer isolation inside B) |

### 4.3 Choice and rationale

**Recommended: Option B.** R2.1 already established a transport-neutral fixture capture model
with multi-source bindings, explicit roles, units, provenance, and immutable safety flags. The
lowest-risk path is to treat that canonical model as the integration authority (versioned
extension), keep Phase 2 as a *specialized* USB-battery fixture adapter, and add a separate
reviewed transport-neutral canonical evaluation/manifest adapter for non-USB sources. This
avoids mislabeling platform devices as USB, avoids changing tested Phase 2/4 behavior, and
avoids creating a second independent telemetry architecture (the main weakness of Option C).

**Why not A:** adding a transport branch to Phase 2 `check_device_eligibility()` is not enough.
Phase 2 still has single-battery/single-thermal shape, Phase 4 has one root and one source,
and R1 lacks origin/session/capture metadata. Changing Phase 2/4 would invalidate explicit
USB-only regression guarantees and force R1/Phase 1/3/5/6 coordination before canonical
identity, unit, and provenance issues are settled. A narrow future transport-policy extension
in Phase 2 can be considered only if a canonical adapter cannot reuse pure Phase 2 helpers and
only after preserving the default USB-only eligibility path with explicit regression tests.

**Why not C as primary:** separating host observation from Phase 2 is desirable for provenance
isolation, but making it a distinct telemetry/reporting model duplicates canonical source
identity, unit mapping, validation, sampling, and manifest semantics. R1 already consumes
benchmark manifests through Phase 1/3/5/6; a host-only bypass would still need an R1/report
schema version for truthful host-access wording, capture issues, and multi-source identity.
Option B keeps a single canonical source/unit/provenance model and isolates the live origin at
the **producer** boundary, where it belongs.

## 5. Recommended Architecture (Option B)

### 5.1 Layered design

```text
                     [FIXTURE-ONLY INGRESS]                 [FUTURE TRUSTED LIVE HOST INGRESS]
explicit fixture JSON -> validate_capture_bundle()     approved session + trusted host adapter
  (schema v1/v2 fixture path)  host_observed rejected     (not fixture JSON; sealed producer)
                              \                         /
                               v                       v
                    TRANSPORT-NEUTRAL CANONICAL CAPTURE MODEL
                    - immutable schema version + origin/attestation
                    - explicit source bindings, roles, roots, units
                    - relationships, primary selections, issues/status
                    - provenance at capture/source/record/field levels
                               |
          +--------------------+-----------------------+
          |                                            |
          v                                            v
  Phase 2 specialized USB-fixture adapter     Transport-neutral canonical manifest adapter
  (EXISTING eligibility/normalization;         (FUTURE: battery metrics + deterministic
   fixture-safe provenance mapping only)        AC/thermal auxiliary mapping; no USB relabel;
          |                                      reuses pure validation/range/sampling helpers)
          v                                            v
  Existing Phase 1/3/5/6 + R1 fixture bridge   Existing Phase 1/3/5/6 (manifest input)
          \                                            /
           +---------------- future R1 report schema ---+
                 (origin/session/capture issues/access wording;
                  hardware_validated remains False)
```

The canonical model is the single authority for **what was captured, from where, with what
units and provenance, and which sources relate to which device**. Phase 2 remains a
specialized consumer for the USB-fixture battery profile; it is not weakened or widened by
R2.2. The future live producer is the only component permitted to attach `host_observed`
origin. Existing Phase 1/3/5/6 remain the analysis consumers (via manifests/normalized
samples); any required manifest/report schema additions are explicit, versioned future
changes, not silent reinterpretations.

### 5.2 Proposed canonical schema version 2 (future; not implemented)

Keep `kind="batteryos_linux_capture"`, introduce a new `schema_version=2` for new fields while
preserving schema v1 fixture parsing unchanged. Proposed additive fields:

**Capture/session envelope**
- `capture_id` (opaque), `schema_version=2`, `capture_origin` extended with explicit
  `host_live`/`replay` semantics (and `host_replay` or separate replay marker), `provenance`.
- `session_reference`: opaque session identifier/approval reference (redacted/allowlist-bound;
  never a host path or personal identifier); present for live producer only.
- `origin_evidence`: sealed producer identity/attestation outcome; fixture deserializers must
  reject any host-origin attestation. No caller-supplied boolean approves host origin.
- `capture_status`: `complete`, `partial`, `interrupted`, `invalid`; `freshness` metadata
  (`captured_at`, `max_age_seconds`/policy outcome, stale/unverified reason), evaluated only
  by the future host layer.
- `primary_selections`: explicit mapping role -> source_id (`battery`, `ac`, `thermal`,
  `environment`), with no hidden defaults when multiple supplied candidates exist.
- `capture_metadata`, `sampling_interval_seconds`, `capture_issues` preserved as in v1.

**Source binding**
- `source_id`, `role`, `status`, `transport`, `device_kind`, `provenance`.
- `binding_id` and explicit resolved `source_root` (or `source_roots` map for logical
  attributes; each root remains explicit, no shared-root assumption). Root paths are
  capture/audit metadata only and must be redacted from portable telemetry/report output.
- `attributes`: logical name -> approved relative path; `units`: logical/raw key -> declared
  unit; `unit_verification`: `declared`/`verified`/`unverified` (no magnitude guessing).
- `zone_id`/`zone_name` for thermal sources; `device_identity` fields (opaque device ID,
  transport, kind, optional model; no serial/MAC/hostname); `parent_source_id`/
  `relationship_ids` optional.
- `source_status`, `source_issues`, `supported_features`/`unsupported_reason` so unsupported
  sources stay explicit rather than being coercively mapped.

**Relationships**
- `relationships`: list of typed edges, for example
  `{"relationship_id": "...", "type": "battery_power_source", "battery_source_id": "...",
  "ac_source_id": "...", "status": "confirmed|ambiguous|unsupported"}`.
- `thermal` sources are independent zone entries; no implicit single-zone assumption.
- Ambiguous/missing relationship produces an explicit issue and partial/unsupported status; no
  automatic merge or proximity/time-based inference.

**Records**
- `source_id`, `status`, `provenance`, `timestamp`, `measurements`, `units`,
  `field_provenance`, `issues` as in v1, plus optional `sampling_context`/`raw_attributes`
  references (relative identifiers only) when needed for stateful/compound metrics.
- Derived metrics carry explicit `derived_from`/method metadata and `derived`/`estimated`
  provenance; never direct observed.
- Replay records carry `replay_of_capture_id`/original provenance while current origin is
  `replay`/fixture; replay must not carry live session attestation.

### 5.3 Adapter and evaluation boundaries

1. **Canonical validation (transport-neutral, fixture-safe initially):** validates source
   bindings, explicit units/aliases, timestamps, intervals, provenance, relationships,
   statuses, size/depth limits, and safety flags. It must not infer transport, units, primary
   devices, or missing measurements. It must reject a fixture bundle claiming host origin.
2. **Phase 2 adapter (unchanged specialization):** accepts only USB + battery sources for the
   existing fixture path; preserves transport/device_kind verbatim; excludes invalid records;
   uses only fixture-safe provenance mapping; never claims hardware observation. Existing
   Phase 2 `check_device_eligibility()` remains untouched and authoritative for this adapter.
3. **Future transport-neutral battery/manifest adapter:** validates canonical battery
   measurements using shared pure primitives (`FIELD_SPECS`, numeric/range checks, timestamp
   and sampling analysis, normalization conventions) but **without** applying Phase 2's
   USB-only eligibility rule. It documents which Phase 2 checks it reuses or reimplements and
   adds parity/golden tests to prevent divergence. It must not relabel a platform source as
   USB, must not use a synthetic provenance class for a live host source, and must carry
   origin/session metadata into sample `source` blocks. Whether this adapter is implemented as
   a new reviewed Phase 2 validation entry point (preferred if duplication becomes material)
   or inside `batteryos.integration` must be explicitly approved later; R2.2 does not change
   Phase 2.
4. **Canonical-to-R1 bridge:** a future versioned bridge selects exactly one primary battery
   run and applies explicit, documented AC/thermal mapping rules to a candidate benchmark
   manifest (or a future multi-source report schema). It preserves per-source identity,
   auxiliary source summaries, capture issues, origin, and access state in explicit metadata;
   it never averages multiple batteries or guesses the primary thermal zone. Existing R1
   fixture bridge remains unchanged for schema v1 fixtures.
5. **Legacy quarantine:** no adapter may import `TelemetryCollector`, `sensors/`, `thermal/`,
   settings/backlight, hardware profile probes, or legacy state-changing modules. No live
   host adapter may be reachable from fixture CLI paths.

### 5.4 Phase 4 evolution boundary

Phase 4's existing USB gate and reader remain unchanged by R2.2. For future live host
acquisition, create a **trusted host-observation adapter** that either:

- composes existing read-only primitives while supplying a new session/binding/origin contract,
  or
- is a new package that wraps a reviewed read-only reader and emits canonical schema v2.

It must not simply add `platform` to Phase 2's USB string check. Required properties:
explicit allowlisted source bindings and resolved roots (one per binding), no enumeration or
auto-selection, session-bound approval/attestation, read-only regular-file limits, TOCTOU-
reviewed open semantics (see R2.0 Q11), no writes/subprocess/network/privilege escalation,
explicit per-source units, capture-level freshness/issue reporting, and path redaction before
portable output. Live host access remains disabled until a separate explicit authorization
(Stage E); this document implements none of it.

## 6. Provenance Boundary Architecture

### 6.1 Trusted host-observation boundary

The **only component permitted to assign `host_observed` / live host origin is a future
trusted host-observation producer** that:

1. runs inside an explicitly authorized, allowlisted read-only session with an opaque
   session/approval reference and bound source roots; and
2. creates sealed canonical records directly from successfully read, allowlisted attributes,
   with per-record evidence of source binding, relative attribute, conversion, and timestamp in
   the current session.

The origin marker is created by the producer's internal constructor/issuer, not accepted as a
caller-supplied field. A future API should return an immutable/sealed canonical capture (or a
producer-issued object carrying an unforgeable internal attestation) whose fixture
deserializer cannot produce. A JSON flag such as `"host_observed": true`,
`"allow_host_device_access": true`, `"trusted": true`, or a caller-supplied
`source_provenance="kernel_reported"` is **not** sufficient evidence and must never unlock
host origin.

**Fixture prevention:** fixture ingestion (`validate_capture_bundle`, `battery-report`, and
future fixture schema v2 JSON) rejects `host_observed` and any host-origin/session-attestation
field at capture, source, record, field, and metadata levels. Fixture schemas may describe a
replayed original capture (`capture_origin="replay"`, original provenance metadata) but may
not assert current live host observation. Fixture and host producers must use separate entry
points/modules; fixture JSON can never be passed to the trusted producer constructor as a way
to mint host origin. R2.1 schema v1 validation and its `host_observed` rejection remain
unchanged.

### 6.2 Origin versus value provenance

Use orthogonal dimensions rather than one overloaded class:

- **Origin/session dimension (canonical envelope):** `synthetic`, `fixture`, `replay`,
  `host_live`, `unknown`; plus immutable session/attestation reference for `host_live`.
  `host_live` is set only by the trusted producer; `replay` describes an earlier capture
  replayed now and never means current live access.
- **Value provenance (source/record/field):** `host_observed` (direct allowlisted live read),
  `fixture`, `synthetic`, `estimated`, `derived`, `unknown`, `unavailable`, `mixed` as in
  R2.1. A live capture may contain derived/estimated fields; those fields keep
  `derived`/`estimated` and do not inherit `host_observed` just because the origin is live.
- **Phase compatibility classes (existing Phase 2/3/5/6):** `synthetic_fixture`,
  `kernel_reported`, `calculated_estimate`, `mixed` plus `unknown`. `kernel_reported` is the
  existing phase-level label for direct kernel-reported fields; future host producers may map
  direct live reads to it only when origin is `host_live` and evidence is present. The Phase 2
  adapter for fixtures must continue mapping fixture/synthetic/replay to `synthetic_fixture`
  and never to `kernel_reported`.

**Replay rule:** a replayed earlier live capture preserves original capture provenance/audit
metadata but has current origin `replay`/fixture and `current_host_access=False`; phases that
derive `hardware_observed` from `kernel_reported` must not treat replay metadata as current
observation. In the future canonical-to-manifest bridge, replay runs must either use the safe
`fixture`/`synthetic_fixture` compatibility class (retaining original provenance separately in
capture/integration metadata) or a reviewed Phase 3/5/6 origin gate; they must never satisfy
`require_hardware_observation` or hard-safety evidence as current host observations.

### 6.3 Propagation rules

| Stage | Required handling | Current gap / future change |
| --- | --- | --- |
| Canonical capture | Preserve capture/source/record/field provenance, origin, session, mixed aggregation, and issue status | R2.1 v1 has fixture-safe provenance/origin but no live attestation/session; schema v2 must add it without weakening v1 |
| Phase 2 normalization | Preserve field/source classes; `synthetic_fixture` precedence; no promotion of mixed/derived; retain original provenance in `source.acquisition` | Current normalizer accepts `kernel_reported` from supplied metadata; no origin attestation. Future canonical adapter must only pass `kernel_reported` for validated `host_live` direct fields (and never for fixture/replay) |
| Phase 3 baseline/conditions | Keep `classify_measurement()` conservative: synthetic wins; `kernel_reported` only if combined classes/sources all kernel; derived + kernel -> mixed; `hardware_observed` must reflect trusted origin/class, not raw metadata alone | Current `extract_conditions()` ignores origin/session/attestation and `builder.py` sets `hardware_observed` from `measurement_class`; future schema needs origin/verified flags and baseline condition handling |
| Phase 5 intelligence | High/medium evidence only for kernel-reported; non-kernel capped low/insufficient; derived power remains an estimate limitation; `hardware_observed` only for live host-origin kernel fields; `hardware_validated=False` | Current Phase 5 derives class from Phase 3 conditions; no independent origin check. Future integration must carry verified origin; report schemas should state live vs replay |
| Phase 6 policy | Hard-safety constraints continue to require `kernel_reported`; derived/estimated/mixed/replay cannot satisfy; execution remains false | Current policy checks `measurement_class`/`hardware_observed`; it cannot verify actual host access. Future report/bridge must preserve verified origin so replay/fixture cannot satisfy safety merely via metadata |
| R1 report | Preserve candidate/baseline provenance, source metadata, origin/session, capture issues, and access state; conditionally state whether current run accessed live host interfaces; keep `hardware_validated=False` | Current R1 schema v1 has supplied-metadata provenance, `hardware_access_performed=False` hardcoded, and global "no live host telemetry" wording; it needs a versioned host/capture extension and direct-fixture ingress guard (see §8) |

**Mixed-source captures:** preserve per-source and per-field provenance and set aggregate
origin/provenance conservatively (`mixed` when classes/origins conflict). Do not majority-vote
into `host_observed`/`kernel_reported`. A live session mixing direct kernel readings with
derived fields keeps the aggregate `mixed` until a separately reviewed field-level safety model
exists; do not change current conservative aggregation silently. A capture containing any
synthetic/fixture/replay source must not present the whole capture as current host-observed.

### 6.4 Hardware validation invariant

`hardware_validated` remains **False** in canonical captures, Phase 2/4 outputs, Phase 1/3/5/6
reports, R1 reports, and future live host capture/report results until a separate
validation/calibration milestone defines criteria and evidence for actual hardware validation.
Reading an attribute live establishes at most current host observation/access; it never proves
compatibility, calibration, accuracy, battery health, or battery-life improvement. No flag in
this design may set `hardware_validated=True`; R2.1's fixed flags remain invariants.

## 7. Multi-Source and Identity Architecture

### 7.1 Identity model

A future canonical source binding should identify exactly one bounded thing:

- `source_id`: unique opaque identifier, not a path; stable within a capture.
- `role`: `battery`, `ac`, `thermal`, `environment`, or `other` (retain existing roles;
  avoid encoding primary status in role names except as a backward-compatible hint).
- `transport` + `device_kind`: preserved verbatim; canonical `transport` values should be
  normalized for comparison only at policy boundaries (e.g., `usb`, `platform`, `acpi`, `i2c`,
  `bluetooth`, `virtual`, `unknown`), never rewritten from one physical category to another.
- `binding_id` + explicit resolved root(s): one source may own multiple explicitly bound roots
  if attributes span directories, but the binding lists each root and each attribute is
  relative to its declared root. Roots are independent; no shared-root assumption.
- `attributes`: logical name -> relative path; `units`: explicit raw/target unit declaration;
  `unit_verification` status; no magnitude inference.
- `zone_id`/`zone_name` for thermal sources; optional `device_identity` descriptors (opaque
  ID, transport, kind, optional model) without serial/MAC/hostname/uevent identity leakage.
- `status` (`supplied`, `unsupported`, `unavailable`, `invalid`, `ambiguous`) and issue list.
- Relationships are separate typed edges, not inferred from list order or equal timestamps.

### 7.2 Multiple battery devices

- **No automatic merging, averaging, concatenation, or choosing the largest/first battery.**
  Each battery is a distinct source with its own records and sequence.
- Selection rules:
  - explicit capture/session `primary_selections["battery"] = source_id` is authoritative;
  - if exactly one `status="supplied"` battery exists and no contradictory primary selection
    exists, it may be the single primary only for a compatibility adapter that requires one
    battery (and the selection is recorded explicitly in output metadata);
  - if zero supplied batteries: unavailable/deferred, no fabricated battery;
  - if multiple supplied batteries and no explicit primary: `battery.primary_ambiguous`
    (deferred/unsupported for single-battery analysis), never auto-select;
  - if the declared primary is missing/unsupplied/invalid, emit explicit issue and do not
    silently substitute another.
- Multi-battery analysis requires separate runs or a future multi-battery report schema; it
  must not merge samples from different devices into one sequence even if timestamps align.
- Records from secondary/auxiliary batteries remain in canonical capture/integration metadata;
  no cross-battery arithmetic (capacity, energy, power) is performed.

### 7.3 Battery↔AC adapter relationships

- AC sources are separate bindings with distinct roots; the relationship is explicit:
  `relationships[]` with type `battery_power_source`, `battery_source_id`, `ac_source_id`, and
  `status` (`confirmed`, `ambiguous`, `unsupported`).
- **Do not auto-associate by root adjacency, discovery order, same timestamp, or "first AC".**
  If no explicit confirmed link exists, `ac_connected` capability is unavailable/unknown; a
  battery's own `ac_online`/`ac_connected` attribute may instead be used when explicitly bound
  as its attribute.
- A confirmed single battery↔AC link may supply `ac_connected` for that battery candidate only
  under a deterministic rule: exact timestamp correspondence (or a declared bounded
  freshness/interpolation policy that is explicit and deterministic), never interpolation by
  default. Until that policy exists, the bridge should map AC state only when the same record
  timestamp has a matching AC observation; otherwise preserve AC source separately and leave
  `ac_connected=None` (no inferred state).
- Multiple AC candidates linked to one battery: status `ambiguous`; do not choose one. If
  multiple AC observations disagree at a timestamp, emit `relationship.ac_state_conflict` and
  leave `ac_connected` unavailable/conflicted; never use majority or ordering.
- Charging state must come from battery `status` (explicit value map); `ac_connected` alone
  does not prove charging. Existing Phase 2 inconsistency warning (`charging true` with
  `ac_connected false`) remains.

### 7.4 Multiple thermal zones

- Each thermal zone is a separate source binding with its own `source_id`, `zone_id`, `zone_name`,
  root/attribute path, units, and records; no single-zone assumption.
- Explicit `primary_selections["thermal"]` selects a primary zone for single-temperature legacy
  adapters/reports. If absent and multiple supplied zones exist, emit ambiguous thermal
  selection; **do not average, take max, or pick zone 0 automatically**.
- If zero supplied zones: `temperature_c` is unavailable/None; never synthesize a zone.
- Multiple-zone analysis requires a schema/model change in canonical report/Phase 1/3/5/6
  output (per-zone temperatures and explicit primary/hottest semantics). Until then, only the
  explicit primary zone may map to canonical `temperature_c`; auxiliary zones remain in
  capture/integration metadata with no safety-policy effect. Existing R2.1 normalization's
  single synthetic zone is a fixture compatibility limitation, not a multi-zone model.

### 7.5 Roots, ordering, conflicts, and unsupported relationships

- **Separate roots:** each source/attribute binding declares its resolved root; no root is
  inferred from another; symlinks must resolve within the explicitly approved binding per
  binding policy (R2.0 Q3/Q11). No broad root sharing or host-tree crawling.
- **Deterministic ordering:** canonical summaries/errors sort sources by `source_id` (or
  preserve declaration order only where required) and records by `(source_id, timestamp, record
  index)`; no unordered set/dict iteration affects output. Timestamps across different sources
  may coincide and are not duplicate errors for a combined capture; within one source,
  duplicate/non-monotonic timestamps remain errors in analysis.
- **Unsupported/ambiguous relationships:** if a relationship points to an unsupported/missing
  source, or type/status is unrecognized, preserve both sources with an explicit issue and
  mark relationship `unsupported`/`ambiguous`; no partial implicit merge. Never relabel a
  platform device as USB to make a relationship or adapter succeed.
- **Selection conflict precedence:** explicit primary selection > unique supplied candidate in
  a role > unavailable/deferred; conflicting explicit selections are validation errors
  (`selection.primary_conflict`), never silently resolved by ordering. Primary selection is
  metadata, not a hardware identity claim.

## 8. Unit and Mapping Audit

**Rule:** never infer a unit from magnitude, filename, driver name, or a previous value.
Every raw-to-canonical conversion must have an explicitly declared source unit/target unit and
divisor (or a documented enum/flag mapping), preserve conversion metadata, and validate the
converted value against `FIELD_SPECS`. When a unit is unknown, the value is unavailable/invalid
as appropriate; do not guess.

| Issue / metric | Current implementation evidence | Classification | Decision and required work |
| --- | --- | --- | --- |
| `energy_full_design` naming | Phase 4 default reads `energy_design` only; R2.1 `RAW_ALIASES` accepts both `energy_design` and `energy_full_design` with explicit energy units -> `energy_design_wh` | **Safe to support now** in fixture capture with explicit units; **requires Phase 4/schema extension** for live default mappings (earlier-phase change) | Keep R2.1 alias/duplicate-target rejection; future host binding declares actual relative attribute/units; do not rename/guess between full/design |
| Battery temperature units (`temp`, driver-dependent) | Phase 4 default assumes tenths °C; `KNOWN_UNIT_DIVISORS` includes tenth/degree/millidegree; R2.1 raw `temp` requires explicit unit | **Requires explicit conversion**; safe now only when unit is declared/verified; default tenths is a legacy fixture contract, not host evidence | Preserve legacy USB fixture default; host/session config must declare and verify per-binding unit; reject ambiguous/unknown unit; explicit override tests; never infer from magnitude |
| Thermal-zone millidegrees | Phase 4 known divisor includes `millidegree_celsius`; R2.1 raw `temp` supports millidegrees; Phase 2 has one `temperature_c` and one synthetic zone | **Safe explicit conversion now**; **requires schema/model change** for multi-zone representation | Convert only with explicit `millidegree_celsius` -> `C` (divisor 1000); no magnitude heuristic; each zone separate canonical source; primary-zone selection explicit; multi-zone Phase 1/3/5/6/report schema deferred |
| AC online status | Phase 4 flag mapping reads `0`/`1` for logical `ac_online` on an eligible battery source; R2.1 raw `online` accepts 0/1/true/false; separate AC source cannot enter Phase 2 | **Safe to support now** as explicit flag/boolean mapping; **requires schema/relationship change** for separate AC source integration | Use explicit flag value map; preserve unknown/unmapped as unavailable/invalid; never infer from charging; future relationship link + timestamp/freshness rule + conflict handling; no auto adapter association |
| Backlight ratio | Current single attribute reader/mapping cannot read two files; Phase 2 has `backlight_percent`; legacy backlight code is excluded | **Requires additional sampling/compound read + schema/model support; deferred** | Future optional source requires explicit binding of `actual_brightness` and `max_brightness` (or allowed equivalent), bounded reads, deterministic ratio with non-positive guard, `derived` provenance/method metadata, tests; not enabled in R2.2/R3 automatically |
| CPU utilization and stateful sampling | `/proc/stat` or equivalent requires counter deltas between samples and can exceed 4096-byte cap; Phase 4 one-snapshot mapping cannot compute utilization | **Requires additional sampling + stateful adapter + schema/reader extension; deferred** | Future optional CPU source must define cadence/state retention, explicit counter fields, delta/provenance method, bounded read/stream handling, tests; no polling loop/fabricated first sample; never import legacy collector |
| Derived-power provenance | Phase 4 `derive_missing_power` computes `abs(voltage_v × current_a)`, labels field `calculated_estimate`, records method/inputs; direct power is not replaced; Phase 3/5 caps non-kernel/mixed | **Safe to support now only as explicit derived/estimated** with provenance metadata; **requires policy/schema review** for new derivations | Preserve `calculated_estimate`/`derived`; never satisfy direct-observation/hard-safety; keep mixed aggregation; future canonical schema carries inputs/method; no R2.1 derivation unless explicit fixture provenance |
| Charge and health metrics | Phase 4 preserves `charge_now`/`charge_full`/`charge_design` only as supplementary µAh metadata; Phase 2 has canonical `battery_health_percent` but no standard raw kernel health attribute; R2.1 does not alias charge keys | **Charge preservation safe now as supplementary**; **charge→energy/health requires schema change + explicit derivation/additional sampling; raw health mapping deferred** | Preserve charge metadata without promoting to canonical energy/percent; do not derive health from ratios or infer charge unit/voltage; future derivation explicit/provenance-labelled; health remains explicit-only/unavailable otherwise |
| Signed current direction | Phase 4/R2.1 convert `current_now`/`current_a` to absolute magnitude; raw signed value stays in metadata; direction not carried in canonical field | **Safe now for magnitude only; requires schema/model decision** for signed/direction semantics | Keep absolute canonical field + raw metadata; do not infer direction from current sign heuristics; future signed field/direction enum requires provenance/Phase 2 schema review |
| Energy fields | Phase 4 defaults and R2.1 aliases convert explicit watt-hour/milli/micro units to Wh; R2.1 requires explicit raw units; ranges validated | **Safe to support now** with explicit unit declarations and converter metadata | Keep explicit divisor tables; reject unknown/missing units for raw aliases; preserve raw value/unit/method metadata; no unit inference |

### 8.1 Mapping decisions summary

- **Safe to support now (fixture-only):** canonical battery fields; explicit unit conversions
  for energy, voltage, current magnitude, power, and temperature scales; safe boolean
  status/online maps; explicit fixture `energy_full_design` alias; explicit derived power
  provenance when supplied by Phase 4 or fixture metadata.
- **Requires explicit conversion:** any raw alias unit/value mapping, especially driver-
  dependent `temp`, charge units, and `energy_full_design`; all conversions must declare
  source/target units and preserve metadata. No automatic divisor discovery.
- **Requires additional sampling/state:** CPU utilization/counter deltas, freshness/staleness
  evaluation, multi-zone temporal matching, and future AC timestamp linkage policies.
- **Requires schema/model change:** multi-zone thermal output, separate AC integration, signed
  current/direction semantics, multi-battery output, charge-to-energy/health derivation,
  backlight compound ratio, origin/session fields, R1 capture/host metadata.
- **Deferred:** `battery_health_percent` raw kernel mapping, charge-derived health/energy,
  backlight percentage, CPU utilization, generic other power-supply interpretation, legacy
  heuristic scale guessing, and automatic polling/discovery.

## 9. Backward-Compatibility Strategy and Earlier-Phase Changes

### 9.1 Compatibility guarantees for R2.2

- **R2.1 schema v1 fixture contract unchanged:** `validate_capture_bundle()` continues to
  reject `host_observed` at every level, keep schema version 1 strict validation, provenance
  aggregation, safe mappings, issue codes, and fixed safety flags. No schema v1 field changes.
- **Phase 2 USB-only fixture behavior unchanged:** `check_device_eligibility()` and
  `validate_telemetry()` continue rejecting non-USB/non-battery sources for existing paths;
  `usb_only_eligibility_enforced=True` remains truthful for those paths.
- **Phase 4 path/gate behavior unchanged:** explicit roots, protected-host blocking, policy
  defaults, read-only surface, mapping defaults, and tests remain unchanged.
- **R1/R1.1 behavior unchanged:** existing `benchmark_manifest` and
  `linux_telemetry_fixture` inputs and `battery-report` outputs keep their current semantics,
  schema version, and safety flags. No R1 file is changed in R2.2.
- **R2.1 bridge unchanged:** still requires explicit workload/UUID run metadata, no fabricated
  baselines/workloads, preserves metadata/issues, and reports partial/deferred results.
- **No legacy fallback or new dependencies:** legacy collectors and control modules remain
  quarantined; no package installation occurs.

### 9.2 Exact future earlier-phase changes (documented, not made in R2.2)

These changes are **required only for later live/transport-neutral milestones** and must be
separately reviewed with focused regression tests; R2.2 does not implement them.

**Phase 2 (`src/batteryos/telemetry/linux_validation/`)**
- `devices.py::check_device_eligibility` / `ELIGIBILITY_RULE`: add an explicit, versioned
  transport-policy input or new entry point (for example a `TransportEligibilityProfile` with
  `usb_battery_fixture` default) that accepts approved non-USB battery transports without
  changing the default result or issue codes for existing callers. Do **not** simply add
  `platform` to the USB string comparison. Preserve `device.transport_not_usb` for default
  fixture behavior and add profile-specific tests.
- `validation.py::validate_telemetry` / `__init__.py::evaluate_fixture_telemetry`: parameterize
  the eligibility profile and replace hardcoded `usb_only_eligibility_enforced` semantics with
  an explicit profile/flag in a new schema/result version; preserve existing output keys and
  values when default USB profile is used. If canonical evaluation instead reuses Phase 2
  helpers from a new integration adapter, document and test the reused pure functions and keep
  this Phase 2 entry point unchanged.
- `parser.py::FIELD_SPECS` / `normalize.py`: if multi-zone/per-zone temperatures, signed
  current direction, or trusted origin/session metadata are added to normalized output, add
  them under a new schema version while preserving existing fields (`thermal.zones`,
  `battery`, `measurement_provenance`) and existing synthetic-zone semantics for legacy
  fixtures. Add origin/session propagation without treating supplied metadata alone as proof of
  live observation.
- Tests: add explicit regression tests proving default USB-only eligibility, existing summary
  keys/flags, and all existing fixture tests remain unchanged; add policy-profile tests only to
  a new test module/mode.

**Phase 4 (`src/batteryos/telemetry/linux_acquisition/`)**
- `config.py::LinuxSourceConfig`: extend via a new config type or optional fields with
  backward-compatible defaults for `binding_id`, `role`, multiple explicit roots/bindings,
  per-binding unit declarations/verification, `zone_id`/`zone_name`, relationships, and
  session reference; preserve existing single-root constructor behavior.
- `acquisition.py::capture_once` / `AcquisitionPolicy`: separate eligibility profile from
  host-access approval; require a trusted session-bound authorization/attestation rather than
  treating `allow_host_device_access` + string alone as sufficient for live origin; ensure
  approved `synthetic_fixture` cannot mint host observation; preserve default denied behavior
  and existing test results. Keep legacy read-only constraints and add TOCTOU-reviewed open
  semantics before live use.
- `mapping.py`: add explicit per-binding unit declarations/aliases (including verified
  `energy_full_design`, thermal-zone millidegrees, and multi-zone sources) without changing
  existing default mapping behavior; do not add magnitude heuristics. `records.py`: emit
  origin/session/capture metadata and redact absolute roots from portable records.
- Prefer a **new trusted host adapter package** composing reviewed primitives over modifying
  Phase 4's USB fixture path; if Phase 4 is extended, keep the current USB-only code path and
  tests as the default profile.

**Phase 1 (`src/batteryos/benchmark/validation.py`, `analysis.py`)**
- If canonical/host output extends benchmark manifest v1, introduce manifest schema v2 or
  optional validated metadata fields for source origin/session/transport/zone/auxiliary-source
  summaries; preserve current manifest validation and telemetry sample shape. No transport
  allowlist should be inferred by Phase 1; validation should check structure/types/provenance
  metadata and timestamps, not claim hardware validation.

**Phase 3 (`src/batteryos/baseline/conditions.py`, `builder.py`, `quality.py`)**
- Add origin/verified-host metadata extraction and condition fields (for example
  `host_access_verified`, `source_transport`, redacted session/access summary) under a new
  schema/version, without breaking current `classify_measurement()` precedence (`synthetic`
  wins; exact-kernel rule; mixed conservative). `hardware_observed` must require trusted
  live-origin provenance, not merely caller-supplied `measurement_class`; replay/fixture must
  not satisfy `require_hardware_observation`. Baseline eligibility should compare transport/
  origin where relevant and preserve existing behavior for legacy fixtures.

**Phase 5 (`src/batteryos/intelligence/assessment.py`, `report.py`)**
- Carry verified origin/current-host-access metadata from manifest/canonical samples; preserve
  existing `kernel_reported` evidence-quality rules and conservative derived/mixed treatment.
  Add report fields/limitations distinguishing live vs replay/fixture and keep
  `hardware_validated=False`; do not let supplied metadata alone set `hardware_observed` for
  live-origin claims.

**Phase 6 (`src/batteryos/policy/engine.py`, `models.py`)**
- Preserve `require_kernel_reported_for_safety` and hard-safety rejection of non-kernel,
  derived, estimated, mixed, fixture, and replay data. In a future schema version, gate safety
  on verified live-origin provenance rather than only caller-supplied `measurement_class`;
  preserve `execution_performed=False` and existing policy behavior for legacy fixtures.

**R1 (`src/batteryos/reporting/inputs.py`, `models.py`, `pipeline.py`, `serialization.py`)**
- Keep existing two input kinds/behavior; add a versioned capture/host input kind or canonical
  bridge result schema (report schema version 2) that carries capture/session origin,
  per-source identity/transport summaries, capture issues, and truthful host-access state.
- Make `GLOBAL_LIMITATIONS` host-access wording conditional on report mode/schema version
  instead of always stating no live host access; make `hardware_access_performed` reflect
  trusted producer evidence for live mode, while retaining `hardware_validated=False` and
  existing fixture reports unchanged.
- Close the direct fixture/manifest metadata-only `kernel_reported` ingress gap for **live
  origin claims**: either require a producer-attested origin/session envelope for reports that
  claim current host observation, or quarantine legacy `kernel_reported` supplied metadata as
  historical/fixture-only for hardware-observation gating, with explicit migration tests.
  Existing R1 fixture tests that exercise supplied-metadata class behavior must be preserved or
  deliberately versioned with approval; R2.2 does not change them.

## 10. Proposed Implementation Sequence (Future, Not Started Here)

1. **R2.2 (this milestone): approve architecture review.** No code changes; preserve R2.1
   fixture-only guarantees and all existing tests. Record decisions and unresolved items.
2. **R2.3 — fixture-only canonical schema v2 contract.** Extend R2.1 with versioned optional
   fields for relationships, primary selections, per-binding unit verification, zone
   identity, replay markers, and conservative multi-source statuses. Keep schema v1 parsing,
   `host_observed` rejection, and all safety flags unchanged. Add fixture-only validators,
   adversarial tests, deterministic selection/conflict tests, and mapping tests. No host
   access/collection.
3. **R2.4 — transport-neutral fixture evaluation/manifest bridge.** Add a reviewed fixture-only
   adapter that can validate/normalize canonical battery records without Phase 2's USB gate,
   reusing pure Phase 2 primitives where safe and documenting any duplication, then emit an
   explicit manifest/candidate with transport/device identity and provenance preserved. Keep
   Phase 2 USB fixture adapter unchanged. Add golden parity tests against Phase 2 for USB
   cases, platform/ACPI fixture cases, AC/thermal relationship rules, and no-USB-relabel
   tests. No live code.
4. **R2.5 — trusted host-observation producer design and implementation gate.** Separately
   approve and implement the session/allowlist-bound trusted producer, canonical schema v2
   emission, multi-root bindings, TOCTOU-reviewed read-only reader, path redaction, freshness
   rules, and fixture/host ingress separation. Default live access remains disabled; static/
   adversarial tests required. No live host execution is authorized by this architecture
   document.
5. **R2.6 — versioned R1/report compatibility.** Only with separate approval, add R1 report
   schema/input-kind support (or a canonical host bridge) for live vs fixture/replay origin,
   session/access state, capture issues, source identities, and conditional limitations.
   Preserve existing R1 fixture outputs/tests; close the direct metadata-only
   `kernel_reported` ingress gap for live claims; keep `hardware_validated=False`.
6. **Stage E — separately authorized Linux read-only validation.** Only after all above gates
   and explicit user authorization: test on real Linux host interfaces with sanitized,
   non-privileged evidence; stop on unexpected behavior. `hardware_validated` remains false
   until a separate validation/calibration milestone; no R3/live work is started by R2.2.

## 11. Risks and Unresolved Decisions

| # | Risk / unresolved decision | Impact | Required decision / mitigation |
| --- | --- | --- | --- |
| R1 | How to close the direct R1 fixture/manifest metadata-only `kernel_reported` claim gap without breaking existing R1/Phase 3/5/6 tests | A caller-supplied manifest/fixture can currently produce `hardware_observed=True` and satisfy kernel-only evidence gates without a live session | Choose report/manifest schema versioning and ingress attestation policy; quarantine/historicalize legacy metadata-only kernel claims for live gating; preserve or explicitly version existing fixture metadata tests |
| R2 | Whether non-USB canonical evaluation reuses Phase 2 internals or adds a reviewed transport-profile entry point | Duplicated range/timestamp/sampling logic could diverge; changing Phase 2 could break USB-only fixture guarantees | Decide in R2.3/R2.4 after factoring pure helpers/tests; default Phase 2 USB profile must remain unchanged; parity tests mandatory |
| R3 | Trusted host producer attestation mechanism (sealed object vs signed session envelope vs in-process capability) and allowlist binding | A caller-supplied flag/string is not sufficient; fixture JSON must be unable to mint host origin | Design R2.5 with an internal issuer/constructor and unexported/session-bound origin capability; adversarial fixture-to-host rejection tests; static import separation |
| R4 | Session freshness/staleness policy and time authority | Stale host values could be presented as current; R1 is deterministic and has no wall clock | Define session clock/provider, max age/grace, interrupted/stale outcomes, and deterministic metadata propagation; no implicit current-time checks in pure reporting |
| R5 | TOCTOU/symlink hardening for host reads | Existing `realpath`/stat/open sequence can race with replacement/symlink changes | Approve descriptor-based open flags (`O_NOFOLLOW`/`O_CLOEXEC`/fstat) or explicit accepted risk with Stage E tests; no host implementation in R2.2 |
| R6 | Driver-dependent units and unsupported metrics (`temp`, `energy_full_design`, charge-only devices, backlight, CPU) | Guessing units/values would corrupt evidence; missing data is often the correct result | Per-binding unit declaration/verification and explicit mapping tables; defer compound/stateful metrics; no magnitude heuristics; report unavailable vs invalid correctly |
| R7 | Multi-battery/AC/thermal relationship and primary selection semantics | Implicit merging/selection could misrepresent device behavior or produce unsafe policy input | Explicit typed relationships and primary selections in schema v2; deterministic ambiguity/conflict outcomes; no auto merge/average/max; multi-battery needs separate runs/report schema |
| R8 | Multi-zone thermal and AC state merging into existing single-temperature/single-battery Phase 1/3/5/6/R1 manifest | Current normalized manifest can carry only one hottest temperature and one battery sequence | Versioned canonical/manifest/report schema; explicit primary zone; auxiliary zones preserved in metadata; no policy safety effect until modeled |
| R9 | R1 report wording/host-access state and capture issues/freshness | Current R1 always states no live host telemetry and hardcodes `hardware_access_performed=False`; capture metadata can be omitted from native report schema | Future report schema version/input kind conditional statements and metadata sections; retain `hardware_validated=False`; preserve existing fixture reports |
| R10 | Whether `host_live` direct fields may satisfy existing kernel-only safety gates when mixed with derived values | Aggregating derived + kernel becomes `mixed`; weakening aggregation could falsely increase safety confidence | Keep existing conservative mixed rule in R2.x; field-level safety requires a separately reviewed Phase 3/5/6 design and tests; default no hard-safety promotion |
| R11 | Privacy/redaction for host paths/session references/device descriptors | `AcquisitionCapture` carries `source_root`; reports must not leak host paths/serials/MAC/hostname | Redact roots from portable records/reports; opaque session/device IDs; explicit allowed descriptor policy; test no host root/serial leakage |
| R12 | Calibration/validation criteria and thresholds | Existing heuristics are uncalibrated; live observation is not validation | Keep `hardware_validated=False`; separate validation/calibration milestone with explicit acceptance evidence before any change |
| R13 | R2.1 schema v1 future fields/backward compatibility | Adding fields in-place could break strict validation or existing fixtures | New schema version for additive fields; keep v1 validator/round-trip/tests unchanged; explicit migration/version rejection behavior |
| R14 | Other power-supply/unknown devices and legacy collectors | Automatic classification or fallback could mislabel devices or bypass allowlists | Preserve `other`/unsupported metadata; no generic probing; legacy modules remain quarantined; no fallback |

## 12. Verified Source References and R2.2 Verification

### 12.1 Code-grounded references inspected

- **Phase 2 (`src/batteryos/telemetry/linux_validation/`):** `model.py`
  (`DeviceIdentity`, `RawTelemetryRecord`, `TelemetryIssue`), `devices.py`
  (`USB_TRANSPORT`, `SUPPORTED_DEVICE_KINDS`, `check_device_eligibility`,
  `EligibilityResult`), `parser.py` (`FIELD_SPECS`, `parse_raw_record`), `validation.py`
  (`validate_telemetry`), `normalize.py` (`normalize_record`, `_PROVENANCE_FIELDS`),
  `acquisition.py` (`StaticFixtureAcquisition`, `verify_read_only_acquisition`),
  `__init__.py` (`evaluate_fixture_telemetry`, `evaluate_fixture_acquisition`).
- **Phase 4 (`src/batteryos/telemetry/linux_acquisition/`):** `config.py`
  (`LinuxSourceConfig`, `AcquisitionPolicy`, `ALLOWED_SOURCE_PROVENANCE`,
  `HOST_SYSTEM_PATH_PREFIXES`), `attributes.py` (`ReadOnlyAttributeReader`,
  `resolve_source_root`, `validate_relative_path`), `mapping.py` (`FieldMapping`,
  `KNOWN_UNIT_DIVISORS`, `DEFAULT_FIELD_MAPPINGS`, `DEFAULT_SUPPLEMENTARY_MAPPINGS`),
  `conversion.py` (`convert_attribute_value`, `derive_power_from_voltage_current`),
  `records.py` (`build_raw_record`), `timestamps.py`, `acquisition.py` (`capture_once`,
  `AcquisitionCapture`, `LinuxUsbAcquisition`, `acquire_linux_telemetry`).
- **R2.1 integration (`src/batteryos/integration/`):** `models.py` (`CaptureSource`,
  `CaptureRecord`, `CaptureBundle`, `CaptureValidationResult`, `CapturePhase2Result`,
  `CaptureBridgeResult`, origins/provenance/roles/statuses, fixed safety flags),
  `validation.py` (`validate_capture_bundle`, `classify_capture_provenance`, source/record
  parsing and host_observed rejection), `mappings.py` (`PHASE2_FIELD_UNITS`, `RAW_ALIASES`,
  `convert_record_measurements`), `phase2_adapter.py` (`adapt_capture_to_phase2`,
  `PHASE2_PROVENANCE`, `MAPPING_NOTES`), `report_bridge.py` (`bridge_capture_to_report`,
  `BRIDGE_LIMITATIONS`), `serialization.py`, `src/batteryos/cli/capture_cli.py`.
- **Phase 1/3 (`src/batteryos/benchmark/`, `src/batteryos/baseline/`):**
  `benchmark/validation.py` (`validate_run` sample/provenance checks),
  `benchmark/analysis.py` (`analyze_run`, sampling), `baseline/conditions.py`
  (`classify_measurement`, `extract_conditions`), `baseline/builder.py`
  (`BaselineDatasetBuilder`), `baseline/__init__.py` (`build_baseline_dataset`),
  `baseline/quality.py` (`evaluate_eligibility`), `baseline/model.py`
  (`BaselineRequirements`, `MeasurementConditions`).
- **Phase 5/6 (`src/batteryos/intelligence/`, `src/batteryos/policy/`):**
  `intelligence/assessment.py` (`assess_run`, `classify_evidence_quality`),
  `intelligence/condition.py`, `intelligence/report.py` (`build_intelligence_report`,
  `analyze_battery_run`), `policy/engine.py` (`_extract_metrics`, `evaluate_policy` safety
  gates), `policy/models.py` (`OperatingConstraints.require_kernel_reported_for_safety`,
  report flags).
- **R1 (`src/batteryos/reporting/`):** `inputs.py` (`INPUT_KIND_*`, `_detect_input_kind`,
  `_raw_record`, `_prepare_fixture`, `prepare_evidence`), `models.py` (`BatteryOSReport`
  fixed flags), `pipeline.py` (`_manifest_provenance_values`, `_candidate_provenance`,
  `_overall_provenance`, `GLOBAL_LIMITATIONS`, `analyze_report`, `_run_pipeline`),
  `serialization.py`, `src/batteryos/cli/report_cli.py`.
- **Tests inspected:** `tests/test_linux_telemetry_validation.py`,
  `tests/test_linux_telemetry_acquisition.py`, `tests/test_capture_bundle.py`,
  `tests/test_reporting.py`, `tests/test_baseline_engine.py`,
  `tests/test_battery_intelligence.py`, `tests/test_battery_policy.py`.
- **Design/context:** `docs/linux-read-only-integration-design.md`,
  `docs/linux-capture-bundle-contract.md`, `docs/PROJECT_STATUS_AND_ARCHITECTURE.md`.

### 12.2 R2.2 verification results

- **Source references:** 38 referenced source files and their listed symbols were checked
  against the current tree with no missing references (the build of this review included a
  corrected reference to `baseline/__init__.py::build_baseline_dataset` rather than
  `baseline/builder.py`).
- **In-memory source-grounded checks (no host/filesystem access):**
  - platform battery `DeviceIdentity` is ineligible with `device.transport_not_usb`;
  - a platform-battery R2.1 fixture capture passes `validate_capture_bundle()` but its Phase 2
    adapter fails with `device.transport_not_usb` in Phase 2 validation (transport preserved,
    no USB relabel);
  - an R2.1 capture claiming `capture_origin="host_observed"` is rejected with
    `provenance.host_observed_forbidden`;
  - a direct in-memory Phase 2 record with supplied `record_source`/`measurement_provenance`
    `"kernel_reported"` remains accepted by legacy Phase 2 normalization as
    `kernel_reported` (confirming the documented existing R1/Phase 3 metadata-only gap; R2.1
    capture path remains protected).
- **Test suite:** focused R2.1 suite **36 tests, OK**, exit **0**; full existing suite
  **455 tests, OK (1 skipped)**, genuine Python process exit **0**. No tests or source files
  were changed in R2.2.
- **Repository checks:** `git diff --check` exit **0**; no trailing whitespace in the new
  document; existing uncommitted work preserved; no staging/commit/push/stash/reset/revert/
  rebase/amend performed; no dependencies installed; no live host/hardware/filesystem
  collection performed.
- **Scope:** no Phase 1–6, R1/R1.1, R2.1 integration implementation, test, or dependency change.
  R2.1 fixture-only guarantees (`host_observed` rejection, invariant safety flags, safe
  provenance mapping) and existing Phase 2/4 USB-only default behavior remain unchanged.

**Document status:** R2.2 architecture review deliverable complete. This milestone made no
implementation, test, dependency, Phase 1–6, R1/R1.1, or live-acquisition changes. R2.1
fixture-only guarantees and USB-only Phase 2/4 behavior remain unchanged. Live acquisition,
trusted host producer implementation, R2.3+, and R3 are not started. Stop after R2.2 unless
separately authorized.
