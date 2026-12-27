# BatteryOS R2.0 — Read-Only Linux Integration Design and Safety Contract

**Milestone:** R2.0 (design and documentation only)

**Repository:** `P:\GBat`

**Date:** 2026-12-25

**Status:** Engineering design specification. **Not implemented.** No live Linux collection, host-interface inspection, hardware validation, execution adapter, or system control is authorized or performed by this milestone.

## 1. Purpose, Scope, and Non-Goals

This document specifies how a future, separately authorized implementation can connect the
existing Phase 4 Linux read-only acquisition framework and the R1/R1.1 reporting pipeline to
a Linux host. It is the safety contract for that work: what may be read, where data crosses
module boundaries, what provenance and confidence mean, how failures are handled, and how
each invariant is tested.

### 1.1 In scope

- Verify and describe the **actual** Phase 2, Phase 4, Phase 5, Phase 6, and R1/R1.1
  interfaces and call paths.
- Define a future end-to-end data flow from an explicitly authorized read-only host adapter
  through raw records, Phase 2 validation/normalization, Phase 1/3 benchmark and baseline
  compatibility, Phase 5 intelligence, Phase 6 advisory policy, and R1 reporting.
- Specify a narrow Linux telemetry allowlist, privacy rules, provenance/confidence rules,
  failure behavior, safety invariants, threat model, testing stages, and implementation
  sequence.
- Identify gaps where current interfaces cannot support the proposed design without a later,
  separately reviewed change.

### 1.2 Out of scope

- Implementing live acquisition, a host adapter, an execution adapter, or CLI commands that
  read host interfaces.
- Reading or writing `/sys`, `/proc`, `/dev`, `/run`, device nodes, configuration files, or
  any real host interface in this milestone.
- Modifying Phase 1–6, the R1/R1.1 reporting implementation, existing tests, dependencies,
  packaging, or runtime configuration.
- Starting Phase 7 (controlled execution), power-profile changes, brightness writes,
  suspend/shutdown/reboot, CPU-governor/frequency tuning, fan/thermal tuning, service
  installation, kernel/bootloader/firmware interaction, network access, or privilege
  escalation.
- Claiming hardware validation, battery compatibility, calibrated thresholds, or battery-life
  improvement.

### 1.3 Design rule for existing code

R2.0 does not change existing behavior to make this design fit. Where the current
implementation contradicts a proposed capability, the contradiction is recorded in §2.7 and
§13 as a blocking architectural decision for a later milestone.

## 2. Verified Existing Baseline

The following was confirmed from the source files in `P:\GBat`, not inferred from older
documentation.

### 2.1 Phase 2 — Linux telemetry validation (`batteryos.telemetry.linux_validation`)

| Verified interface | Actual behavior |
| --- | --- |
| `TelemetryAcquisition` protocol | Declares one public method, `acquire()`. |
| `verify_read_only_acquisition()` / `acquire_records()` | Reject acquisition objects exposing other public callables or forbidden state-changing method names; convert acquisition exceptions to `TelemetryIssue`; only `StaticFixtureAcquisition` is provided and performs no I/O. |
| `RawTelemetryRecord` | Value object: `device`, `timestamp`, `measurements`, `source="synthetic_fixture"`. `source` may be a string or mapping carrying `record_source`, `measurement_provenance`, and `acquisition` metadata. |
| `DeviceIdentity` | `device_id`, `transport`, `device_kind`, optional `vendor_id`, `product_id`, `model`. |
| `check_device_eligibility()` | **USB-only rule:** `transport` must be `usb`; `device_kind` must be `battery`; device ID must be an opaque identifier without path separators; VID/PID are warnings/descriptive only. No compatibility proof. |
| `parse_raw_record()` / `FIELD_SPECS` | Parses 14 fields (`battery_percent`, `battery_health_percent`, `energy_now_wh`, `energy_full_wh`, `energy_design_wh`, `voltage_v`, `current_a`, `power_w`, `temperature_c`, `cpu_utilization_percent`, `backlight_percent`, `charging`, `ac_connected`, `wifi_connected`) into explicit `valid` / `unavailable` / `invalid` states. Rejects booleans as numbers, `NaN`, infinity, and overflow. Missing values are `None`, never zero. |
| `validate_telemetry()` | Deterministic structural/measurement checks plus reused `benchmark.analyze_sampling()`; reports all issues and keeps structural validity separate from sampling sufficiency. `hardware_validated=False`. |
| `normalize_records()` | Produces benchmark-shaped samples; unavailable/invalid values become `None`; keeps `measurement_states`; defaults plain-string source and unlisted fields to `synthetic_fixture`; accepts only known supplied provenance classes (`synthetic_fixture`, `kernel_reported`, `calculated_estimate`, `mixed`); preserves `source.acquisition` metadata. |
| `evaluate_fixture_telemetry()` / `evaluate_fixture_acquisition()` | Fixture-only convenience pipelines returning raw records, validation summary, and normalized samples. `hardware_validated=False`; `read_only=True`; `usb_only_eligibility_enforced=True`. |

Phase 2 has no host access, device enumeration, filesystem access, subprocess, or network code.
Its eligibility rule and normalization provenance vocabulary are **fixture/USB-scoped today**.

### 2.2 Phase 4 — Linux read-only acquisition (`batteryos.telemetry.linux_acquisition`)

| Verified interface | Actual behavior |
| --- | --- |
| `LinuxSourceConfig` | Explicit single `source_root` (absolute path when resolved), explicit `device_id`/`transport`/`device_kind`, attribute map (logical name to relative path), optional descriptors, `source_provenance` (`synthetic_fixture` default or `kernel_reported`), optional `derive_missing_power`, optional mapping overrides. No discovery or enumeration. |
| `AcquisitionPolicy` | Live gate: `host_access_approved()` requires both `allow_host_device_access=True` and a non-empty `approval_reference`. Default is disabled. |
| Host path blocking | `HOST_SYSTEM_PATH_PREFIXES = ("/sys", "/proc", "/dev", "/run", "/var/run")`. Protected roots and their resolved targets are blocked unless `AcquisitionPolicy` is approved. |
| `ReadOnlyAttributeReader` | Opens only regular files with `"rb"`, maximum 4096 bytes, UTF-8 strict; validates relative paths segment-by-segment (`MAX_RELATIVE_SEGMENTS = 4`, no `..`, `.`, empty segments, backslashes, drive prefixes, absolute paths, NUL); resolves `realpath` and requires containment inside the approved root; rejects symlink escape and non-regular files. Permission/missing errors become structured issues. |
| `capture_once()` / `acquire_linux_telemetry()` | Orchestrates eligibility, provenance gate, mapping validation, source root, timestamp provider (`utc_now_iso` default or injectable), bounded reads, conversion, optional derived power, consistency warning, and Phase 2 `RawTelemetryRecord` construction. Returns `AcquisitionCapture` with issues/attributes/observations/measurements/raw records. |
| `LinuxUsbAcquisition` | Public surface is only `acquire()`; stores `last_capture` as a non-callable attribute; compatible with Phase 2 `verify_read_only_acquisition()`. |
| Provenance | `ALLOWED_SOURCE_PROVENANCE = ("synthetic_fixture", "kernel_reported")`; `kernel_reported` is refused without approved policy; `hardware_observed` is true only when direct provenance is `kernel_reported` and policy is approved. |
| `build_raw_record()` | Stores source/relative metadata, conversion details, supplementary observations, attribute states, and `acquisition.hardware_observed`; no absolute host paths are embedded in the record. |
| Default mappings | `capacity`→`battery_percent`; `energy_now`/`energy_full`/`energy_design`→Wh; `voltage_now`→V; `current_now`→abs A; `power_now`→W; `temp`→tenths °C; `status`→charging flag/status; `ac_online`→AC flag. Supplementary: `charge_now`, `charge_full`, `charge_design`, `status_text`. Defaults encode common `power_supply` conventions, not verified per-driver units. |

Phase 4 is implemented and software-tested with temporary fixture directories; **live host
acquisition is disabled by default and has never been validated on real Linux hardware**.
Its eligibility and provenance gates are intentionally narrow and USB/fixture-oriented.

### 2.3 Phase 5 — Advisory intelligence (`batteryos.intelligence`)

- `analyze_battery_run(run, *, baseline=None, comparison=None, requirements=None,
  thresholds=None)` composes Phase 1 validation/analysis, Phase 3 condition extraction and
  comparison, condition indicators, runtime estimation, anomaly detection, insights, and a
  deterministic `BatteryIntelligenceReport`.
- Pure in-memory analysis: no filesystem, device, subprocess, network, or control capability.
- Provenance is classified by Phase 3 `classify_measurement()` from supplied metadata:
  `synthetic_fixture` wins if present; `kernel_reported` only when all supplied values are
  kernel-reported; `calculated_estimate` only when all supplied values are estimates;
  otherwise `mixed`; no metadata becomes `unknown`. `hardware_validated` is always false.
- `classify_evidence_quality()`: invalid telemetry is `insufficient`; kernel-reported can
  reach `high`, `medium`, or `low` based on sampling/sample count/missing data/quality;
  non-kernel (including synthetic) caps at `low` or `insufficient`.
- Runtime and condition confidence are deterministic classifications with explicit
  assumptions/limitations; thresholds are configurable heuristics and are not
  hardware-calibrated.

### 2.4 Phase 6 — Advisory policy (`batteryos.policy`)

- `evaluate_policy(report, *, preferences=None, constraints=None, thresholds=None,
  previous_state=None)` requires a Phase 5 `BatteryIntelligenceReport`; returns an advisory
  `PolicyEvaluationReport`.
- Pure in-memory evaluation: no filesystem, device, subprocess, network, clock/scheduling, or
  execution capability. `execution_performed=False` is a non-overridable guarantee.
- Default `OperatingConstraints`: `require_kernel_reported_for_safety=True`,
  `performance_requires_high_evidence=True`. Hard thermal/low-battery safety constraints apply
  only to reliable `kernel_reported` evidence. Unsupported actions/profile actions are
  explicitly rejected and deferred, never presented as applied.
- Previous state/hysteresis/persistence are caller-carried `PolicyState`; missing/invalid/
  stale/profile-mismatched state is handled explicitly, never fabricated.
- Phase 6 embeds the full Phase 5 report and advisory evidence references. It has no CLI/daemon
  integration today.

### 2.5 R1/R1.1 reporting and CLI (`batteryos.reporting`, `battery-report`)

- Public APIs: `analyze_report(...)`, `build_report_from_request(payload)`,
  `report_to_json(report)`, with explicit manifests or `linux_telemetry_fixture` wrappers,
  optional explicit baseline runs and typed configuration.
- `prepare_evidence()` accepts only explicit benchmark manifests or fixture wrappers; Phase 2
  fixture evaluation/normalization builds a benchmark-compatible manifest. It performs no
  host read, host environment collection, device enumeration, or automatic timestamp
  generation.
- R1.1 validates finite numbers, ranges, nested configuration, exact request schema integer,
  non-string keys, strict input copying, and recursively rejects non-finite evidence values.
- `BatteryOSReport` always carries `read_only=True`, `advisory_only=True`,
  `execution_performed=False`, `hardware_validated=False`, and sections for input metadata,
  validation, sampling, baseline, intelligence, policy, evidence provenance, warnings, and
  overall status.
- `evidence_provenance` is assembled from supplied metadata only; `hardware_observed` means
  supplied metadata classifies evidence as `kernel_reported`, not that hardware was accessed
  or validated.
- `battery-report` reads explicit files only. Exit semantics: `0` for successful/partial/
  deferred reports; `2` for invalid input/unavailable evidence or argument/file/encoding/JSON
  input errors; `1` for unexpected internal processing failures. Structured errors go to
  stderr; stdout is report JSON only.
- There is **no production bridge** from `AcquisitionCapture` to a benchmark manifest or
  reporting request today; that integration is exercised only in tests/temporary fixtures.

### 2.6 Legacy and adjacent paths that must not be silently reused

- `batteryos.telemetry.collector.TelemetryCollector` (the current `battery-d` path) imports
  legacy `sensors/`, `thermal/`, `settings/backlight.py`, and
  `batteryos.hardware.profile.read_current_profile`. It traverses/globs host interface trees
  and uses a read-only `powerprofilesctl get` subprocess. It is outside Phase 4 provenance,
  path allowlisting, and the R1 reporting boundary.
- Legacy modules contain state-changing paths (`powerprofilesctl set`, `/sys/class/backlight/
  .../brightness` writes, `systemctl suspend/poweroff`) that are outside Phase 6 and R2.0.
- `batteryos.benchmark.environment.collect_environment()` reads `/proc/cpuinfo` and
  `/proc/meminfo` via fixed paths and a limited CPU-model/MemTotal parser; it records no
  hostname, username, serial, or MAC address. R1 reporting never calls it.

### 2.7 Verified contradictions and gaps (do not hide these)

1. **USB-only eligibility:** Phase 2/4 accept only `transport="usb"` and
   `device_kind="battery"`. Built-in laptop battery and AC power-supply sources are normally
   platform/ACPI/sysfs devices, not USB devices. Claiming `transport="usb"` to pass the current
   rule would misrepresent the device and is forbidden. A later, separately approved
   eligibility policy or host-specific eligibility branch is required; Phase 2's USB-only
   behavior must remain unchanged for existing fixtures.
2. **Provenance vocabulary cannot distinguish fixture replay from live observation:** Current
   normalization classes are `synthetic_fixture`, `kernel_reported`, `calculated_estimate`,
   `mixed`, with `unknown` added by later phases. There is no `fixture` class or separate
   "recorded earlier/replayed" origin dimension. A fixture snapshot containing metadata
   `kernel_reported` could be reported as `hardware_observed` without any host access in the
   current run. R2.0 requires an origin/replay distinction before live validation; R1's rule
   that hardware_observed is supplied-metadata-only must not be treated as proof of live
   access.
3. **Single source root and single-attribute mapping:** `LinuxSourceConfig` has one
   `source_root`, one attribute per target field, and USB-only eligibility. Host telemetry
   commonly spans a battery directory, a separate AC-adapter directory, and separate thermal
   zone directories, often reached through `/sys/class` symlinks. Standard sysfs class symlinks
   resolve outside `/sys/class/...`; the existing `realpath` containment rule rejects targets
   outside the approved root. A future host adapter needs explicit resolved multi-root
   bindings (or a single explicitly approved resolved root per device) without broad crawling.
4. **Mapping/unit/naming gaps:** Linux commonly names design capacity
   `energy_full_design`/`charge_full_design`, while Phase 4 default logical names are
   `energy_design`/`charge_design`; `energy_full_design` is currently not read by default.
   `temp` scale is driver-dependent (default assumes tenths °C); thermal-zone `temp` is usually
   millidegrees Celsius. Legacy `ThermalMonitor` guesses scale by magnitude (`abs >= 1000`);
   that heuristic is not allowed in the future adapter. CPU utilization requires stateful
   counter deltas; backlight percentage requires a ratio of two files (`actual_brightness` and
   `max_brightness`), which the current single-attribute mapping cannot compute; `/proc/stat`
   can exceed the 4096-byte attribute cap. `battery_health_percent` has no reliable standard
   kernel attribute and is not mapped by default.
5. **Capture metadata/issue propagation gap:** `AcquisitionCapture` contains session/host
   flags, issues, observations, and `source_root`; R1 fixture wrappers accept only explicit
   records/manifest fields. There is no R1 field for host capture session metadata, freshness,
   interrupted state, or capture-level issues (though manifest `data_errors` exists). A later
   bridge/schema version decision is required; R2.0 does not alter R1.
6. **Freshness/staleness semantics absent:** R1 reporting is deterministic and does not read a
   wall clock; Phase 4 records a timestamp but performs no age check. Live freshness must be
   evaluated by the future host layer with explicit session policy/metadata, not invented by
   reporting.
7. **No production host-to-report path:** Phase 4 is not wired to `battery-d`/`batteryctl`,
   manifest assembly, or `battery-report`. Any future bridge is new work.
8. **Legacy live path is separate:** `battery-d` currently uses legacy readers that enumerate
   host trees. R2.0 must not route the future allowlisted adapter through that path or fall
   back to it, and must not import legacy state-changing modules.

## 3. Proposed Integration Architecture and Data Flow

Legend: **[EXISTING]** = implemented in the repository today; **[PROPOSED]** = design only,
not present in source and requiring a later authorized milestone. Proposed module/package
names are illustrative labels for review, not implemented APIs.

```text
                         [PROPOSED] explicit HostReadOnlySessionPolicy
                         (approval reference, allowlist ID, explicit resolved
                          bindings, allowed attribute whitelist, sampling/freshness)
                                          |
                                          v
[PROPOSED] batteryos.telemetry.linux_host (host read-only adapter/orchestrator)
  |-- validates session allowlist + existing AcquisitionPolicy gate
  |-- reuses [EXISTING] Phase4 path/conversion primitives where compatible
  |-- performs one bounded allowlisted snapshot; no enumeration, writes, subprocess,
  |   network, control, or legacy-module import
  |-- emits [EXISTING] Phase2 RawTelemetryRecord values + [PROPOSED] capture issues,
  |   origin/session metadata, freshness status
                                          |
                                          v
[EXISTING] Phase2 batteryos.telemetry.linux_validation
  parser (valid/unavailable/invalid) -> validation/issues/sampling -> normalization
  (Phase 2 remains fixture-only; host eligibility/provenance changes require a later
   separately approved compatibility decision)
                                          |
                                          v
[PROPOSED] host manifest/report bridge (fixture-first first; no live CLI yet)
  builds benchmark-compatible manifest from normalized samples + explicit run/workload/
  interval/environment/data_errors metadata (analogous to R1 fixture wrapper assembly)
                                          |
                                          v
[EXISTING] Phase 1 batteryos.benchmark
  validate_run -> analyze_sampling -> assess_run_quality -> analyze_run
                                          |
                                          +--> [EXISTING] Phase 3 batteryos.baseline
                                          |      explicit baseline runs only
                                          |      eligibility -> statistics -> comparison
                                          |
                                          v
[EXISTING] Phase 5 batteryos.intelligence
  analyze_battery_run -> BatteryIntelligenceReport (advisory, provenance-aware)
                                          |
                                          v
[EXISTING] Phase 6 batteryos.policy
  evaluate_policy -> PolicyEvaluationReport / decision
  execution_performed=False; advisory only; no execution path
                                          |
                                          v
[EXISTING] R1/R1.1 batteryos.reporting + battery-report CLI
  analyze_report / build_report_from_request -> BatteryOSReport -> report_to_json
  explicit inputs only; strict JSON; no host access; hardware_validated=False
```

No arrow in this diagram authorizes live host access. The only future component permitted to
access the host is the proposed read-only acquisition boundary, and only inside an explicitly
authorized, separately approved session using the allowlist in §5.

### 3.1 Boundary 1 — Read-only acquisition boundary [PROPOSED host adapter; EXISTING primitives]

- **Input contract:** A proposed, versioned `HostReadOnlySessionPolicy` containing: explicit
  approval reference; `allow_host_access` flag (default false); allowlist ID; one or more
  explicit resolved device/source bindings (battery, optional AC, optional primary thermal,
  optional explicitly approved environment/backlight binding); exact allowlisted attribute
  names and relative paths; expected descriptors (`type`/role); sampling interval; freshness
  policy; provenance/origin declaration. No glob, wildcard, discovery, or implicit defaults
  that enable host paths.
- **Output contract:** A proposed `HostAcquisitionCapture` (existing `AcquisitionCapture`
  analogue) containing `read_only=True`, session/approval reference (redacted in reports as
  appropriate), allowlist ID, `host_access_performed`, timestamp/clock metadata, Phase 2
  `RawTelemetryRecord` values, per-attribute states/raw text/conversion metadata, aggregate
  issues, `interrupted`/partial status, and freshness result. The `acquire()` protocol
  surface remains read-only; no public write/configure/control methods.
- **Responsible module:** Proposed `batteryos.telemetry.linux_host` orchestrator, reusing
  existing Phase 4 primitives (`ReadOnlyAttributeReader`, path validation, `FieldMapping`,
  `convert_attribute_value`, `build_raw_record`, `AcquisitionPolicy`) where they fit. R2.0
  does not create this module or change Phase 4.
- **Validation requirements:** Existing `AcquisitionPolicy.host_access_approved()` must pass;
  proposed allowlist validation must reject unknown paths/bindings/attributes, relative roots,
  traversal, wildcards, and non-allowlisted sources; existing path containment,
  regular-file-only, 4096-byte read cap, UTF-8 strict decoding, segment/depth checks; unit
  mapping validation; timestamp normalization; explicit record/field count limits; optional
  structured parser; host eligibility/provenance compatibility decision resolved before live
  use.
- **Provenance requirements:** Explicit origin (`live_host` proposed), allowlist/session ID,
  backend name, read-only flag, per-field provenance (`kernel_reported` for directly read
  allowlisted attributes; `calculated_estimate`/derived metadata for derived values). Only
  approved allowlisted live reads may be labelled host-observed; fixture/replay cannot. Never
  embed absolute host paths or unique device serials in telemetry records/reports.
- **Error and partial-data behavior:** Collect per-field issues without hiding them; missing
  optional attribute → unavailable warning; permission/OS error → structured error and
  unavailable field; malformed/out-of-range → invalid state with bounded raw text; missing
  timestamp or interrupted snapshot → no complete record, explicit failure; unexpected
  exceptions caught at boundary and returned as structured acquisition errors, not
  tracebacks; no fallback to legacy controls or alternate host roots.
- **Permitted to access host:** **Yes — the only proposed boundary permitted to access host
  files.** Access must be read-only, non-root, explicit, and authorized. Default behavior is
  disabled/no host access.
- **Status today:** Existing Phase 4 USB fixture backend and bounded reader are implemented
  and live-disabled. The host adapter, multi-root/allowlist policy, host eligibility extension,
  origin/freshness metadata, and host capture schema are **proposed**.

### 3.2 Boundary 2 — Raw telemetry representation [EXISTING model; PROPOSED host metadata]

- **Input contract:** Device identity (`DeviceIdentity`), valid UTC timestamp, raw measurement
  mapping for allowlisted fields, and explicit source metadata (`record_source`,
  `measurement_provenance`, `acquisition`). Host adapter supplies raw values before Phase 2
  parsing; it must not pre-coerce invalid text to zero or guess units.
- **Output contract:** Existing `RawTelemetryRecord(device, timestamp, measurements, source)`
  values, one per snapshot/sample, with source metadata. Proposed extension fields inside
  `source.acquisition` (not yet implemented): `origin`/replay marker, `allowlist_id`,
  `session`/approval reference (redacted), `captured_at`, `freshness`, `interrupted`,
  capture issues. Existing Phase 2 normalization copies `source.acquisition` when present.
- **Responsible module:** Existing `batteryos.telemetry.linux_validation.model` and
  `linux_acquisition.records.build_raw_record`; proposed host adapter record builder.
- **Validation requirements:** Require existing value-object types; device identity fields per
  chosen host eligibility policy; timestamp ISO-8601; measurement mapping; no absolute paths in
  records; explicit provenance classes; finite numeric raw values passed to Phase 2 parser so
  invalids are surfaced, not coerced.
- **Provenance requirements:** Every record carries explicit source class; current allowed
  values are `synthetic_fixture`/`kernel_reported`; future host proposal adds fixture/replay
  origin distinct from live host observation. `hardware_observed` in metadata is a claim that
  must be backed by the approved session, not caller-supplied convenience.
- **Error/partial-data behavior:** Structural errors preserved as issues and records kept for
  diagnosis (Phase 2 normalizes malformed entries to explicit empty samples); no silent drop;
  missing fields absent/`None`.
- **Permitted to access host:** **No** (representation is in-memory).
- **Status today:** `RawTelemetryRecord`, `DeviceIdentity`, and `build_raw_record()` exist.
  Proposed host metadata fields and origin semantics are **not implemented**.

### 3.3 Boundary 3 — Phase 2 validation and normalization [EXISTING]

- **Input contract:** A list/sequence of `RawTelemetryRecord` values and optional explicit
  `expected_interval_seconds`; current fixture pipeline through
  `evaluate_fixture_telemetry()`, `parse_raw_record()`, `validate_telemetry()`, and
  `normalize_records()`.
- **Output contract:** Parse states, validation issues/summary/sampling, normalized
  benchmark-shaped samples (`battery`, `cpu`, `thermal`, `devices`, `errors`,
  `measurement_states`, `source`), with validation flags `read_only=True`,
  `hardware_validated=False`, `usb_only_eligibility_enforced=True` (current scope).
- **Responsible module:** `batteryos.telemetry.linux_validation`.
- **Validation requirements:** Existing field specs/ranges/type checks; valid/unavailable/
  invalid separation; timestamp parse/duplicate/non-monotonic checks; USB-only eligibility
  currently; expected interval finite > 0; sampling analysis; no zero filling; preserve raw
  values and all issues.
- **Provenance requirements:** Current defaults: plain string source and unlisted valid fields
  become `synthetic_fixture`; only explicitly supplied known classes (`synthetic_fixture`,
  `kernel_reported`, `calculated_estimate`, `mixed`) are accepted; acquisition metadata copied.
  Proposed host work must define how host-observed/derived/unknown/fixture-replay classes map
  without promotion; until approved, host records must not be mislabeled to satisfy the current
  vocabulary.
- **Error/partial-data behavior:** Missing reading → `None`/unavailable, not structural error;
  invalid reading → error issue and record unusable; unknown field warning preserved raw but
  ignored; Phase 2 invalid candidate causes R1 `invalid_input` and skips Phase 5/6; do not fill
  gaps or drop malformed entries silently.
- **Permitted to access host:** **No** (pure functions over supplied records).
- **Status today:** Implemented and tested with fixtures; **USB-only eligibility** is a known
  blocker for host built-in battery/AC sources. Any host eligibility extension is a separate
  later decision.

### 3.4 Boundary 4 — Benchmark and baseline compatibility [EXISTING Phase 1/3; PROPOSED bridge]

- **Input contract:** Normalized samples plus explicit run metadata (`run_id`, `test_name`,
  workload, start/end timestamps, configuration interval, environment, `data_errors`,
  initial/final battery states) assembled into a benchmark manifest (Phase 1 schema); optional
  explicit baseline manifests processed by Phase 3.
- **Output contract:** Validated benchmark manifest/quality/analysis (`validate_run`,
  `assess_run_quality`, `analyze_run`, `analyze_sampling`); baseline `BaselineDataset`,
  eligibility, descriptive statistics, optional `BaselineComparison`, and deterministic
  reports. R1 `prepare_evidence()`/`_fixture_manifest()` already performs a variant of this
  assembly for explicit fixture wrappers; a production host bridge is proposed.
- **Responsible module:** `batteryos.benchmark`, `batteryos.baseline`, existing
  `batteryos.reporting.inputs` fixture assembly; proposed host manifest assembler.
- **Validation requirements:** Manifest schema/required fields; finite numeric/sample checks;
  timestamps and cadence; environment fields; explicit interval (no inferred expected cadence);
  baseline condition requirements (workload, measurement class, AC/charging state, interval,
  duration, optional brightness/network/ambient/device); eligibility/quality rules; no
  fabricated baseline or environment; capture-level host issues must be represented explicitly
  (proposed `data_errors`/session metadata mapping, schema decision required).
- **Provenance requirements:** Phase 3 `extract_conditions()`/`classify_measurement()` reads
  `measurement_provenance` and `record_source`: synthetic wins; all kernel → kernel_reported;
  all estimate → calculated_estimate; otherwise mixed/unknown. Condition fields propagate from
  manifest metadata; unknown stays `None` and never matches silently. Host adapter must set
  explicit classes and origins; Phase 1/3 must not be asked to infer them.
- **Error/partial-data behavior:** Missing/invalid samples remain explicit; invalid candidate
  invalidates the run; invalid baseline manifests are excluded and `baseline_analysis.complete`
  becomes false; no baseline fabrication; absent/insufficient baseline limits comparison to
  partial/inconclusive; environment/condition gaps produce warnings or baseline ineligibility.
- **Permitted to access host:** Benchmark/baseline libraries themselves: **No**. Optional
  `benchmark.environment.collect_environment()` is a separate existing host-metadata read
  (`/proc/cpuinfo`, `/proc/meminfo`, `platform`) that must be explicitly included in a future
  authorized session; R1 reporting does not call it.
- **Status today:** Phase 1/3 and R1 fixture assembly implemented; Phase 4 capture → manifest
  bridge exists only in tests; production host bridge and capture issue/session mapping are
  **proposed**.

### 3.5 Boundary 5 — Phase 5 intelligence [EXISTING]

- **Input contract:** A validated benchmark manifest, optional compatible baseline/comparison,
  optional `IntelligenceThresholds`; called by `analyze_battery_run()`.
- **Output contract:** `BatteryIntelligenceReport` with assessment, conditions, runtime,
  anomalies, insights, provenance, thresholds, overall status, known limitations;
  `read_only=True`, `hardware_observed` only for `kernel_reported` classification,
  `hardware_validated=False`.
- **Responsible module:** `batteryos.intelligence`.
- **Validation requirements:** Reuses Phase 1 validation/analysis and Phase 3 conditions;
  finite values only; invalid telemetry rejects condition/runtime computation and emits
  invalid status/insight; missing values stay `None`; evidence-quality gates based on
  sampling, sample count, missing data, quality, provenance; runtime plausibility guards;
  no probability/confidence interval invention.
- **Provenance requirements:** Measurement class from supplied sample provenance; synthetic
  caps evidence quality at low; non-kernel cannot obtain high evidence; estimated power/runtime
  labelled `calculated_estimate`; derived/estimated values never presented as observed;
  preserve baseline provenance in comparison payload.
- **Error/partial-data behavior:** Invalid telemetry → invalid/inconclusive; insufficient
  evidence → inconclusive; missing condition/runtime data → partial limitations; no
  zero-filling or assumptions beyond those explicitly listed in report assumptions.
- **Permitted to access host:** **No** (pure in-memory).
- **Status today:** Implemented and fixture-tested; heuristics are uncalibrated and must not
  be treated as hardware validation.

### 3.6 Boundary 6 — Phase 6 advisory policy [EXISTING]

- **Input contract:** `BatteryIntelligenceReport`, `UserPreferences`, `OperatingConstraints`,
  `PolicyThresholds`, optional caller-provided `PolicyState`; called by `evaluate_policy()`.
- **Output contract:** `PolicyEvaluationReport` with `PolicyDecision`, rejected actions,
  conflicts, stability/hysteresis/persistence state, evidence references, embedded Phase 5
  report, limitations/assumptions, `execution_performed=False`,
  `hardware_validated=False`.
- **Responsible module:** `batteryos.policy`.
- **Validation requirements:** Exact report type; config validation from R1.1 applies to
  reporting request path; evidence validity/quality gates; hard safety only reliable
  kernel-reported temperature/low battery; profile/action constraints; previous state
  status/staleness/profile checks; no unsupported action presented as applied.
- **Provenance requirements:** Preserve evidence references/provenance; non-kernel evidence
  cannot trigger hard safety; synthetic/low evidence leads to deferral or low-confidence
  advisory; fixture/replay must remain clearly non-live under proposed origin model.
- **Error/partial-data behavior:** Invalid/insufficient evidence defers (verify telemetry);
  unsupported actions/constraints defer with explicit rejected action/conflict; missing
  previous state skips hysteresis/persistence and notes it; no execution or fallback.
- **Permitted to access host:** **No**; no execution adapter or Phase 7 path.
- **Status today:** Implemented and fixture-tested; advisory only.

### 3.7 Boundary 7 — R1 reporting and serialization [EXISTING]

- **Input contract:** Explicit report request, benchmark manifest, `linux_telemetry_fixture`
  wrapper, optional explicit baseline runs, typed configuration; CLI reads explicit JSON files.
  Future host input must be converted to an explicit manifest/wrapper or a later approved host
  bridge/schema; R2.0 adds no live input mode.
- **Output contract:** `BatteryOSReport.to_dict()` and deterministic strict `report_to_json()`
  with invariant flags (`read_only=True`, `advisory_only=True`, `execution_performed=False`,
  `hardware_validated=False`), sections and overall status; CLI stdout report JSON, structured
  stderr errors, exit codes `0`/`2`/`1`.
- **Responsible module:** `batteryos.reporting`, `batteryos.cli.report_cli`.
- **Validation requirements:** R1.1 input/config/evidence validation; finite numbers, ranges,
  nested types, exact schema version; strict copy/immutability; strict JSON (`allow_nan=False`);
  no host/environment collection/timestamps; no mutation.
- **Provenance requirements:** `evidence_provenance` reflects supplied metadata only;
  current fields do not yet distinguish fixture replay from live host observation or carry
  freshness/session issues; these need a later schema extension decision. Never promote
  fixture/synthetic to host-observed; `hardware_validated=False`.
- **Error/partial-data behavior:** malformed request/config/evidence → deterministic
  `invalid_input` report; unsupported/unavailable sampling → `unavailable_evidence`; policy
  deferral → `deferred_evaluation`; missing/incomplete baseline/intelligence → partial; valid
  complete analysis → successful; CLI input errors exit `2`, unexpected internal failures exit
  `1`; ordinary user errors never print tracebacks.
- **Permitted to access host:** **No** (explicit files only; CLI reads only user-supplied
  paths).
- **Status today:** Implemented (R1/R1.1); no production host bridge, no live acquisition,
  and no hardware-validation claim.

## 4. Existing Versus Proposed Capability Matrix

| Capability | Verified existing implementation | Status today | R2.0 proposed design | Gap / gate |
| --- | --- | --- | --- | --- |
| Read-only acquisition protocol | `TelemetryAcquisition`, `verify_read_only_acquisition()`, `acquire_records()` | Implemented, fixture-only | Retain single read-only `acquire()` surface; proposed host adapter must pass verification | None for contract; host implementation absent |
| Bounded read-only file reader | `ReadOnlyAttributeReader` (`"rb"`, 4096-byte cap, UTF-8, regular files, path containment) | Implemented; host live gate disabled | Reuse for future host reads after allowlist validation | TOCTOU/symlink race hardening decision for host |
| Explicit source config | `LinuxSourceConfig`, `AcquisitionPolicy` | Implemented, single-root, USB-only, live disabled | Proposed `HostReadOnlySessionPolicy` with versioned allowlist, explicit resolved multi-root bindings | Multi-root/allowlist and eligibility extension required |
| USB battery acquisition | `LinuxUsbAcquisition`, `capture_once()`, `acquire_linux_telemetry()` | Implemented/tested with temporary fixture roots | Keep unchanged; no host expansion in Phase 4 without separate review | Real USB hardware unvalidated |
| Host built-in battery/AC/thermal allowlist | None | **Not implemented** | Narrow allowlist in §5; no enumeration/glob; explicit device bindings | Phase 2/4 USB-only rule conflicts with host platform devices |
| Unit conversion/mapping | `FieldMapping`, `KNOWN_UNIT_DIVISORS`, `convert_attribute_value()`, default mappings | Implemented; defaults unverified per driver | Declared units/divisors; no magnitude guessing; explicit verified overrides | `energy_full_design` naming, temp scales, thermal/backlight/CPU gaps |
| Phase 2 validation/normalization | `parse_raw_record()`, `validate_telemetry()`, `normalize_records()`, `evaluate_fixture_telemetry()` | Implemented, fixture-only | Retain as validation/normalization boundary | Host transport/provenance/thermal zone model decisions needed |
| Benchmark manifest/quality/analysis | Phase 1 `validate_run()`, `analyze_sampling()`, `assess_run_quality()`, `analyze_run()` | Implemented | Retain; proposed host manifest assembly from capture | No production Phase 4→manifest bridge today |
| Baseline engine | Phase 3 `build_baseline_dataset()`, `compare_run_to_baseline()`, reports | Implemented, fixture-tested | Retain; explicit real baseline runs only after authorization | Conditions/environment metadata may be missing; no real baseline |
| Phase 5 intelligence | `analyze_battery_run()`, conditions, runtime, anomalies, insights | Implemented, advisory, fixture-tested | Retain; provenance/confidence rules apply | Heuristics uncalibrated |
| Phase 6 policy | `evaluate_policy()`, profiles, constraints, stability | Implemented, advisory, `execution_performed=False` | Retain; advisory only; no execution adapter | Phase 7 absent; no persistence/clock |
| R1/R1.1 reporting | `analyze_report()`, `build_report_from_request()`, `report_to_json()`, `battery-report` | Implemented, explicit files only | Feed explicit manifest/wrapper or later approved host bridge; preserve strict JSON/semantics | No host capture/session/freshness/replay-origin schema |
| Fixture/replay capture format | `StaticFixtureAcquisition`, fixture wrappers, tests | Implemented via explicit JSON/temporary fixtures | Proposed immutable host snapshot fixture format for Stage B tests | Must remain distinct from live host observation |
| Legacy live telemetry path | `TelemetryCollector` + `sensors/`/`thermal/`/`settings/backlight`/`hardware.profile` | Implemented (existing `battery-d`) | **Explicitly excluded** from R2 host adapter; no fallback or import | Legacy enumeration/read paths outside Phase 4 provenance |
| Hardware validation | None (checklist/script only) | Not performed | Stage E only after separate explicit authorization | Never claimed by R2.0/R2.1 tests |
| Phase 7 execution/power control | None | Not implemented | Out of scope; no write/control interfaces in allowlist | Separate future milestone/approval |

## 5. Proposed Strict Read-Only Acquisition Allowlist

### 5.1 Allowlist rules

1. The allowlist is **explicit and versioned** (proposed ID
   `batteryos-linux-readonly-v1`). Every source binding names an explicit resolved device
   root and exact attribute paths; no wildcard, glob, directory iteration, device discovery,
   partition scanning, or automatic selection.
2. A path shown below as `/sys/class/.../<id>/...` is an operator-facing canonical interface
   pattern. Because class entries are commonly symlinks, the session binding must use the
   explicitly resolved device directory (or an equally explicit approved root) and preserve
   containment validation. `/sys/class` itself must not be used as a broad crawl root.
3. All listed virtual files are opened read-only (`"rb"` only) with the existing 4096-byte
   and UTF-8 limits, regular-file enforcement, path-segment validation, and `realpath`
   containment. No write-capable attribute is included. No interface may be opened with
   write/append/create flags or ioctl.
4. Each configured attribute is parsed strictly according to its declared type/unit; unknown,
   malformed, empty, unreadable or oversized content is explicit unavailable/invalid according
   to §10, never guessed, clamped to zero, or auto-scaled by magnitude.
5. The allowlist is intentionally smaller than the legacy sensor set. A source not listed
   here is **not approved** merely because a legacy reader can read it.
6. Allowlist entries marked **optional** may be absent on a given machine; absence must not
   stop unrelated optional sources, and must never trigger enumeration or a fallback probe.
7. Required at the session level: authorization/approval reference, explicit battery binding,
   valid timestamp, and at least one valid allowlisted battery reading for a meaningful sample.
   Individual attribute availability remains hardware-dependent; required baseline conditions
   are enforced later by Phase 3 and may fail honestly.

### 5.2 Battery source allowlist — explicit `power_supply` battery binding

Interface pattern: one explicitly bound, resolved `/sys/class/power_supply/<battery-id>/`
(or its resolved device root) per battery; `<battery-id>` is operator-supplied, never
discovered. Only the following file names may be bound. Every attribute is optional at the
hardware level; absence never triggers a different source or enumeration.

| Attribute file | Information / Phase 2 target | Requirement | Units / parsing | Missing / malformed / permission behavior | Privacy / read-only safety |
| --- | --- | --- | --- | --- | --- |
| `type` | Descriptor; verify binding role | Optional preflight (recommended required check) | Bounded UTF-8 text; expected `Battery` (case-normalized exact comparison); no guessing | Missing/unreadable → binding error or unavailable descriptor; mismatch → reject binding, no reads | Non-personal; read-only regular virtual file |
| `model_name` | Descriptive `DeviceIdentity.model` | Optional descriptor | Bounded UTF-8 text; sanitize/truncate; no serial parsing | Missing/empty → `None`; unreadable → unavailable descriptor | Could contain vendor/model text; never serial/unique ID; read-only |
| `capacity` | `battery_percent` | Optional battery metric | Integer/plain decimal percent; finite; range 0–100 | Missing/permission → unavailable; malformed/out-of-range → invalid field | Low; read-only |
| `energy_now` | `energy_now_wh` | Optional battery metric | Integer µWh; finite ≥0; divide by 1,000,000 → Wh | Missing/permission → unavailable; malformed/negative/non-finite → invalid | Low; read-only |
| `energy_full` | `energy_full_wh` | Optional battery metric | Integer µWh; finite ≥0; divide by 1,000,000 → Wh | Same as above | Low; read-only |
| `energy_full_design` | `energy_design_wh` | Optional battery metric | Integer µWh; finite ≥0; divide by 1,000,000 → Wh. **Bind explicitly**; Phase 4 default logical name is `energy_design`, not the kernel file name | Same as above; if absent, design energy unavailable (do not infer from charge unless a later explicit derivation is approved) | Low; read-only |
| `voltage_now` | `voltage_v` | Optional battery metric | Integer µV; finite ≥0; divide by 1,000,000 → V | Missing/permission → unavailable; malformed/negative/non-finite → invalid | Low; read-only |
| `current_now` | `current_a` | Optional battery metric | Integer µA; finite; divide by 1,000,000, take magnitude per Phase 2; preserve raw signed value in conversion metadata; direction via `status`/AC | Missing/permission → unavailable; malformed/non-finite → invalid; do not guess sign semantics beyond declared mapping | Low; read-only |
| `power_now` | `power_w` | Optional battery metric | Integer µW; finite ≥0; divide by 1,000,000 → W | Missing/permission → unavailable; malformed/negative/non-finite → invalid | Low; read-only. Optional V×I derivation only if explicitly enabled and labelled `calculated_estimate` |
| `temp` | `temperature_c` | Optional; choose at most one primary temperature source | Integer tenths °C is the default convention; driver-dependent. Declare unit/mapping explicitly; divide by 10 only when confirmed; range −40…150 °C | Missing/permission → unavailable; malformed/out-of-range → invalid; never auto-scale by magnitude | Low; read-only. If a thermal-zone source is primary, do not also bind battery `temp` to the same field |
| `status` | `charging` | Optional battery state | Bounded text mapped case-insensitively: `Charging`→true; `Discharging`/`Full`/`Not charging`→false; `Unknown`/empty→unavailable; other→invalid | Missing/permission → unavailable; unknown token → invalid (not inferred) | Low; read-only |
| `charge_now`, `charge_full`, `charge_full_design` | Supplementary charge only (`charge_now_uah`, `charge_full_uah`, `charge_design_uah`) | Optional supplementary metrics | Integer µAh; finite ≥0; preserve raw/unit/conversion metadata as Phase 4 supplementary observations | Missing/permission → unavailable; malformed/negative → invalid/warning; not fed into core battery fields automatically | Low; read-only; no automatic charge→energy conversion in this allowlist |
| `serial_number`, `uevent`, `device/*`, `subsystem/*`, `power/*`, `capacity_level`, `cycle_count`, `technology`, `manufacturer` | Excluded | Not allowlisted | — | Must not be read by host adapter | Excluded for privacy/identity or model-coverage reasons; `uevent` can expose serials/identifiers |

`battery_health_percent` has no reliable standard numeric kernel file in this allowlist. A
future derived policy may compute ratios from `energy_full`/`energy_full_design` with explicit
`calculated_estimate` provenance, but it must not be presented as a direct kernel health
reading. Multiple batteries are not combined automatically; this design covers one explicitly
bound battery unless a separate future multi-battery policy is approved.

### 5.3 AC power-supply allowlist — explicit second binding

| Attribute file / interface pattern | Information / target | Requirement | Units / parsing | Missing / malformed / permission behavior | Privacy / read-only safety |
| --- | --- | --- | --- | --- | --- |
| `/sys/class/power_supply/<ac-id>/online` | `ac_connected` boolean | Optional source; required only if AC state is desired for candidate/environment/baseline conditions | Bounded text; `1`→true, `0`→false; whitespace trimmed; other → invalid | Missing/permission → `ac_connected=None` (unavailable); malformed/other → invalid; never infer AC from charging state | Low; read-only |
| `/sys/class/power_supply/<ac-id>/type` | Descriptor; verify binding role | Optional preflight | Bounded text; expected explicit configured type (`Mains` or `USB` where verified); mismatch rejects binding | Missing/unreadable → descriptor unavailable; mismatch → no reads | Non-personal; read-only |
| `/sys/class/power_supply/<ac-id>/uevent` or other files | Excluded | Not allowlisted | — | Must not be read | Identity/extra metadata not needed for `online` |

An AC adapter is a separate device from the battery; the future adapter must support separate
explicit bindings or another explicitly approved multi-root design. Combining values from
multiple AC supplies requires an explicit future policy; no automatic "any online" aggregation
in this allowlist. If `ac_connected` is unavailable, it stays `None`/unknown; Phase 5 runtime
may warn/assume, Phase 6 hard safety requires known AC/charging state, and Phase 3 baseline
eligibility requires the condition unless explicitly waived. No value is invented.

### 5.4 Thermal source allowlist — one explicitly named primary thermal zone

Interface pattern: explicit `/sys/class/thermal/thermal_zone<N>/temp` (and optional `type`)
for an operator-named integer `<N>` only, bound to one primary `temperature_c` role. No
`thermal_zone*` glob, no discovery, no automatic hottest-zone selection, no hwmon/cooling-device
crawling in the initial allowlist.

| Attribute file / interface pattern | Information / target | Requirement | Units / parsing | Missing / malformed / permission behavior | Privacy / read-only safety |
| --- | --- | --- | --- | --- | --- |
| `/sys/class/thermal/thermal_zone<N>/type` | Descriptor/expected zone label | Optional preflight (recommended) | Bounded UTF-8 text; compare to configured expected label if supplied; no inference | Missing/unreadable → descriptor unavailable; mismatch → reject binding/no reads | Low/non-personal; read-only |
| `/sys/class/thermal/thermal_zone<N>/temp` | Primary `temperature_c` | Optional thermal source; mutually exclusive with battery `temp` as the single primary temperature mapping unless a future multi-zone model is approved | Bounded integer millidegrees Celsius; finite; divide by 1,000 to °C; validate −40…150 °C; declared unit must be explicit | Missing/permission → unavailable; malformed/non-finite/out-of-range → invalid; **never** auto-divide based on `abs(value) >= 1000` | Low; read-only |
| Any other `thermal_zone*`, `cooling_device*`, `hwmon*`, `mode`, `policy`, `cur_state` | Excluded/deferred | Not allowlisted in initial version | — | Must not be read by initial host adapter | Cooling/fan/policy files are control-adjacent or outside current data model; hwmon needs explicit per-chip review |

If a future milestone adds multiple thermal zones, it must define a new schema/version and
explicit aggregation rule; averaging or choosing "max" silently would alter Phase 5 semantics
and is not authorized here. Current Phase 2 normalization labels its normalized zone `"synthetic"`;
host integration must not mislabel a real zone with that name—this is a model extension gap.

### 5.5 Optional existing benchmark environment metadata

`benchmark.environment.collect_environment()` already uses fixed reads of `/proc/cpuinfo` and
`/proc/meminfo` and platform metadata. If a future authorized host session wants environment
metadata for benchmark/baseline conditions, this existing collector is the only allowed
environment path in the initial design; it must be independently included in session
authorization and marked as environment metadata, not telemetry samples.

| Interface | Existing extraction | Requirement | Parsing/privacy | Missing/malformed/permission | Read-only safety |
| --- | --- | --- | --- | --- | --- |
| `/proc/cpuinfo` | CPU model string only (`model name`/`hardware`/`processor` keys) | Optional environment | Existing parser only extracts model text; ignore other lines; no serial/identity collection | Missing/unreadable → `platform` fallback/None; no fatal | Read-only existing code; no writes |
| `/proc/meminfo` | `MemTotal` only (KiB → bytes) | Optional environment | Parse `MemTotal:` integer; no other fields | Missing/malformed → `None` | Read-only existing code |
| `platform` uname metadata | OS name/release/kernel/architecture | Optional environment | Existing library calls; no hostname/username | Unavailable → `None` | Read-only |

No arbitrary `/proc` file, `/proc/self`, process list, network interface, SSID, IP, hostname,
username, serial, or machine-id read is allowed. Environment metadata itself should not be
used to prove hardware compatibility.

### 5.6 Optional backlight source — deferred adapter support required

`backlight_percent` exists in the Phase 2 model and condition metadata, but the current Phase 4
single-attribute mapping cannot compute a ratio of two files. If a later milestone adds this
source, only the following exact files for an explicitly named backlight device are proposed:

| Interface pattern | Information / target | Requirement | Units / parsing | Missing / malformed / permission behavior | Privacy / read-only safety |
| --- | --- | --- | --- | --- | --- |
| `/sys/class/backlight/<backlight-id>/actual_brightness` | Numerator for `backlight_percent` | Optional; future computed-mapping extension only | Integer ≥0; finite; require `max_brightness` >0; percent = clamp/round(actual/max×100) only after validation | Missing/permission → unavailable; malformed/negative/zero-max → invalid; no fallback device search | Low; read-only; **do not read `brightness`**, which is write-capable |
| `/sys/class/backlight/<backlight-id>/max_brightness` | Denominator/validation | Required if actual brightness is used | Integer >0; finite | Invalid/missing → backlight unavailable/invalid; no guessing | Low; read-only |

Any other backlight device/files are excluded. No automatic backlight device selection or
enumeration. A future derived percentage must be labelled `calculated_estimate` (not direct
kernel observation) or follow a separately approved exact provenance rule; do not present it
as a raw brightness reading. This source is not available through current Phase 4 mappings
until that extension is designed and tested.

### 5.7 Deferred and explicitly excluded sources/interfaces

| Source/interface | Decision | Reason |
| --- | --- | --- |
| `/proc/stat`, `/proc/loadavg`, `/sys/devices/system/cpu/**/cpufreq/*` | Deferred; not in initial allowlist | CPU utilization requires stateful delta sampling; `/proc/stat` can exceed 4096-byte cap; cpufreq tree is broad/control-adjacent; needs separate bounded sampler and model review |
| `/sys/class/net/*`, wireless state, carrier/operstate | Deferred/excluded | Requires enumeration/symlink traversal and risks network/interface identifiers; no initial network telemetry requirement |
| `/sys/class/hwmon/**` | Deferred/excluded | Broad device tree; labels/scales vary; some chips expose control-adjacent channels; no explicit per-chip allowlist |
| `/sys/class/thermal/cooling_device*/**` | Excluded | Fan/thermal tuning-adjacent; not required for telemetry and outside current core model |
| `/sys/class/leds/**`, `/sys/class/powercap/**`, `/sys/kernel/**`, `/sys/firmware/**` | Excluded | Out of scope/control or firmware-adjacent |
| `/dev/**`, `/dev/input/**`, `/dev/usb/**`, `/dev/power/**` | Excluded | Device nodes; no device-node reads in this design |
| `/run/**`, `/var/run/**` | Excluded | Runtime/control sockets/state; no daemon/session control |
| `/sys/class/power_supply/<id>/charge_control_*`, `charge_behaviour`, `charge_type`, `wakeup*`, `online` for battery | Excluded | Charge-control/configuration/control-capable or non-telemetry; no writes/changes |
| `/sys/class/power_supply/<id>/brightness` or `leds/**/brightness` | Excluded | Write-capable attribute even if read is possible; use only allowed read-only brightness files in §5.6 |
| `/sys/class/thermal/thermal_zone<N>/mode`, `policy`, `cur_state` | Excluded | Thermal tuning/control-adjacent |
| `powerprofilesctl`, `systemctl`, `upower`, D-Bus, logind, any subprocess/pipeline | Excluded | No arbitrary command/subprocess/network/privilege; existing hardware profile gets no connection to R2 |
| `sensors/`, `thermal/manager.py`, `settings/backlight.py`, `power/**`, `boot/**`, `shell/**`, `apps/**`, `commands/**`, `batteryos.telemetry.collector` | Excluded from R2 host adapter | Legacy paths enumerate host trees or contain state-changing functionality; no import/fallback |
| `/proc/acpi/**`, `/sys/firmware/acpi/**`, `/sys/kernel/debug/**` | Excluded | Broad/privileged/kernel-debug; not needed for initial allowlist |
| Any path not explicitly listed in §§5.2–5.5 | Excluded | Allowlist is closed by default; operator must not add arbitrary paths without a new approved allowlist version |

### 5.8 Privacy and data-minimization rules

- Never collect hostname, username, user ID, home path, machine-id, boot ID, MAC address, IP
  address, SSID, serial number, UUID, device `uevent` identity fields, window/title/process
  lists, or unrelated files.
- Device identity is an operator-chosen opaque `device_id` (validated like existing Phase 2:
  no path separators, short identifier) plus optional vendor/model; it is never a serial.
  `model_name` is optional and bounded; no unique identifiers.
- Telemetry records store relative attribute names and allowlist/session labels, not absolute
  host paths. Capture/audit output that includes an absolute `source_root` must redact or keep
  it in an explicitly authorized local audit artifact, not in the portable report.
- Only allowlisted tiny attribute values (≤4096 bytes) may be read; raw text is truncated in
  error messages where existing conversion code does so; no general file-content capture.
- Reports preserve `hardware_validated=False`; privacy-sensitive metadata is not needed to
  establish provenance.

## 6. Data Contracts

All proposed schemas below are design contracts for a later milestone; none is implemented in
R2.0. Existing schemas remain unchanged.

### 6.1 Proposed session authorization/allowlist contract

```json
{
  "schema_version": 1,
  "allowlist_id": "batteryos-linux-readonly-v1",
  "allow_host_access": false,
  "approval_reference": null,
  "read_only": true,
  "bindings": [
    {
      "role": "battery",
      "device_id": "opaque-battery-id",
      "transport": "platform_host",
      "device_kind": "battery",
      "source_root": "/explicit/resolved/device/root",
      "expected_type": "Battery",
      "attributes": {
        "type": "type",
        "model_name": "model_name",
        "capacity": "capacity",
        "energy_now": "energy_now",
        "energy_full": "energy_full",
        "energy_design": "energy_full_design",
        "voltage_now": "voltage_now",
        "current_now": "current_now",
        "power_now": "power_now",
        "status": "status"
      }
    }
  ],
  "sampling_interval_seconds": 10.0,
  "freshness": {"max_sample_age_seconds": null},
  "provenance": {"origin": "live_host", "record_source": "kernel_reported"}
}
```

Contract rules: approval must be an explicit non-empty reference supplied only by the
authorized session; `allow_host_access` must be true for live access; `source_root` is explicit
and resolved (no wildcard/broad tree); `transport` is a proposed host transport value whose
Phase 2 eligibility handling is an unresolved decision; attributes are restricted to §5;
`freshness` must be explicitly defined for live use (null means do not claim freshness/age
evaluation; reporting must not invent it); no defaults enable live access; no absolute paths
are copied into portable telemetry records/reports.

### 6.2 Proposed host capture contract

The host capture extends the existing Phase 4 `AcquisitionCapture` concepts; existing field
names are retained where applicable and new fields are explicitly marked proposed:

| Field | Meaning | Status |
| --- | --- | --- |
| `scope`, `read_only` | Acquisition scope; read-only true | Existing analogue; host scope proposed |
| `host_access_approved`, `host_access_performed` | Whether policy approved session and whether host reads actually occurred | Existing first flag analogue; `host_access_performed` proposed |
| `allowlist_id`, `session_reference` | Versioned allowlist and authorized session reference (redact in portable output if policy requires) | Proposed |
| `source_provenance` / `origin` | Explicit live-host/derived provenance; fixture replay origin distinct | Existing class; origin proposed |
| `device_identity` / `source_bindings` | Opaque descriptor/role bindings; no serials | Existing `device`; multi-binding proposed |
| `timestamp`, `captured_at`, `freshness` | UTC capture timestamp, explicit age/freshness evaluation result | Timestamp existing; freshness proposed |
| `attributes` / `observations` / `supplementary` | Per-attribute state, raw text, converted value, conversion/derivation metadata | Existing Phase 4 analogues |
| `measurements` | Raw measurements for Phase 2 parser | Existing Phase 4 |
| `raw_records` | Phase 2 `RawTelemetryRecord` values | Existing Phase 4 |
| `issues` | Structured `TelemetryIssue`-style records with code/severity/path/message | Existing Phase 4 |
| `interrupted`, `partial` | Explicit snapshot interruption/partiality | Proposed |
| `hardware_observed`, `hardware_validated` | Observed-from-approved-host flag; validation always false | `hardware_observed` existing analogue; `hardware_validated=False` invariant |

Capture issues must be propagated into any future report bridge; otherwise a partial capture
could look complete after Phase 2 normalization. The exact report schema version/field
location is a later decision (§13).

### 6.3 Raw record / source metadata mapping

```text
RawTelemetryRecord
  device: DeviceIdentity(device_id, transport, device_kind, vendor_id?, product_id?, model?)
  timestamp: canonical UTC ISO-8601 string (or exact raw value for parser to judge)
  measurements: {allowlisted field name: raw value/text}
  source: {
    record_source: "<explicit class>",
    measurement_provenance: {field name: "<explicit class>"},
    acquisition: {
      backend, read_only: true, hardware_observed,
      source_provenance, conversions, supplementary, attribute_states,
      # Proposed, not current:
      origin, allowlist_id, captured_at, freshness, interrupted, issues
    }
  }
```

Existing Phase 2 normalization copies `source.acquisition` and explicit field provenance; it
does not infer host observation from the presence of a backend. Proposed fields require a
later schema-compatible extension. Raw values passed to Phase 2 must preserve invalid text so
Phase 2 emits `invalid`; no pre-clamping or zero-filling.

### 6.4 Host capture to benchmark manifest and report mapping (proposed)

A future fixture-first bridge must preserve the existing boundary contracts rather than
introduce a second telemetry representation:

| Manifest/report element | Existing source/contract | Proposed host mapping |
| --- | --- | --- |
| `schema_version`, `run_id`, `test_name`, `workload` | Phase 1 required manifest fields and `describe_workload()` | Caller/session supplies explicit run metadata; no automatic workload execution; `cpu-placeholder` remains metadata-only |
| `start_timestamp`, `end_timestamp` | Phase 1 validation | First/last valid sample timestamps or explicit run boundaries from host capture; no invented clock |
| `telemetry_samples` | Existing normalized Phase 2 samples | One per valid/partial snapshot; preserve `measurement_states`, `source`, `source.acquisition`; no zero filling |
| `initial_battery_state`, `final_battery_state` | Existing Phase 1 manifest and R1 fixture assembly | Copy first/last normalized battery state; remain `None` if unavailable |
| `configuration.telemetry_interval_seconds` | Explicit expected interval; Phase 1 sampling | Caller/session declares expected interval; never infer expected cadence from observed samples |
| `environment` | Phase 1 environment schema; existing `collect_environment()` optional | Explicit host session metadata from approved fixed environment collector or caller; never fabricated; absent fields warn/limit baseline conditions |
| `data_errors` | Existing Phase 1 manifest field | Proposed mapping for capture-level warnings/errors/interruption/freshness; exact schema/field mapping requires later approval; no silently dropped issues |
| R1 `evidence_provenance` | Existing supplied-metadata summary | Must preserve origin/class separation, capture session/allowlist ID (redacted as needed), freshness result, and `hardware_access_performed` truthfully; requires later R1 schema-version/extension decision |
| R1 flags | `read_only`, `advisory_only`, `execution_performed=False`, `hardware_validated=False` | Remain invariant; a future host report may set `hardware_access_performed`/observed flags only from an actual authorized adapter result, never from input metadata alone |

R1 request schema version 1 must not be silently overloaded with host-only fields. A future
host bridge should either emit an existing compatible manifest/wrapper for R1 or introduce a
clearly versioned host report extension after review.

## 7. Safety and Security Invariants

These invariants are mandatory for any later implementation. “Future check” means a test or
static check that must be added before live host validation.

| Invariant | Required behavior | Current basis | Future enforcement / test |
| --- | --- | --- | --- |
| Read-only access | Only bounded `open(..., "rb")`; no writes/append/create/truncate/ioctl/mmap-write | Phase 4 `ReadOnlyAttributeReader`; existing tests use fixture files | Static AST/pattern check rejects write modes and write APIs; monkeypatch/mocked tests fail on write attempts; fixture filesystem read-only tests |
| Explicitly enumerated sources | Only exact configured allowlist bindings/attributes; no discovery, glob, `iterdir`, `scandir`, `walk`, wildcard | Phase 4 config is explicit; legacy scans are excluded | AST check rejects enumeration calls in host adapter; tests assert zero reads for absent/unbound sources; allowlist version test |
| No sysfs/procfs/device/config writes | No write to any host tree, device node, or config file | Current Phase 4 has no write API | AST/import and mock-open checks; run host tests with non-root/read-only expectations; fail on any write-shaped call |
| No power-profile changes | No `powerprofilesctl set` or equivalent | Phase 6 advisory only; legacy module excluded | Forbid imports of `power`/`hardware.profile`/legacy control modules in host adapter; static scan |
| No brightness changes | No write to `brightness`; never open write-capable backlight file | Legacy `settings/backlight.py` excluded | Allowlist excludes `brightness`; AST test rejects `write_text`; read-only fixture tests verify only `actual_brightness`/`max_brightness` if later approved |
| No suspend/shutdown/reboot | No `systemctl`/logind/DBus/power action | Phase 6 advisory only; legacy `boot/` excluded | Forbid `subprocess`, `systemctl`, `boot` imports; static scan |
| No fan/thermal/governor tuning | No write to thermal/fan/cpufreq/governor controls | Current Phase 4 reads explicit files only; no control loop | Allowlist excludes cooling/cpufreq/mode/policy; static scan; no `os.sched_*`/sysfs writes |
| No systemd service/daemon installation | No unit files, service manager calls, autostart install | No service installer in core | Static scan for `systemctl`, unit paths, service writes; package changes reviewed |
| No kernel/bootloader/firmware interaction | No `/sys/firmware`, `/sys/kernel`, bootloader, module, EFI access | Excluded allowlist | Static scan and path fixtures reject these paths; no privileged reads |
| No network access | No socket/HTTP/DNS/network calls | Analysis/reporting packages pure; no network dependency | AST/import scan rejects `socket`, `urllib`, `http`, `requests`, network modules; no network in tests |
| No privilege escalation | Non-root operation; no sudo/setuid/capabilities/user namespaces/auth calls | Existing tools intend non-root reads | Run tests unprivileged; static scan for privilege APIs; host validation requires non-root |
| No arbitrary subprocess execution | No shell, subprocess, popen, command strings, pipelines | Phase 1–6/reporting no subprocess; legacy excluded | AST scan rejects `subprocess`/`os.system`/`popen`/shell wrappers; no `shutil.which` command invocation |
| No automatic fallback to legacy controls | No import/call of legacy controls or sensor collectors; errors stay errors | R1 separation; legacy modules out of scope | Forbidden-import/path tests in host adapter; tests simulate failures and assert no legacy import/call; no fallback branches |
| No automatic hardware probing beyond allowlist | No device discovery/enumeration/probing; explicit bindings only; no default `/sys` root | Phase 4 requires explicit config; live gate disabled | Tests use only synthetic fixture roots; static scan rejects glob/glob modules in host adapter; allowlist validation tests |
| Provenance non-promotion | Synthetic/fixture never becomes host-observed; unknown never promoted; derived/estimated labelled; hardware_validated false | Phase 2 defaults synthetic; Phase 4 gate; R1 provenance; R1.1 test | Regression tests for label propagation through normalization/manifest/Phase5/Phase6/R1; reject metadata-only host claim; `hardware_validated` invariant |
| No data fabrication | Missing stays `None`; no zero fill, synthetic history, invented measurement, automatic timestamps, or expected cadence | Existing Phase 1–6/R1 behavior | Property/fixture tests for missing/invalid values and empty captures; review of every default |
| Bounded resource use | Finite record/attribute/file limits; bounded raw text; no unbounded recursion/log growth; no arbitrary large reads | Phase 4 4096-byte cap; R1.1 finite/deep-input hardening | Oversized/UTF-8/deep-JSON tests; test caps for host adapter; report size tests; no unbounded logging |

### 7.1 Enforcement layers for a later implementation

- **Construction:** Proposed host adapter exposes only `acquire()`; policy/config constructors
  default live access off; no host paths or roots unless explicitly bound; no legacy imports.
- **Runtime validation:** Existing `AcquisitionPolicy.host_access_approved()` plus proposed
  allowlist validation; existing path containment/size/encoding rules; reject unknown attributes
  before any read; reject broad roots; no automatic retry on other paths/devices.
- **Operating-system hygiene:** Run non-root; do not install services; no writes; no network;
  no subprocess. Future host adapter should consider `O_RDONLY`, `O_CLOEXEC`, `O_NOFOLLOW`
  and descriptor-based `fstat`/post-open checks to reduce symlink/TOCTOU risk; current reader
  uses `realpath`/`stat` then `open("rb")`, so that hardening is a decision item.
- **Static checks:** AST/import scan over the proposed host adapter and its transitive imports
  (except explicitly reviewed existing read-only primitives) for forbidden modules/calls,
  write modes, enumeration methods, path literals outside the allowlist, and legacy imports.
- **Behavioral tests:** Fixture-only file systems with mocked permissions/symlinks/special
  files verify rejection and zero fallback. Tests must never default to `/sys`, `/proc`,
  `/dev`, `/run`, or the user's real device.
- **Review gates:** Any allowlist expansion, Phase 2 eligibility/provenance change, Phase 4
  multi-root change, R1 schema change, or host validation stage requires explicit design review
  and user authorization; none is implicit in a general “run tests” command.

## 8. Threat Model

| Threat / failure | Vector or scenario | Impact if unmitigated | Required controls | Verification |
| --- | --- | --- | --- | --- |
| Malformed telemetry | Garbage text, exponents/hex, `NaN`/`inf`, negative values, wrong type, booleans as numbers, overflow, truncated line | Coerced/garbage metrics or crash; misleading analysis | Strict Phase 4 conversion/Phase 2 parser; valid/unavailable/invalid states; range checks; no coercion/zero fill; bounded raw text | Unit/adversarial fixtures for every field and unit; Phase 2 invalid → `invalid_input`, skip Phase 5/6 |
| Unexpected file contents | Multiline text, whitespace tricks, invalid UTF-8, NUL bytes, oversized file (>4096), unexpected status words | Parser confusion, oversized allocations, hidden invalid values | 4096-byte cap; strict UTF-8; exact parser regex/mappings; bounded text; invalid/unavailable; no regex catastrophic backtracking | Oversized/encoding/fuzz fixtures; assert rejection and bounded report/error text |
| Missing permissions | Non-root EACCES/EPERM on one or all allowlisted files | Abort all telemetry or silent zero/None ambiguity | Structured `attribute.unreadable` issue; field unavailable; no privilege escalation/root retry; explicit partial/unavailable report; other optional sources may continue | Mocked/monkeypatched permission tests; host Stage E non-root permission check |
| Symlink/path risks | `..`, absolute path, backslash, NUL, path segment tricks, symlink escape, class symlink resolution, FIFO/device/directory, TOCTOU race | Reading arbitrary files/devices or path outside approved root | Explicit resolved bindings; segment validation; `realpath` containment; regular-file check; `open("rb")`; reject unknown roots; consider `O_NOFOLLOW`/fd-based checks; no broad `/sys/class` root | Unit tests for every path vector; symlink escape mocked and Linux symlink test; adversarial fixture tests |
| Stale readings | Old timestamp, delayed sampler, clock backwards/jump, replayed fixture presented as current, timezone/naive timestamp | Outdated data used as current; wrong recommendations | Proposed host freshness policy with explicit `captured_at`, age/interval; reject/warn/defer stale; preserve raw timestamp; no invented clock; R1 deterministic/no wall clock | Timestamp/freshness fixtures; assert stale status and no silent refresh; monotonic/clock-change cases |
| Inconsistent units | Temp tenths vs millidegrees, µWh vs mWh vs Ah, signed current, energy vs charge, unknown driver convention | Orders-of-magnitude errors; unsafe policy thresholds | Declared `FieldMapping` units/divisors; known-unit validation; unverified pair warning; explicit verified override; no magnitude auto-scaling; range checks | Unit/mapping tests; unknown pair tests; legacy heuristic regression test forbids auto-divide |
| Maliciously large inputs | Oversized attribute, huge JSON/evidence, deeply nested JSON, enormous integers, huge sample/field maps, giant error/raw text | Memory/CPU denial, crash/traceback, unusable report | Attribute cap; recursive finite/overflow validation (R1.1); JSON recursion handling; future host record/field/sample caps; bounded error snippets; no unbounded logging | Oversized/deep JSON/huge-number fixtures; timing/resource sanity; assert structured error not traceback |
| Misleading provenance | Fixture labelled `kernel_reported`; metadata-only hardware claim; synthetic default overwritten; derived/estimated treated as observed; mixed/unknown promoted; replay claimed as live | False hardware observation claims; wrong safety/evidence gates; invalid policy confidence | Explicit provenance classes; approval-gated host reads; R1 metadata-only note; proposed origin/replay distinction; synthetic wins; mixed/unknown conservative; `hardware_validated=False`; no caller override without approved adapter | Provenance non-promotion tests through Phase 2→R1; reject metadata-only live claim; test fixture replay cannot set hardware_observed |
| Default-enabled/unauthorized access | Live flag accidentally true, empty approval, broad root, hidden fallback path, operator confusion | Host read without authorization | Default false; require flag + non-empty approval reference; versioned allowlist; explicit bindings; no fallback/default `/sys` root; audit session reference | Tests for default/empty/partial policy; scan for host paths/default roots; review gate |
| Legacy control fallback | Adapter imports legacy sensor/control module or invokes subprocess/powerprofilesctl/systemctl | Unintended writes/controls; outside Phase 6 | Forbidden-import/static checks; no legacy path fallback; host adapter isolated from legacy modules | AST/import tests; failure injection asserts no fallback/import; package review |
| Privacy leakage | Serial/uevent/hostname/user/MAC/SSID/IP/absolute path or raw personal data in report/log | User privacy harm | Closed allowlist excludes identity/network files; opaque device ID; relative names; redact/avoid absolute paths; bounded raw text; no environment identity collection | Privacy fixture tests; report scan for forbidden identity fields; privacy review before Stage E |
| Resource exhaustion / repeated access | High-frequency polling, repeated file reads, unbounded logs, long-lived daemon | Host load; power overhead; log growth | One snapshot per `acquire()`; caller owns explicit scheduling; duration/output limits; no daemon install/background loop; bounded logs | Simulation/fixture cadence tests; no live daemon; Stage E monitors only approved session |
| Uncontrolled TOCTOU/race | File replaced or symlink changed between validation and open | Read outside approved root or unexpected content | Minimize checks-to-open window; consider `O_NOFOLLOW`/descriptor `fstat`; require regular file; revalidate after open; host validation review | Mocked race tests; static review of open path; Stage E controlled host |
| Misconfiguration/override | Operator supplies broad root, wrong expected type, unverified unit override, invalid policy | Over-broad read or wrong interpretation | Reject broad roots, unknown paths, type mismatches; explicit unit verification; show warnings for unverified conversions; never auto-enable | Config rejection tests; allowlist/negative tests; review checklist |
| Log/report injection | Raw text or error text contains control characters/markup; huge repeated warning lines | Malformed logs/report readability; terminal injection | Bounded raw text, JSON encoding (`ensure_ascii=True` in R1), escape/validate strings, cap repeated warnings; no shell/log interpolation | Adversarial string/control-character fixtures; JSON parse and output bounds |

## 9. Provenance and Confidence Model

### 9.1 Required provenance distinctions

R2.0 requires future telemetry to distinguish the following concepts. The table names the
current representation honestly; the proposed origin distinction is **not implemented** and
must be designed before live host validation.

| R2 term | Meaning | Current representation / behavior | Required R2 rule / prohibited inference |
| --- | --- | --- | --- |
| **Synthetic** | Generated values with no host origin (tests, simulations, generated fixtures) | `synthetic_fixture` default in Phase 2/4 fixture paths; Phase 3 synthetic wins; Phase 5 caps evidence `low` | Never host-observed; never hardware-validated; synthetic must remain visible through every boundary |
| **Fixture** | Recorded/replayed snapshot from an earlier capture, including a Linux snapshot used in tests | Current normalization has no `fixture` class; a snapshot may be represented as `synthetic_fixture` or, if metadata claims it, `kernel_reported` | Proposed separate origin/replay marker (`origin="fixture"` or equivalent) required; replay must **not** set `host_observed_in_current_run` or `hardware_access_performed`; preserve original capture metadata but label replay |
| **Host-observed** | Direct value read during an explicitly approved live session from an allowlisted host interface | `kernel_reported` class; Phase 4 sets `hardware_observed=True` only for approved direct `kernel_reported`; R1 `hardware_observed` reflects supplied metadata only | Only an authorized live allowlisted adapter result may claim this; still not `hardware_validated`; metadata alone is insufficient after origin model is added |
| **Estimated** | Aggregate/model-derived value from observations over time or inference (e.g., average power from energy/time, runtime hours, capacity ratios) | `calculated_estimate` in Phase 3/4/5; method/assumptions/limitations recorded | Always labelled estimate with method/assumptions; never counted as direct observation or hard-safety evidence; never claim guaranteed runtime |
| **Derived** | Deterministic arithmetic from values in the same snapshot (e.g., `power_w = voltage_v × current_a`; future backlight percentage) | `calculated_estimate` with `derived: true`/method metadata in Phase 4; may make aggregate class `mixed` when combined with kernel fields | Preserve derivation inputs/method; never label as directly observed; aggregate provenance must stay conservative; proposed fields may separate derived/estimated sub-kinds |
| **Unknown** | Missing, ambiguous, unrecognized, or conflicting provenance metadata | `unknown` in Phase 3/5/reporting; `mixed` for conflicting classes; unavailable values are `None` | Never promote to host-observed or synthetic automatically; missing provenance is not permission to infer; report limitations explicitly |
| **Mixed** (existing class) | Multiple provenance classes present across fields/samples | Phase 3 `classify_measurement()` returns `mixed` unless synthetic wins or all values share kernel/estimate; non-kernel evidence cannot trigger hard safety | Preserve conservative behavior; do not “majority vote” into `kernel_reported`; keep per-field provenance visible |
| **Unavailable** (state) | Value absent or rejected as invalid | `None` + `valid`/`unavailable`/`invalid` states; missing values never zero-filled | Not a provenance class; preserve absence and invalid state separately; invalid is not silently downgraded to unavailable |

No confidence value or calibration is invented by R2.0. Existing `confidence`/evidence-quality
levels are deterministic classifications, not probabilities or validated accuracy estimates.

### 9.2 Non-promotion invariants

1. Synthetic or fixture/replay evidence must never become host-observed through parsing,
   normalization, benchmark assembly, baseline classification, intelligence, policy, report
   assembly, or JSON serialization.
2. `hardware_observed` must not be derived solely from caller-supplied metadata once the R2
   origin model exists; it must require an approved live adapter result and evidence that the
   value came from an allowlisted read in the current session.
3. `hardware_validated` remains `False` in R1 and through R2.0/R2.1; observing a value does not
   validate hardware compatibility, calibration, or battery health.
4. Missing provenance remains `unknown`; missing measurements remain `None`; a missing field
   must not make the record look synthetic, kernel-reported, or healthy.
5. Derived/estimated values must never satisfy a direct-observation/hard-safety requirement.
   Existing Phase 6 hard safety requires reliable `kernel_reported` evidence; keep that gate.
6. Mixed provenance and any synthetic presence must remain conservative: Phase 3 synthetic
   wins, Phase 5 non-kernel caps evidence quality, Phase 6 cannot promote to hardware.
7. A fixture snapshot's original metadata may say `kernel_reported` (it described an earlier
   capture), but a replay in the current session must be identified as a fixture/replay and
   must not be used as proof of current host observation.

### 9.3 Propagation rules

| Element | Host adapter responsibility | Validation/normalization/reporting propagation | Rules / failure handling |
| --- | --- | --- | --- |
| **Timestamps** | Capture wall-clock UTC ISO-8601 at snapshot time with an explicit clock/provider; record raw/clock metadata and capture time; no timestamp fallback | Phase 2 parses/validates; normalized samples carry UTC `Z`; manifest start/end and sample timestamps; R1 preserves raw manifest/timestamps; duration derived from boundaries | Missing/invalid timestamp is an error and no complete record is emitted (existing Phase 4 behavior); duplicates/non-monotonic are errors; naive timestamp warning treated as UTC (existing parser) but host adapter should emit explicit UTC; stale/freshness checked in proposed host layer only; R1 never generates timestamps |
| **Sampling interval** | Caller/session declares expected `sampling_interval_seconds`; scheduling is external to adapter | Benchmark `configuration.telemetry_interval_seconds`; Phase 1 `analyze_sampling()` computes actual intervals/jitter/gaps; Phase 3 condition `sampling_interval_seconds`; report sampling section | Never infer expected cadence from average observed interval; missing expected interval means sampling sufficiency unknown/insufficient; no automatic polling loop or daemon installation in adapter |
| **Source identifiers** | Operator-chosen opaque `device_id`; transport/device_kind; allowlist ID/session reference; relative attribute names; optional non-unique model | Phase 2 source block/normalized source; manifest sample source; baseline conditions `device_id`/`device_kind`/`record_source`; R1 provenance; capture audit | No absolute host paths, serial numbers, uevent identity fields, hostname, username, MAC/SSID/IP in telemetry/report; relative attribute names only in records; redact session/approval reference if policy requires |
| **Missing metrics** | Omit unavailable attributes or pass exact invalid raw values; never zero-fill or synthesize | Phase 2 explicit unavailable/invalid; `measurement_states`; normalized `None`; Phase 1 missing-data percentage; Phase 3 missing-data eligibility; Phase 5 evidence quality/runtime; Phase 6 deferral | Optional missing fields do not by themselves make structural record invalid; invalid readings do; missing required baseline conditions exclude/waive explicitly; missing data remains visible in warnings/limitations |
| **Confidence** | Do not invent confidence; preserve provenance and evidence completeness; do not label unverified thresholds/calibration | Phase 5 deterministic evidence quality/runtime/condition confidence; Phase 6 confidence/evidence refs; R1 preserves reports/warnings; no statistical CI claim | Only kernel-reported + sufficient quality/data can reach high evidence; synthetic/fixture/replay caps low/insufficient; derived/estimated degradation; thresholds uncalibrated until separate validation; hardware_validated remains false |
| **Capture issues** | Preserve per-attribute/failed/interrupted/freshness issues; do not drop | Proposed propagation into manifest `data_errors`/host metadata or new report section; existing R1 validation_results/warnings if represented in manifest | If issues are not propagated, a partial capture could look complete; exact bridge schema is a prerequisite decision before R2.1 live code |

### 9.4 Aggregate provenance cautions for the future host adapter

- Current Phase 3 classification uses supplied metadata across all values. If a host record
  mixes direct `kernel_reported` fields with a Phase 4 derived power field labelled
  `calculated_estimate`, the aggregate can become `mixed` (not `kernel_reported`). This is
  conservative and may disable Phase 6 hard-safety checks and cap evidence quality. R2.0 does
  not change that rule. If a later milestone wants field-level safety while retaining direct
  observations, it needs a separately reviewed provenance/aggregation design and tests.
- Directly reading a host file does not make a derived value observed. For example, deriving
  power from voltage × current remains `calculated_estimate`/derived with method metadata;
  deriving battery percent from energy/charge ratios is not part of the initial allowlist.
- If any field/sample is synthetic, baseline classification must keep synthetic precedence; a
  host session must never mix synthetic samples into a candidate/baseline run and label it
  host-observed.
- `hardware_observed`/observed origin is a claim about the current acquisition source, while
  `hardware_validated` is a separate, always-false validation claim in this milestone.
- Reports should expose unknown/mixed/derived provenance rather than collapsing them to a
  binary "real/fake" flag; preserve the existing phase report fields and limitations.

## 10. Failure Behavior Matrix

Existing R1 status semantics remain: `invalid_input` (malformed candidate/evidence or Phase 2
invalid), `unavailable_evidence` (valid but insufficient sampling/zero usable samples),
`deferred_evaluation` (policy deferral), `partial_analysis` (valid advisory result with
missing/incomplete baseline/intelligence or warnings), `successful_analysis` (complete valid
advisory result). CLI exits `0` for successful/partial/deferred, `2` for invalid/unavailable or
input errors, `1` for unexpected internal failures. Current R1 CLI has no live mode; a future
host CLI must preserve this separation.

The host adapter column is proposed; existing Phase 4 behavior is noted where it already
supplies a primitive. “Stop” means no complete record/analysis for the affected snapshot;
“continue” means unrelated optional fields/snapshots may proceed with explicit warnings.

| Failure | Detection | Proposed host adapter behavior | Downstream pipeline behavior | Report / exit / safe outcome | Never |
| --- | --- | --- | --- | --- | --- |
| Missing telemetry source | Explicit binding file missing (`FileNotFoundError`) or optional binding absent | `attribute.missing` warning; field unavailable; continue other allowlisted fields; if no usable battery metric, mark capture unusable/partial (not fabricated) | Phase 2 missing → `None`/unavailable; Phase 1 missing-data; Phase 5 incomplete/insufficient; Phase 3 condition/eligibility may fail | Missing visible in validation/warnings; report `invalid_input` if no usable candidate/sampling, otherwise partial/deferred; exit `2` for unavailable/invalid, `0` for valid partial/deferred | Never enumerate/fallback to another device or read legacy sensor; never zero-fill; never treat missing as 0%/healthy |
| Permission denied | `PermissionError` / EACCES on stat or read | `attribute.unreadable` error; field unavailable; stop affected binding; no retry as root; preserve other optional fields consistent with policy | Phase 2 missing value; if candidate invalid/insufficient, Phase 5/6 limited/deferred | Structured issue in capture/proposed report; user can see permission limitation; no traceback; exit `2` if invalid/unavailable, `0` if valid partial/deferred | Never escalate privileges, silently ignore as healthy, or read another path |
| Unsupported hardware/no allowlisted attributes | Explicit binding validation fails (`type` mismatch, missing all mapped attrs) | Reject binding or return capture with no valid battery metrics; `configuration`/`attribute` issues; no discovery | Phase 2 no usable battery fields → sampling/integrity insufficient; no baseline/ policy fabrication | `unavailable_evidence`/`invalid_input` or partial per actual issues; exit `2`; explicit unsupported/missing limitation | Never invent capabilities, compatibility, or alternate defaults; no probe beyond allowlist |
| Malformed value | Strict conversion/parser rejects text/type/range (`invalid_number`, `invalid_type`, `out_of_range`, `invalid_value`) | Preserve bounded raw text in issue/parse metadata; mark field invalid; do not clamp/coerce; capture has error issue | Phase 2 invalid field makes candidate Phase 2 invalid; R1 treats candidate invalid as `invalid_input` and skips Phase 5/6 | Deterministic invalid report preserving issues; exit `2`; no traceback | Never coerce `"abc"`/`NaN`/boolean/negative to 0, silently clamp, or hide invalid field |
| Invalid units/mapping | Mapping validation before read (`mapping.invalid_*`, `mapping.conversion_unverified`) | Reject contradictory divisor/unknown mapping before any read; if unverified unit warning, require explicit verified override before live use; mark unavailable if not configured | If field unavailable, Phase 2/5/6 degrade or defer; no incorrect converted value enters phases | Issue/warning preserved; invalid mapping → invalid input; unverified conversion cannot silently pass live review; exit per status | Never guess temp scale by magnitude or auto-convert charge to energy without explicit approved derivation |
| Stale measurement | Proposed host freshness calculation (`captured_at`/age vs explicit policy); clock jump/replay | Mark stale issue/freshness metadata; do not refresh automatically; reject or warn/defer according to explicit policy; preserve original timestamp | R1 remains deterministic and does not check wall clock; stale metadata must be propagated or snapshot excluded/marked invalid/partial | Explicit stale limitation/deferral, no reported fresh value; exit per resulting report (`0` partial/deferred or `2` invalid/unavailable); host policy decision required | Never reset timestamp to now, hide stale age, or treat stale as current |
| Partial telemetry | Some optional attrs missing/invalid while timestamp and some battery metrics valid, no invalid fields (invalid fields make Phase2 invalid) | Continue with unavailable fields; emit per-field warnings; do not fill missing metrics; mark partial if interruption | Phase 1 quality/missing-data; Phase 5 partial/insufficient; Phase 3 may fail eligibility; Phase 6 may defer | Partial report with warnings; exit `0` if valid partial/deferred, `2` if unavailable/invalid; preserve missing as `None` | Never synthesize missing fields, force baseline eligibility, or call partial data complete |
| Conflicting readings | `charging=true` with `ac=false`; energy rises while discharging; `energy_now > energy_full`; conflicting multi-source values | Preserve both values and emit warning; do not choose silently; hard safety only reliable kernel evidence; aggregate provenance conservative | Phase 1/2 warnings; Phase 3/5 anomalies/limitations; Phase 6 hard safety rules/conflict resolution | Warnings/limitations and policy deferral/caution as applicable; no execution; exit per status | Never resolve conflict by fabricating average/one source; never use non-kernel/derived conflict for hard safety |

| Failure | Detection | Proposed host adapter behavior | Downstream pipeline behavior | Report / exit / safe outcome | Never |
| --- | --- | --- | --- | --- | --- |
| Interrupted acquisition | Signal/exception between reads; incomplete snapshot marker; timestamp provider failure | Stop snapshot; preserve collected issues/partial raw values only as explicitly incomplete; no complete record unless adapter defines a complete partial record; no invention | A future host bridge must not present interrupted capture as complete validation; invalid/partial according to explicit status; no baseline/policy from incomplete data | Structured interruption issue; invalid/unavailable or deferred; no traceback; exit `2` for invalid/unavailable or `1` only for unexpected uncaught internal failure | Never continue as if complete, reuse previous values, or fill timestamp |
| Unexpected adapter error | Uncaught exception at boundary (I/O, implementation bug, resource) | Catch only at explicit adapter boundary and convert to structured `acquisition.failed`-style error with type/message; no host retry/fallback; protect report from raw traceback | Future host bridge marks input/evidence unavailable/invalid; unexpected exceptions outside boundary remain internal failures (`1`) | Structured JSON error/report limitation; exit `2` for expected input/evidence failure, `1` for unexpected internal failure; no crash traceback to user | Never print stack trace as normal output or fall back to legacy |
| Missing timestamp/provider failure | Existing Phase 4 `timestamp.provider_failed` / `timestamp.invalid`; new host timestamp invalid | Emit error and no complete `RawTelemetryRecord` (existing Phase 4 behavior); do not substitute current time silently | Phase 2 cannot get valid record if none produced; if malformed record supplied, timestamp error → invalid | Invalid/unavailable report; exit `2`; explicit timestamp error | Never auto-generate timestamp in R1 or hide provider failure |
| Duplicate/non-monotonic timestamps | Phase 2 validation checks; proposed host sequence validation | Report error issue; do not reorder or drop to make valid; caller may fix scheduling/capture metadata explicitly | Phase 2 invalid/sampling insufficient; Phase 1 sampling warnings/errors; no silent sort | Invalid/unavailable or partial per pipeline; sampling limitations visible; exit per status | Never sort/rewrite timestamps or interpolate samples |
| Missing/invalid baseline | No baseline supplied; invalid baseline manifest/fixture; insufficient eligible baseline | Host same as existing explicit baseline flow; no baseline auto-created | Phase 3 unavailable/invalid/insufficient; `baseline_analysis.complete=False`; comparison unavailable/inconclusive; R1 partial/invalid accordingly | Partial/unavailable/invalid report with explicit baseline reason; exit `0` if valid partial with recommendation, `2` if invalid/unavailable; no fabricated baseline | Never synthesize a baseline from candidate or reuse unapproved data |
| Oversized/encoding/path rejection | 4096-byte cap, UTF-8 decode, path validation, regular-file check | Structured issue; field unavailable/invalid; stop that binding; no alternate path | Missing/invalid field downstream as above | Invalid/unavailable/partial report; no traceback; exit per status | Never truncate and use partial number, decode with replacement, or follow outside path |
| Candidate invalid/Phase 2 invalid | Phase 1 or Phase 2 validation errors | Host adapter/session reports issues; R1 `prepare_evidence`/pipeline detects invalid | R1 `invalid_input`; Phase 5/6 skipped; policy not evaluated; baseline may still report exclusions | Report `invalid_input` printed (stdout for CLI file/report path); CLI exit `2`; no analysis claim | Never promote invalid candidate to valid or evaluate policy on it |
| Policy evidence/constraint deferral | Phase 5 insufficient/invalid; Phase 6 hard/evidence/constraint gates | Host has no special bypass; policies remain advisory | Phase 6 deferred with reasons/rejected actions/conflicts; no execution | `deferred_evaluation` (exit `0` from CLI); explicit limitations | Never bypass constraints, force recommendation, or execute action |
| Unexpected internal failure outside adapter | Bug in analysis/reporting or unexpected runtime exception | Not converted to input error; propagate to top-level handler | CLI structured `report processing failed: ...`; no report stdout | Exit `1`; no traceback exposed for ordinary errors; distinguish from input/evidence exit `2` | Never classify internal bug as valid data or silently continue |

### 10.1 Stop, continue, and defer guidance

- **Stop a snapshot/candidate:** missing or invalid timestamp, path/permission/oversize/path
  rejection on a required binding, interrupted acquisition, malformed value in a field that
  makes the record invalid, or unexpected adapter failure. Preserve structured issues and never
  fabricate a complete record.
- **Continue with warnings:** unavailable optional fields/attributes, unsupported optional
  sensors, partial telemetry with valid timestamp and no invalid fields, permission denied on
  an optional source when at least one meaningful battery reading and explicit warnings exist.
  Missing fields stay `None`; warnings/limitations propagate.
- **Defer analysis/decision:** insufficient sampling/sample count/missing data, missing
  runtime/condition inputs, mixed/estimated/unknown provenance, invalid/insufficient evidence
  gates, missing baseline conditions, or unresolved conflicts. Phase 5 reports insufficiency
  and Phase 6 defers with reasons; no execution or guess.
- **Do not proceed to live validation:** any unresolved allowlist/provenance/eligibility/schema
  decision or failed static/adversarial test blocks Stage E until separately reviewed.

## 11. Future Testing Strategy

This strategy applies to subsequent implementation milestones, not R2.0. No test may access
real host interfaces unless it is part of the separately authorized Stage E.

### Stage A — Unit tests with synthetic values

- Test proposed session/allowlist validation with synthetic configs: explicit bindings,
  closed attribute set, unknown keys/roots, wildcard/broad root rejection, default-disabled
  gate, missing/empty approval reference, provenance/origin rules.
- Test proposed read-only adapter against temporary fixture directories and mocked OS calls;
  parsers for numeric/status/flag/unit conversions; every range/missing/invalid/permission/
  oversize/encoding path; no real `/sys`/`/proc` literals used as test roots.
- Test immutable input/copy behavior, no mutation, deterministic records/output; timestamp
  provider injection; unsupported hardware and no-fallback behavior.
- Add contract tests for `acquire()`-only surface and `verify_read_only_acquisition()`.
- Ensure tests use only synthetic values; no hardware claims.

### Stage B — Fixture tests with representative Linux telemetry snapshots

- Add an explicit, immutable fixture snapshot format (proposed; not existing) representing a
  documented Linux session: resolved battery root/attrs, AC binding, optional primary thermal
  zone, optional environment metadata, session/allowlist metadata, original timestamps, and
  explicitly labeled `origin="fixture"`/replay metadata.
- Test representative combinations using synthetic fixture trees/files only:
  - full battery energy fields + AC online + status;
  - percent-only battery or energy/charge-only variants;
  - missing optional files, missing AC, missing thermal, missing design/full fields;
  - permission-denied, empty, malformed, oversized, and out-of-range files;
  - multiple snapshots, cadence gaps, duplicate/non-monotonic timestamps, stale capture.
- Verify the full fixture-first path: fixture -> proposed adapter (no host) -> Phase 2 ->
  benchmark manifest -> Phase 1/3 -> Phase 5 -> Phase 6 -> R1 report/`report_to_json`;
  assert deterministic JSON, provenance, limitations, `execution_performed=False`, and
  `hardware_validated=False`.
- Assert fixture/replay data is never labeled host-observed or hardware-validated, even if
  original capture metadata recorded kernel values.
- Store no real host snapshot from this workspace; future Stage B fixtures must be approved,
  sanitized synthetic snapshots, not live reads performed in R2.0.

### Stage C — Adversarial tests

- Malformed/malicious content: random/invalid UTF-8, NUL/control chars, multiline/whitespace
  tricks, exponents/hex/words, `NaN`/infinity, huge integers/decimals, negative/clamped values,
  wrong booleans, unknown status words, oversized files, empty files.
- Path/link attacks: `..`, absolute paths, backslashes, drive-like prefixes, NUL, deep paths,
  symlink escapes, symlink inside root to outside, directories/FIFOs/device nodes, mocked
  TOCTOU replacement between stat and open.
- Policy/config attacks: disabled gate, empty approval, broad `/sys` root, wildcard/glob,
  unknown allowlist version, mismatched device `type`, unverified unit/divisor, duplicate
  bindings, conflicting primary temperature mappings.
- Data-flow attacks: huge/deep JSON, non-finite evidence, unknown fields/non-string keys,
  misleading `kernel_reported` metadata on synthetic/replay, mixed provenance, conflicting
  power states, huge sample counts/strings, repeated warnings/report growth.
- Assertions: fail closed, structured issues, no traceback, bounded output, no host/legacy
  fallback, no zero-fill/promotion, deterministic result.

### Stage D — Static safety checks for forbidden imports, writes, commands and legacy access

Add automated repository checks (unittest/script, standard library only) over the proposed host
adapter and any changed reporting/CLI path:

- **Forbidden imports/modules:** `subprocess`, `os.system`/`popen`, `pty`, `shlex` command
  execution, `socket`, `ssl`, `http`, `urllib`, `requests`, `ftplib`, `smtplib`, `ctypes`,
  `multiprocessing`, `asyncio` network, `dbus`, `pyudev`, legacy `power/`, `thermal/`,
  `settings/`, `boot/`, `shell/`, `ui/`, `apps/`, `commands/`, `system/`, `sensors/`,
  `batteryos.telemetry.collector`, `batteryos.hardware.profile`; allow only explicitly
  reviewed standard-library imports needed for bounded path/file operations (`os`, `stat`,
  `pathlib`, `re`, `math`, `datetime`, `dataclasses`, `copy`, etc.).
- **Forbidden operations:** write/append/create/exclusive file modes, `write`/`write_text`/
  `writelines`, `truncate`, `mkdir`, `makedirs`, `unlink`, `remove`, `rename`, `replace`,
  `chmod`, `chown`, `symlink`, `link`, `mount`, `umount`, `ioctl`, `fcntl` writes, `mmap`
  writable, `os.system`, `os.popen`, `subprocess`, shell wrappers, `systemctl`,
  `powerprofilesctl`, service installation, network calls, privilege APIs.
- **Enumeration/path guards:** reject `glob`, `iglob`, `rglob`, `walk`, `iterdir`, `scandir`,
  `listdir` in the host adapter; reject host path literals outside the versioned allowlist and
  reject broad `"/sys"`, `"/proc"`, `"/dev"`, `"/run"` roots as defaults; tests must confirm
  fixture roots only.
- **Surface checks:** only `acquire()` public callable on acquisition adapter; no hidden public
  writer/control method; `AcquisitionPolicy` default false; `execution_performed=False`
  invariant across all report/decision payloads; `hardware_validated=False`.
- **Legacy isolation:** import graph test proves the host adapter/reporting path cannot reach
  legacy state-changing modules or `batteryos.telemetry.collector`; failure-injection tests
  assert no fallback imports/calls.
- Static checks must run before any Stage E authorization and fail closed on any new forbidden
  import/operation or unexplained allowlist exception.

### Stage E — Future Linux-host read-only validation (separate authorization required)

**Status: not executed, not authorized by R2.0, and must not run automatically.**

Entry criteria:

1. R2.0 design approved; all blocking questions in §13 resolved or explicitly waived in
   writing by the user.
2. R2.1 fixture-first adapter, manifest/report bridge, tests Stages A–D passing; no real host
   access used to get there.
3. Explicit user authorization naming the host/device(s), session/reference, allowlist version,
   exact bindings/paths, non-root operator, time window, read-only scope, evidence storage
   location, and stop conditions.
4. Documented fallback-free procedure; no privileged/root operation, no writes, no service
   install, no network requirement, no legacy commands, no Phase 7 action.

Procedure (future, only after authorization):

1. Operator prepares an explicit session policy with exact resolved battery/AC/thermal bindings
   and `approval_reference`; verify `AcquisitionPolicy` and allowlist validation pass.
2. Run one bounded read-only capture with the host adapter; capture structured issues and
   values; compare a sample of allowlisted attribute reads against an independent non-root
   read-only inspection (read only; no changes).
3. Confirm units/scale per driver, missing/permission behavior, read-only paths, and
   provenance/origin labels; do not proceed with unverified unit overrides.
4. Repeat only an explicitly approved small number of snapshots to evaluate cadence/freshness;
   no daemon/service installation or uncontrolled background polling.
5. Produce a sanitized evidence package and limitations; record environment metadata without
   hostname/username/serial/MAC/SSID/IP; stop immediately on any unexpected write/control,
   permission issue, malformed/unsafe path, or invariant failure.
6. Keep `hardware_validated=False` for the analysis/report itself until a separate validation
   milestone explicitly establishes calibrated evidence and acceptance criteria. Hardware
   observation is not production validation.

Exit criteria: all invariants verified, no writes/controls/subprocess/network/privilege,
structured results reviewed, limitations documented, and explicit decision on whether any
later R2.x work is authorized. No automatic progression to Phase 7 or any power control.

## 12. Implementation Sequence for Subsequent Milestones

No step below is part of R2.0. Each requires explicit authorization, review, and tests; no step
may enable live host access by default or start Phase 7.

### Step 0 — Design decisions and approval gate

Resolve or explicitly accept the blocking items in §13 before writing host code: Phase 2/4
host eligibility, provenance origin/replay model, multi-root binding, unit/mapping extensions,
capture issue/freshness/session schema, and host freshness semantics. Preserve existing
Phase 1–6/R1 behavior unless a separate reviewed change is approved. Decide whether changes
belong in a new proposed host adapter/package or in an extension of Phase 2/4; do not silently
weaken USB-only fixtures.

### Step 1 — R2.1 fixture-first host adapter contracts and tests (no live access)

- Add proposed versioned session/allowlist types and validation (closed allowlist, explicit
  resolved bindings, default-off policy, cross-field consistency).
- Implement/refactor only within the approved host adapter boundary (proposed package/name);
  reuse existing bounded reader/conversion primitives where compatible; do not modify legacy
  or add Phase 7/control code.
- Implement fixture-only record/capture path using temporary fixture directories; tests
  Stages A–C; static Stage D checks; verify `acquire()` surface/no writes/no imports.
- Define/propose origin/replay metadata and freshness/session/issue fields; if an R1 or
  Phase 2/4 schema change is required, treat it as a separate explicit design/change step
  with backward-compatible tests, not as an incidental patch.
- Acceptance: full fixture-first adapter-to-R1 report path deterministic, `execution_performed=False`,
  `hardware_validated=False`, no real host access, no forbidden imports/operations.

### Step 2 — Manifest/report bridge and compatibility extension (only if approved)

- Build explicit normalized-sample -> benchmark manifest/report bridge with run/workload/
  interval/environment/data_errors mapping; preserve missing values/provenance; propagate
  capture issues/freshness/origin.
- If approved, add host eligibility/provenance compatibility branches in a separately reviewed
  change while keeping current USB-only fixture behavior unchanged and covered by regression
  tests. Do not mislabel host transport as USB.
- Decide R1 report schema strategy: emit existing compatible manifest/wrapper or add a
  versioned host provenance/session section; update reporting tests and docs accordingly.
- Acceptance: Phase 1–6/R1 existing tests unchanged/passing; new host fixture tests pass;
  no synthetic/replay promotion; no fabricated baseline/environment.

### Step 3 — Optional sources and adversarial hardening

- Add optional primary thermal, AC binding, and only later optional backlight/environment
  sources if the model/unit decisions are approved; keep CPU utilization/network/hwmon and
  other deferred sources excluded unless a new allowlist version is approved.
- Expand adversarial tests/fuzzing, resource limits, privacy checks, static import/operation
  scans; review TOCTOU/descriptor hardening; document limitations.
- Acceptance: all invariants in §7 tested; no control/network/privilege/legacy path; no live
  host access.

### Step 4 — Read-only host validation Stage E (separate explicit authorization only)

- Only after Steps 0–3 and a new explicit user authorization per §11 Stage E; never automatic
  or default-on. Record sanitized evidence/limitations; no service installation, persistent
  daemon, network, writes, or control; keep `hardware_validated=False` unless a separate
  validation milestone meets explicit criteria.
- Acceptance: read-only evidence reviewed; stop conditions met; no Phase 7 execution.

### Step 5 — Later separate milestones (not part of R2)

Phase 7 controlled execution/rollback, persistence/scheduler, and calibrated hardware
validation require separate architecture, approval, and safety design. R2.0/R2.x do not
authorize or implement them.

## 13. Open Questions and Unresolved Risks

These items are intentionally unresolved in R2.0. A later implementation must not silently
pick an answer that weakens safety, provenance, or existing behavior.

| # | Question / risk | Why it matters | Current evidence | Required decision before live use |
| --- | --- | --- | --- | --- |
| Q1 | How should built-in host battery/AC/thermal eligibility work given Phase 2/4 USB-only rules? | Cannot claim `transport="usb"` for ACPI/platform devices; changing rules could weaken fixture eligibility | `check_device_eligibility()` enforces USB + battery; Phase 4 uses it unchanged | Approve a host transport/eligibility policy (new branch or explicit extension) with regression tests preserving USB-only fixtures |
| Q2 | How are fixture, replay, host-observed, estimated, derived, unknown and mixed represented and aggregated? | Current classes collapse fixture replay and metadata `kernel_reported`; R1 `hardware_observed` is metadata-only | `normalize.py` accepted classes; `classify_measurement()`; R1 provenance | Design origin/replay dimension, mapping to current classes, aggregate conservative rules, and R1/Phase 2 compatibility; tests for non-promotion |
| Q3 | How does a host adapter bind multiple devices/roots without broad crawling? | Battery, AC and thermal are separate sysfs devices; a single root cannot cover them safely; class symlinks resolve elsewhere | `LinuxSourceConfig` single `source_root`; `realpath` containment | Approve explicit multi-root binding contract and containment semantics (or one resolved root per binding) plus source path redaction |
| Q4 | Which unit/mapping extensions are required and how are they verified? | Driver-dependent `temp`, `energy_full_design`, charge-only devices, derived power, future backlight ratio, stateful CPU stats | Phase 4 defaults; `KNOWN_UNIT_DIVISORS`; legacy readers/heuristics | Per-source unit declarations and verification plan; no magnitude guessing; explicit derivation/provenance rules; decide deferred sources |
| Q5 | How are capture-level issues, session/allowlist metadata, freshness, interruption and origin propagated into manifests/reports? | Current R1 wrappers cannot carry capture issues/origin/freshness; partial capture could appear complete | `AcquisitionCapture` vs `reporting.inputs`; R1 report schema | Versioned bridge/field decision; preserve `data_errors` semantics; define report schema version/extension and tests; no silent omission |
| Q6 | What is the host freshness policy and where is time evaluated? | R1 is deterministic/no wall clock; stale values must not be represented as current | Phase 4 timestamp only; R1 no clock; no age check | Explicit session freshness policy/metadata, threshold/grace rule, stale outcome (reject/warn/defer), clock-jump handling; do not add nondeterministic clock to pure reporting without design |
| Q7 | What are required vs optional host metrics and “meaningful sample” criteria? | Missing fields must not be zero-filled, but baseline/policy need sufficient evidence | Phase 2 missing optional; Phase 1/3/5/6 thresholds | Define minimum useful battery sample and partial policy; document how baseline conditions/environment gaps are handled; never fabricate |
| Q8 | How are `hardware_observed` and `hardware_access_performed` represented in a future host report? | R1 currently says metadata-only; actual host session needs truthful distinction without claiming validation | R1 provenance fields; Phase 4 hardware_observed; `hardware_validated=False` | Approve provenance/report schema for live host access; set observed/access only from authorized adapter result; keep validation false until separate validation |
| Q9 | Which optional sources enter the initial allowlist and when? | Thermal/environment/backlight are useful but model/adapter gaps exist; CPU/network/hwmon risk privacy/state | Allowlist §§5.4–5.7; Phase 2 fields; Phase 4 mapping limits | Decide initial set (battery + AC + optional primary thermal/environment), defer CPU/network/hwmon/backlight until separately designed/tested |
| Q10 | How is non-root/permission behavior validated on real Linux without violating the no-host rule? | Windows workspace cannot confirm sysfs permissions, symlink layouts, or driver units | No hardware validation; Phase 4 live disabled | Only after explicit Stage E authorization; non-root, read-only, sanitized evidence; stop on any unexpected behavior |
| Q11 | How should TOCTOU/symlink races in the existing reader be handled for host files? | `realpath`/stat before `open` can race with replacement/symlink change | Phase 4 `ReadOnlyAttributeReader` implementation | Decide descriptor-based/open flags (`O_NOFOLLOW`/`O_CLOEXEC`/`fstat`) or document accepted risk with host validation tests |
| Q12 | How are thresholds/confidence calibrated and when may `hardware_validated` change? | Existing heuristics are uncalibrated; observing one run is not validation | Phase 5/6 thresholds; R1 flags | Separate validation/calibration milestone with explicit criteria; never claim battery-life improvement or hardware compatibility from fixtures or one capture |
| Q13 | Should future host telemetry remain a new package or extend Phase 4? | Avoid destabilizing existing USB fixture behavior/live gate; avoid duplicate acquisition representations | Existing `linux_acquisition` APIs and tests | Approve module boundary and compatibility plan; no Phase 1–6 edits in R2.0; add separate reviewed change if extending |
| Q14 | How is legacy live telemetry (`battery-d`/`TelemetryCollector`) kept separate from future allowlisted host capture? | Legacy collectors enumerate host trees and bypass Phase 4 provenance/allowlist | `TelemetryCollector` imports legacy readers; `battery-d` path; R0.2 safety audit | Explicitly exclude/forbid imports in host adapter; document any future deprecation/quarantine decision separately; no automatic fallback |

Potential contradictions to carry into review: the R1 report currently states no live host
telemetry was accessed (true for current implementation); once a host adapter exists, a future
host-mode report must not reuse that wording inaccurately and must add an explicit versioned
session/access statement while retaining `hardware_validated=False`. Also, `AcquisitionCapture`
includes `source_root`, whereas portable telemetry/report records must not expose absolute host
paths; the bridge must define redaction/audit handling.

## 14. Verified Source and Documentation References

The following existing paths/symbols were inspected for this design. All are in the repository;
no source or test was modified by R2.0.

- Phase 2: `src/batteryos/telemetry/linux_validation/` —
  `acquisition.py` (`TelemetryAcquisition`, `StaticFixtureAcquisition`,
  `verify_read_only_acquisition`, `acquire_records`), `model.py`, `devices.py`,
  `parser.py`, `validation.py`, `normalize.py`, `__init__.py`
  (`evaluate_fixture_telemetry`, `evaluate_fixture_acquisition`);
  `docs/linux-telemetry-validation.md`.
- Phase 4: `src/batteryos/telemetry/linux_acquisition/` —
  `config.py` (`LinuxSourceConfig`, `AcquisitionPolicy`, `HOST_SYSTEM_PATH_PREFIXES`),
  `attributes.py` (`ReadOnlyAttributeReader`, path validation/containment),
  `mapping.py` (`FieldMapping`, `KNOWN_UNIT_DIVISORS`, defaults),
  `conversion.py`, `records.py` (`build_raw_record`), `timestamps.py`,
  `acquisition.py` (`capture_once`, `LinuxUsbAcquisition`, `AcquisitionCapture`);
  `docs/linux-telemetry-acquisition.md`.
- Phase 1: `src/batteryos/benchmark/validation.py`, `analysis.py`, `environment.py`,
  `workloads.py`, `store.py`; `docs/battery-baseline-protocol.md`.
- Phase 3: `src/batteryos/baseline/model.py`, `conditions.py`, `quality.py`,
  `builder.py`, `comparison.py`, `report.py`; `docs/controlled-battery-baseline-engine.md`.
- Phase 5: `src/batteryos/intelligence/models.py`, `assessment.py`, `condition.py`,
  `runtime.py`, `anomalies.py`, `insights.py`, `report.py`, `thresholds.py`;
  `docs/battery-intelligence-engine.md`.
- Phase 6: `src/batteryos/policy/models.py`, `profiles.py`, `thresholds.py`, `stability.py`,
  `engine.py`; `docs/battery-policy-engine.md`.
- R1/R1.1: `src/batteryos/reporting/inputs.py`, `models.py`, `pipeline.py`,
  `serialization.py`, `__init__.py`; `src/batteryos/cli/report_cli.py`;
  `docs/batteryos-integration-report.md`; `tests/test_reporting.py`.
- Existing adjacent/legacy references: `src/batteryos/telemetry/collector.py`,
  `src/batteryos/hardware/profile.py`, `sensors/battery.py`, `sensors/telemetry.py`,
  `thermal/monitor.py`, `settings/backlight.py`; `docs/PROJECT_STATUS_AND_ARCHITECTURE.md`
  §§5, 10, 16; `docs/mx-linux-v0.3-validation.md`; `battery-os-spec.md` (historical concept).

**Document status:** R2.0 deliverable complete; implementation, live host validation, and
Phase 7 are not started.
