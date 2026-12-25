# BatteryOS Linux Telemetry Validation Layer (Phase 2)

## Status and Scope

This document describes the **fixture-only** Linux telemetry validation layer under
`src/batteryos/telemetry/linux_validation/`.

It implements software that parses, validates, and normalizes synthetic telemetry
fixtures. It is a preparation step for future approved Linux/USB hardware validation.

**No real hardware has been validated with this layer.** All tests use in-memory
synthetic fixtures. No USB device is enumerated, opened, or written, no `/sys`, `/dev`,
or file system is read by this package, no command is executed, and no power, thermal,
boot, firmware, or service setting is touched.

## Architecture

```text
RawTelemetryRecord (synthetic fixture)
        |
        v
parser.py        -> ParsedRecord (+ ParsedMeasurement per field, state + raw value)
        |
        +--> devices.py      -> EligibilityResult (USB-only rule over metadata)
        +--> validation.py   -> issues, summary, sampling analysis
        |
        v
normalize.py     -> benchmark-compatible sample dicts (missing values as None)
```

| Module | Responsibility |
| --- | --- |
| `model.py` | `TelemetryIssue`, `DeviceIdentity`, `RawTelemetryRecord`, field states |
| `devices.py` | USB-only eligibility rule; never opens or enumerates devices |
| `acquisition.py` | Read-only `TelemetryAcquisition` protocol and in-memory fixture implementation |
| `parser.py` | Raw-to-typed parsing with explicit `valid`/`unavailable`/`invalid` states |
| `validation.py` | Deterministic rules, consistency checks, cadence checks, issue reporting |
| `normalize.py` | Benchmark-compatible sample output with honest `synthetic_fixture` provenance |
| `__init__.py` | `evaluate_fixture_telemetry()` / `evaluate_fixture_acquisition()` pipelines |

Reused existing components: benchmark temperature bounds and `analyze_sampling()` from
`batteryos.benchmark`, and the existing benchmark sample schema. No existing telemetry
reader (`sensors/`, `thermal/`) was modified or duplicated.

## Read-Only Design Guarantees

- The acquisition protocol declares exactly one public method: `acquire()`.
- `verify_read_only_acquisition()` rejects objects that expose any other public method,
  and flags state-changing method names (write, configure, enumerate, scan, mount,
  format, erase, flash, reset, enable/disable, suspend/resume, power, reboot, shutdown).
- `acquire_records()` verifies the interface before calling it and converts acquisition
  exceptions into `acquisition.failed` issues instead of propagating.
- The only implementation provided is `StaticFixtureAcquisition`, which returns defensive
  deep copies of in-memory fixture data. It performs no I/O.
- Parsing, validation, and normalization are pure functions over supplied data.

## USB-Only Device Eligibility

`check_device_eligibility(identity)` enforces:

1. The identity must be a `DeviceIdentity` record (`device.identity_invalid` otherwise).
2. `transport` must be present and must be `usb` after case-insensitive comparison.
   Any other transport is rejected with `device.transport_not_usb`.
3. `device_kind` must be present and must be in `SUPPORTED_DEVICE_KINDS` (currently
   `{"battery"}`). Other kinds are rejected with `device.kind_unsupported`.
4. `device_id` must be a short opaque identifier without path separators.
5. `vendor_id`/`product_id` are descriptive only: missing values warn
   (`device.metadata_incomplete`) and malformed formats warn (`device.metadata_invalid`).
   They never make a device eligible, and they are never checked against a hardware
   allowlist.

Eligibility is a **software rule over supplied metadata**. `EligibilityResult.to_dict()`
always reports `compatibility_verified: false` and the rule name, so identification
metadata is never presented as proof of hardware compatibility. A USB device that is not
a battery device is rejected; a non-USB battery device is rejected.

## Supported Telemetry Fields and Units

| Field | Unit | Kind | Valid range |
| --- | --- | --- | --- |
| `battery_percent` | percent | number | `0` to `100` |
| `battery_health_percent` | percent | number | `0` to `100` |
| `energy_now_wh` | Wh | number | `>= 0` |
| `energy_full_wh` | Wh | number | `>= 0` |
| `energy_design_wh` | Wh | number | `>= 0` |
| `voltage_v` | V | number | `>= 0` |
| `current_a` | A | number | `>= 0` (magnitude; direction comes from state flags) |
| `power_w` | W | number | `>= 0` (magnitude) |
| `temperature_c` | C | number | `-40` to `150` (same bounds as benchmark validation) |
| `cpu_utilization_percent` | percent | number | `0` to `100` |
| `backlight_percent` | percent | number | `0` to `100` |
| `charging` | boolean | boolean | `true`, `false`, or `null` |
| `ac_connected` | boolean | boolean | `true`, `false`, or `null` |
| `wifi_connected` | boolean | boolean | `true`, `false`, or `null` |

Unknown measurement fields are preserved in the raw record and reported as a
`field.unknown` warning; they are not normalized.

## Reading States: Valid, Unavailable, Invalid

- **valid** - a finite number or boolean within the expected type, and within range
  where a range applies.
- **unavailable** - the field is absent or `null`. It stays `null`/`None` everywhere;
  it is never replaced with `0`.
- **invalid** - wrong type (including booleans used as numbers and numeric strings),
  `NaN`, `+/-inf`, or numbers that overflow `float`. The parsed value is `None`, the
  original raw value stays attached to `ParsedMeasurement.raw` and to
  `report["raw_records"]`, and an error issue is reported.

A missing (`unavailable`) reading does not make a run structurally invalid, but it is
counted in `summary.field_state_counts` and in benchmark `missing_data_percentage`.
An `invalid` reading is an error and marks the record unusable.

## Validation Rules and Issue Codes

All issues are `{"code", "severity", "path", "message"}` and are reported in record
order; nothing is silently discarded.

| Code | Severity | Meaning |
| --- | --- | --- |
| `telemetry.invalid_structure` | error | records argument is not a list |
| `configuration.interval_invalid` | error | `expected_interval_seconds` is not a finite number `> 0` |
| `record.invalid_structure` | error | entry is not a `RawTelemetryRecord`/`ParsedRecord` |
| `record.measurements_invalid` | error | measurements are not a mapping |
| `device.identity_invalid` | error | identity is not a `DeviceIdentity` |
| `device.identity_incomplete` | error | `device_id` missing or contains path characters |
| `device.transport_missing` / `device.transport_not_usb` | error | transport missing or not USB |
| `device.kind_missing` / `device.kind_unsupported` | error | device kind missing or unsupported |
| `device.metadata_incomplete` / `device.metadata_invalid` | warning | optional descriptor metadata |
| `measurement.invalid_number` | error | non-numeric, boolean, `NaN`, `inf`, or overflow |
| `measurement.invalid_type` | error | boolean field is not `true`/`false`/`null` |
| `measurement.out_of_range` | error | numeric value outside its field range |
| `field.unknown` | warning | unknown measurement field preserved but ignored |
| `timestamp.invalid` / `timestamp.unavailable` | error | timestamp malformed or missing |
| `timestamp.duplicate` | error | timestamp repeats an earlier record |
| `timestamp.non_monotonic` | error | timestamp earlier than a previous record |
| `timestamp.naive` | warning | timestamp has no offset; treated as UTC |
| `energy.now_exceeds_full` | warning | `energy_now_wh > energy_full_wh` (calibration check) |
| `power_state.inconsistent` | warning | `charging` is true while `ac_connected` is false |
| `energy.increased_while_discharging` | warning | energy rose across two records that both report AC disconnected and not charging |
| `acquisition.invalid_interface` | error | acquisition has no callable `acquire()` |
| `acquisition.unsafe_interface` | error | acquisition exposes methods beyond `acquire()` |
| `acquisition.forbidden_operation` | error | acquisition exposes state-changing methods |
| `acquisition.failed` | error | `acquire()` raised an exception |
| `acquisition.invalid_result` | error | `acquire()` returned an unsupported type |

`validate_telemetry()` returns `valid` (no errors), a `summary` (`record_count`,
`eligible_record_count`, `rejected_record_count`, `usable_record_count`,
`field_state_counts`, `error_count`, `warning_count`), the `issues`, and a `sampling`
section. `usable_record_count` counts records that are structurally sound, eligible,
have a valid timestamp, and contain no invalid field.

### Structural validity versus sampling sufficiency

`valid` reflects structural and measurement correctness only. `sampling` is produced by
the existing benchmark `analyze_sampling()` over the parsed timestamps and the supplied
expected interval, so cadence rules match benchmark behavior: duplicates, out-of-order
timestamps, invalid timestamps, unknown expected interval, and significant gaps make
`sufficient_for_meaningful_analysis` false. An irregular but otherwise valid sequence can
therefore be `valid: true` with insufficient sampling - the two are reported separately.

## Benchmark Compatibility

`normalize_records()` emits benchmark-shaped samples (`schema_version`, `timestamp`,
`battery`, `cpu`, `thermal`, `devices`, `errors`) plus `measurement_states` and a
`source` block for traceability. Unavailable and invalid readings become `None`.
`measurement_provenance` is labelled `synthetic_fixture` so fixture data is never
confused with kernel-reported measurements. Malformed entries are kept as explicit
empty samples rather than removed.

Tests build a benchmark manifest from normalized output and confirm `validate_run()`,
`analyze_sampling()`, `assess_run_quality()`, and `analyze_run()` accept it without
modifying existing benchmark behavior. No existing benchmark or telemetry test was
changed or deleted.

## Fixture-Based Testing Methodology

`tests/test_linux_telemetry_validation.py` builds everything through in-memory helpers:

- `DeviceIdentity` / `RawTelemetryRecord` fixtures created per test.
- `StaticFixtureAcquisition` wraps fixture lists; fake acquisition classes express
  unsafe interfaces, acquire failures, and bad return types.
- Assertions cover valid records, missing readings, invalid types, `NaN`/`inf`/huge
  numbers, negative values, malformed records, unsupported device kinds, non-USB
  transports, incomplete metadata, duplicate/invalid/missing/out-of-order timestamps,
  irregular cadence, deterministic repeated runs, and no input mutation.
- A benchmark manifest is assembled from normalized output to prove compatibility.

No test reads `/sys`, `/dev`, USB descriptors, or a real device, and none writes files.

## Known Limitations

- Every record, device, and timestamp is synthetic; no real Linux or USB behavior has
  been observed with this layer.
- Eligibility checks metadata supplied by the caller. It does not verify VID/PID
  compatibility, kernel drivers, or protocol support for any real battery device.
- No real acquisition backend exists. Implementing one would require separate approval
  and a strictly read-only interface; it is intentionally out of scope here.
- Field coverage is a minimal fixture schema. It does not model per-cell batteries,
  multiple packs, or per-core CPU data.
- `current_a` and `power_w` are treated as magnitudes; direction is conveyed by
  `charging`/`ac_connected` state flags, matching existing sensor conventions.
- Consistency checks are conservative heuristics. Unknown (`null`) states never trigger
  inference.

## Requirements Before Real Linux/USB Hardware Validation

Future hardware work needs explicit approval and, at minimum:

1. A read-only Linux acquisition implementation that only reads documented kernel
   interfaces and implements the `TelemetryAcquisition` protocol contract.
2. Evidence that the interface exposes no write, configuration, mount, power, or control
   operation.
3. Non-root permission review and confirmation that reading device attributes is safe.
4. Mapping of real attributes onto this schema with explicit provenance labels.
5. A documented protocol and rollback plan (see `docs/battery-baseline-protocol.md`).
6. Confirmation that no internal drive, internal battery interface, or USB device is
   written, reset, or reconfigured.

## Implemented Software versus Untested Hardware Assumptions

| Capability | Status |
| --- | --- |
| Fixture parsing with explicit valid/unavailable/invalid states | Implemented and tested |
| USB-only eligibility rule over supplied metadata | Implemented and tested |
| Read-only acquisition interface verification | Implemented and tested |
| Deterministic validation, consistency, and cadence reporting | Implemented and tested |
| Benchmark-compatible normalization | Implemented and tested |
| Real Linux/USB device discovery or telemetry | Not implemented, not tested |
| Hardware compatibility or battery-life claims | Not claimed |
