# BatteryOS Linux Read-Only Telemetry Acquisition (Phase 4)

## Status and Scope

This document describes the Linux read-only acquisition backend under
`src/batteryos/telemetry/linux_acquisition/`.

It sits behind the Phase 2 `batteryos.telemetry.linux_validation`
`TelemetryAcquisition` protocol (`acquire()` only) and feeds the Phase 2 parser,
validator, normalizer, and the Phase 3 baseline engine. It is the first real
Linux integration architecture, but in this milestone **live acquisition stays
disabled by default** and all tests use temporary synthetic filesystem fixtures.
No real host hardware was accessed, no USB device was enumerated, no internal
battery was read, and no hardware compatibility is claimed.

## Architecture

```text
config.py        explicit source config + live-acquisition gate (AcquisitionPolicy)
mapping.py       declared field/attribute mappings, units, conversion validation
attributes.py    strict path validation + bounded read-only attribute reader
conversion.py    strict numeric/state parsing + unit conversion + derivation metadata
timestamps.py    UTC ISO-8601 timestamp generation/normalization
records.py       Phase 2 RawTelemetryRecord construction with source metadata
acquisition.py   capture_once() orchestration + LinuxUsbAcquisition adapter
```

Responsibilities are separated as required: source configuration, device
eligibility (reused Phase 2 `check_device_eligibility`), read-only attribute
access, attribute parsing, unit conversion, timestamp generation, record
construction, Phase 2 validation (transitive through records), and structured
error reporting (`AcquisitionCapture.issues`).

The backend does not introduce a second telemetry representation: records are
Phase 2 `RawTelemetryRecord` values with Phase 2 `DeviceIdentity` and
`TelemetryIssue` objects. `LinuxUsbAcquisition` exposes only `acquire()` as a
public method, so `verify_read_only_acquisition()` passes; the latest structured
capture is available as the non-callable `last_capture` attribute and through the
`capture_once()` / `acquire_linux_telemetry()` functions.

## Source Model

A source is configured explicitly by `LinuxSourceConfig`:

| Field | Meaning |
| --- | --- |
| `device_id`, `transport`, `device_kind` | Device metadata (USB-only eligibility is enforced) |
| `vendor_id`, `product_id`, `model` | Optional descriptive metadata; never compatibility proof |
| `source_root` | Approved absolute read-only directory boundary |
| `attributes` | Logical attribute name -> validated relative path inside the root |
| `source_provenance` | `synthetic_fixture` (default) or `kernel_reported` (approval-gated) |
| `derive_missing_power` | Optional explicit voltage x current power estimate (default off) |
| `field_mapping`, `supplementary_mapping` | Optional mapping overrides |

There is no device discovery, no enumeration, no globbing, and no automatic
selection. The caller names every device property and every relative attribute
path. Only regular files inside the approved root are read, with a 4096-byte
limit.

## USB Eligibility

Phase 2 `check_device_eligibility()` is reused unchanged:

- `transport` must be `usb`; internal, pci, i2c, bluetooth and any other
  transport is rejected (`device.transport_not_usb`).
- `device_kind` must be `battery`; other kinds are rejected
  (`device.kind_unsupported`).
- Missing/unsafe device ids are rejected (`device.identity_incomplete`).
- Missing optional vendor/product descriptors warn but do not imply support.

Ineligible captures return no records and perform zero attribute reads.
Identification never proves battery compatibility or device-specific protocols.

## Attribute Mappings and Unit Conversions

Defaults follow documented Linux `power_supply` conventions, written as explicit
mappings (`DEFAULT_FIELD_MAPPINGS`). Every mapping declares the logical
attribute, source/target units, divisor, validation (via Phase 2 `FIELD_SPECS`),
and availability behaviour.

| Phase 2 field | Logical attribute | Source unit | Conversion | Target | Notes |
| --- | --- | --- | --- | --- | --- |
| `battery_percent` | `capacity` | percent | identity | percent | 0-100 checked by Phase 2 |
| `energy_now_wh` | `energy_now` | microwatt_hour | / 1 000 000 | Wh | non-negative checked by Phase 2 |
| `energy_full_wh` | `energy_full` | microwatt_hour | / 1 000 000 | Wh | non-negative |
| `energy_design_wh` | `energy_design` | microwatt_hour | / 1 000 000 | Wh | non-negative |
| `voltage_v` | `voltage_now` | microvolt | / 1 000 000 | V | non-negative |
| `current_a` | `current_now` | microampere | abs(/ 1 000 000) | A | magnitude; sign preserved in metadata |
| `power_w` | `power_now` | microwatt | / 1 000 000 | W | non-negative |
| `temperature_c` | `temp` | tenth_degree_celsius | / 10 | C | driver-dependent; override divisor when needed |
| `charging` | `status` | status text | value map | boolean | Charging true; Discharging/Full/Not charging false; Unknown unavailable |
| `ac_connected` | `ac_online` | flag | value map | boolean | `1` true, `0` false; others invalid |

Supplementary observations (preserved with metadata but never fed into Phase 2
measurements): `charge_now_uah`, `charge_full_uah`, `charge_design_uah`,
`status_text`.

Not mapped by default: `battery_health_percent` (no reliable standard numeric
kernel attribute), frequency, load average, network and backlight (not battery
attributes). Unconfigured mapped attributes produce `attribute.not_configured`
warnings and stay unavailable.

Conversion rules:

- Strict plain-decimal parsing only; exponents, hex, words, `NaN`, `inf`, and
  overflow are invalid, never coerced.
- Declared `(source_unit, target_unit)` pairs with a known divisor are checked
  against `KNOWN_UNIT_DIVISORS`; contradictions are rejected before any read with
  `mapping.invalid_conversion`.
- Unknown unit pairs are accepted only with an explicit divisor and flagged
  `mapping.conversion_unverified`.
- Target fields must exist in Phase 2 `FIELD_SPECS` with matching kind
  (`mapping.invalid_target` / `mapping.invalid_kind`).
- Derived power (optional `derive_missing_power=True`) is computed only when no
  direct value exists, is labelled `calculated_estimate`, and emits
  `observation.power_estimated`.

## Provenance

- Fixture sources remain `synthetic_fixture` end to end (records, normalized
  samples, baseline dataset, report).
- `source_provenance="kernel_reported"` is refused
  (`provenance.kernel_reported_not_approved`) unless an explicitly approved
  `AcquisitionPolicy` is supplied. No such approval exists in this milestone, so
  no fixture attribute can be labelled kernel data.
- Unknown provenance strings are refused (`provenance.invalid_class`).
- Converted values keep original raw text, raw numeric value, declared units,
  divisor, absolute flag, and conversion method under `source.acquisition`.
- Derived values are `calculated_estimate` and marked `derived: true`.
- Unavailable states (missing, empty, `Unknown`) are never zero-filled; invalid
  states stay visibly invalid.
- Records store relative attribute names only, never absolute host paths.
- Phase 2 normalization preserves supplied known provenance classes per field and
  copies `source.acquisition` metadata; plain string sources keep the existing
  `synthetic_fixture` default.

## Read-Only Guarantees and Path Safety

- Files are opened only as `"rb"`; no write, append, create, delete, chmod,
  mkdir, rename, mount, ioctl, or subprocess operation exists in the package.
- Relative paths are validated segment by segment (alphanumeric/underscore
  start, no `..`, `.`, empty segments, backslashes, drive prefixes, absolute
  paths, NUL bytes; max depth 4).
- Every target is resolved with `realpath` and must remain inside the approved
  real source root (`is_within_root`); symlink escapes are rejected.
- Only regular files are read (`stat.S_ISREG`); directories, devices, FIFOs are
  rejected.
- Reads are capped at 4096 bytes and decoded strictly as UTF-8.
- Host trees (`/sys`, `/proc`, `/dev`, `/run`, `/var/run`) are blocked by
  default. `AcquisitionPolicy(allow_host_device_access=True)` alone is not
  enough: a non-empty `approval_reference` is also required, and this milestone
  never supplies one.
- No automatic enumeration, no internal battery reads, no power changes.

## Error Handling

| Code | Severity | Meaning |
| --- | --- | --- |
| `acquisition.host_access_blocked` | error | protected host root without approved policy |
| `acquisition.source_root_invalid` | error | missing, relative, or non-directory root |
| `configuration.invalid_*` | error | bad config/policy/attributes container |
| `device.*` | error/warning | reused Phase 2 USB-only eligibility issues |
| `provenance.invalid_class` / `provenance.kernel_reported_not_approved` | error | provenance gate |
| `mapping.invalid_*` | error | invalid mapping structure/target/kind/conversion/value map |
| `mapping.conversion_unverified` | warning | unknown unit pair with explicit divisor |
| `attribute.path_rejected` | error | traversal, absolute path, symlink escape, non-regular file |
| `attribute.missing` / `attribute.empty` | warning | unavailable attribute (never zero) |
| `attribute.unreadable` | error | permission/OS error; field stays unavailable |
| `attribute.invalid_encoding` / `attribute.oversized` | error | unreadable content; field unavailable |
| `attribute.invalid_value` / `attribute.unmapped_value` | error | malformed numeric / unknown flag or status |
| `attribute.unavailable_value` | warning | recognized unavailable state (e.g. `Unknown`) |
| `attribute.not_configured` | warning | mapped attribute has no approved path |
| `supplementary.invalid_value` | warning | optional supplementary attribute malformed |
| `timestamp.invalid` / `timestamp.provider_failed` | error | timestamp unavailable; no record written |
| `observation.power_estimated` | warning | power was estimated, not observed |
| `observation.derivation_failed` | error | derived power not finite |
| `observation.inconsistent_power_state` | warning | charging true while AC false |

Invalid numeric/status values are passed to the Phase 2 parser as raw text so
Phase 2 validation reports `measurement.invalid_number` /
`measurement.invalid_type` rather than silently treating them as unavailable.
Missing/empty/unreadable attributes are omitted so Phase 2 treats them as
unavailable (`None`).

## Pipeline Integration

Fixture attributes -> `LinuxUsbAcquisition.acquire()` -> Phase 2
`evaluate_fixture_telemetry()` (parser, validation, normalization) -> benchmark
manifest -> Phase 3 `build_baseline_dataset()` -> `build_baseline_report()`.

The integration test drives exactly this path with temporary fixture directories
and verifies: validation passes, normalized samples keep `synthetic_fixture`
provenance plus conversion/supplementary metadata, the Phase 3 dataset compiles
with three independent runs, and the report is deterministic,
JSON-serializable, and explicitly states that no real hardware was measured.

## Live Acquisition Restrictions and Future Validation Checklist

Live acquisition is disabled by default and no hardware validation session is
authorized or executed in this milestone. Before any future approved session:

1. Written approval with a session reference and named device (no auto-discovery).
2. Confirm the device is USB-connected and documented as a battery peripheral;
   record vendor/product/model for the log, never as compatibility proof.
3. Verify the real kernel source paths under `/sys/class/power_supply/...` by
   non-root read-only inspection and map each attribute explicitly.
4. Re-verify unit conventions per driver (energy vs charge, temperature scale)
   and only then override mappings.
5. Supply
   `AcquisitionPolicy(allow_host_device_access=True, approval_reference=...)`
   and `source_provenance="kernel_reported"` only inside the approved session.
6. Confirm records carry real relative source names, raw values, conversions,
   and honest provenance; compare against an independent read-only inspection.
7. Keep power-policy changes out of acquisition; policy effects require a
   separate approval and rollback plan (`docs/battery-baseline-protocol.md`).

## Known Limitations

- No real hardware was read; all tests use synthetic fixture files, and symlink
  creation may be skipped on platforms without symlink privileges (a mocked
  resolution-escape test always runs).
- Default mappings encode common conventions, not device-specific verification;
  drivers differ (for example `temp` scale and energy vs charge attributes).
- Capacity is preserved only as supplementary metadata; health percent, CPU,
  network, and backlight are not battery attributes and remain unmapped.
- The backend performs one snapshot per `acquire()` call; scheduling and manifest
  recording remain the responsibility of the caller.
- Provenance is only as trustworthy as the approved configuration; fixture data
  cannot be promoted to `kernel_reported`.
