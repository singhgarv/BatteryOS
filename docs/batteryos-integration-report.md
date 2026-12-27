# BatteryOS Consolidated Reporting Layer (R1)

## Status and Scope

This document describes the R1 fixture-first integration and reporting layer under
`src/batteryos/reporting/` and the standalone `battery-report` CLI
(`src/batteryos/cli/report_cli.py`).

The layer composes the existing Phase 1–6 APIs into one deterministic,
JSON-serializable report:

1. `batteryos.benchmark` — manifest validation, sampling analysis, run quality.
2. `batteryos.telemetry.linux_validation` — fixture parsing, validation, normalization.
3. `batteryos.baseline` — eligibility, descriptive statistics, comparison.
4. `batteryos.intelligence` — performance assessment, conditions, runtime, anomalies, insights.
5. `batteryos.policy` — advisory profile recommendation, conflicts, rejected actions.

It does **not** duplicate phase logic, reimplement telemetry readers, or add a
new execution layer. Phase 2–6 remain library APIs and are still not wired into
`battery-d` or `batteryctl`. The new reporting CLI is separate from the legacy
shell and runtime commands.

## Safety Boundaries

- **Explicit evidence only.** Inputs are supplied JSON manifests or fixture
  wrappers. There is no live collection, device enumeration, USB access, sysfs,
  procfs, `/dev`, `/run`, network, or hidden host inspection.
- **Advisory only.** Every report and embedded policy report carries
  `execution_performed=False`, `read_only=True`, and `advisory_only=True`.
  No power profile, brightness, sleep, shutdown, thermal, or system setting is
  changed.
- **No legacy connection.** Nothing in `batteryos.reporting` or
  `batteryos.cli.report_cli` imports or calls `power/`, `thermal/`, `settings/`,
  `boot/`, `shell/`, `ui/`, `apps/`, or `commands/`. Phase 6 remains unconnected
  to legacy state-changing functionality.
- **No fabrication.** Missing values stay `None`/unavailable; no zero-filling,
  no synthetic baseline creation, no generated measurement history, no host
  environment collection, and no automatic timestamps. Fixture sources default
  to `synthetic_fixture` and are never silently promoted to `kernel_reported`.
- **No claims.** The report does not diagnose battery health, guarantee runtime,
  claim hardware compatibility, or claim battery-life improvement. Every report
  is `hardware_validated=False`.

## Architecture and Data Flow

```text
explicit JSON input(s)
  |-- report request { schema_version, candidate, baseline_runs?, config... }
  |-- existing benchmark manifest
  |     or
  +-- linux_telemetry_fixture wrapper { run_id, test_name, workload, records, ... }
        |
        v
batteryos.reporting.inputs
  |-- benchmark manifest: copied without mutation
  |-- fixture wrapper: Phase 2 evaluate_fixture_telemetry()
  |     -> normalized samples -> benchmark-compatible manifest
  |-- request/config parsing and validation
        |
        v
batteryos.reporting.pipeline
  |-- Phase 1 validate_run / assess_run_quality
  |-- Phase 3 build_baseline_dataset / compare_run_to_baseline / build_baseline_report
  |-- Phase 5 analyze_battery_run(comparison=...)
  |-- Phase 6 evaluate_policy(...)
  |-- provenance, warning, limitation, and status assembly
        |
        v
BatteryOSReport.to_dict() / report_to_json()
```

| Module | Responsibility |
| --- | --- |
| `inputs.py` | Request parsing, manifest/fixture deserialization, Phase 2 fixture normalization bridge, typed config parsing |
| `models.py` | `BatteryOSReport`, status/section constants, JSON-native `to_dict()` |
| `pipeline.py` | Phase 1–6 composition, provenance, warnings, status classification, public API |
| `serialization.py` | Deterministic strict JSON (`sort_keys=True`, `allow_nan=False`) |
| `cli/report_cli.py` | Standalone `battery-report` entry point reading explicit files only |

No existing phase implementation was rewritten. The integration layer calls the
public APIs and returns their existing serialized reports inside consolidated
sections.

## Public API

```python
from batteryos.reporting import (
    BatteryOSReport,
    analyze_report,
    build_report_from_request,
    report_to_json,
)
```

### `analyze_report(...)`

```python
analyze_report(
    candidate,
    *,
    baseline_runs=None,
    requirements: BaselineRequirements | None = None,
    preferences: UserPreferences | None = None,
    constraints: OperatingConstraints | None = None,
    intelligence_thresholds: IntelligenceThresholds | None = None,
    policy_thresholds: PolicyThresholds | None = None,
    previous_state: PolicyState | None = None,
) -> BatteryOSReport
```

`candidate` and each item in `baseline_runs` may be either an existing benchmark
manifest or a `linux_telemetry_fixture` wrapper. Typed configuration arguments
are passed to the existing phase APIs. Wrong typed arguments raise `ValueError`
as in the underlying phase APIs; R1.1 additionally validates configuration
objects (finite numbers, non-negative/range constraints, known baseline
condition/metric/quality names, list-of-string constraints, and policy state
field types) and raises `ValueError`/`ReportInputError` for invalid configuration.

Input evidence is defensively copied before analysis. Evidence that cannot be
copied safely is reported as invalid input rather than mutating or retaining a
caller-owned object.

### `build_report_from_request(payload)`

Parses a documented JSON report request mapping and returns a `BatteryOSReport`.
Invalid request structure/config produces an `invalid_input` report with explicit
`input_metadata.input_errors` instead of raising. It never mutates `payload`.
`prepared`/`analyze_report` inputs are validated before analysis, and known
input/config errors do not leak exceptions from request parsing.

### `report_to_json(report, *, indent=2)`

Returns deterministic strict JSON with sorted keys and a trailing newline.
`BatteryOSReport.to_dict()` is JSON-native (tuples converted to lists). Strict
serialization rejects non-finite values (`NaN`/infinity) rather than emitting
non-standard JSON.

## Input Format

### Report request document

```json
{
  "schema_version": 1,
  "candidate": { "... benchmark manifest or linux_telemetry_fixture wrapper ..." },
  "baseline_runs": [ { "... baseline evidence ..." } ],
  "preferences": { "profile": "battery_saver" },
  "constraints": {
    "supported_actions": ["balanced_advisory"],
    "supported_profiles": ["battery_saver", "balanced"],
    "require_kernel_reported_for_safety": true,
    "performance_requires_high_evidence": true
  },
  "baseline_requirements": {
    "minimum_independent_runs": 3,
    "maximum_missing_data_percentage": 50.0,
    "allowed_run_quality": ["acceptable"],
    "condition_policy": { "duration_relative_tolerance": 0.1 }
  },
  "intelligence_thresholds": { "minimum_samples_for_assessment": 3 },
  "policy_thresholds": { "minimum_persistence_evaluations": 2 }
}
```

Required: `schema_version` (must be the exact integer `1`; `1.0`, booleans and
strings are rejected) and `candidate`. Optional: `baseline_runs` (list),
`preferences`, `constraints`, `baseline_requirements`, `intelligence_thresholds`,
`policy_thresholds`. Unknown fields (including non-string mapping keys) are
rejected to catch typos. All supplied baseline runs are used in order; no
baseline is generated when the list is omitted or empty.

Nested configuration validation rejects non-finite numbers (`NaN`/infinity),
numeric overflow, negative counts/ranges, percentage thresholds outside 0–100,
empty/unknown quality lists, unknown condition/metric names, malformed
`condition_policy` objects, and wrong field types. Supplied manifest/fixture
evidence is also recursively checked for non-finite numbers and out-of-range
integers. Invalid configuration or evidence is reported as `invalid_input` with
structured `input_metadata.input_errors`.

### Benchmark manifest input

Existing Phase 1 manifests are accepted unchanged (except an optional wrapper
`kind` field is removed). They are copied before analysis and never mutated.
Missing/invalid values are handled by existing Phase 1/3/5/6 behavior.

### Linux telemetry fixture wrapper

```json
{
  "kind": "linux_telemetry_fixture",
  "run_id": "44444444-4444-4444-8444-444444444444",
  "test_name": "idle-fixture",
  "description": "synthetic fixture",
  "workload": "idle",
  "interval_seconds": 10.0,
  "records": [
    {
      "device": {
        "device_id": "usb-battery-01",
        "transport": "usb",
        "device_kind": "battery"
      },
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
      }
    }
  ],
  "environment": { "... explicit fixture environment metadata ..." }
}
```

Requirements and behavior:

- `run_id`, `test_name`, and `workload` are required. `workload` may be a known
  workload name (`idle`, `cpu-placeholder`, `manual`) or an object with `name`
  and optional `description`/timestamps. Workload execution semantics come from
  existing Phase 1 `describe_workload()`.
- `records` must be a list. Each mapping is deserialized into an existing Phase 2
  `RawTelemetryRecord` with an existing `DeviceIdentity` when supplied.
- If `source` is omitted, the record source defaults to `synthetic_fixture`.
  Explicit source metadata is preserved. No record is labelled `kernel_reported`
  unless that metadata was explicitly supplied.
- `interval_seconds` is optional. If supplied, it is passed to Phase 2
  `evaluate_fixture_telemetry()` and Phase 1 configuration validation.
- `environment` is optional and copied as supplied. If omitted, Phase 1 reports
  missing-environment metadata warnings; the loader does **not** call
  `collect_environment()` or fabricate host values.
- Phase 2 `evaluate_fixture_telemetry()` returns validation results and normalized
  samples; the integration layer builds a benchmark-compatible manifest from those
  normalized samples (initial/final battery states, workload, samples,
  configuration, data errors) and reports Phase 2 validation separately.
- If Phase 2 validation fails, Phase 5/6 evaluation is skipped for that candidate
  to avoid treating invalid telemetry as valid; the report preserves the Phase 2
  issues and is classified `invalid_input`.

## CLI Usage

The standalone CLI reads explicit JSON files and prints machine-readable JSON.
It performs no live collection or system action.

```powershell
$env:PYTHONPATH = "$PWD\src"

# Report request document with explicit baseline files
python -m batteryos.cli.report_cli `
  --input request.json `
  --baseline-run baseline-1.json `
  --baseline-run baseline-2.json `
  --baseline-run baseline-3.json

# Direct benchmark manifest or fixture wrapper input (no baseline)
python -m batteryos.cli.report_cli --input fixture-wrapper.json
```

After installation, the console script is `battery-report` with the same
arguments.

- `--input PATH` is required. It may be a report request document (has a
  `candidate` field), a benchmark manifest, or a fixture wrapper.
- `--baseline-run PATH` may be repeated. Baselines are appended in order to
  `baseline_runs` in the request document, or form `baseline_runs` for direct
  evidence input.
- Report JSON is printed to stdout and nothing else is written to stdout.
  Structured JSON `{ "error": "..." }` is written to stderr for fatal file,
  encoding, argument and JSON errors; expected user errors never print a
  traceback.
- Exit code semantics are deliberate:
  - `0`: `successful_analysis`, `partial_analysis`, or `deferred_evaluation`
    (valid advisory results, including partial/deferred reports).
  - `2`: invalid input or unavailable evidence (a deterministic report is still
    printed for invalid requests/evidence), or argument/file/encoding/JSON input
    errors (structured error JSON on stderr, no report stdout).
  - `1`: unexpected internal processing failure (structured error JSON on stderr
    beginning with `report processing failed:`, no report stdout).
- Argument parsing errors, invalid UTF-8 input and malformed JSON are handled as
  input errors (exit `2`), distinct from unexpected internal failures (exit `1`).
- Existing legacy `main.py`/`runtime.py`/`batteryctl` commands are unchanged.

## Report Schema

`BatteryOSReport.to_dict()` contains:

| Key | Contents |
| --- | --- |
| `schema_version` | `1` |
| `scope` | `batteryos_consolidated_advisory_report` |
| `read_only`, `advisory_only` | Always `True` |
| `execution_performed` | Always `False` |
| `hardware_validated` | Always `False` |
| `input_metadata` | Request validity, input errors, candidate/baseline kinds and IDs, typed configuration, previous-state presence |
| `validation_results` | Phase 1 candidate validation (and Phase 2 fixture validation when applicable), per-baseline validation results and issues |
| `sampling_quality` | Phase 1 `assess_run_quality` overall, suitability, reasons, and sampling cadence detail |
| `baseline_analysis` | `unavailable`/`evaluated`/`invalid`/`insufficient`, reason, completeness (`complete`), eligibility/comparison status, invalid fixture/benchmark counts, full Phase 3 `BaselineReport.to_dict()`, Phase 3 `BaselineComparison.to_dict()` |
| `battery_intelligence` | Phase 5 evaluation status, overall status, evidence quality, provenance summary, full `BatteryIntelligenceReport.to_dict()` |
| `policy_evaluation` | Phase 6 evaluation status, decision status/code/action, `execution_performed=False`, full `PolicyEvaluationReport.to_dict()` including rejected actions/conflicts |
| `evidence_provenance` | Candidate record sources, field provenance classes, Phase 2 hardware-validation flag, measurement classes, hardware-observed flags, baseline provenance |
| `warnings_and_limitations` | Deduplicated global statements, validation issue lines, sampling limitations, baseline/intelligence/policy known limitations, deferral notes |
| `overall_status` | One of the five statuses below |

### Overall statuses

| Status | Meaning / classification priority |
| --- | --- |
| `invalid_input` | Request/evidence structure invalid, candidate Phase 1 validation failed, or candidate Phase 2 fixture validation failed |
| `unavailable_evidence` | Candidate structurally valid but sampling/quality insufficient (`insufficient`) or zero usable samples |
| `deferred_evaluation` | Candidate usable, but Phase 6 decision status is `deferred` (evidence requirement, unsupported action, invalid telemetry, or constraints) |
| `partial_analysis` | Analysis completed with policy recommendation, but baseline is absent/invalid/insufficient/incompatible/inconclusive, quality has warnings, or intelligence is incomplete (missing runtime/condition data) |
| `successful_analysis` | Candidate valid and acceptable, baseline evaluated/compatible, intelligence complete, and policy produced a recommendation |

Invalid requests and unavailable evidence return exit code `2` from the CLI even
though a deterministic JSON report is printed for diagnosis. Deferred evaluation
is a valid advisory outcome (exit code `0`) with explicit rejected/conflicting
actions and no execution.

## Evidence, Confidence, and Advisory Semantics

- Phase 2 normalized samples preserve per-field `measurement_states` and
  `measurement_provenance`; unavailable/invalid values remain `None`, never zero.
- Phase 3 eligibility warnings (for example `provenance.synthetic_fixture`) and
  Phase 5/6 confidence limitations are preserved verbatim in their embedded
  reports and consolidated warnings.
- `hardware_observed` means supplied metadata classifies evidence as
  `kernel_reported`; it never means hardware was accessed or validated.
- Synthetic fixture evidence caps intelligence evidence quality at `low`;
  Balanced/Performance policy profiles may defer rather than recommend.
- Rejected policy actions, conflicts, decision reasons, evidence references,
  assumptions, and trade-offs remain in `policy_evaluation.report`.
- Units remain those of the existing phase reports (percent, Wh, W, V, A, C,
  seconds), as defined by `batteryos.baseline.RUN_METRICS` and Phase 1 metrics.

## R1.1 Hardening Notes

R1.1 hardens the existing reporting layer without changing its architecture or
any Phase 1–6 implementation:

- Public API/input handling: exact-integer request schema validation, strict
  finite-number handling (including overflow-safe conversion of huge integers),
  recursive evidence finite-number validation, typed configuration/domain
  validation, strict input copying, and preservation of unknown provenance as
  `unknown` without promotion.
- Request parsing: malformed nested configuration and non-string mapping keys
  produce `invalid_input` reports with explicit errors; typed direct-API
  configuration errors raise `ValueError`/`ReportInputError` consistently.
- Baseline reporting: `baseline_analysis.complete` is now false when supplied
  baseline benchmark manifests fail Phase 1 validation, with a separate
  `invalid_benchmark_manifest_count` and an explicit warning. Invalid fixtures
  remain counted separately as `skipped_invalid_fixture_count`.
- Serialization: `report_to_json()` remains strict (`allow_nan=False`) and
  rejects non-finite values; `BatteryOSReport.to_dict()` remains JSON-native.
- CLI: argument parsing errors and invalid UTF-8 files use the structured JSON
  stderr path (exit `2`); ordinary user errors never print tracebacks;
  unexpected internal failures remain exit `1` with a distinguishable
  `report processing failed:` message. Stdout contains only report JSON.

### Packaging verification

Static verification (R1.1) confirmed:

- `pyproject.toml` build backend is `setuptools.build_meta` with
  `requires = ["setuptools>=68"]`.
- `batteryos.reporting` is included in `[tool.setuptools].packages`.
- `battery-report = "batteryos.cli.report_cli:main"` is declared and the
  callable imports correctly; `battery-d`, `batteryctl` and existing packages
  remain intact.
- `dependencies = []`; no dependencies were added.

Wheel-building verification is **not available in this workspace**: `python -m
build` is unavailable and `setuptools`/`wheel` are not installed. Per R1.1
constraints, no build dependency was installed and no wheel build was attempted.
Static metadata/entry-point checks and tests passed.

## Known Limitations

- Software integration is fixture-tested only; no Linux/MX/MSI hardware
  validation has been performed and no live acquisition is enabled.
- No Phase 7 execution layer, capability adapter, confirmation gate, rollback,
  hardware probe, or system-changing control exists in this package.
- Existing phase heuristics/thresholds are not hardware-calibrated; reports are
  advisory and may intentionally defer recommendations.
- Raw telemetry fixture manifests have fewer populated metrics than full captured
  benchmark manifests (for example CPU frequency/load), so default baseline
  requirements may need an explicit `maximum_missing_data_percentage` override
  for raw-fixture baselines. This is reported honestly rather than filled in.
- Phase 2 fixture/wrapper conversion relies on explicit `environment` input for
  clean baseline eligibility; absent environment metadata produces warnings and
  may prevent baseline eligibility by design.
- `pyproject.toml` distribution metadata (`batteryos-telemetry` 0.1.0) remains
  unchanged apart from adding the reporting package and `battery-report` script.
  Wheel-build verification is blocked by the missing build backend dependencies
  in this environment, as noted above.

## Separation from Legacy Controls

The reporting layer imports no legacy control modules and has no path to
`powerprofilesctl`, sysfs brightness writes, `systemctl suspend`, or
`systemctl poweroff`. Legacy state-changing commands remain outside Phase 6 and
outside this reporting layer as documented in
`docs/PROJECT_STATUS_AND_ARCHITECTURE.md` §16. Future controlled execution is
still Phase 7 work requiring a separate approved design.

## Tests

`tests/test_reporting.py` adds focused fixture-only integration tests covering:

- complete Phase 1–6 fixture pipeline from raw Phase 2 wrappers through baseline,
  intelligence, and policy;
- missing telemetry, invalid telemetry, invalid Phase 2 fixtures, and unavailable
  sampling evidence;
- synthetic provenance preservation and non-promotion;
- missing baseline behavior without fabrication;
- partial intelligence results and policy deferral;
- unsupported policy actions, rejected actions, and conflicts;
- deterministic serialization/request equivalence and input immutability;
- report status classification for all five statuses;
- explicit no-execution guarantees across report/policy/decision payloads;
- CLI valid explicit-file reporting, missing/malformed JSON, and invalid request
  exit codes.

R1.1 added 14 focused hardening tests (30 reporting tests total) covering wrong
input types, missing required fields, exact schema validation, malformed nested
configuration, non-finite/huge numerics, unknown provenance, input immutability,
baseline completeness counts, strict serialization, package metadata, CLI status
and exit-code matrix, structured argument/encoding errors, and internal-error
distinction.

Full regression suite after R1.1: **419 tests, 418 passed, 1 skipped** (Windows
symlink test), genuine Python process exit code **0**.
Focused existing Phase 1–6 suites: **278 tests** passed with 1 skipped.
