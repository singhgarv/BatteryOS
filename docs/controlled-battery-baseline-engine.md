# BatteryOS Controlled Battery Baseline Engine (Phase 3)

## Status and Scope

This document describes the controlled baseline engine under
`src/batteryos/baseline/`. It compiles validated benchmark run manifests into
deterministic baseline datasets, evaluates explicit eligibility rules, computes
descriptive statistics, compares candidates against an eligible reference baseline,
and produces deterministic reports.

The engine is **software-only**. Every input in the current milestone is a synthetic
fixture manifest. No real hardware has been measured, no Linux/USB acquisition exists
in this package, and no battery-life improvement is claimed. The engine never reads
sysfs/procfs, enumerates USB devices, executes commands, changes power settings, or
performs privileged operations.

## Architecture

```text
benchmark run manifests (synthetic fixtures)
        |
        v
validate_run() / assess_run_quality() / analyze_run()   [existing Phase 1 APIs]
        |
        v
baseline/builder.py    -> BaselineDataset (included + excluded runs, exclusions)
baseline/conditions.py -> MeasurementConditions (metadata only; unknown stays None)
baseline/statistics.py -> between-run statistics + separate within-run dispersion
baseline/quality.py    -> BaselineEligibility (invalid/insufficient/eligible_with_warnings/eligible)
        |
        v
baseline/comparison.py -> BaselineComparison (run or dataset vs eligible baseline)
        |
        v
baseline/report.py     -> deterministic BaselineReport
```

| Module | Responsibility |
| --- | --- |
| `model.py` | Value models, metric units, condition fields, `BaselineRequirements`, `ConditionPolicy` |
| `conditions.py` | Condition extraction, provenance classification, tolerance-aware condition comparison |
| `statistics.py` | Descriptive statistics over independent runs; within-run dispersion |
| `quality.py` | Explicit eligibility rules and status determination |
| `builder.py` | Deterministic dataset compilation, exclusions, justifications |
| `comparison.py` | Run/dataset comparison against an eligible baseline |
| `report.py` | Deterministic structured report |

Reused existing functionality (no benchmark code was modified):

- `validate_run()` - structural manifest validation.
- `assess_run_quality()` - structural validity + sampling sufficiency + warnings.
- `analyze_run()` - duration, missing data, energy/percentage changes, power, CPU,
  temperature, and provenance classes.
- `analyze_sampling()` - transitive cadence analysis used through `assess_run_quality`.

## Data Model and Provenance

Baseline metrics are taken from `analyze_run()` output, never recomputed:

| Metric key | Unit | Source |
| --- | --- | --- |
| `battery_percentage_point_change` | `percentage_points` | `analyze_run` change + class |
| `energy_remaining_change_wh` | `Wh` | `analyze_run` change + provenance class |
| `average_power_w` | `W` | `analyze_run.average_power.value_w` + class/method |
| `average_cpu_utilization_percent` | `percent` | `analyze_run` average |
| `average_temperature_c` | `C` | `analyze_run` average |
| `duration_seconds` | `s` | run boundaries |
| `missing_data_percentage` | `percent` | benchmark metric slots |

Sample-level observations are used only for within-run dispersion:
`battery_percent`, `energy_now_wh`, `power_w`, `temperature_c`,
`cpu_utilization_percent`.

Provenance is classified from supplied metadata only (`measurement_provenance` values
and sample `source.record_source`):

- `synthetic_fixture` - any synthetic marker wins; never treated as hardware data.
- `kernel_reported` - only when all supplied classes are `kernel_reported`.
- `calculated_estimate` - estimated values only.
- `mixed` - conflicting supplied classes.
- `unknown` - no usable provenance metadata.

`hardware_observed` is `True` only for `kernel_reported`. Synthetic fixtures are
capped at `eligible_with_warnings` and comparison notes state that the comparison is
a fixture comparison.

## Measurement Conditions

Conditions are extracted from manifest metadata; unknown values stay `None` and are
never inferred or treated as matching known values.

Required for eligibility/matching (default):
`workload_name`, `measurement_class`, `ac_connected_at_start`, `charging_at_start`,
`sampling_interval_seconds`, `duration_seconds`.

Optional (recorded and compared when present):
`screen_brightness_percent_at_start`, `network_state_at_start`,
`ambient_temperature_c`, `device_kind`, `device_id`, `record_source`.

Tolerance defaults (`ConditionPolicy`): duration +/-10 % relative, sampling interval
+/-5 % relative, brightness +/-5 percentage points, ambient temperature +/-2 C.
Any other field must match exactly.

Unknown handling:

- Required condition unknown -> run excluded (`conditions.unknown_required`) unless an
  explicit non-empty justification is supplied.
- Optional known mismatch -> excluded (`conditions.mismatch`) unless justified.
- Optional unknown on one side, known on the other -> included with warning and the
  field recorded in `unknown_condition_fields`.
- Optional unknown on both sides -> recorded as unknown (not "matched"), never both
  silently treated as equal.

## Dataset Builder

`BaselineDatasetBuilder.build(runs)` processes manifests in order and is
deterministic for identical inputs.

Every supplied manifest ends up either included or excluded with explicit codes;
nothing is dropped silently. Supplied manifests are deep-copied, never mutated.

Exclusion codes (preserved in `excluded_runs` together with validation issue codes
and human-readable reasons):

| Code | Meaning |
| --- | --- |
| `run.invalid_structure` | entry is not a mapping / manifest object |
| `run.duplicate_identifier` | a run with the same `run_id` was already seen |
| `run.invalid` | `validate_run()` failed; issue codes appended |
| `run.processing_error` | defensive catch; analysis raised |
| `run.quality_not_acceptable` | run quality overall not in `allowed_run_quality` |
| `run.not_suitable_for_comparison` | `suitable_for_comparison` not true |
| `run.missing_data_unavailable` | missing-data percentage could not be evaluated |
| `run.missing_data_exceeded` | missing data above threshold |
| `run.duration_unknown` / `run.duration_insufficient` | duration checks |
| `conditions.mismatch` | known condition differs beyond tolerance |
| `conditions.unknown_required` | required condition unknown |
| `conditions.reference_unknown` | reference condition unknown vs known candidate |

Grouping rules:

- All included runs share one reference condition set (the first included run).
- Known differences are rejected unless `justifications={field: "reason"}` is passed;
  a justification must be a non-empty string. Waived deviations are recorded in
  `condition_waivers` and in the report, and cap eligibility at
  `eligible_with_warnings`.
- Synthetic and `kernel_reported` runs are never combined without an explicit
  justification for `measurement_class`.
- `baseline_id` defaults to a deterministic `baseline-<sha256 prefix>` derived from
  included run IDs. An invalid explicit identifier falls back to the generated one
  with the `dataset.identifier_invalid` warning.
- `created_at` is stored only when it is a valid ISO-8601 timestamp string; otherwise
  it stays `None` with `dataset.created_at_invalid` (nothing is invented).

## Eligibility Rules and Outcomes

`BaselineRequirements` centralizes all thresholds (no scattered constants):

| Requirement | Default |
| --- | --- |
| `minimum_independent_runs` | `3` |
| `maximum_missing_data_percentage` | `5.0` |
| `maximum_variability_cv_percent` | `20.0` |
| `variability_metrics` | `("average_power_w",)` |
| `allowed_run_quality` | `("acceptable",)` |
| `required_condition_fields` | workload, measurement class, AC, charging, interval, duration |
| `require_sampling_sufficient` | `True` |
| `require_suitable_for_comparison` | `True` |
| `require_hardware_observation` | `False` |
| `minimum_duration_seconds` | `None` (disabled) |

Outcome statuses:

- `invalid` - empty input, no valid runs, structurally broken dataset.
- `insufficient` - any other error: too few independent runs, exceeded missing-data
  or variability thresholds, unknown required conditions, inconsistent included
  conditions, unknown provenance, missing hardware-observation requirement, or no
  included runs for non-structural reasons.
- `eligible_with_warnings` - all hard rules pass, but warnings exist: synthetic or
  estimated provenance, unknown optional conditions, justified deviations, accepted
  warning-quality runs, invalid identifier/timestamp fallbacks, or unmeasurable
  variability.
- `eligible` - all rules pass with no warnings.

`eligibility.rule_results` reports each rule separately, `error_codes` and
`warning_codes` enumerate codes, and `requirements` snapshots the configuration used.

## Statistical Methodology

Documented assumptions (reported with every summary in `assumptions`):

- The independent statistical unit is a whole run. Telemetry samples from one run
  are never treated as independent observations and never inflate the run count.
- Sample standard deviation divides by `n - 1`; population standard deviation divides
  by `n`. Both are omitted (`None`) when undefined rather than fabricated.
- Missing, boolean, string, `NaN`, infinite, or overflowing values are skipped from
  a metric's count and never replaced with zero.
- Coefficient of variation is computed only when the sample standard deviation exists
  and the mean is finite and positive; it is descriptive only.
- Standard error (`s / sqrt(n)`) is reported only for `n >= 2` and is descriptive
  only. No confidence interval or statistical-significance claim is produced.

Per metric the summary reports: mean (`fmean`), median, minimum, maximum, range,
sample and population standard deviation, count, missing-run count, standard error,
value classes, between-run variability, and per-metric limitations.

Between-run vs within-run variation are kept separate:

- `metrics[*].between_run_variability` - distribution of independent run summaries
  (`basis: independent_run_summaries`).
- `within_run_variability` - mean/maximum of per-run sample standard deviations
  (`basis: within-run sample dispersion; not independent observations`), drawn from
  each included run's preserved `within_run` statistics.

Total sample observations are recorded for traceability but are never used as `n`.

## Comparison Methodology

`compare_run_to_baseline(run, baseline)` and
`compare_dataset_to_baseline(candidate_dataset, baseline)` require:

1. A `BaselineDataset` baseline whose eligibility is `eligible` or
   `eligible_with_warnings`.
2. A structurally valid, quality-suitable candidate (run), or an eligible candidate
   dataset.
3. Matching schema units. Baseline units not matching the schema unit raise
   `comparison.baseline_unit_incompatible`; candidate unit differences raise
   `comparison.unit_mismatch`. Values are never converted or combined across units.

Metric differences:

- absolute difference = candidate value - baseline value (rounded to 6 decimals);
- percentage difference = `(candidate - baseline) / |baseline| * 100` (rounded to 3
  decimals), computed only when the baseline value is finite and non-zero;
- zero reference values keep the absolute difference but set the percentage to `None`
  with the note `percentage difference is undefined for a zero reference value`;
- direction is `higher`, `lower`, or `same` - never "better" or "worse".

Comparison outcomes:

| Status | Meaning |
| --- | --- |
| `identical` | all metrics comparable and zero difference, no waived or unknown conditions |
| `compatible` | comparable with at least one non-zero difference or a justified deviation |
| `inconclusive` | required/optional condition unknown on one side and not justified |
| `incompatible` | known condition mismatch or unit mismatch |
| `insufficient_data` | ineligible baseline/candidate, invalid/unsuitable candidate, or a metric unavailable on either side |

Unknown required or optional conditions produce `inconclusive`, not `incompatible`.
Known mismatches (workload, AC, charging, duration/interval/brightness beyond
tolerance, provenance class) produce `incompatible` unless explicitly justified.
Every comparison carries the observation-only note and, when either side is not
`kernel_reported`, the fixture-comparison note. Original baseline statistics,
candidate metric values, analysis, and the raw candidate manifest are preserved.

## Reporting

`build_baseline_report(dataset, comparisons=[...])` returns a `BaselineReport` with:
baseline identifier, creation timestamp, eligibility, conditions and condition
assessment (required fields, policy, unknown fields, waivers), units, provenance,
included runs (conditions, metric values, within-run stats, quality, analysis subset,
raw manifest), excluded runs with codes/reasons, statistics, warnings, comparisons,
compatibility assessment, and known limitations. Reports are deterministic for
identical inputs and state that no hardware acquisition occurred.

## Safety and Limitations

- Synthetic fixtures only; no hardware, sysfs/procfs, USB enumeration, shell execution,
  power settings, or privileged operations.
- A small synthetic dataset does not establish a statistically reliable real-world
  baseline; no confidence interval or significance claim is made.
- Provenance labels are only as trustworthy as supplied metadata; synthetic markers
  always win and unknown metadata blocks eligibility and comparison.
- Variability defaults check only `average_power_w`; other metrics can be selected via
  `variability_metrics` but are not silently added.
- Optional ambient temperature and record source are not part of standard benchmark
  manifests; when absent they cap eligibility at `eligible_with_warnings`.
- The engine reports observed differences only; it does not attribute causes or
  authorize policy effects.

## Requirements Before Real Hardware Baseline Validation

1. Separately approved, read-only Linux acquisition that produces real benchmark
   manifests through the existing Phase 1/Phase 2 interfaces.
2. Provenance recorded as `kernel_reported` only from verified kernel sources.
3. Documented environment, display, network, AC/charging, workload, and ambient
   conditions captured per run.
4. An approved repeat protocol (run count, duration, stabilization) and explicit
   justification log for any condition deviation.
5. Evidence review before any policy-effect measurement; policy-effect experiments
   need their own approval and rollback plan (see `docs/battery-baseline-protocol.md`).

## Implemented Software versus Untested Hardware Assumptions

| Capability | Status |
| --- | --- |
| Deterministic dataset builder with explicit exclusions | Implemented and tested |
| Condition extraction and provenance classification | Implemented and tested |
| Configurable eligibility rules and four statuses | Implemented and tested |
| Between-run and within-run descriptive statistics | Implemented and tested |
| Run/dataset comparisons with inconclusive/incompatible outcomes | Implemented and tested |
| Deterministic structured reports | Implemented and tested |
| Real hardware baseline acquisition or validation | Not implemented, not tested |
| Battery-life improvement or policy-effect claims | Not claimed |
