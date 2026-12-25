# BatteryOS Battery Intelligence Engine (Phase 5)

## Status and Scope

This document describes the advisory analysis layer under
`src/batteryos/intelligence/`.

The engine consumes validated benchmark run manifests, existing Phase 1
validation/analysis results, Phase 2 provenance classifications, Phase 3
baseline datasets, and Phase 3 comparison outputs. It produces deterministic,
explainable assessments, condition indicators, runtime estimates, anomalies,
structured insights, and a serializable report.

This is **analysis-only** software. No system setting, power control, device
access, driver, or hardware was modified or validated. Findings are advisory and
not production-readiness or battery-life claims.

## Safety Boundaries

The package contains no subprocess, shell, network, device, or filesystem
operations in production code. It performs no charging control, CPU frequency
changes, thermal control, battery limits, or suspend/resume actions, and no
automatic device enumeration. It uses no machine-learning dependency and no
Phase 6 policy or Phase 7 execution functionality. All calculations operate on
supplied in-memory data structures.

## Architecture and Data Flow

```text
benchmark run manifest
   |
   +--> benchmark.validate_run / analyze_run / assess_run_quality   [Phase 1, reused]
   +--> baseline.extract_conditions / sample_metric_values          [Phase 3, reused]
   +--> baseline.compare_run_to_baseline (when baseline provided)   [Phase 3, reused]
   |
   v
assessment.py  -> BatteryPerformanceAssessment + evidence quality classification
condition.py   -> ConditionAssessment (initial/final battery snapshots)
runtime.py     -> RuntimeEstimate (status, confidence, assumptions, warnings)
anomalies.py   -> BatteryAnomaly list (deterministic, threshold-driven)
insights.py    -> BatteryInsight list (structured, traceable, advisory)
report.py      -> BatteryIntelligenceReport + analyze_battery_run()
```

| Module | Responsibility |
| --- | --- |
| `models.py` | Immutable value models, categories, severities, confidence vocabulary |
| `thresholds.py` | `IntelligenceThresholds` and documented `THRESHOLD_RATIONALE` |
| `assessment.py` | Performance interpretation of Phase 1/3 outputs + evidence classification |
| `condition.py` | Energy/capacity ratios with validity guards and flags |
| `runtime.py` | Runtime estimation with explicit status/assumption/confidence handling |
| `anomalies.py` | Thresholded anomaly detection with evidence and limitation references |
| `insights.py` | Structured insight assembly, severity mapping, advisory recommendations |
| `report.py` | Deterministic report assembly, `to_dict()`, and entry point |

Reuse: no second telemetry, baseline, or comparison representation is created.
The report embeds the exact `BaselineComparison.to_dict()` output when a
comparison is supplied or computed.

## Inputs and Data Quality

`analyze_battery_run(run, *, baseline=None, comparison=None, requirements=None,
thresholds=None)` accepts one benchmark manifest (Phase 1 schema). A Phase 3
`BaselineDataset` or a precomputed `BaselineComparison` may be provided.

- Invalid telemetry (`validate_run` errors) is rejected: conditions and runtime
  are not computed, a single `telemetry.invalid` critical insight/anomaly is
  emitted, and the report status is `invalid_telemetry`.
- Missing values stay unavailable (`None`): no zero substitution is performed.
- Provenance is preserved through Phase 3 `classify_measurement`:
  `synthetic_fixture`, `kernel_reported`, `calculated_estimate`, `mixed`,
  `unknown`. `hardware_observed` is true only for `kernel_reported`.
- Synthetic fixtures cap evidence quality at `low` and produce an explicit
  `provenance.synthetic_fixture` insight; synthetic data is never described as
  hardware observation.
- Directly observed power (mean of observed power samples) is distinguished
  from calculated power estimates (energy-delta/duration or derived) through
  `power_basis`, `power_value_class`, and a dedicated insight.

## Battery Performance Assessment

`assess_run(run)` composes: `validate_run()` issues and validity,
`analyze_run()` metrics (average power and method/value class, energy change
and class, percentage-point change, CPU/temperature averages, sample counts,
duration, missing-data percentage), run quality (`assess_run_quality`), Phase 3
condition/provenance extraction, and within-run sample diagnostics.

Diagnostics (deterministic, derived from already-validated samples):
power count/mean/standard deviation/coefficient of variation/min/max, largest
adjacent battery-percentage step, largest adjacent energy step (absolute and
relative).

Evidence quality (`insufficient` < `low` < `medium` < `high`):

- invalid telemetry -> `insufficient`;
- `kernel_reported` with sufficient sampling, enough samples, missing data
  within threshold, and quality `acceptable` -> `high`;
- `kernel_reported` with evidence checks passing but quality warnings -> `medium`;
- `kernel_reported` with insufficient sampling -> `insufficient`; otherwise `low`;
- non-kernel provenance: `low` when sampling/sample-count checks pass, else
  `insufficient`.

## Battery Condition Indicators

`assess_condition(battery_state, ...)` evaluates reported `battery_level`,
`battery_health`, `energy_now_wh`, `energy_full_wh`, `energy_design_wh`.

Ratios are calculated only when required values are finite and valid:

- `full_to_design_ratio = energy_full / energy_design` (design > 0, full >= 0)
- `remaining_to_full_ratio = energy_now / energy_full` (full > 0, now >= 0)
- `remaining_to_design_ratio = energy_now / energy_design` (design > 0, now >= 0)
- `implied_health_percent = full_to_design_ratio * 100`

Flags: `state_unavailable`, `missing_energy_*`, `energy_full_nonpositive`,
`energy_design_nonpositive`, `invalid_negative_energy_*`, `invalid_battery_level`,
`invalid_health_percent`, `energy_full_exceeds_design`, `energy_now_exceeds_full`,
`capacity_ratio_low`, `capacity_ratio_critical_low`, `health_ratio_inconsistent`.

Condition confidence: `insufficient` when no ratio can be computed; `high` for
`kernel_reported` with complete inputs and no flags; `medium` for
`kernel_reported` without suspicious flags; otherwise `low`.

Every condition assessment and insight states explicitly that capacity ratios
are telemetry-derived indicators and **not a diagnosis of physical battery health
or degradation**.

## Runtime Estimation

`estimate_runtime(assessment, battery_state, ...)` returns status, hours,
confidence, assumptions, limitations, warnings, and reasons.

Statuses:

| Status | Meaning |
| --- | --- |
| `estimated` | finite positive energy and power produced a plausible runtime |
| `insufficient_evidence` | invalid telemetry, missing state, missing/non-positive energy or power |
| `not_applicable` | charging or AC-connected state makes discharge runtime inapplicable |
| `implausible_input` | remaining energy above full energy, power above 500 W, or runtime outside 0.05-72 h |

Formula: `runtime_hours = energy_now_wh / average_power_w` (advisory only).

Runtime confidence:

- `high`: `kernel_reported`, observed-sample power, sampling sufficient,
  enough samples, known battery-powered state, stable power, completeness ok;
- `medium`: `kernel_reported` with 4-5 of those evidence checks passing (for
  example estimated power or unstable power);
- `low`: other estimated cases (including all synthetic fixtures).

Assumptions are always listed: constant average power, current remaining energy
as starting energy, no voltage sag/aging/thermal modeling, power basis
(observed vs calculated estimate), and charging/AC state (known or assumed).
Limitations state that estimates are not guaranteed battery life and no
confidence interval is computed.

## Anomaly Detection

`detect_anomalies(...)` produces deterministic anomalies with code, category,
severity, explanation, evidence references, details, and limitations.

| Code | Trigger | Default threshold |
| --- | --- | --- |
| `telemetry.invalid` | `validate_run` errors | any error |
| `sampling.inadequate` | sampling insufficient, sample count too low, missing data high | 3 samples, 25% missing |
| `measurement.inconsistent_power_state` | charging true while AC disconnected (Phase 1 warning or recorded conditions) | boolean mismatch |
| `measurement.energy_increased_while_discharging` | Phase 1 validation warning surfaced | warning code |
| `measurement.energy_now_exceeds_full` | Phase 1 validation warning surfaced | warning code |
| `power.variability_high` | sample power coefficient of variation high | 35% warning / 75% critical |
| `measurement.capacity_step` | largest adjacent battery percentage step | 10 points |
| `measurement.energy_step` | largest adjacent relative energy step | 0.25 |
| `condition.measurements_unavailable` | missing energy_now/full/design | any missing |
| `condition.invalid_measurement` | negative/non-positive/out-of-range condition values | any invalid |
| `condition.energy_full_exceeds_design` | full/design ratio above plausible limit | 1.2 |
| `condition.energy_now_exceeds_full` | remaining energy above full energy | any exceed |
| `condition.health_ratio_inconsistent` | reported health differs from implied ratio | 15 points |
| `condition.low_capacity_ratio` | full/design ratio below warning/critical band | 0.6 warning / 0.4 critical |
| `baseline.comparison_unavailable` | comparison incompatible/inconclusive/insufficient | status-based |
| `baseline.power_regression` | candidate power above baseline mean | +20% warning / +40% critical |
| `baseline.energy_change_deviation` | absolute energy-change difference vs baseline | 25% relative |

Comparison anomalies require an eligible compatible baseline; relative
percentages follow Phase 3 (`(candidate - baseline) / |baseline| * 100`). Lower
power produces an informational insight, never an "improvement" anomaly or
claim. Anomaly confidence is `high` for structural/sampling facts, `medium` for
kernel-reported comparison and sample-based checks, and `low` when provenance
or value classes differ (synthetic fixtures or estimated power).

Rationale for every threshold lives in `THRESHOLD_RATIONALE`
(`thresholds.py`), and every value is configurable via `IntelligenceThresholds`.

## Insights

`build_insights(...)` emits deterministic structured insights:

`code`, `category`, `severity`, `title`, `explanation`, `confidence`,
`evidence` (source path, value, unit, provenance, note), `limitations`,
`recommendation` (or none), and `source_anomaly` for anomaly-derived insights.

Categories: `performance`, `condition`, `runtime`, `data_quality`, `baseline`,
`provenance`. Severities: `info`, `warning`, `critical`. Confidence levels:
`insufficient`, `low`, `medium`, `high`.

Base insights: `telemetry.invalid` (or) `provenance.synthetic_fixture` /
`provenance.uncertain`, `performance.summary` or
`performance.insufficient_data`, `performance.estimated_power`,
`condition.summary`, `runtime.estimate` / `runtime.not_applicable` /
`runtime.insufficient_evidence`, and baseline observations
(`baseline.comparison_summary` or `baseline.power_lower_than_reference`).
Every anomaly without a matching base insight becomes an insight with an
advisory recommendation where justified.

Report `overall_status`: `invalid_telemetry` (validation failure),
`inconclusive` (evidence quality insufficient), `attention_recommended` (any
warning/critical insight with non-insufficient confidence), otherwise
`no_concerns_detected`.

## Report and Serialization

`analyze_battery_run()` returns a `BatteryIntelligenceReport` whose `to_dict()`
is deterministic and JSON-serializable for identical inputs. It contains schema
version, scope (`battery_intelligence_advisory_only`), read-only and
hardware-validation flags, measurement class, run id, overall status, evidence
quality, assessment, initial/final condition assessments, primary condition,
runtime estimate, preserved baseline comparison output, anomalies, insights,
provenance summary, thresholds used, and known limitations. The input manifest
is never mutated.

## Examples (Synthetic Fixtures)

Kernel-reported fixture (3 samples, 12 W, 20 s, complete fields):

```python
from batteryos.intelligence import analyze_battery_run

report = analyze_battery_run(kernel_fixture_manifest)
report.overall_status         # "no_concerns_detected"
report.evidence_quality       # "high"
report.runtime.runtime_hours  # 1.65 (19.8 Wh / 12 W)
report.runtime.confidence     # "high"
report.primary_condition.full_to_design_ratio  # 0.634921
```

Baseline comparison fixture (eligible 3-run kernel baseline, candidate 15 W):

```python
report = analyze_battery_run(candidate_manifest, baseline=baseline_dataset)
report.comparison["status"]             # "compatible"
[item.code for item in report.anomalies]  # ["baseline.power_regression", ...]
report.overall_status                   # "attention_recommended"
```

Synthetic fixture: same numbers with `synthetic_fixture` provenance produce
`evidence_quality == "low"`, runtime confidence `low`, a
`provenance.synthetic_fixture` insight, and explicit non-hardware limitations.

## Limitations

- Advisory analysis only; no production-readiness, hardware-compatibility, or
  battery-life claim is made.
- Runtime uses constant average power and current remaining energy; it ignores
  load changes, temperature, voltage sag, and aging.
- Capacity ratios reflect reported telemetry only; they do not diagnose
  physical battery health or degradation.
- Evidence quality is a deterministic heuristic classification, not a
  statistical confidence interval or significance test.
- Baseline comparisons depend on Phase 3 eligibility and recorded-condition
  compatibility; missing/unrecorded factors can differ.
- Synthetic fixtures validate software logic only, not real-device behavior.

## Future Compatibility

Phase 6 policy functionality and Phase 7 execution are intentionally absent.
Insights contain advisory recommendations only and never trigger actions.
