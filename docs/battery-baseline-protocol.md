# BatteryOS Controlled Linux Battery-Baseline Protocol

## Status and Scope

This document is a future experimental plan only. It does not record completed hardware validation, and it does not claim battery-life improvement. No experiment described here should be run until the user explicitly approves a Linux/USB testing workflow.

The protocol is read-only with respect to host power and system settings. It must not modify the internal drive, boot configuration, firmware, kernel parameters, power profiles, CPU governors, thermal controls, fans, services, or privileged settings. All repository work remains inside `P:\GBat`; Linux test evidence must be stored separately according to the approved workflow.

## 1. Purpose and Experimental Hypothesis

The purpose of baseline measurement is to characterize how the unmodified, supported Linux system reports battery energy, power, workload, temperature, and sampling cadence under documented conditions.

Primary hypothesis for a future baseline study:

> Under fixed hardware, software, workload, display, connectivity, and AC conditions, repeated read-only benchmark runs will produce sufficiently consistent duration, energy-change, and power observations to support comparison within a clearly stated uncertainty range.

The hypothesis is about measurement repeatability, not battery-life improvement. A failed baseline must be reported as a measurement limitation rather than hidden.

## 2. Separate Experiment Types

Keep these three experiment types distinct in every report:

1. **Baseline measurement**
   - Measures the existing system with no BatteryOS policy applied.
   - Establishes observed energy/power behavior and measurement variance.
   - Uses read-only telemetry and benchmark recording only.

2. **Controlled comparison**
   - Compares baseline runs with another explicitly documented condition or configuration.
   - Requires matched hardware, workload, display, network, AC state, duration, and accepted data quality.
   - Reports differences with uncertainty and does not automatically imply a policy effect.

3. **Policy-effect measurement**
   - Compares baseline runs against runs with a specifically identified, approved, reversible policy.
   - Requires separate safety approval, rollback procedure, and evidence that the policy was actually active.
   - Is not authorized by the current project state and must not be inferred from simulation output.

Simulation results are hypothetical and must never be presented as measured policy effects.

## 3. Environment Identification

For every experiment session, record at minimum:

- Laptop model and battery identifiers appropriate for engineering notes without collecting personal files or credentials.
- Battery count, design energy/capacity, full-charge energy/capacity, and current health where available.
- OS name, release, kernel version, architecture, and BatteryOS version.
- CPU model, memory size, and applicable power-management backend/profile state.
- Firmware/BIOS version if available.
- Whether the system is running from an approved live USB environment and which image/version was used.
- Date/time, timezone, ambient conditions if known, and any unusual background activity.

Use BatteryOS environment metadata where possible. Do not record hostname, username, serial number, MAC address, SSID, IP address, or unrelated personal data.

## 4. Pre-Run Stabilization

Before a baseline trial:

1. Boot the approved environment and wait for startup activity to settle.
2. Confirm that no updates, indexing, downloads, or unrelated background jobs are running.
3. Keep the machine connected to power only for the preparation step if required by the approved test plan; record the actual state before measurement.
4. Decide and document whether the trial is a battery-discharge run or an AC-connected run. Do not mix them.
5. Allow the machine and battery to reach a stable thermal state. Record a warm-up period if used, and exclude or separately label warm-up samples.
6. Keep the test environment physically stable and avoid moving the laptop during a run.

## 5. Battery Starting and Ending Conditions

For a battery-discharge baseline:

- Start at a consistent battery percentage across repeats, such as a documented target near 80% when feasible. Avoid starting at 100% or near empty.
- Disconnect AC before the run and confirm explicit `ac_connected` and `charging` values.
- Record starting percentage, battery health, remaining energy, full energy, design energy, voltage, current, power, and measurement provenance.
- Record ending values at the same logical point after the final boundary sample.
- If AC or charging state changes during a run, label the run as contaminated and exclude it from battery-discharge comparison unless the change was the intended experimental factor.
- Do not infer discharge merely because `charging` is false. Use the reported AC/charging state conservatively; unknown states remain unknown.

For an AC-connected baseline, document that the run does not measure battery discharge and do not calculate discharge power from it.

## 6. Workload Consistency

- Use only supported descriptive workloads: `idle`, `manual`, or the non-executing `cpu-placeholder` metadata label.
- `cpu-placeholder` does not create CPU load and must not be described as a stress test.
- For idle baseline, avoid intentional foreground activity and document any unavoidable maintenance activity.
- For manual workload, record the exact application, content/resolution where relevant, interaction pattern, and workload start/stop boundaries.
- BatteryOS must not launch arbitrary commands or scripts for a benchmark.
- Keep workload duration distinct from total measurement duration.

## 7. Display and Connectivity Conditions

Hold and record these conditions consistently across comparable runs:

- Screen brightness percentage and whether the screen remained on, dimmed, or locked.
- Wi-Fi state, connected/disconnected status, and network activity.
- Bluetooth, external devices, and any removable media state where relevant.
- Screen blanking/sleep and lock-screen timers, if they affect the test.
- Any unavoidable background services or updates.

If a condition cannot be controlled, record it as a limitation and treat affected runs cautiously.

## 8. Sampling Interval and Telemetry Requirements

- Define the expected sampling interval explicitly in the benchmark configuration, for example `telemetry_interval_seconds: 10.0`.
- Do not assume a cadence when the configuration does not define one. Missing expected cadence is reported as unknown.
- Keep the daemon interval and benchmark configuration interval aligned and documented.
- Record BatteryOS version, telemetry schema version, per-source errors, missing sensor fields, and environment metadata.
- Preserve raw manifests and samples; do not edit, reorder, fill, or silently discard malformed samples.
- Sampling-quality analysis must remain separate from battery-life performance claims.

## 9. Run Duration and Repeat Count

- Choose a duration that produces enough battery change and enough samples for the workload to be meaningful, while respecting battery safety and available session time.
- Record planned duration before the run.
- Recommended starting point for a future approved study: 30-60 minutes per trial, adjusted to hardware and battery behavior, with at least 3 valid repeats per condition and preferably 5 when variance is high.
- For controlled comparisons, keep duration matched across conditions except for documented warm-up boundaries.
- Do not reduce repeat count by treating a single unusually clean run as conclusive.

## 10. Data-Quality Acceptance Criteria

A run is suitable for comparison only when all applicable criteria pass:

1. `validate_run()` reports `valid: true`.
2. Structural error count is zero.
3. Combined quality assessment reports `overall: acceptable` and `suitable_for_comparison: true`.
4. Sampling analysis reports `sufficient_for_meaningful_analysis: true`.
5. Expected sampling interval is recorded and known.
6. No duplicate, out-of-order, or invalid timestamps are present in accepted data.
7. No significant sampling gaps or unexplained missing samples remain.
8. Environment metadata is complete enough to identify hardware, software, workload, display, connectivity, and AC conditions.
9. No unresolved sensor errors affect the measurement being compared.
10. Workload start/stop boundaries and run start/end boundaries are present and ordered.

A run with structural warnings may still be useful for diagnosis, but it must not be treated as suitable for formal comparison until the warning and its impact are documented and accepted.

## 11. Interrupted and Invalid Runs

If a run is interrupted, thermally unstable, changes AC/charging state unexpectedly, has a significant sampling gap, or fails validation:

- Mark it invalid or excluded in the experiment log.
- Record the reason and retain the original manifest.
- Do not edit stored data to make it pass analysis.
- Do not mix excluded runs into summary statistics without showing them separately.
- Restart from the documented starting conditions if a replacement run is needed.

## 12. Comparing Repeats and Reporting Uncertainty

For each accepted condition, report:

- Individual run IDs, durations, sample counts, quality assessments, and observed battery/energy/power values.
- Number of accepted runs and number of excluded/invalid runs with reasons.
- Mean, median, minimum, maximum, and spread (such as standard deviation or range) for primary metrics.
- Measurement classes and provenance: kernel-reported, calculated estimate, mixed, or unknown.
- Environmental conditions and any uncontrolled differences.
- Limitations, missing sensors, and confidence concerns.

Do not claim a difference is meaningful from a single run or from overlapping/variable estimates without explaining uncertainty. Use the same workload and measurement definitions when comparing conditions.

## 13. Observed, Estimated, and Simulated Data

Keep these categories visibly separate:

- **Observed measurement:** values reported by kernel/hardware interfaces, with source/provenance.
- **Calculated estimate:** values derived from observed quantities, such as energy change divided by elapsed time; label as estimated and show the method.
- **Simulation result:** deterministic output from synthetic policy scenarios; not evidence of host behavior or energy savings.
- **Interpretation/claim:** any statement about improvement must cite controlled, repeated measured evidence and its limitations.

## 14. Final Evidence Package

A future approved Linux validation package should include:

- Environment and hardware inventory.
- Raw benchmark manifests and relevant telemetry logs.
- Generated `batteryctl benchmark report` outputs, including combined quality and sampling-quality sections.
- Excluded/invalid run log with reasons.
- Manual notes for display, connectivity, AC state, workload, and duration.
- Test commands and BatteryOS version.
- Analysis summary with uncertainty and explicit limitations.

Until such evidence exists, BatteryOS reports measurement quality only and makes no battery-life improvement claim.
