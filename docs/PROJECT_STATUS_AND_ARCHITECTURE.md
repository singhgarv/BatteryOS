# BatteryOS (GBat) — Verified Project Status and Architecture Handoff

**Audit date:** 2026-12-25  
**Repository root:** `P:\GBat`  
**Audit type:** read-only repository audit and documentation. This file is the only file created by the audit. No source, test, configuration, or existing documentation was modified; nothing was staged, committed, pushed, reset, checked out, rebased, or discarded; no hardware, Linux, USB, sysfs/procfs, or privileged operation was performed.  
**Audit evidence:** Git metadata and diffs, full file inventory, source inspection, documentation inspection, two full test-suite runs with genuine Python process exit codes, and per-file test runs. Findings that could not be established are marked as unknown rather than inferred.

## Contents

1. [Executive summary](#1-executive-summary)
2. [Project identity and original vision](#2-project-identity-and-original-vision)
3. [Development history](#3-development-history)
4. [Phase-by-phase audit](#4-phase-by-phase-audit)
5. [Architecture](#5-architecture)
6. [Intelligence engine deep dive](#6-intelligence-engine-deep-dive)
7. [Policy and execution architecture](#7-policy-and-execution-architecture)
8. [Testing and verification audit](#8-testing-and-verification-audit)
9. [Git and repository audit](#9-git-and-repository-audit)
10. [Safety and hardware validation audit](#10-safety-and-hardware-validation-audit)
11. [Technical debt and engineering risks](#11-technical-debt-and-engineering-risks)
12. [Updated roadmap and completion estimates](#12-updated-roadmap-and-completion-estimates)
13. [Recommended next steps](#13-recommended-next-steps)
14. [Appendices](#14-appendices)

---

## 1. Executive summary

BatteryOS currently exists as a **telemetry, measurement, baseline, intelligence, and advisory-policy research codebase**, plus an older interactive prototype and a deferred Ubuntu live-image recipe. It is **not** a production operating system, does not change power settings in its core package, has **never been validated on real Linux/USB battery hardware from this workspace**, and makes no battery-life improvement claim.

Verified state as of 2026-12-25:

- **Branch / HEAD:** `main` at `04f1551` (`Add benchmark validation, sampling quality, and baseline protocol`, 2026-12-23), synchronized with `origin/main` (`https://github.com/singhgarv/BatteryOS`).
- **Commit history is only four commits.** Phases 2, 3, 4, 5, and 6 of the phase sequence used in development conversations are **present in the working tree but entirely uncommitted**. The Git history does not contain them.
- **Phase 6 is implemented in the working tree** (package `src/batteryos/policy/`, tests, documentation, README section) and its tests pass. It was not assumed — it was verified. It is advisory-only (`execution_performed=False`).
- **Phase 7 (controlled execution) does not exist.** No execution adapter, rollback engine, privilege layer, or application mechanism exists for the Phase 5/6 stack. The older prototype does contain separate, legacy, state-changing commands (power-profile set, sysfs brightness write, `systemctl suspend/poweroff`) which are not part of the Phase 5/6 architecture and are not protected by its gates.
- **Phase 8 (hardware validation and production readiness) has not started.** It has a read-only inventory script and a manual MX Linux checklist, but no real hardware session has been recorded as completed in the repository.
- **Tests:** `python -m unittest discover` reports **389 tests, `OK (skipped=1)`**, with genuine Python process exit code **0**, reproduced twice.
- **Uncommitted volume:** 2 tracked files modified (`README.md` +20 lines, `pyproject.toml` +5 lines), 48 untracked files (38 source files, 5 docs, 5 test files).

The main risk is **not** failing code: it is that almost all Phase 2–6 work exists only as uncommitted working-tree state, while the README and original specification contain stale/conflicting phase descriptions. The main engineering gap is that Phase 2–6 are well-tested **libraries with no production wiring** into the CLI/daemon and no real-device evidence.

---

## 2. Project identity and original vision

### 2.1 What BatteryOS is intended to become

Two source documents define intent:

- `battery-os-spec.md` (1,542 lines, committed in the initial commit) — the original **"Battery-First CLI OS Concept"** and a 13-phase implementation roadmap.
- `README.md` — the evolving engineering README. It currently describes BatteryOS as "a Linux userspace power-management research project" whose "intended contribution is a measurable, adaptive policy that improves energy efficiency while preserving acceptable performance, responsiveness, and thermal behavior," while stating that the current milestone is telemetry-focused and has not demonstrated improved battery life.

Original intent from `battery-os-spec.md`:

- Build a small, quiet, keyboard-driven Linux system tuned around the target laptop (Intel Core i7-1255U, 16 GB RAM, Intel Iris Xe, 1 TB SSD, 39 Wh battery reported at 64% health, ≈25 Wh usable, browser-heavy lightweight productivity).
- Make battery life the primary criterion: "keep the device running for as long as possible on battery power"; "battery life comes before speed, beauty, and extra features."
- Provide a top taskbar (health, battery %, mode, clock, CPU, Wi-Fi, charging), a minimal CLI as the main interface, a small settings app, minimal apps (browser, notes, terminal, files, clock, diagnostics), aggressive idle/sleep behavior, thermal moderation, and a three-mode power system (Battery Saver, Balanced, Performance).
- Eventually deliver a battery-first minimal OS experience (kernel choices, packaging, boot flow, quiet fans).

### 2.2 Core engineering philosophy

- **Battery-first and low-power by default**, with performance only as an explicit user choice.
- **Minimalism and clarity**: few features, keyboard-driven CLI, no desktop clutter.
- **Measurement before claims**: the README's current engineering stance is explicitly "BatteryOS does not yet claim to improve battery life." Later phases add strict provenance, validation, explicit uncertainty, and refusal to fabricate or zero-fill missing measurements.
- **Safety and reversibility**: all recent phases are read-only or advisory; hardware changes require separate explicit approval, rollback plans, and validation (`docs/battery-baseline-protocol.md`).

### 2.3 Problems it aims to solve

- Poor visibility into how Linux reports energy, power, capacity, thermal state, workload, and sampling cadence.
- Unmeasured or unverifiable "power saving" tuning; lack of repeatable baselines and data-quality assessment.
- Avoidance of overclaiming from noisy telemetry (sampling quality separated from performance claims; synthetic data never presented as hardware observation).
- Eventually: transparent, deterministic, reversible policy decisions rather than opaque tuning.

### 2.4 Intended users and target Linux environment

- Primary user: the owner of the target laptop running a lightweight Linux environment (MX Linux live USB is the documented validation target; Ubuntu 24.04 live image is a deferred packaging experiment).
- Intended environment: standard Linux userspace with `/sys` and `/proc` telemetry, non-root read-only access where possible; Python 3.10+; no external Python dependencies (`dependencies = []`).
- Current development host: Windows (`P:\GBat`); this is why real Linux interfaces are unvalidated.

### 2.5 Long-term objectives (original)

From `battery-os-spec.md`: minimal CLI shell, taskbar, command registry/apps, battery monitoring, power profile system, idle/sleep automation, minimal settings app, lightweight app layer, browser-optimized workflow, quiet thermal/fan behavior, boot/wake/sleep/shutdown flow, laptop-specific battery-aware policy, final system packaging.

From the README roadmap (still present): telemetry prototype → validate on Linux → controlled baseline → cross-OS comparison → policy design → reversible control integration → MX integration/packaging → long-term workload-aware adaptation.

### 2.6 What differentiates it from conventional Linux power tools (intended)

- Measurement-first discipline: validated sampling, benchmark manifests, baseline eligibility, provenance classes, explicit uncertainty, and deterministic reports.
- Explainable advisory intelligence and policy evaluation rather than direct tuning.
- Integrated battery-first UX vision (taskbar + CLI + minimal apps), though that layer is prototype/legacy today.

### 2.7 Explicitly outside current scope

- Real hardware validation, live USB device reads, internal-battery reads, driver installation, firmware changes.
- Changing CPU governors/frequencies, charging limits, thermal controls, power profiles, USB/PCIe power, kernel parameters, boot config, services, or power settings from the current core (`battery-d`, `batteryctl`, Phases 2–6).
- Battery-life or cross-OS improvement claims; production readiness.
- Phase 7 execution adapters and Phase 8 production work.
- The deferred Ubuntu live image build/boot (never built or boot-tested); existing MX USB/boot configuration must not be modified.

### 2.8 Vision versus implemented reality

| Area | Original intent | Verified implementation |
| --- | --- | --- |
| Minimal CLI/taskbar/apps/settings | Spec phases 1–8, 11 | Legacy prototype in `shell/`, `ui/`, `apps/`, `settings/`, `commands/`, `boot/`, `system/` supports a subset (prompt, taskbar, notes, browser launch, settings text commands, sleep/shutdown, power profile commands). README labels this legacy and not the core. |
| Battery monitoring | Taskbar/CLI health + percent + runtime | `sensors/battery.py` reads Linux sysfs; `ui/stats.py`/system status expose values. Legacy `BatteryAwarePowerPolicy` uses hard-coded laptop-profile fallback. Core telemetry collector/daemon/benchmark path is read-only and stricter. |
| Power profiles | Battery Saver / Balanced / Performance setting brightness, CPU cap, idle, network, background | Legacy `config/power_profiles.json` + `power/modes.py` only describe settings; `power/profile_manager.py` stores mode in memory; `power auto apply`/`thermal tune` can call `powerprofilesctl set`; brightness can be written to sysfs via legacy settings. No CPU-governor/frequency or network control backend. Phase 6 is a separate advisory policy engine only. |
| Idle/sleep automation | Dim, sleep, reduce CPU/network | Legacy in-memory idle timeout only; `boot/sleep.py` invokes `systemctl suspend`; `boot/shutdown.py` invokes `systemctl poweroff`. No automatic background automation loop in the core. |
| Kernel-level battery-first OS | Low-power kernel, tuning, minimal services | Not implemented. |
| Telemetry/benchmark/baseline/intelligence/policy | Later research direction | Implemented as Python libraries (Phases 1–6 of the development sequence), software-tested only. |
| Ubuntu live image | Packaging phase | Packaging recipe exists; build script requires root and `live-build`; not built or boot-tested; explicitly deferred. |
| Target hardware tuning | Laptop-specific thresholds | Legacy config/target profile hard-codes 39 Wh, 64% health, i7-1255U; core phases deliberately avoid treating dev-laptop specs as measurements. |

---

## 3. Development history

### 3.1 Verified Git timeline

`git log --date=iso` returns exactly four commits, all authored by `garv10`:

| Commit | Date | Message | Scope added/changed |
| --- | --- | --- | --- |
| `67be72f` | 2026-10-11 00:39:08 +0530 | Initial BatteryOS telemetry and benchmarking implementation | Initial import: `.gitignore`, `README.md` (163 lines), `battery-os-spec.md` (1,542 lines), legacy prototype (`apps/`, `boot/`, `commands/`, `config/`, `power/`, `sensors/`, `settings/`, `shell/`, `system/`, `thermal/`, `ui/`, `main.py`, `runtime.py`), core telemetry/daemon/CLI (`src/batteryos/`), benchmark store/environment/analysis/workloads, read-only inventory script, deferred Ubuntu packaging recipe, `docs/mx-linux-v0.3-validation.md`, `project_structure.txt`, and tests (README later refers to a historical "72-test baseline"). |
| `2920dd9` | 2026-10-17 18:22:33 +0530 | Add hardened simulation-only power policy | `src/batteryos/simulation/policy.py`, `simulation/__init__.py`, `tests/test_policy_simulation.py`, README section, `pyproject.toml` package entry. |
| `e9aeb62` | 2026-10-20 07:06:55 +0530 | Add tested simulation policy runner | `src/batteryos/simulation/runner.py`, `scripts/run_policy_simulation.py`, `tests/test_policy_simulation_runner.py`, README section. |
| `04f1551` (HEAD) | 2026-12-23 23:53:05 +0530 | Add benchmark validation, sampling quality, and baseline protocol | `src/batteryos/benchmark/validation.py` (913 lines), `analysis.py` extensions, `tests/test_benchmark_validation.py`, `tests/test_benchmark.py` extensions, `docs/battery-baseline-protocol.md`. Last committed milestone. |

### 3.2 Uncommitted milestones in the working tree

The following phases exist only as uncommitted files (no commit hashes or Git dates exist for them; the working tree was observed on 2026-12-25):

- **Phase 2** — Linux telemetry validation package, 49 tests, `docs/linux-telemetry-validation.md`.
- **Phase 3** — controlled battery baseline package, 61 tests, `docs/controlled-battery-baseline-engine.md`.
- **Phase 4** — Linux read-only acquisition package, 47 tests (1 skipped), `docs/linux-telemetry-acquisition.md`; also a small backward-compatible edit to `linux_validation/normalize.py`.
- **Phase 5** — battery intelligence package, 35 tests, `docs/battery-intelligence-engine.md`.
- **Phase 6** — battery policy package, 26 tests, `docs/battery-policy-engine.md`.
- README and `pyproject.toml` were extended with sections/package entries for Phases 2–6.

Because these are uncommitted, **the documented phase history comes from the working tree and development conversation record, not from Git**. Different conversations (or earlier turns) clearly produced files that were never committed; all of them are present in the working tree, and nothing indicates any were lost, but Git itself proves only the four commits above.

### 3.3 Naming conflict: two different "Phase" systems

- The **development-conversation phase sequence** (used by this audit and the newest docs) is: P1 benchmark validation, P2 Linux telemetry validation, P3 baseline engine, P4 read-only acquisition, P5 intelligence engine, P6 policy engine, P7 execution layer, P8 hardware validation/production.
- The **original specification roadmap** in `battery-os-spec.md` has 13 different phases: P1 CLI shell, P2 taskbar, P3 command registry/apps, P4 battery monitoring, P5 power profiles, P6 idle/sleep, P7 minimal settings app, P8 lightweight app layer, P9 browser workflow, P10 thermal/fan, P11 boot/wake/sleep/shutdown, P12 laptop battery-aware policy, P13 packaging. Most legacy directories (`shell/`, `ui/`, `commands/`, `sensors/`, `power/`, `settings/`, `boot/`, `packaging/`) correspond to this original roadmap.
- The README roadmap uses yet another eight-step sequence (telemetry → Linux validation → baseline → cross-OS comparison → policy design → reversible control → MX packaging → adaptation).

This document uses the development-conversation phase numbers (P1–P8) and flags when original-spec phases differ.

### 3.4 Why architectural decisions were made (documented reasons)

- **Read-only, measurement-first progression**: README and `docs/battery-baseline-protocol.md` state that telemetry quality and baselines must precede policy and control; policy-effect measurement requires separate approval and rollback.
- **Separation of validation from sampling**: README and Phase 1 distinguish structural validity from sampling sufficiency.
- **Fixture-only / synthetic-first layers (P2–P6)**: development host is Windows and hardware access is prohibited; docs repeat that no hardware is read and synthetic data cannot be promoted to `kernel_reported`.
- **Reuse over duplication**: confirmed by source imports — P2 reuses benchmark temperature bounds in `FIELD_SPECS`, P3 reuses `validate_run`/`assess_run_quality`/`analyze_run`, P4 reuses P2 eligibility/parser/normalization, P5 reuses P1/P3, P6 reuses P5 `EvidenceReference` and embeds the P5 report.
- **Explicit refusal to infer**: unknown metadata stays `None`; missing measurements are never zero-filled; comparisons may return `inconclusive` or `insufficient_data`; P6 fixes `execution_performed=False` in dataclass definitions.

---

## 4. Phase-by-phase audit

### 4.1 Completion summary

| Phase | Status | Evidence |
| --- | --- | --- |
| P1 Benchmark validation | **Implemented and committed** (`04f1551`) | `batteryos.benchmark` validation/analysis/store/workloads/environment; 60 tests; protocol doc. |
| P2 Linux telemetry validation | **Implemented (uncommitted), fixture-only** | `batteryos.telemetry.linux_validation`; 49 tests; doc. |
| P3 Controlled baseline engine | **Implemented (uncommitted), synthetic/manifests only** | `batteryos.baseline`; 61 tests; doc. |
| P4 Linux read-only acquisition | **Implemented (uncommitted); live host access disabled/unverified** | `batteryos.telemetry.linux_acquisition`; 47 tests (1 skipped); doc. |
| P5 Battery intelligence engine | **Implemented (uncommitted); advisory heuristics** | `batteryos.intelligence`; 35 tests; doc. |
| P6 Battery policy engine | **Implemented (uncommitted); advisory only, no execution** | `batteryos.policy`; 26 tests; doc. |
| P7 Controlled execution layer | **Not implemented** | No execution adapter/rollback/application code for P5/P6. Only legacy prototype host-changing commands exist and are explicitly not Phase 7. |
| P8 Hardware validation and production readiness | **Not implemented / not performed** | Inventory script + manual checklist only; no recorded real-hardware session, no calibrated thresholds, no production packaging/operations. |

### 4.2 Phase 1 — Benchmark validation

- **Objective:** validate recorded telemetry runs, analyze sampling/run quality, produce benchmark reports and a controlled baseline protocol.
- **Implemented:**
  - `src/batteryos/benchmark/validation.py`: `validate_run(run)` returning schema version, `valid`, issues, summary. Checks run structure, timestamps, battery/energy consistency, CPU/thermal/devices, workload, configuration, data errors, environment. Exports `TEMPERATURE_MIN_C`/`TEMPERATURE_MAX_C`, reused by P2.
  - `src/batteryos/benchmark/analysis.py`: `analyze_sampling(run)`, `assess_run_quality(run)` (combines structural validity, sampling, warnings; `overall`, `suitable_for_comparison`), `analyze_run(run)` (duration, sample/invalid counts, timestamp monotonicity, percentage-point and energy changes with provenance classes, average power with `value_class` observed samples vs `calculated_estimate`, CPU/temperature means, missing-data percentage, quality/sampling).
  - `src/batteryos/benchmark/store.py`: `BenchmarkStore` run manifests under user state directory (`benchmarks/runs/`, `active.json`), sample append, start/stop/workload markers; user-directory file writes only; optional POSIX `fcntl` lock.
  - `environment.py`: OS/kernel/architecture/CPU model/RAM/observed battery capacities/brightness/network/battery state; reads `/proc/cpuinfo` and `/proc/meminfo` with overridable paths; excludes hostname, username, serial, MAC, SSID, IP.
  - `workloads.py`: labels `idle`, `cpu-placeholder` (metadata only, no load), `manual`; never executes arbitrary commands.
  - CLI/daemon: `battery-d` foreground sampler (`--once`, `--interval`, `--benchmark-directory`, log file); `BatteryDaemon` logs `telemetry.sample`, `telemetry.error`, `daemon.error` and appends samples to an active benchmark; `batteryctl` read-only telemetry commands and benchmark `list|start|status|workload-start|workload-stop|stop|report`.
  - Protocol: `docs/battery-baseline-protocol.md` (future experiment plan, acceptance criteria, separates baseline measurement / controlled comparison / policy-effect measurement; no hardware run authorized).
- **Dependencies:** legacy read-only `sensors/` and `thermal/` readers, `batteryos.hardware.profile` read-only profile probe, `batteryos.logging.events`.
- **Tests:** `test_benchmark.py` (29) + `test_benchmark_validation.py` (31) = 60, all pass, exit 0.
- **Known limitations:** no real Linux baseline; no CPU stress workload; captures but does not lock conditions; descriptors are not proof of energy savings; `/proc` environment reads are Linux-specific (tests override/mock).
- **Completion state:** implemented and committed — latest committed milestone.

### 4.3 Phase 2 — Linux telemetry validation

- **Objective:** fixture-only validation/preparation layer for future Linux/USB telemetry: eligibility, read-only acquisition contract, explicit parsing states, deterministic validation, benchmark-compatible normalization.
- **Implemented (`batteryos.telemetry.linux_validation`):**
  - `model.py`: `RawTelemetryRecord`, `DeviceIdentity`, `TelemetryIssue`, constants `VALID`/`UNAVAILABLE`/`INVALID`, `FIXTURE_SCOPE`, value-preservation helpers.
  - `devices.py`: `check_device_eligibility(identity)` — requires USB transport, allowlisted `battery` kind, safe opaque device ID; never proves compatibility (`compatibility_verified=False`).
  - `acquisition.py`: `TelemetryAcquisition` protocol (only `acquire()`), `StaticFixtureAcquisition`, `acquire_records`, `public_method_names`, `verify_read_only_acquisition` (rejects extra or state-changing method names).
  - `parser.py`: `FIELD_SPECS` for 14 fields (`battery_percent`, `battery_health_percent`, `energy_now_wh`, `energy_full_wh`, `energy_design_wh`, `voltage_v`, `current_a`, `power_w`, `temperature_c`, `cpu_utilization_percent`, `backlight_percent`, `charging`, `ac_connected`, `wifi_connected`); `parse_numeric`, `parse_boolean`, `parse_timestamp`, `parse_raw_record` returning `ParsedMeasurement(value, state, raw, unit)` / `ParsedRecord`; rejects booleans-as-numbers, numeric strings, non-finite, overflow; never coerces invalid.
  - `validation.py`: `validate_telemetry(...)` — range/type rules, timestamp ISO-8601/duplicates/order/naive handling, consistency warnings (energy now > full, inconsistent charging/AC, energy increase while discharging only when explicitly confirmed), structural-vs-sampling separation via benchmark `analyze_sampling`.
  - `normalize.py`: `normalize_record`/`normalize_records` produce benchmark-compatible samples; missing → `None`, provenance attached; in Phase 4 it was extended (uncommitted) to preserve supplied per-field provenance and acquisition metadata.
  - Entry points: `evaluate_fixture_telemetry(records, expected_interval_seconds=...)`, `evaluate_fixture_acquisition(acquisition, ...)`.
- **Dependencies:** Phase 1 `TEMPERATURE_*` bounds, `analyze_sampling`, benchmark sample schema.
- **Tests:** `test_linux_telemetry_validation.py` — 49 tests, pass, exit 0.
- **Known limitations (documented):** all data synthetic; eligibility is metadata-only; minimal schema (no multi-pack/per-cell/per-core); current/power are magnitudes with direction from state flags; conservative consistency heuristics; no hardware observed.
- **Completion state:** implemented and tested in working tree; **uncommitted**; deliberately has no real acquisition backend (that moved to P4).

### 4.4 Phase 3 — Controlled baseline engine

- **Objective:** deterministically compile validated benchmark manifests into comparable baseline datasets with explicit conditions, eligibility rules, descriptive statistics, comparisons, and reports.
- **Implemented (`batteryos.baseline`):**
  - `model.py`: `MeasurementConditions`, `ConditionPolicy` (tolerances), `BaselineRequirements` (defaults: ≥3 independent runs, ≤5% missing data, `average_power_w` CV ≤20%, acceptable run quality, sampling sufficient, suitable for comparison, required conditions known, hardware observation not required by default), `MeasurementRun`, `ExcludedRun`, `ConditionWaiver`, `BaselineStatistics`, `BaselineEligibility`, `BaselineDataset`, `BaselineComparison`; status constants `eligible`, `eligible_with_warnings`, `insufficient`, `invalid`; `RUN_METRICS` (7 metrics) and `SAMPLE_METRICS` (5); `finite_number` rejects bool/string/non-finite/overflow.
  - `conditions.py`: `extract_conditions`, `compare_conditions`, `fields_match`, `classify_measurement`; 12 condition fields (workload, measurement class, AC/charging at start, sampling interval, duration, brightness, network, ambient temperature, device kind/id, record source); required six; unknowns never match known values; known deviations need explicit justifications.
  - `builder.py`: `BaselineDatasetBuilder` / `build_baseline_dataset`; reuses P1 `validate_run`, `assess_run_quality`, `analyze_run`; excludes with codes/reasons; duplicate detection; preserves original manifests; never combines incompatible units/conditions silently.
  - `quality.py`: `evaluate_eligibility(...)` — structural validity, independent-run count, sampling, missing data, variability CV, condition consistency, provenance; emits rule results/errors/warnings and final status.
  - `statistics.py`: `summarize_values` (mean, median, sample/population stdev, min/max/range, SE, CV; missing/invalid inputs excluded), `run_metric_values`, `sample_metric_values`, `within_run_summary`, `build_statistics`; between-run variability is separate from within-run dispersion; sample count is run count, never telemetry-sample count.
  - `comparison.py`: `compare_run_to_baseline`, `compare_dataset_to_baseline`; checks eligibility and compatibility first; statuses `compatible`, `identical`, `incompatible`, `inconclusive`, `insufficient_data`; absolute difference, percentage only for nonzero finite baseline; no “better/worse” inference.
  - `report.py`: `BaselineReport`, `build_baseline_report`; deterministic JSON-serializable.
- **Dependencies:** Phase 1 validation/analysis/manifests; no host access.
- **Tests:** `test_baseline_engine.py` — 61 tests, pass, exit 0.
- **Known limitations:** every input is synthetic/fixture; eligible-with-warnings often capped by synthetic provenance or missing optional metadata; variability default checks only `average_power_w`; descriptive statistics only (no significance/confidence intervals); multi-device/multi-driver behavior untested.
- **Completion state:** implemented and tested in working tree; **uncommitted**.

### 4.5 Phase 4 — Linux read-only telemetry acquisition

- **Objective:** implement a read-only Linux acquisition backend behind the P2 `TelemetryAcquisition` protocol, with explicit source configuration, eligibility, safe attribute reads, conversions, timestamps, provenance, and a disabled-by-default live gate.
- **Implemented (`batteryos.telemetry.linux_acquisition`):**
  - `config.py`: `AcquisitionPolicy(allow_host_device_access=False, approval_reference=None)` with `host_access_approved()` requiring **both** flag and non-empty reference; `is_host_system_path`/`normalized_host_path` block `/sys`, `/proc`, `/dev`, `/run`, `/var/run`; `LinuxSourceConfig` (explicit `device_id`, `transport`, `device_kind`, `source_root`, `attributes`, optional vendor/product/model, `source_provenance="synthetic_fixture"`, `derive_missing_power`, field/supplementary mappings; defensive copies).
  - `mapping.py`: `FieldMapping` declarations, default mapping table, `resolve_mappings`, `validate_mappings`. Defaults map capacity %, energy_now/full/design µWh→Wh, voltage µV→V, current µA→A (magnitude, sign metadata), power µW→W, temperature tenth-°C→°C, `status` text→charging bool, `ac_online` flag→AC bool; supplementary charge fields and status text are metadata only; `battery_health_percent`, CPU/frequency/load, network, backlight unmapped by default.
  - `attributes.py`: `validate_relative_path` (rejects absolute/drive/backslash/NUL/traversal/depth/invalid names), `resolve_source_root`, `is_within_root`, `ReadOnlyAttributeReader` with root containment, bounded reads (≤4096 bytes, regular files), read-only binary open, explicit outcomes for missing/empty/directory/oversize/encoding/permission/outside-root; `AttributeReadResult`.
  - `conversion.py`: strict decimal parsing (`nan`/`inf`/exponents/hex/overflow invalid), `KNOWN_UNIT_DIVISORS` validation, `convert_attribute_value`, `derive_power_from_voltage_current` (voltage × current magnitude, labelled `calculated_estimate`, warning `observation.power_estimated`), preserving raw text/unit/divisor/absolute flag/method.
  - `timestamps.py`: `utc_now_iso`, `normalize_timestamp`.
  - `records.py`: `build_raw_record` (relative source names only; no absolute source-root leak).
  - `acquisition.py`: `AcquisitionCapture`, single-snapshot `capture_once`, `LinuxUsbAcquisition` (only public method `acquire()`, non-callable `last_capture`), `acquire_linux_telemetry`; provenance refused unless approved; `hardware_observed` only for approved `kernel_reported`; live use disabled by default.
  - **Pipeline:** fixture attributes → P4 capture → P2 `evaluate_fixture_acquisition` normalization/validation → tests manually form benchmark manifests → P3 baseline dataset/report. **There is no production bridge from `LinuxUsbAcquisition` into `BenchmarkStore`/`battery-d`; tests construct manifests explicitly.**
  - `batteryos.telemetry.linux_validation.normalize.py` was minimally extended (uncommitted) so supplied known per-field provenance classes and `source.acquisition` metadata survive normalization; plain string sources still default to `synthetic_fixture` (Phase 2 tests unchanged).
- **Dependencies:** P2 eligibility/parser/validation/normalization/model/protocol; stdlib only.
- **Tests:** `test_linux_telemetry_acquisition.py` — 47 tests, OK (1 skipped: symlink creation not permitted on Windows), exit 0.
- **Known limitations (documented):** no real hardware read; default mappings are conventions not per-driver verified; one snapshot per `acquire()`; capacity supplementary only; health/CPU/network/backlight unmapped; symlink-creation path not exercised on this host (mocked resolution-escape test runs); provenance only as trustworthy as approved configuration.
- **Completion state:** implemented and tested against fixture files in working tree; **uncommitted**; live host access intentionally unapproved and unvalidated.

### 4.6 Phase 5 — Battery intelligence engine

- **Objective:** deterministic, explainable, read-only advisory analysis over validated telemetry, benchmark results, P3 baselines, and comparisons.
- **Implemented (`batteryos.intelligence`):**
  - `models.py`: `EvidenceReference`, `BatteryPerformanceAssessment`, `ConditionAssessment`, `RuntimeEstimate`, `BatteryAnomaly`, `BatteryInsight`, `BatteryIntelligenceReport` (schema v1, scope, `read_only=True`, `hardware_validated=False`, `hardware_observed`, `measurement_class`, status, evidence quality, conditions, runtime, comparison, anomalies, insights, provenance, thresholds, limitations).
  - `thresholds.py`: `IntelligenceThresholds` (17 configurable fields: baseline power warning 20%/critical 40%, energy deviation 25%, power CV warning 35%/critical 75%, capacity step 10 pts, energy step 25%, max missing 25%, min samples 3, min runtime samples 2, max plausible power 500 W, runtime bounds 0.05–72 h, full/design warning 0.6/critical 0.4/max plausible 1.2, health consistency tolerance 15 pts) with `THRESHOLD_RATIONALE` covering every field (test-enforced).
  - `assessment.py`: `assess_run(run)` upgrades/derives from P1/P3; `classify_evidence_quality` — invalid → insufficient; kernel_reported + evidence + clean → high; kernel + evidence → medium; kernel + sampling → low; kernel otherwise insufficient; non-kernel + evidence → low; synthetic with sampling/samples → low; otherwise insufficient. Synthetic cannot reach high/medium.
  - `condition.py`: `assess_condition`, `extract_battery_states` (initial/final snapshots); ratios `full/design`, `remaining/full`, `remaining/design`, implied health only from valid finite values; flags include `state_unavailable`, invalid battery level/health/negative energy, missing/nonpositive energy, `energy_full_exceeds_design`, `energy_now_exceeds_full`, `health_ratio_inconsistent`, `capacity_ratio_low`/`critical_low`; explicit non-diagnosis limitation.
  - `runtime.py`: `estimate_runtime` from remaining energy and average power; statuses `estimated` / `insufficient_evidence` / `not_applicable` / `implausible_input`; confidence high/medium/low (synthetic always low); explicit assumptions/limitations/warnings/reasons; rejects zero/negative/missing/over-full energy, >500 W, runtime outside 0.05–72 h.
  - `anomalies.py`: `detect_anomalies`; codes include `telemetry.invalid`, `sampling.inadequate`, `power.variability_high`, `power_state.inconsistent`, `energy.increased_while_discharging`, `energy.now_exceeds_full`, `measurement.capacity_step`, `measurement.energy_step`, `measurement.energy_increased_while_discharging`, `measurement.energy_now_exceeds_full`, `measurement.inconsistent_power_state`, `condition.measurements_unavailable`, `condition.invalid_measurement`, `condition.energy_full_exceeds_design`, `condition.energy_now_exceeds_full`, `condition.health_ratio_inconsistent`, `condition.low_capacity_ratio`, `baseline.power_regression`, `baseline.energy_change_deviation`, `baseline.comparison_unavailable`.
  - `insights.py`: `build_insights` — category/severity/confidence, traceable evidence, limitations, advisory recommendations where justified (`performance.*`, `condition.*`, `runtime.*`, `baseline.*`, `provenance.synthetic_fixture`, `provenance.uncertain`), anomaly traceability.
  - `report.py`: `build_intelligence_report`, `analyze_battery_run(run, *, baseline=None, comparison=None, requirements=None, thresholds=None)`.
- **Dependencies:** P1 `validate_run`/`analyze_run`/`assess_run_quality`, P3 `extract_conditions`/`sample_metric_values`/`compare_run_to_baseline`/`BaselineComparison`; P5 `EvidenceReference` is reused by P6.
- **Tests:** `test_battery_intelligence.py` — 35 tests, pass, exit 0.
- **Known limitations:** advisory only; heuristics uncalibrated against real devices; runtime assumes constant power and current remaining energy; condition ratios are not diagnostics; evidence quality is a heuristic, not statistical confidence; baseline anomalies inherit P3 compatibility/eligibility limits; synthetic fixtures only.
- **Completion state:** implemented and tested in working tree; **uncommitted**; no production wiring into CLI/daemon.

### 4.7 Phase 6 — Battery policy engine

- **Objective:** convert Phase 5 intelligence reports, validated telemetry, user preferences, and operating constraints into structured advisory policy decisions — never execute them.
- **Implemented (`batteryos.policy`):**
  - `models.py`: `ProfileDefinition`, `UserPreferences` (profile, battery-saver/performance soft requests, requested action), `OperatingConstraints` (supported actions/profiles, `require_kernel_reported_for_safety`, `performance_requires_high_evidence`), `DecisionReason`, `RejectedAction`, `PolicyConflict`, `PolicyState`, `PolicyDecision`, `StabilityAssessment`, `PolicyEvaluationContext`, `PolicyEvaluationReport`; `PolicyDecision.execution_performed` and `PolicyEvaluationReport.execution_performed` are declared `field(default=False, init=False)` and report fixes `read_only=True`, `advisory_only=True`, `hardware_validated=False`; actions `energy_saving_advisory`, `balanced_advisory`, `performance_advisory`, `conservative_caution`, `defer_decision`, `verify_telemetry`; decision statuses recommendation/deferred.
  - `profiles.py`: `Battery Saver` (`battery_saver`, base priority 60, preferred `energy_saving_advisory`, evidence ≥ low, +5 per active consumption trigger capped at 80), `Balanced` (`balanced`, priority 50, default fallback, requires ≥ medium evidence or defers; high consumption/regression switches to `policy.balanced.recommend_energy_saving_due_to_high_consumption` priority 70), `Performance` (`performance`, priority 40, requires `kernel_reported` + high evidence by default, configurable to medium via constraints); each documents objectives, triggers, constraints, trade-offs, evidence requirements.
  - `thresholds.py`: `PolicyThresholds` activation/deactivation pairs — low battery 20/25%, low runtime 0.5/0.75 h, high temperature 45/40 °C (critical 55 °C), high power 30/24 W, baseline regression 20/10%, `minimum_persistence_evaluations=2`; `POLICY_THRESHOLD_RATIONALE` documents every field.
  - `stability.py`: `TriggerMetrics`, `TriggerResult`, `evaluate_triggers` with per-trigger hysteresis; missing metric releases previous trigger; no clock/scheduler/hidden state.
  - `engine.py`: `evaluate_policy_context(context)` and `evaluate_policy(report, *, preferences, constraints, thresholds, previous_state)`; profile resolution with rejections/conflicts, evidence gates (`defer_decision`, `verify_telemetry`), reliable-kernel hard safety (high temperature priority 100; low battery priority 90, suppressed while charging/AC), profile candidate, conflict resolution, supported-action constraint check, persistence transition; final decision/report includes code, profile, action, priority, title, behaviour, triggering conditions, constraints, `EvidenceReference` evidence, confidence, trade-offs, reasons, rejected alternatives, limitations/assumptions, `execution_performed=False`.
  - Conflict precedence: hard safety constraints > evidence requirements > selected profile > soft requests (saver > performance) > requested action > operating constraints. Unsupported actions/profiles are explicitly rejected; unsupported capabilities are never presented as applied.
  - `__init__.py` exports public API/constants.
- **Dependencies:** Phase 5 `BatteryIntelligenceReport`, `EvidenceReference`, report `to_dict()`; stdlib only.
- **Tests:** `test_battery_policy.py` — 26 tests, pass, exit 0 (all profiles, low battery/high power, high temperature, charging/AC, invalid/insufficient evidence, provenance, baseline regression, conflicts, constraints, hysteresis, persistence/previous state, determinism/serialization, P5 integration).
- **Known limitations:** advisory only; no execution; state is caller-carried; hard safety thresholds are heuristics requiring kernel provenance; evidence requirements conservative; completeness depends on supplied preferences/constraints.
- **Completion state:** implemented and tested in working tree; **uncommitted**; verified present (it was not assumed).

### 4.8 Phase 7 — Controlled execution layer

- **Status: not implemented.**
- No execution adapters, capability registry, rollback/snapshot engine, privilege boundary, execution audit log, or "applied state" verification exists for the Phase 5/6 stack. `docs/battery-policy-engine.md` and `docs/battery-intelligence-engine.md` explicitly state Phase 7 is absent.
- **Do not confuse legacy controls with Phase 7:** the legacy prototype can call `powerprofilesctl set`, write sysfs backlight brightness, and invoke `systemctl suspend`/`poweroff` (details in §10). These are older command handlers with no connection to Phase 5/6 decisions, no `execution_performed` contract, and no rollback framework. They are significant safety risks if mistaken for the new architecture.
- Original-spec "Phase 7" referred to a minimal settings app (legacy `settings/` partially resembles it), not an execution layer.

### 4.9 Phase 8 — Hardware validation and production readiness

- **Status: not implemented / not performed.**
- Available artifacts: `scripts/validate_linux_hardware.py` (read-only interface inventory; optional exclusive-create JSON output; refuses to overwrite), `docs/mx-linux-v0.3-validation.md` (manual MX checklist; explicitly says no results are filled in until run on MX), and the Phase 4 checklist. `tests/test_linux_validation.py` (2 tests) exercises the inventory script with fixture/temporary paths and Windows-unsupported fallback; it does not validate real hardware.
- Not present: real hardware session evidence, driver/unit verification, calibrated thresholds, live baseline data, execution rollback/soak tests, MX/Ubuntu packaging validation, service installation/ops, release process, CI.

---

## 5. Architecture

### 5.1 Repository layout

```text
P:\GBat
├─ pyproject.toml / README.md / battery-os-spec.md / project_structure.txt
├─ src/batteryos/
│  ├─ benchmark/            # Phase 1: validation, analysis, store, environment, workloads
│  ├─ telemetry/
│  │  ├─ collector.py       # legacy-sensor-based telemetry collector (core daemon)
│  │  ├─ linux_validation/  # Phase 2: fixture parsing/validation/normalization
│  │  └─ linux_acquisition/ # Phase 4: read-only Linux backend + live gate
│  ├─ baseline/             # Phase 3: dataset/quality/statistics/comparison/report
│  ├─ intelligence/         # Phase 5: assessment/condition/runtime/anomalies/insights/report
│  ├─ policy/               # Phase 6: profiles/thresholds/stability/engine/report models
│  ├─ simulation/           # earlier simulation-only policy + scenario runner
│  ├─ cli/                  # battery-d and batteryctl
│  ├─ daemon/               # BatteryDaemon foreground loop
│  ├─ hardware/profile.py   # read-only powerprofilesctl get probe
│  ├─ logging/events.py     # JSONL event log
│  └─ __init__.py           # __version__ = "0.1.0"
├─ sensors/ thermal/        # reusable legacy Linux readers (battery, CPU, Wi-Fi, thermal)
├─ power/ settings/ boot/ system/ commands/ shell/ apps/ ui/ config/  # legacy prototype
├─ scripts/                 # inventory, simulation runner, deferred Ubuntu image build
├─ packaging/ubuntu-live/   # deferred live-build config (hook, autologin, profile, bin)
├─ docs/                    # 7 documents before this audit + this handoff
└─ tests/                   # 22 test files (389 tests)
```

`pyproject.toml`: package name `batteryos-telemetry`, version `0.1.0`, `requires-python >= 3.10`, `dependencies = []`, console scripts `battery-d`/`batteryctl`, explicit package list including all new Phase 2–6 packages and legacy top-level packages. Only the standard library is used.

### 5.2 Module responsibilities and public interfaces

| Package/module | Key public objects | Role |
| --- | --- | --- |
| `batteryos.benchmark` (`analysis.py`, `validation.py`, `store.py`, `workloads.py`, `environment.py`) | `validate_run`, `analyze_run`, `analyze_sampling`, `assess_run_quality`, `BenchmarkStore`, `describe_workload`, `collect_environment` | Run validation, sampling/quality/energy/power analysis, manifest persistence, workload labels, environment metadata. |
| `batteryos.telemetry.collector` | `TelemetryCollector` | Collects snapshot from injected/default legacy sensors; no writes. |
| `batteryos.telemetry.linux_validation` | `TelemetryAcquisition`, `StaticFixtureAcquisition`, `verify_read_only_acquisition`, `evaluate_fixture_telemetry`, `evaluate_fixture_acquisition`, `check_device_eligibility`, `parse_raw_record`, `validate_telemetry`, `normalize_records`, models | Fixture-only validation/normalization pipeline and read-only protocol contract. |
| `batteryos.telemetry.linux_acquisition` | `LinuxSourceConfig`, `AcquisitionPolicy`, `FieldMapping`, `resolve_mappings`, `ReadOnlyAttributeReader`, `capture_once`, `LinuxUsbAcquisition`, `acquire_linux_telemetry`, conversion/timestamp helpers | Read-only attribute acquisition behind P2 protocol; disabled live gate. |
| `batteryos.baseline` | `build_baseline_dataset`, `BaselineDatasetBuilder`, `extract_conditions`, `compare_conditions`, `evaluate_eligibility`, `summarize_values`, `build_statistics`, `compare_run_to_baseline`, `compare_dataset_to_baseline`, `build_baseline_report`, models/constants | Baseline construction, eligibility, statistics, comparison, deterministic reports. |
| `batteryos.intelligence` | `analyze_battery_run`, `assess_run`, `classify_evidence_quality`, `assess_condition`, `extract_battery_states`, `estimate_runtime`, `detect_anomalies`, `build_insights`, `build_intelligence_report`, `IntelligenceThresholds`, models | Advisory intelligence over validated runs/baselines. |
| `batteryos.policy` | `evaluate_policy`, `evaluate_policy_context`, `PolicyEvaluationContext`, `UserPreferences`, `OperatingConstraints`, `PolicyThresholds`, `PolicyState`, `PolicyDecision`, `PolicyEvaluationReport`, profile definitions, `evaluate_triggers` | Advisory policy evaluation, conflicts, hysteresis/persistence, explainable reports. |
| `batteryos.simulation` | `simulate_policy`, `run_scenario`, `run_all`, `scenarios`, `format_result` | Earlier standalone simulation-only policy (separate from P5/P6; thresholds 20/10% battery, 80% CPU, 85 °C). |
| `batteryos.cli` / `batteryos.daemon` | `battery_d.main`, `batteryctl.main`, `BatteryDaemon` | Foreground telemetry sampler, read-only CLI + benchmark CLI, JSONL logging. |
| `batteryos.hardware.profile` | `read_current_profile` | Linux-only read-only `powerprofilesctl get`. |
| `batteryos.logging.events` | `EventLogger`, `default_log_path` | JSONL event append in user state dir. |
| Legacy `sensors/`, `thermal/`, `power/`, `settings/`, `system/`, `boot/`, `commands/`, `shell/`, `apps/`, `ui/` | See §10 | Older prototype and reusable read-only readers; some host-changing commands remain. |

### 5.3 Major data flow

```mermaid
flowchart TD
    subgraph Host["Linux host interfaces (not accessed in this audit)"]
        SYS["/sys & /proc"]
        PPC["powerprofilesctl get (read-only)"]
    end
    subgraph LegacyReaders["Legacy readers"]
        SENS["sensors/ + thermal/"]
    end
    subgraph CoreP1["Phase 1 core"]
        COL["TelemetryCollector"]
        DAEMON["BatteryDaemon (battery-d)"]
        LOG[("JSONL event log")]
        STORE[("BenchmarkStore manifests")]
        VAL["validate_run"]
        ANALYZE["analyze_run / analyze_sampling / assess_run_quality"]
    end
    subgraph Synthetic["Uncommitted fixture layers"]
        FIX["temp fixture files"]
        P4["Phase 4 LinuxUsbAcquisition"]
        P2["Phase 2 parse/validate/normalize"]
        MAN["benchmark manifests built in tests"]
        P3["Phase 3 baseline dataset + comparison"]
        P5["Phase 5 intelligence report"]
        P6["Phase 6 advisory policy report (execution_performed=False)"]
    end
    subgraph LegacyUI["Legacy prototype (separate)"]
        SHELL["shell/main.py, settings/, power/, boot/"]
        ACT["powerprofilesctl set / sysfs write / systemctl suspend|poweroff"]
    end

    SYS --> SENS --> COL --> DAEMON
    PPC --> COL
    DAEMON --> LOG
    DAEMON --> STORE --> VAL --> ANALYZE
    STORE --> P3
    ANALYZE --> P5
    P3 -->|baseline + comparison| P5
    P5 --> P6
    FIX --> P4 --> P2 --> MAN --> P3
    MAN --> P5
    SYS --> SHELL --> ACT
```

Key connectivity facts verified in code:

- The **only production telemetry path today** is `battery-d`/`batteryctl` → `TelemetryCollector` → legacy read-only `sensors/` + `thermal/` → JSONL/benchmark manifests → P1 validation/analysis. **Phase 4 is not wired into this daemon path.**
- **Phase 5 and Phase 6 have no CLI or daemon entry point.** `batteryctl` exposes only status/battery/cpu/thermal/logs/stats/profile/benchmark. P5/P6 are library APIs only.
- **No production code outside P3/P5/P6 imports them.** Cross-package imports are confined to `baseline/`, `intelligence/`, and `policy/` themselves (plus tests).
- **Phase 4 → P3 integration exists only in tests** (`test_linux_telemetry_acquisition.py` pipeline test constructs manifests from normalized samples, then builds baseline/report). There is no production manifest assembly bridge from `AcquisitionCapture` to `BenchmarkStore`.
- Legacy `shell/` state-changing commands are not on the `battery-d`/`batteryctl` path.

### 5.4 Data provenance and measurement classes

Observed in code and docs:

| Class | Where it comes from | Rules |
| --- | --- | --- |
| `kernel_reported` | Actual kernel/sysfs/procfs attributes read by a verified source. | P4 requires `AcquisitionPolicy` approval (flag **and** non-empty reference) before allowing host paths or accepting `kernel_reported`; legacy sensors label direct kernel reads as `kernel_reported`. P3/P5 treat it as hardware-observed evidence. Never set for fixtures. |
| `calculated_estimate` | Derived values: average power from energy delta/time, derived voltage×current power, ratios, implied health, CPU utilization from counters, battery level inferred from capacity. | Preserved with method/conversion metadata where implemented; clearly labelled in P1/P4/P5. |
| `synthetic_fixture` | Fixture records, P2 default normalization, P4 fixture roots, P3/P5/P6 tests. | P3 `classify_measurement` makes `synthetic_fixture` win whenever present; P5 caps evidence quality at `low` for synthetic; P6 rejects performance advisory on synthetic; reports state not hardware-observed. |
| `estimated` | Used in documentation/README/P4 policy naming; P4 conversion method labels derived in P5/P6. | In P3 classification, non-matching mixed provenance becomes `mixed`; unknown stays `unknown`. |
| `mixed` / `unknown` / unavailable | Conflicting or absent provenance metadata. | Treated conservatively; P5 evidence quality lowers or becomes insufficient; P3 refuses to assume hardware observation. |

Detailed P3 classification (`baseline/conditions.py`): if any provenance/source is `synthetic_fixture` → `synthetic_fixture`; no metadata → `unknown`; all `kernel_reported` → `kernel_reported`; all `calculated_estimate` → `calculated_estimate`; otherwise → `mixed`. Missing measurements are `None` and never replaced with zero.

### 5.5 CLI and daemon interfaces

- `battery-d` (`batteryos.cli.battery_d:main`): foreground loop via `BatteryDaemon`; options include `--once`, `--interval`, `--log-file`, `--benchmark-directory`. No service installation, daemonization, or scheduling; `time.sleep` drives cadence.
- `batteryctl` (`batteryos.cli.batteryctl:main`): subcommands `status`, `battery`, `cpu`, `thermal`, `logs`, `stats`, `profile`, `benchmark` (`list`, `start`, `status`, `workload-start`, `workload-stop`, `stop`, `report`). `--refresh` collects a fresh in-memory snapshot; `profile` queries read-only `powerprofilesctl get`; benchmark start/stop write manifests in the user benchmark directory and append JSONL events.
- `BatteryDaemon.sample_once` writes `telemetry.sample`, writes `telemetry.error` entries, and appends to an active benchmark.
- **No CLI/daemon integration exists for Phases 2–6.** `batteryctl` imports only `batteryos.benchmark` plus logging/collector/hardware profile. There is no command to construct a baseline, run intelligence analysis, or evaluate policy.
- Legacy entry points `main.py`/`runtime.py` launch `shell.main.main()` (interactive prototype), not `battery-d`/`batteryctl`.

### 5.6 Simulation package (separate from Phases 5–6)

- `batteryos.simulation.policy.simulate_policy(snapshot)`: standalone deterministic hypothetical recommendations from a telemetry snapshot; fixed thresholds low battery 20% (critical 10%), high CPU 80%, high temperature 85 °C; returns `simulation_only=True`, observed/unavailable inputs, thresholds, and "no energy savings... claimed."
- `batteryos.simulation.runner` + `scripts/run_policy_simulation.py`: five fixed synthetic scenarios (`low-battery`, `high-cpu`, `high-temperature`, `ac-connected`, `missing-telemetry`), JSON output option.
- Not connected to Phase 5 or Phase 6; its thresholds and recommendation labels differ. README documents it as a separate milestone.

### 5.7 Reporting, persistence, and storage

- **JSONL event log:** `$XDG_STATE_HOME/batteryos/events.jsonl` or `~/.local/state/batteryos/events.jsonl` (Windows fallback `%LOCALAPPDATA%\state\batteryos\events.jsonl`), overridable; events: `telemetry.sample`, `telemetry.error`, `daemon.error`, `benchmark.started/completed/...`; schema-versioned envelope.
- **Benchmark manifests:** user state `benchmarks/runs/<run-id>.json`, `active.json`; includes run ID, schema version, timestamps, test metadata, workload boundaries, initial/final battery states, raw telemetry samples, configuration, environment metadata; file locking via optional `fcntl` on POSIX; atomic writes via temporary files in `BenchmarkStore`.
- **Reports:** P1 `analyze_run` returns dict; P2 `evaluate_fixture_*` dict; P3 `BaselineReport`, P5 `BatteryIntelligenceReport`, P6 `PolicyEvaluationReport` are frozen dataclasses with deterministic `to_dict()` output; no report persistence layer exists yet.
- **Legacy notes:** `apps/notes.py` stores JSON in user data dir (`~/.local/share/battery-os/notes.json` or platform equivalent); not core telemetry.
- No database, no network service, no background scheduler.

### 5.8 Configuration and dependency management

- `config/defaults.json`: legacy defaults — power default profile `"battery saver"`, hard-coded target laptop spec (i7-1255U, 16 GB, Iris Xe, 39.0 Wh design, 64% health, 25% reserve), thermal limits 70/85/95 °C. Used by legacy `power/`, `thermal/manager.py`, `settings/`; core benchmark/telemetry deliberately does not use these laptop specs as measurements.
- `config/power_profiles.json`: legacy profile brightness/CPU-limit/idle/background descriptions (35/60/80% brightness; 40/65/100 CPU limit; 30/90/180 s idle).
- Phase thresholds are code dataclasses (P5 `IntelligenceThresholds`, P6 `PolicyThresholds`) with documented rationales and serialization to reports; P3 `BaselineRequirements`/`ConditionPolicy`; P4 `AcquisitionPolicy`/`LinuxSourceConfig`.
- No environment-based configuration framework for P2–P6, no config files for thresholds yet, no schema migration system.
- Dependencies: Python standard library only (`dependencies = []`); build backend `setuptools>=68`; no CI workflows or lint/type-check configuration are present in the repository.

### 5.9 Legacy/prototype boundary

- README explicitly states the older `shell/`, `ui/`, `apps/`, `settings/`, and related handlers are retained "during migration for compatibility with the existing 72-test baseline" (count now historical; actual current total is 389) and "should not be expanded." The old `power auto apply` and `thermal tune` are legacy, not `battery-d`/`batteryctl`.
- Core `battery-d`/`batteryctl` reuse `sensors/` and `thermal/monitor.py` as read-only readers, but not the legacy power/boot/shell control paths.
- `project_structure.txt` describes only the initial layout (no baseline/intelligence/policy/linux packages, docs list only `mx-linux-v0.3-validation.md`) and is stale.

---

## 6. Intelligence engine deep dive

### 6.1 Pipeline

`analyze_battery_run(run, baseline=None, comparison=None, requirements=None, thresholds=None)`:

1. `assess_run(run)` → `BatteryPerformanceAssessment`. Reuses P1 `validate_run`, `assess_run_quality`, `analyze_run` and P3 `extract_conditions`/`sample_metric_values`. Captures run ID, validity/errors, quality, sampling sufficiency, sample counts/duration/missing data, average power with class/method/basis (`observed_samples` vs energy/time estimate), energy change class, percentage-point change, CPU/temperature means, measurement class/conditions, and within-run diagnostics.
2. If invalid: condition/runtime/anomalies/insights are conservative; `telemetry.invalid` critical finding; overall status `invalid_telemetry`.
3. `extract_battery_states(run)` → initial/final battery snapshots → `assess_condition` each; latest becomes primary condition.
4. `estimate_runtime` from final remaining energy and benchmark average power.
5. Optional `compare_run_to_baseline` when baseline supplied; embedded in report.
6. `detect_anomalies` (telemetry, sampling, power variability/state, energy consistency, capacity/energy steps, condition flags, baseline results).
7. `build_insights` → structured insights with evidence/limitations/recommendation; `build_intelligence_report` adds provenance, thresholds snapshot, limitations, overall status (`invalid_telemetry`, `inconclusive`, `attention_recommended`, `no_concerns_detected`).

### 6.2 Performance assessment

- No new measurement collection; it interprets validated benchmark metrics. Power is explicitly classed: observed sample mean vs `calculated_estimate` from energy/time; `power_method` and `power_basis` are exposed. Synthetic data can still be analyzed but is labelled and evidence-capped.
- Compares candidate against P3 eligible baselines (compatibility first); reports higher/lower/identical power/energy differences, never "better/worse" or battery-life improvement.
- Structural validity is separated from sampling sufficiency (inherited P1), so irregular sampling can be structurally valid but insufficient for meaningful analysis.

### 6.3 Condition indicators

- Computes ratios only when finite compatible values exist; never fabricates zeroes or ratios from missing data.
- Flags: `measurements_unavailable`/`missing_*`, `invalid_measurement`, negative energies, non-positive full/design, full >1.2× design (`energy_full_exceeds_design`), remaining > full, health metadata vs implied ratio beyond 15 points, low/critical full-to-design bands (<0.6 / <0.4).
- Every condition assessment/insight carries a limitation: **capacity ratios are telemetry-derived indicators and not a diagnosis of physical battery health or degradation.**

### 6.4 Runtime estimation

- Requires valid assessment, plausible positive average power, and valid final remaining energy; returns status/confidence/assumptions/limitations/warnings/reasons.
- Rejects missing/zero/negative energy, energy above full, power >500 W, runtime >72 h or <0.05 h as `implausible_input` or `insufficient_evidence`; charging/AC handling is reflected in limitations/warnings.
- Synthetic provenance always caps confidence at `low`; sample count ≥2 needed for higher confidence; variability warnings lower confidence.
- Assumptions: constant average power, current remaining energy as available energy, no voltage-sag, thermal-modulation, workload-change, or aging model. Explicitly not guaranteed battery life.

### 6.5 Anomaly detection

Anomalies are deterministic, evidence-bearing records (code/category/severity/title/explanation/confidence/evidence/details/limitations). Thresholds and rationale are centralized in `IntelligenceThresholds`/`THRESHOLD_RATIONALE` (baseline +20%/+40% power, +25% energy; CV 35%/75%; capacity step ≥10 points; energy step ≥25% relative; missing >25%; <3 samples; baseline unavailable; condition flags; charging/AC inconsistency; energy increased while discharging; energy now > full). All are **heuristics calibrated only on synthetic fixtures** — none has been validated against real hardware.

### 6.6 Insights and evidence quality

- Insights are traceable via `EvidenceReference(source, value, unit, provenance, note)` and carry confidence/limitations/advisory recommendations; regression/capacity recommendations explicitly advise verification/repetition rather than concluding a battery fault.
- Evidence quality is a deterministic heuristic (rules in §4.6), not statistical confidence; no p-values or significance claims exist.
- Baseline comparisons require P3 eligibility and condition compatibility; unknown/missing conditions yield `inconclusive`/`insufficient_data`; missing baseline yields `baseline.comparison_unavailable`.

### 6.7 Uncalibrated / heuristic areas

1. Every numeric threshold in `IntelligenceThresholds` (rationales are engineering judgments, not measured device distributions).
2. Evidence-quality mapping boundaries (`low`/`medium`/`high` for kernel vs non-kernel data).
3. Runtime plausibility bounds (0.05–72 h, 500 W) and confidence downgrades (synthetic always low; sample-count/variability rules).
4. Capacity ratio bands (0.6/0.4/1.2) and 15-point health consistency tolerance.
5. Anomaly thresholds for steps/variability/regression.
6. No calibration or comparison against a real measured Linux battery; all validation is fixture-based.

---

## 7. Policy and execution architecture

### 7.1 What Phase 6 is

- A deterministic **advisory decision layer** over one `BatteryIntelligenceReport`. Inputs: report + `UserPreferences` + `OperatingConstraints` + `PolicyThresholds` + optional caller-carried `PolicyState`.
- Output: `PolicyEvaluationReport` containing effective/requested profile, profile definition, primary `decision` and `decisions`, rejected actions, conflicts, stability assessment, next/previous state, preferences/constraints/thresholds, embedded intelligence report, known limitations.
- The decision says what BatteryOS **recommends** (energy saving advisory, balanced advisory, performance advisory, conservative caution, defer decision, verify telemetry) with evidence and rationale. It never applies it.

### 7.2 Profiles (abstract behaviour, not OS settings)

| Profile | Priority | Evidence requirement | Main behaviour/trade-offs |
| --- | --- | --- | --- |
| Battery Saver (`battery_saver`) | Base 60, +5 per active consumption trigger, capped 80 | Valid report; evidence ≥ low; safe hard triggers require kernel evidence | Recommends energy-saving behaviour; expects lower responsiveness; lower power does not prove battery-life improvement. |
| Balanced (`balanced`) | Base 50 (default fallback); high consumption/regression variant 70 | Evidence ≥ medium or defers; hard safety respected | Balances runtime/responsiveness; defers on low confidence. |
| Performance (`performance`) | Base 40 | `kernel_reported` + high evidence by default (constraint can allow medium); never overrides hard safety | Prioritizes performance when reliable and safe; synthetic/low evidence cannot select it. |

### 7.3 Priority, conflict resolution, and decision codes

- Priority ordering (urgency, not execution): invalid telemetry/high-temperature safety 100 → low battery safety 90 → evidence gates 80 → other constraint/profile levels.
- Precedence: hard safety > evidence requirements > explicit profile > soft requests (battery saver over performance if both) > requested action > operating constraints.
- Codes include: `policy.evidence.invalid_telemetry`, `policy.evidence.insufficient`, `policy.evidence.insufficient_for_profile`, `policy.evidence.insufficient_for_performance`, `policy.safety.high_temperature_caution`, `policy.safety.low_battery_energy_saving`, `policy.saver.recommend_energy_saving`, `policy.balanced.recommend_balanced_operation`, `policy.balanced.recommend_energy_saving_due_to_high_consumption`, `policy.performance.recommend_performance_priority`, `policy.constraints.action_not_supported`, `policy.triggers.active`.
- Conflicts and unsupported requests are recorded with target/source/reason; the engine never reports an unsupported capability as applied.

### 7.4 Hysteresis and persistence

- Activation/deactivation pairs limit oscillation: battery 20/25%, runtime 0.5/0.75 h, temperature 45/40 °C (critical 55 °C), power 30/24 W, baseline regression 20/10%. Missing metrics release prior triggers.
- `minimum_persistence_evaluations=2` holds a newly adopted non-safety recommendation until two consecutive evaluations unless hard safety/evidence/constraint deferrals occur.
- State is caller-supplied (`PolicyState`); statuses applied/missing/invalid/stale/profile_changed determine whether hysteresis/persistence applies. No clock, scheduler, background loop, or persisted state store. Deterministic for identical inputs.

### 7.5 Execution and rollback

- **No execution exists for Phase 5/6.** `execution_performed=False`, `read_only=True`, `advisory_only=True`, `hardware_validated=False` are non-overridable dataclass fields. There is no capability registry, dry-run/apply runner, rollback snapshot, privilege management, or applied-state audit.
- **Legacy prototype warning:** the older handlers under `power/`, `thermal/manager.py`, `settings/backlight.py`, `boot/sleep.py`, and `boot/shutdown.py` can change host state if explicitly invoked through legacy shell commands (`power auto apply`, `thermal tune`, `settings display set/apply`, `sleep`, `shutdown`). They are not connected to Phase 6, have no Phase 6 evidence/safety gates, and should be quarantined or replaced in Phase 7 design before any production use.

---

## 8. Testing and verification audit

### 8.1 Full-suite result (reproduced twice)

Executed from `P:\GBat` with `PYTHONPATH` set to `src`, capturing the genuine process exit code with PowerShell `Start-Process … -Wait -PassThru` and redirecting stderr/stdout to files:

- Run 1: **exit code 0** — `Ran 389 tests in 5.368s` — `OK (skipped=1)`
- Run 2: **exit code 0** — `Ran 389 tests in 4.859s` — `OK (skipped=1)`
- Per-file runs (`& python -m unittest <file> 2>&1; $LASTEXITCODE`): every file `OK`, exit 0.
- 0 failures, 0 errors, 1 skipped. The skip is in `test_linux_telemetry_acquisition.py` with reason `"symlink creation not permitted on this platform"` (Windows host); the suite has a mocked symlink-resolution-escape test that still runs.

**PowerShell note:** earlier phases observed the tool wrapper reporting exit 1 when unittest progress on stderr was merged with `2>&1 | Select-Object` under Windows PowerShell 5.1 (stderr lines become `NativeCommandError` records). This was not a Python failure: direct process exit code and `$LASTEXITCODE` are 0. This audit did not rely on rendered stderr for success.

### 8.2 Test counts per phase and file

| Group | Test file(s) | Tests | Result | Exit |
| --- | --- | --- | --- | --- |
| Phase 1 | `test_benchmark.py` (29) + `test_benchmark_validation.py` (31) | 60 | OK | 0 |
| Phase 2 | `test_linux_telemetry_validation.py` | 49 | OK | 0 |
| Phase 3 | `test_baseline_engine.py` | 61 | OK | 0 |
| Phase 4 | `test_linux_telemetry_acquisition.py` | 47 (1 skipped) | OK | 0 |
| Phase 5 | `test_battery_intelligence.py` | 35 | OK | 0 |
| Phase 6 | `test_battery_policy.py` | 26 | OK | 0 |
| Legacy/core/prototype | `test_apps` 6, `test_battery_sensor` 5, `test_batteryos_telemetry` 10, `test_boot_flow` 4, `test_browser` 8, `test_idle_sleep` 7, `test_laptop_policy` 8, `test_linux_validation` 2, `test_packaging` 7, `test_policy_simulation` 12, `test_policy_simulation_runner` 12, `test_power_profiles` 5, `test_settings_app` 6, `test_telemetry` 8, `test_thermal` 11 | 111 | OK | 0 |
| **Total** | 22 test files | **389** | **OK (skipped=1)** | **0** |

Test classes confirm coverage intent: P3 has dataset builder/eligibility/statistics/conditions/comparison/report suites; P4 has config-gate/path-safety/eligibility/mapping/conversion/provenance/timestamp/Phase-2-compatibility/pipeline-integration suites; P5 has performance/condition/runtime/anomaly/baseline/insights/report suites; P6 has profiles/evaluation/conflict/hysteresis/stability/explainability suites.

### 8.3 Important integration tests

- `test_linux_telemetry_acquisition.py::PipelineIntegrationTests` (fixture runs → normalized samples → benchmark manifests → P3 baseline dataset/report, verifying provenance `synthetic_fixture`, `hardware_observed=False`, deterministic report).
- `test_battery_intelligence.py::BaselineIntelligenceTests` (P3 baseline/comparison into P5).
- `test_battery_policy.py::PolicyEvaluationTests` / `PolicyProfileTests` (P5 reports into P6 profiles, evidence/provenance gates, serialization).
- `test_batteryos_telemetry.py` / `test_benchmark.py`: daemon/log/benchmark CLI/store/analysis integration (mocked readers/temp dirs).
- `test_linux_validation.py`: read-only inventory script against temporary fixture filesystem entries.

### 8.4 Weak or missing coverage

1. **No end-to-end production chain** from capture → manifest persistence → baseline → intelligence → policy; cross-layer integration is assembled inside individual tests.
2. **No Phase 2–6 CLI/daemon tests**, because no CLI/daemon integration exists. Reports are library-only.
3. **No real Linux/hardware tests.** All host-interface tests use temp fixtures, mocks, or skipped paths; real sysfs layouts, permissions, encodings, and per-driver units are untested.
4. **No real device data calibration** for P4 mappings, P5 thresholds/evidence rules, or P6 triggers.
5. **Phase 4 symlink creation path** not exercised on Windows (skip); only mocked containment-escape test.
6. **Legacy control code** tests rely on mocked runners/paths; no safety tests prevent legacy commands from being invoked in core paths.
7. **No CI pipeline**, coverage measurement, static type checking, or lint gate observed.
8. **No performance/load tests** for large manifests or many runs; no Linux persistence/locking concurrency tests beyond optional fcntl.
9. **No tests for Phase 7/8** (not implemented).
10. **Simulation package** is tested separately and disconnected from P5/P6; no consistency tests between legacy simulation thresholds and P5/P6 thresholds.

### 8.5 Flakiness

No test failed in this audit (two full runs + all per-file runs). The only environment-dependent test is the Windows symlink skip; suite results are deterministic in this environment. Long-term flakiness cannot be proven from two runs, particularly for time/filesystem-dependent legacy tests.

---

## 9. Git and repository audit

### 9.1 Commands and results

- `git status --short --branch` → `## main...origin/main` (no ahead/behind marker) plus modified/untracked entries below.
- `git log --oneline --decorate -30` → 4 commits only (§3.1); `HEAD -> main, origin/main, origin/HEAD`.
- `git remote -v` → `origin https://github.com/singhgarv/BatteryOS` (fetch/push).
- `git branch -a -vv` → `* main 04f1551`, `remotes/origin/main 04f1551`.
- `git diff --stat` → `README.md | 20 +++`, `pyproject.toml | 5 +` — 2 files, 25 insertions, 0 deletions.
- `git diff --cached --stat` → empty (nothing staged).
- `git diff --check` → no output (clean).
- `git stash list`, `git tag` → empty.
- `git ls-files | Measure-Object` → **107 tracked files**.
- `git status --porcelain=v1 --untracked-files=all` → 2 modified + 48 untracked files.

### 9.2 Uncommitted changes (all present, none staged)

Modified tracked files:
- `README.md` (+20): appended Phase 3, 4, 5, 6 sections; existing content retained.
- `pyproject.toml` (+5): added packages `batteryos.baseline`, `batteryos.intelligence`, `batteryos.policy`, `batteryos.telemetry.linux_acquisition`, `batteryos.telemetry.linux_validation`.

Untracked files (48):
- Source (38): `src/batteryos/baseline/` (8 files), `src/batteryos/intelligence/` (9), `src/batteryos/policy/` (6), `src/batteryos/telemetry/linux_validation/` (7), `src/batteryos/telemetry/linux_acquisition/` (8).
- Tests (5): `test_baseline_engine.py`, `test_battery_intelligence.py`, `test_battery_policy.py`, `test_linux_telemetry_acquisition.py`, `test_linux_telemetry_validation.py`.
- Docs (5): `battery-intelligence-engine.md`, `battery-policy-engine.md`, `controlled-battery-baseline-engine.md`, `linux-telemetry-acquisition.md`, `linux-telemetry-validation.md`.

### 9.3 Interpretation

- `main` is synchronized with `origin/main`, but **origin only knows up to `04f1551`**. Everything from Phase 2 through Phase 6 exists solely in this Windows working tree and would be lost if the working tree were reset/cleaned before committing.
- No branches other than `main`, no stashes, no tags, no staged changes, no merge/rebase state. Unfinished work = uncommitted Phases 2–6 plus unimplemented Phases 7–8.
- Prior conversations clearly contributed uncommitted files (documented by docs/README sections), but Git cannot attribute dates or authorship; treat the working tree as the single source of truth until reviewed and committed.
- The audit verified repository status before inspecting history and did not alter Git state.

---

## 10. Safety and hardware validation audit

### 10.1 Core Phase 1–6 and read-only tooling

| Component | Host interaction found | Classification | Enforcement / notes |
| --- | --- | --- | --- |
| `batteryos.baseline`, `batteryos.intelligence`, `batteryos.policy` | None: pure in-memory computation; imports limited to stdlib and sibling/P1/P3/P5 modules; no file, subprocess, socket, path, or OS calls. | Synthetic/read-only analysis | Enforced by construction; tests use fixtures; P6 fixes `execution_performed=False`. |
| `batteryos.telemetry.linux_validation` | None: in-memory fixture parsing/normalization; `StaticFixtureAcquisition` returns deep copies; protocol verification rejects extra/state-changing methods. | Synthetic/fixture-only | Enforced by construction and tests. |
| `batteryos.telemetry.linux_acquisition` | Reads explicitly configured files only, via single read-only binary `open(..., "rb")`, regular files ≤4096 bytes, relative paths contained under root; host `/sys`,`/proc`,`/dev`,`/run`,`/var/run` blocked by default. No enumeration, writes, dirs, chmod, subprocess, network, or device config. | Read-only; live host access implemented but **disabled by default** | Enforced by `AcquisitionPolicy` (flag + approval reference required) and path validation; tests prove zero reads for blocked hosts. No real host path used in tests. |
| `batteryos.benchmark.validation` / `analysis.py` / `workloads.py` | Pure computation over supplied manifests; no I/O. | Read-only | Enforced by construction. |
| `batteryos.benchmark.environment.py` | Reads `/proc/cpuinfo` and `/proc/meminfo` via `Path.read_text`; paths overridable; no identity fields. | Read-only host metadata (Linux) | No writes; test paths overridden/mocked. |
| `batteryos.benchmark.store.py` | Writes lock file/manifests under user benchmark directory; atomic temp replace; optional POSIX `fcntl.flock`. | User-state write | Writes data only, no system config; default path under user state; `fcntl` import observed only here. |
| `batteryos.logging.events.py` | Appends JSONL to user state log path. | User-state write | Only user-selected log directory; no system paths. |
| `batteryos.telemetry.collector.py`, `sensors/battery.py`, `sensors/telemetry.py`, `thermal/monitor.py` | Read-only traversal of `/sys/class/power_supply`, `/sys/class/thermal`, `/sys/class/hwmon`, `/sys/devices/system/cpu`, `/sys/class/net`, `/proc/stat`, `/proc/loadavg`; read-only backlight brightness. | Read-only host interfaces | Defaults point at host trees and are used by `battery-d` on Linux; no writes in these modules. Audit/tests did not read host interfaces. |
| `batteryos.cli.battery_d`, `batteryos.daemon.service` | Foreground loop using `time.sleep`; calls collector; writes user JSONL and benchmark samples. | User-state write + read-only telemetry | No service installation, no power action; `--once` available. |
| `batteryos.cli.batteryctl` | Reads logs/manifests; `--refresh` collects snapshot; benchmark start/stop writes manifests; `profile` runs `powerprofilesctl get`. | Read-only queries + user-state write | Never changes profiles; benchmark directory user-selectable. |
| `batteryos.hardware.profile` | `subprocess.run([powerprofilesctl, "get"])` with 5 s timeout on Linux; other platforms unavailable. | Read-only subprocess | Only `get`, never `set`; no shell; uses resolved executable path. |
| `batteryos.simulation` | Pure snapshot evaluation; scenario runner prints only. | Synthetic/read-only | No telemetry collection or controls. |
| `scripts/validate_linux_hardware.py` | Read-only inventory of sysfs/procfs paths on Linux; optional `open("x")` output file refuses overwrite. | Read-only + optional new report file | Not executed in this audit; tests run it against temp directories. |
| `scripts/run_policy_simulation.py` | Prints/runs synthetic simulation scenarios. | Synthetic | No host access. |

Repository-wide scan found no `socket`, `requests`, `urllib.request`, `http.client`, `os.system`, `os.popen`, `subprocess.Popen`, or `ctypes` usage in application/script modules. `subprocess` appears only in `hardware/profile.py` (read-only get), legacy `thermal/manager.py` (`powerprofilesctl set`), legacy `boot/sleep.py` (`systemctl suspend`), legacy `boot/shutdown.py` (`systemctl poweroff`), and `scripts/build_ubuntu_live_image.py` (`lb`). `webbrowser` appears only in legacy `apps/browser.py`.

### 10.2 Legacy prototype and packaging (state-changing or external-effect)

| Component | Interaction | Classification | Exposure / status |
| --- | --- | --- | --- |
| `power/automatic.py` + `thermal/manager.py` (`LinuxPowerProfileBackend.apply`) | `subprocess.run([powerprofilesctl, "set", profile])`; updates in-memory mode after success. | **Potentially state-changing** | Reachable only through legacy shell commands `power auto apply` / `thermal tune`; **implemented, not disabled**, not connected to Phase 6 or `batteryctl`. |
| `settings/backlight.py` + `settings/display.py` | Writes `/sys/class/backlight/<device>/brightness` via `write_text`. | **State-changing sysfs write** | Reachable via legacy `settings display set|apply`; **implemented, not disabled**; not core. |
| `boot/sleep.py` | `subprocess.run(["systemctl", "suspend"])` on Linux. | **State-changing system action** | Reachable via legacy shell `sleep`; **implemented, not disabled**. |
| `boot/shutdown.py` | `subprocess.run(["systemctl", "poweroff"])` on Linux. | **State-changing system action** | Reachable via legacy shell `shutdown`; **implemented, not disabled**. |
| `power/modes.py`, `power/profile_manager.py`, `power/policies.py` | In-memory mode state/descriptive policy values; `apply_policy` returns a dict only. | Inert configuration/state | No direct host effect except through backend apply above. |
| `settings/power.py` | Updates in-memory profile manager mode. | Inert state | Does not call backend; returns mode string. |
| `settings/network.py` | Reads Wi-Fi via `WifiSensor`; explicitly says no control backend. | Read-only | No network changes. |
| `apps/browser.py`, `commands/actions.py` | Opens URLs via `webbrowser` (external browser launch). | External application launch (user action) | Legacy command `open chrome`/`browse`; not power-related. |
| `apps/notes.py` | Creates/writes/deletes `notes.json` in user data dir (mkdir, temp replace). | User-data write | Legacy notes app. |
| `scripts/build_ubuntu_live_image.py` + `packaging/ubuntu-live/config` | Root-only Linux build: copies tree, chmods files, invokes `lb config` and `lb build` in `build/ubuntu-live`; packaging hook creates `batteryos` user, chmods dirs, systemd autologin override for tty1. | **State-changing build/packaging** (host build directory; not USB writing) | Requires root and `live-build`; explicitly deferred; **not executed**; does not write USB per docs. |
| `scripts/validate_linux_hardware.py` | See §10.1; actual Linux sysfs read capability. | Read-only (implemented, available) | Not run in this audit. |

No repository code performs USB enumeration/mount/partition/format/resize/repair, kernel-parameter writes, CPU-governor changes, driver installation, network socket access (none observed), or automatic power-management actions. The legacy controls above are explicit command-driven paths, not background automation, but they are **not gated by Phase 6** and must not be treated as safe Phase 7 execution.

### 10.3 Enforcement: code vs documentation

- **Enforced by code:** P2 read-only protocol verification; P4 host-path block + approval requirement + relative path validation/containment + read-only bounded reads + rejection of `kernel_reported` without approval; P1/P3/P4/P5 provenance labels; P3/P5/P6 pure in-memory computation (no I/O imports); P5/P6 evidence/constraint gates; P6 `execution_performed=False` and non-overridable flags; P6 never presents unsupported actions as applied; P1 store/log confined to user-selected state dirs; P1 `profile` probe only `get`.
- **Documented only / incomplete:** Phase 7/8 safety requirements (rollback, privilege review, hardware session approval) are plans; legacy state-changing commands have no approval gate, allowlist, or rollback; no runtime mechanism prevents a user from invoking legacy shell or the build script; no Linux testing has verified real file permissions/sysfs layouts; `docs/mx-linux-v0.3-validation.md` contains no completed hardware results.
- **Audit actions:** only read commands, source/document inspection, test suite execution, and temporary-directory tests; no host sysfs/procfs reads, USB operation, drive operation, privileged command, system setting change, or hardware test.

---

## 11. Technical debt and engineering risks

Prioritized by impact and likelihood. Severity reflects current repository state, not effort estimates.

### 11.1 High severity

| # | Finding | Evidence / impact | Recommended mitigation |
| --- | --- | --- | --- |
| H1 | **Phase 2–6 work is uncommitted and remote does not have it.** | 2 modified + 48 untracked files vs HEAD `04f1551`; any clean/reset loses ~5 phases; no commits document authorship/history. | Review and commit in logical, reviewed checkpoints (or user-approved VCS action) before any cleanup; do not discard working tree. |
| H2 | **No real hardware/Linux validation.** | All P2–P6 tests are fixtures/mocks; MX checklist has no results; P4 live host access blocked; no real baseline. | Approved non-root read-only Linux session per documented checklist, then record evidence; keep live gate closed until then. |
| H3 | **Legacy state-changing commands remain reachable without Phase 6 gates.** | `power auto apply`/`thermal tune` → `powerprofilesctl set`; `settings display set|apply` → sysfs brightness write; `sleep`/`shutdown` → `systemctl`; README warns they are legacy but they still work. | Quarantine/remove legacy control commands from default entry points; require explicit flags/approval; add tests that core CLI never imports them; document as unsafe prototype until Phase 7. |
| H4 | **Phases 2–6 are not integrated into production paths.** | `battery-d`/`batteryctl` use only P1 and legacy sensors; P4→P3→P5→P6 chain exists only inside tests; no CLI to run baseline/intelligence/policy. | Build integration layer: acquisition→manifest→baseline→intelligence→policy commands/reports; add end-to-end fixture test and default-off live gate. |
| H5 | **Documentation/roadmap contradictions.** | README still opens "telemetry-only", references "72-test baseline", roadmap lists policy/control as future; `project_structure.txt` stale; `battery-os-spec.md` has a different Phase 1–13 roadmap; latest phase numbers conflict. | Reconcile README/roadmap and structure file; clearly mark lifecycle status per package; decide one phase numbering scheme in docs. |
| H6 | **No Phase 7 execution/rollback design or code.** | Only advisory P6; no capability registry/privilege boundary/rollback; legacy controls are not a substitute. | Design and approve execution architecture before any system control; include rollback, allowlists, audit, failure tests, and human approval gates. |

### 11.2 Medium severity

| # | Finding | Evidence / impact | Recommended mitigation |
| --- | --- | --- | --- |
| M1 | **Heuristic thresholds and evidence rules are uncalibrated.** | P5 `IntelligenceThresholds`, P6 `PolicyThresholds`, evidence-quality boundaries have documented rationale but no real-device data; could produce misleading advisories. | Validate thresholds on real baselines; keep advisories conservative; expose config/versioning; add calibration fixtures once real data exists. |
| M2 | **Parallel/duplicate systems and models.** | Legacy `sensors/battery.py` vs P4 acquisition schema; legacy `power/` profiles vs P6 policy profiles; `batteryos.simulation` vs P5/P6; two "battery saver/balanced/performance" concepts. | Declare canonical core; retire or wrap legacy readers/policy behind adapters; add consistency tests or remove simulation overlap. |
| M3 | **Monolithic files/maintainability.** | `policy/engine.py` ~71 KB/~1,790 lines; `intelligence/anomalies.py` ~31 KB; large single test files (55–61 KB) make review/change risky. | Split decision phases (gates/profiles/conflicts/stability) into functions/modules; split test classes by concern; add type checking. |
| M4 | **Missing CI/quality gates and release process.** | No `.github`/CI/lint/type/coverage config observed; version still `0.1.0`; `pyproject` package list includes legacy dirs. | Add CI for unittest/lint/type check; define versioning/release notes; verify packaging from clean env on Linux. |
| M5 | **Input schema/error-handling robustness gaps.** | P1/P3/P5/P6 accept dict-like manifests; P6 expects exact P5 dataclass; exceptions on malformed caller types are not uniformly converted to structured reports; daemon catches broad `Exception`. | Add schema-version gating/validation at public boundaries; fuzz/adversarial fixture tests; consistent error structures. |
| M6 | **Cross-platform gap and skipped path.** | Windows host; fcntl locking POSIX-only; symlink test skipped; no Linux permission/inode/encoding realities tested; benchmark store concurrency untested. | Run CI/test suite on Linux; add integration tests for fcntl and symlink; verify non-root permissions. |
| M7 | **Statistical limitations.** | P3 reports descriptive stats only, no uncertainty intervals/significance; variability default only `average_power_w`; single-run datasets inherently low evidence; synthetic provenance caps eligibility. | Add documented uncertainty/CI methods when real data exists; expand variability metric configuration; keep current limitations explicit. |
| M8 | **Baseline condition strictness vs manifest coverage.** | Required conditions (AC/charging/interval/duration/workload/measurement class) and optional ambient/brightness/network are often absent from ordinary manifests; unknown conditions can block eligibility/comparison (intended safety, but usability impact). | Define a canonical condition-recording path in benchmark CLI; document missing-condition effects; add report guidance. |
| M9 | **Caller-managed policy state and persistence absent.** | Hysteresis/persistence requires caller to pass `PolicyState`; no persistence store, scheduler, or transition log. | If productized, add explicit state persistence with schema, validation, and deterministic replay tests. |
| M10 | **P4 mapping defaults unverified per driver.** | Unit conventions (temp scale, energy vs charge, current sign) vary; unverified conversions only warn. | Require device-specific verification in approved session; strengthen validation of conversion overrides; never auto-promote provenance. |

### 11.3 Low severity

- Stale `project_structure.txt`, historical test-count text in README, and README title "Telemetry Prototype".
- Oversized documentation overlap across phase docs; docs are accurate individually but add maintenance cost.
- Repeated threshold rationale/test helper boilerplate; mixed docstring depth; no `py.typed`.
- Legacy `ui/`, `apps/`, `commands/`, `system/`, `boot/` have limited relevance but expand package list and test surface.
- `batteryos.simulation` remains a third policy vocabulary with different thresholds, risking confusion.

---

## 12. Updated roadmap and completion estimates

### 12.1 Methodology and caveats

Completion is estimated by **deliverable scope and evidence**, not by file count or number of tests. Two separate lenses are given because "software exists and passes fixtures" is not the same as "safe, validated product." All percentages are judgment ranges for planning, not measured metrics.

Assumptions:

- The eight-phase development sequence (P1–P8 in §4) is the roadmap baselined for this audit.
- "Software roadmap" = code/docs/test deliverables of P1–P7; P8 is hardware validation/production readiness.
- A phase can be functionally complete as an advisory library yet unverified on hardware, uncommitted, or non-integrated; those reduce practical readiness even when phase deliverables exist.

### 12.2 Estimates

**A. Software roadmap completion**

- **By equal-weight phase scoring (P1–P7 code deliverables): ~80%.** Weights: P1 1.0, P2 1.0, P3 1.0, P4 0.8 (backend implemented/tested on fixtures, live use intentionally disabled/unverified), P5 0.9 (all requested advisory features present, heuristics uncalibrated), P6 1.0 (requested advisory scope complete, execution excluded by design), P7 0.0 → 5.7/7 = 81%.
- **Across all eight phases (including P8 at ~0.05 for scripts/checklists only): ~72%** (5.75/8).
- **Practical software readiness (my recommended planning figure): ~65–70%.** Reasons it is lower than the phase count: Phases 2–6 are **uncommitted** and not integrated into CLI/daemon; there is no production P4→P3→P5→P6 pipeline; outputs are library-only; legacy state-changing commands remain outside the new safety model; documentation/roadmap is inconsistent; no CI and minimal Linux testing.

These numbers should not be interpreted as "most of a product is done." The original OS vision (kernel/system packaging, taskbar/apps as a real product, automatic power management, validated control) is far less complete.

**B. Production readiness: ~10% (range 5–15%).**

Method: production readiness requires validated evidence and operational capabilities that are currently absent. Included in this estimate are only foundational assets already present (unit-tested code, explicit safety/provenance design, documentation, fixture-tested integration seams). Excluded/zero today:

| Production requirement | Current evidence |
| --- | --- |
| Real Linux/hardware validation | None; checklists unfilled; no hardware session recorded. |
| Live read-only acquisition enabled/verified | Gate intentionally closed; default mappings unverified per driver. |
| Real eligible baseline dataset | None; all baselines are fixtures. |
| Calibrated intelligence/policy thresholds | None; heuristic defaults only. |
| Execution layer and rollback | None (Phase 7 absent). |
| Privilege/service/persistence operations | No service installation, no persistent policy state, no daemon scheduling beyond foreground loop. |
| Packaging/boot/install validation | Ubuntu image not built/boot-tested; MX USB untouched. |
| Security/release/CI vetting | No CI, no release process, legacy host-changing commands still reachable. |
| Cross-device/soak/regression evidence | None. |

**Bottom line:** firmware/hardware control, automation, and production deployment must remain blocked until Phases 7–8 are designed, approved, implemented, and validated.

### 12.3 Detailed remaining roadmap (dependencies and acceptance criteria)

| Step | Goal | Depends on | Acceptance criteria |
| --- | --- | --- | --- |
| **R0 — Review checkpoint and VCS hygiene** | Preserve and lock in Phase 2–6 work; reconcile docs; decide one phase naming scheme. | User review; no code blockers. | All Phase 2–6 files reviewed and committed by owner in logical commits (not performed by this audit); README/roadmap/project structure updated; working tree clean; history reflects phases; no legacy state-changing command is reachable from documented core entry points. |
| **R1 — Integration and reporting layer (software)** | Connect fixture/live acquisition → manifest builder → benchmark store → P1 → P3 → P5 → P6; expose deterministic CLI/JSON reports and config; add end-to-end tests. | R0. | One fixture-driven end-to-end test passes from temp attribute files through policy report; CLI commands exist for baseline/intelligence/policy; no host access by default; reports deterministic/serializable; all prior tests still pass; docs updated. |
| **R2 — Approved read-only Linux validation session (Phase 8 prerequisite)** | Execute documented non-root read-only checklist on named USB battery peripheral; verify real sysfs/procfs paths, permissions, encoding, driver units; record evidence. | R0, explicit written approval, physical target hardware; R1 helpful for report capture. | Session evidence recorded (OS/kernel, device identity, raw attribute inventory, mappings verified with overrides); no writes/privileged ops; `kernel_reported` only inside approved policy; findings documented and default mappings corrected/flagged; no compatibility claims beyond verified device. |
| **R3 — Real baseline measurement and calibration** | Collect ≥3 valid kernel-reported runs under matched conditions; build eligible baseline; validate P3 eligibility and calibrate P5/P6 thresholds/evidence heuristics. | R2; benchmark CLI condition recording (may require small P1 additions); approved session protocol. | Eligible baseline (or documented failure/insufficient result); provenance `kernel_reported`; repeatability/variability reported honestly; P5/P6 thresholds reviewed against real distributions; documented confidence/uncertainty limitations; no battery-life claim without controlled comparison. |
| **R4 — Phase 7 controlled execution design and implementation (approval-gated)** | Define capability model, allowlist, explicit human approval, dry-run, rollback/snapshot, audit log, failure handling, state verification, and non-root where possible. Keep OS control opt-in and reversible. | R0–R3; separate safety approval; architecture review; rollback test plan. | Written design approved before code; mock/VM tests prove dry-run, allowlist rejection, rollback, failure recovery, audit trail, and never claiming applied when failed; execution layer only consumes P6 decisions; no privileged/default actions; legacy controls quarantined/replaced; no hardware action without explicit approval. |
| **R5 — Packaging, service, and operational hardening** | Deferred Ubuntu/MX packaging validation, persistence/service management, state store for `PolicyState`, CI (Linux + Windows), lint/type/coverage gates, versioned releases, security/privacy review, user documentation. | R1, R4; packaging build environment. | Live image builds and boots in approved VM/hardware; no internal-drive modification; service installation/rollback documented and opt-in; CI green on Linux/Windows; release artifacts reproducible; threat/privacy review completed; user runbook; no secrets/host identifiers leaked. |
| **R6 — Production readiness review (Phase 8)** | Cross-device testing, soak/stability tests, calibration review, rollback drills, performance/regression evidence, Go/No-Go. | R3, R4, R5. | Sustained tests pass; rollback drilled; all high-severity debt closed or accepted by owner; safety audit of final code; explicit documented supported-device list; production readiness signed off. |

Not in this roadmap: kernel customization/minimal OS build, browser/thermal tuning beyond legacy prototype, cross-OS benchmark comparisons. They remain original long-term ideas with no implementation evidence.

---

## 13. Recommended next steps

Ordered, minimal-risk actions for the next developer/reviewer (none performed by this audit):

1. **Preserve the working tree immediately.** Back up or review and commit Phases 2–6 in logical commits before running any cleanup command. Do not `git clean`/`reset` this repository. (The audit intentionally did not stage/commit.)
2. **Resolve the legacy control hazard.** Decide whether `power auto apply`, `thermal tune`, `settings display set|apply`, `sleep`, and `shutdown` should be removed, hidden, or gated behind explicit future approval. At minimum, document that running `main.py`/`runtime.py` legacy shell can perform state-changing operations outside Phase 6 gates.
3. **Reconcile documentation and numbering.** Update README status/roadmap to reflect that Phase 6 is advisory-only and Phase 7/8 are absent; correct the "72-test baseline" historical note; refresh `project_structure.txt`; clarify phase numbering versus `battery-os-spec.md`. Note: the audit restriction limited changes to this handoff file, so this remains for the owner.
4. **Wire the pipeline behind safe defaults (R1).** Provide a fixture-first end-to-end path from acquisition to policy reports/CLI with default-off live gating; add one end-to-end test and remove manual manifest assembly from tests.
5. **Obtain explicit approval for an R2 read-only Linux validation session** (non-root, named device, no internal battery, no USB writes) and record evidence. Only after that should real thresholds and mappings be trusted.
6. **Do not implement execution (Phase 7) yet.** First complete R0–R3 and produce a written, approved execution/rollback design with capability allowlist and audit requirements.
7. **Harden engineering process:** Linux CI, lint/type checks, coverage reporting, release versioning, and removal/archival of obsolete prototype code from the core package list.

---

## 14. Appendices

### 14.1 Untracked file inventory (verified via Git)

`src/batteryos/baseline/`: `__init__.py`, `builder.py`, `comparison.py`, `conditions.py`, `model.py`, `quality.py`, `report.py`, `statistics.py`  
`src/batteryos/intelligence/`: `__init__.py`, `anomalies.py`, `assessment.py`, `condition.py`, `insights.py`, `models.py`, `report.py`, `runtime.py`, `thresholds.py`  
`src/batteryos/policy/`: `__init__.py`, `engine.py`, `models.py`, `profiles.py`, `stability.py`, `thresholds.py`  
`src/batteryos/telemetry/linux_validation/`: `__init__.py`, `acquisition.py`, `devices.py`, `model.py`, `normalize.py`, `parser.py`, `validation.py`  
`src/batteryos/telemetry/linux_acquisition/`: `__init__.py`, `acquisition.py`, `attributes.py`, `config.py`, `conversion.py`, `mapping.py`, `records.py`, `timestamps.py`  
Tests: `tests/test_baseline_engine.py`, `tests/test_battery_intelligence.py`, `tests/test_battery_policy.py`, `tests/test_linux_telemetry_acquisition.py`, `tests/test_linux_telemetry_validation.py`  
Docs: `docs/controlled-battery-baseline-engine.md`, `docs/battery-intelligence-engine.md`, `docs/battery-policy-engine.md`, `docs/linux-telemetry-acquisition.md`, `docs/linux-telemetry-validation.md`

Modified tracked: `README.md`, `pyproject.toml`  
This audit created: `docs/PROJECT_STATUS_AND_ARCHITECTURE.md`

### 14.2 Existing documentation inventory

| File | Status | Purpose |
| --- | --- | --- |
| `README.md` | tracked + modified (uncommitted) | Project overview, usage, safety notes, per-phase summaries, legacy/simulation sections, roadmap. |
| `battery-os-spec.md` | tracked | Original 50-step concept and 13-phase implementation roadmap. |
| `project_structure.txt` | tracked | Initial repository tree (stale). |
| `docs/battery-baseline-protocol.md` | tracked | Future controlled baseline experiment protocol and data-quality criteria (no hardware authorized). |
| `docs/mx-linux-v0.3-validation.md` | tracked | Manual MX Linux read-only validation checklist (unfilled). |
| `docs/linux-telemetry-validation.md` | untracked | Phase 2 fixture validation layer. |
| `docs/controlled-battery-baseline-engine.md` | untracked | Phase 3 baseline architecture/rules/statistics. |
| `docs/linux-telemetry-acquisition.md` | untracked | Phase 4 read-only acquisition mappings/gates/checklist. |
| `docs/battery-intelligence-engine.md` | untracked | Phase 5 intelligence architecture/thresholds/limitations. |
| `docs/battery-policy-engine.md` | untracked | Phase 6 profiles/conflicts/hysteresis/safety boundaries. |
| `packaging/ubuntu-live/README.md` | tracked | Deferred Ubuntu live image build/persistence notes. |
| `docs/PROJECT_STATUS_AND_ARCHITECTURE.md` | new (this file) | Authoritative handoff audit. |

### 14.3 Verification commands used (reference)

```powershell
Set-Location 'P:\GBat'
git status --short --branch
git log --date=iso --pretty=format:'%h | %ad | %d %s' -30
git remote -v
git branch -a -vv
git diff --stat; git diff --check; git diff --cached --stat
git status --porcelain=v1 --untracked-files=all
$env:PYTHONPATH="$PWD\src"
$p = Start-Process -FilePath python -ArgumentList '-m','unittest','discover' -Wait -PassThru -NoNewWindow -RedirectStandardError $err -RedirectStandardOutput $out
$p.ExitCode   # 0 on both runs; 389 tests, OK (skipped=1)
```

Per-file counts were obtained by running `python -m unittest <tests/test_file.py>` for all 22 files and reading `$LASTEXITCODE` plus the `Ran … / OK` lines. Repository scans used PowerShell `Select-String` over source and script modules for host-interface, subprocess, filesystem-write, and network patterns. No code or config was executed except the test suite (which uses temp dirs/mocks and makes no real hardware accesses).

### 14.4 Glossary

| Term | Meaning in BatteryOS |
| --- | --- |
| Benchmark run manifest | JSON record of one controlled measurement run: run ID, timestamps, workload boundaries, telemetry samples, initial/final battery state, config, environment. |
| `validate_run(run)` | Structural/measurement validation of a manifest; returns validity/issues/summary. |
| Sampling quality | Analysis of timestamp cadence, gaps, duplicates, ordering and expected interval (separate from structural validity). |
| Baseline dataset | Deterministic set of compatible, validated runs with conditions, eligibility status and descriptive statistics. |
| Eligible baseline | Baseline passing configurable quality/compatibility rules (`eligible` or `eligible_with_warnings`); synthetic or incomplete metadata may yield warnings but never real-hardware proof. |
| Measurement class / provenance | `kernel_reported`, `calculated_estimate`, `synthetic_fixture`, `mixed`, `unknown` — records where a value came from. |
| `EvidenceReference` | Traceable pointer `(source, value, unit, provenance, note)` attached to anomalies/insights/decisions. |
| Intelligence report | Phase 5 deterministic advisory analysis of one validated run (assessment, condition, runtime, anomalies, insights, optional baseline comparison). |
| Policy report | Phase 6 deterministic advisory decision over an intelligence report, with profile, action, evidence, conflicts, hysteresis/persistence state; `execution_performed=False`. |
| `PolicyState` | Caller-supplied previous recommendation state used for hysteresis/persistence; no hidden persistence exists. |
| Legacy prototype | Original `shell/`, `ui/`, `apps/`, `settings/`, `power/`, `boot/`, `commands/`, `system/` code kept for the historical baseline; not the telemetry-first core and contains some state-changing commands. |
| Live acquisition gate | `AcquisitionPolicy` in Phase 4 requiring `allow_host_device_access=True` **and** an approval reference before protected host paths can be used; disabled in this milestone. |

### 14.5 Audit limitations and confidence

- The audit did not access real Linux hardware, USB devices, sysfs/procfs, privileged commands, or drives. All Linux behavior is inferred from source/tests/fixtures and is explicitly unvalidated.
- Test results reflect the Windows development host and Python environment available at audit time; flakiness cannot be ruled out beyond the two reproduced full runs, but no failure occurred.
- Dynamic behavior of legacy interactive shell paths was reviewed from source, not exercised on the host.
- File counts/sizes and line references are approximate where noted; Git status/log/remotes, test counts/exit codes, and untracked file inventory are exact as of the audit date.
- This document intentionally does not modify or supersede the detailed phase docs; it records verified status and architecture for handoff. Where phase docs describe intended behavior, source and tests were used to confirm implementation.


