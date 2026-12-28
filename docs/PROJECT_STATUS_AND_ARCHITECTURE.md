# BatteryOS (GBat) — Verified Project Status and Architecture Handoff

**Audit date:** 2026-12-25  
**Repository root:** `P:\GBat`  
**Audit type:** read-only repository audit and documentation. This file is the only file created by the audit. No source, test, configuration, or existing documentation was modified; nothing was staged, committed, pushed, reset, checked out, rebased, or discarded; no hardware, Linux, USB, sysfs/procfs, or privileged operation was performed.  
**Audit evidence:** Git metadata and diffs, full file inventory, source inspection, documentation inspection, two full test-suite runs with genuine Python process exit codes, and per-file test runs. Findings that could not be established are marked as unknown rather than inferred.

> **Historical snapshot notice (updated V0.7):** Sections 1–14 below record the 2026-12-25 audit state (389 tests, four commits, uncommitted Phase 2–6 state and pre-R3 status) and are intentionally preserved as historical evidence rather than rewritten. Sections 15–41 and the current README/milestone documents are authoritative for current status. See `docs/v0.5-production-trust-architecture.md`, `docs/v0.6-trust-integrity-durable-state.md` and `docs/v0.7-production-trust-decisions-and-adapter-architecture.md` for the evolving finding/decision register.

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
15. [Post-R0 preservation addendum (R0.2 reconciliation)](#15-post-r0-preservation-addendum-r02-reconciliation)
16. [Legacy control safety audit (R0.2)](#16-legacy-control-safety-audit-r02)
17. [Package-export clarification (R0.2)](#17-package-export-clarification-r02)
18. [R1 fixture-first integration addendum](#18-r1-fixture-first-integration-addendum)
19. [R1.1 reporting hardening addendum](#19-r11-reporting-hardening-addendum)
20. [R2.0 read-only Linux integration design addendum](#20-r20-read-only-linux-integration-design-addendum)
21. [R2.1 fixture-only capture contract and provenance bridge addendum](#21-r21-fixture-only-capture-contract-and-provenance-bridge-addendum)
22. [R2.2 transport-neutral telemetry architecture review addendum](#22-r22-transport-neutral-telemetry-architecture-review-addendum)
23. [R2.3 provenance trust boundary and reporting integrity addendum](#23-r23-provenance-trust-boundary-and-reporting-integrity-addendum)
24. [R2.4 trust-aware analysis APIs and downstream gating addendum](#24-r24-trust-aware-analysis-apis-and-downstream-gating-addendum)
25. [R2.5 transport-neutral canonical telemetry evaluation addendum](#25-r25-transport-neutral-canonical-telemetry-evaluation-addendum)
26. [R2.6 integration boundary hardening addendum](#26-r26-integration-boundary-hardening-addendum)
27. [R2.7 final architecture audit and closure addendum](#27-r27-final-architecture-audit-and-closure-addendum)
28. [R3.0 live acquisition readiness and safety architecture addendum](#28-r30-live-acquisition-readiness-and-safety-architecture-addendum)
29. [R3.1 acquisition schema, session, and identity contract addendum](#29-r31-acquisition-schema-session-and-identity-contract-addendum)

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

---

## 15. Post-R0 Preservation Addendum (R0.2 reconciliation)

> Sections 1–14 above are the historical audit snapshot recorded **before** R0 preservation commits (when Phase 2–6 were uncommitted). The addendum below records the later state without rewriting that history.

### 15.1 Verified repository baseline at R0.2 start

- **Branch / HEAD:** `main` at `4ce92039eef65a53dccf0e1ecd5ebbf7dab8ce3f` (`4ce9203`), exactly the expected preservation baseline.
- **Upstream:** `origin/main` remains at `04f1551`; local `main` is **6 commits ahead**, 0 behind.
- **Working tree:** clean at R0.2 start; no staged or untracked files; `git diff --check` clean.
- **Remote:** `https://github.com/singhgarv/BatteryOS`; no push performed in R0 or R0.2.

### 15.2 R0 preservation commits (created in R0, preserved intact)

| Commit | Scope | Files / summary |
| --- | --- | --- |
| `510c35a` | Phase 2 — Linux telemetry validation | 9 files: `src/batteryos/telemetry/linux_validation/` (7), test, doc |
| `1cbeaf9` | Phase 3 — Controlled baseline engine | 10 files: `src/batteryos/baseline/` (8), test, doc |
| `867a88b` | Phase 4 — Linux read-only acquisition | 10 files: `src/batteryos/telemetry/linux_acquisition/` (8), test, doc |
| `cbec250` | Phase 5 — Battery intelligence engine | 11 files: `src/batteryos/intelligence/` (9), test, doc |
| `954e131` | Phase 6 — Advisory battery policy engine | 8 files: `src/batteryos/policy/` (6), test, doc |
| `4ce9203` | Documentation and packaging integration | 3 files: `README.md`, `pyproject.toml`, `docs/PROJECT_STATUS_AND_ARCHITECTURE.md` |

All 49 pre-R0 untracked files and both modified tracked files were preserved; no source content changed during preservation. `normalize.py` was committed in the Phase 2 checkpoint with its already-present backward-compatible provenance extension used by Phase 4.

### 15.3 Corrections to historical statements and estimates

- Sections **3.2, 8, 9, 10, 11, 12.2 and 14.1/14.2** describe the audit-time state in which Phases 2–6 were uncommitted and only four commits existed. After R0 they are committed locally (`510c35a`–`4ce9203`), while `origin/main` still ends at `04f1551`. The historical audit findings are retained; current Git state is recorded here.
- The §12.2 reason "Phases 2–6 are uncommitted" for practical software readiness is resolved by R0 preservation. No completion percentage is upgraded solely for committing: the remaining constraints (no CLI/daemon integration, no real hardware validation, uncalibrated heuristics, legacy controls outside Phase 6, no CI) still support the **practical software readiness ~65–70%** estimate. **Production readiness remains ~10% (range 5–15%)**.
- Test count remains **389 tests, 388 passed, 1 skipped** (Windows symlink test), genuine Python exit code **0**, as re-verified during R0/R0.2. The original "72-test baseline" references in the README are historical and now clarify the current count.
- R0.2 documentation work changed only `README.md`, `project_structure.txt`, and this handoff file; Python source, tests, `pyproject.toml`, dependencies and runtime configuration were not modified, and nothing was staged, committed or pushed.

---

## 16. Legacy Control Safety Audit (R0.2)

**Scope:** read-only source inspection; no legacy command was executed, disabled, modified or renamed. **Key conclusion: all legacy state-changing controls remain outside Phase 6 and are not connected to `batteryos.policy`.** `batteryos.policy` is pure advisory evaluation with `execution_performed=False` and cannot call any of these paths.

| Location / function | System state it can modify | How invoked | Existing safeguards | Connected to Phase 6? | Required for future safe integration (e.g., approved Phase 7) |
| --- | --- | --- | --- | --- | --- |
| `thermal/manager.py::LinuxPowerProfileBackend.apply(profile_name)` | Host power profile via `subprocess.run([powerprofilesctl, "set", power-saver\|balanced\|performance])`; can affect CPU/GPU/platform power behaviour | Called by `power/automatic.py::apply_recommendation()` and `thermal/manager.py::apply_recommended_profile()`, reachable through legacy shell `power auto apply` and `thermal tune` | Linux-only check; resolves executable via `shutil.which`; allowlists three profile names; catches `OSError`; reports non-zero status | **No** | Explicit capability allowlist, named-device/OS support verification, human approval token, dry-run, before/after state capture, rollback via original profile, audit log, privilege boundary, failure/idempotency tests, Phase 6 decision input with evidence |
| `power/automatic.py::BatteryAwarePowerPolicy.apply_recommendation()` | Calls backend `powerprofilesctl set`; updates in-memory legacy profile mode after success | Legacy shell `power auto apply` (via `shell/commands.py::handle_power`) | Same backend checks; updates mode only if backend reports success; recommendation uses hard-coded laptop profile as health fallback | **No** | Quarantine or gate legacy command; require explicit execution approval; consume Phase 7 capability decision; verify applied state independently; rollback; remove hard-coded fallback from any control path |
| `settings/backlight.py::BacklightController.set_percent(percent)` | Writes `/sys/class/backlight/<device>/brightness` via `write_text` | Legacy `settings display set <1-100>` / `settings display apply` through `settings/display.py::update_display_settings` | Range 1–100 validation; finds device/max brightness; catches `OSError` | **No** | Explicit approval and confirmation; capability probe/permissions review; dry-run; snapshot original brightness; atomic rollback; audit log; restrict to verified device; tests with mocked sysfs only |
| `boot/sleep.py::SleepController.request_sleep()` | Requests system suspend via `subprocess.run(["systemctl", "suspend"])` | Legacy shell `sleep`; also automatically from legacy interactive `shell/main.py` idle loop when `IdleController` timeout expires | Linux-only check; session manager state updates; catches `OSError`; non-zero status reported | **No** | Explicit human confirmation/approval; prevent automatic side effects outside an approved workflow; save/verify state; rollback/resume handling; audit record; integration tests with mocked runner |
| `boot/shutdown.py::ShutdownController.request_shutdown()` | Requests poweroff via `subprocess.run(["systemctl", "poweroff"])` | Legacy shell `shutdown` | Linux-only check; catches `OSError`; reports non-zero status; session manager shutdown state | **No** | Explicit confirmation/approval; block during active benchmarks/recordings; save state; audit log; rollback/abort policy; tests with mocked runner |
| `shell/main.py` idle loop + `power/idle.py::IdleController` | No direct host change; when idle timeout elapses, calls `sleep_controller.request_sleep()` → `systemctl suspend` | Interactive legacy shell loop (`main.py`/`runtime.py` → `shell/main.py`) | In-memory idle timeout bounds 0–86400 s; profile default; no confirmation before calling sleep | **No** | Separate idle automation from core; explicit opt-in policy; dry-run/notification period; confirmation or approved automatic-suspend policy; tie to Phase 7 capability with rollback |
| `shell/commands.py::handle_shutdown/handle_sleep/handle_thermal/handle_power` | Dispatch to legacy controls above | Legacy interactive shell commands (`shutdown`, `sleep`, `thermal tune`, `power auto apply`) | Function-level dispatch and platform/backend checks only; no central approval gate or policy evidence | **No** | Central execution gateway/allowlist; require Phase 7 approval context; reject direct legacy control commands in default entry points; add tests proving core `battery-d`/`batteryctl` cannot reach these handlers |
| `power/profile_manager.py`, `power/modes.py`, `power/policies.py`, `settings/power.py` | In-memory legacy mode/profile only; no host state by themselves | Legacy `power set`, `settings power set`, and internal reads | Profile-name validation; no host I/O | **No** | Keep inert or replace with advisory policy configuration; avoid confusing legacy "battery saver/balanced/performance" labels with Phase 6 advisory profiles |
| `scripts/build_ubuntu_live_image.py::build_image()` + `packaging/ubuntu-live/` | Builds/stages live-image tree (`shutil.copytree`, chmod), invokes `lb config`/`lb build` as root; writes build output inside `build/ubuntu-live`; does not write USB per docs | Direct Linux script invocation with root privileges | Requires Linux and root (`geteuid`), requires `live-build` executable, explicit build directory; not connected to daemon | **No** | Keep as separate packaging workflow; require explicit operator approval, dedicated build environment, no USB/device writes, checksums/reproducibility checks, documented rollback; never invoke from runtime/policy code |
| Read-only contrasts: `src/batteryos/hardware/profile.py::read_current_profile()`, `batteryctl profile`; `sensors/*`/`thermal/monitor.py`; `batteryos.telemetry.linux_acquisition` | None (reads only; Phase 4 host paths gated off by default) | `batteryctl profile`, daemon telemetry, fixture tests | Read-only commands (`powerprofilesctl get` with timeout; path containment; host tree block) | Not execution; P1/P4 read paths | Preserve read-only separation; do not convert read probes into apply operations without Phase 7 approval |

### 16.1 Enforcement boundary and remaining risk

- **Enforced:** Phase 6 (`batteryos.policy`) contains no system calls, subprocesses, file writes, device access, or capability adapters; `execution_performed` is fixed `False`. Core `battery-d`/`batteryctl` read telemetry and write only user-state logs/benchmark manifests.
- **Not enforced:** Legacy shell commands (`main.py`/`runtime.py`) can still reach the host-changing paths above. There is no confirmation, approval token, rollback, or Phase 6 gate on those legacy handlers, and the legacy idle loop can call suspend automatically. The Ubuntu build script requires root when run manually.
- **Required future gate:** a separately approved Phase 7 execution layer must consume advisory Phase 6 decisions through a capability registry/allowlist, explicit approval, dry-run, before/after state verification, rollback/snapshot, audit logging and privilege minimization; legacy command paths should be quarantined behind that gateway or removed from default entry points. Until then, legacy controls must remain out of the read-only/advisory workflow.

---

## 17. Package-Export Clarification (R0.2)

- `src/batteryos/benchmark/__init__.py` contains only the module docstring (`"""Reproducible telemetry-run recording and analysis."""`). It defines no exports or `__all__`.
- Verified public functions live in submodules:
  - `batteryos.benchmark.validation.validate_run`
  - `batteryos.benchmark.analysis.analyze_run`, `analyze_sampling`, `assess_run_quality`
  - `batteryos.benchmark.store.BenchmarkStore`
  - `batteryos.benchmark.workloads.describe_workload`
  - `batteryos.benchmark.environment.collect_environment`
- Project code and tests import these submodules directly, and the package works. Documentation sometimes refers to `validate_run()` or benchmark APIs without naming the submodule, which could imply package-level re-exports. `from batteryos.benchmark import validate_run` would fail; `from batteryos.benchmark.validation import validate_run` works.
- **Recommendation (not implemented in R0.2, since source edits are out of scope):** either add explicit package-level re-exports and `__all__` in `src/batteryos/benchmark/__init__.py` with tests, or consistently document submodule imports. No source or export was changed in R0.2.
- `pyproject.toml` still names the distribution `batteryos-telemetry` version `0.1.0` with description "Read-only telemetry prototype for BatteryOS"; that metadata predates the advisory library phases and may be revised in a packaging/documentation task, but was not modified here.

---

## 18. R1 Fixture-First Integration Addendum

> Sections 15–17 recorded the R0/R0.2 state. This addendum records the R1 reporting layer added afterward without rewriting the historical sections.

### 18.1 Added layer

- New package `src/batteryos/reporting/` (`inputs.py`, `models.py`, `pipeline.py`, `serialization.py`, `__init__.py`) composes the existing Phase 1–6 APIs into one deterministic `BatteryOSReport`.
- New standalone CLI `src/batteryos/cli/report_cli.py` (`python -m batteryos.cli.report_cli`; console script `battery-report`) accepts only explicit JSON files.
- `pyproject.toml` was extended only to add the `batteryos.reporting` package and `battery-report` console script; distribution name/version/description and existing packages/scripts are unchanged.
- New documentation is in `docs/batteryos-integration-report.md`; README and `project_structure.txt` were updated for R1 while preserving the R0.2 reconciliation content. No historical section 1–17 was rewritten.

### 18.2 Behavior and safety

- Inputs are explicit existing benchmark manifests or Phase 2 `linux_telemetry_fixture` wrappers (Phase 2 evaluation/normalization converted to a benchmark-compatible manifest), optional explicit baseline runs, and typed request configuration.
- Report sections: `input_metadata`, `validation_results`, `sampling_quality`, `baseline_analysis`, `battery_intelligence`, `policy_evaluation`, `evidence_provenance`, `warnings_and_limitations`, `overall_status`.
- Overall statuses: `successful_analysis`, `partial_analysis`, `deferred_evaluation`, `invalid_input`, `unavailable_evidence`.
- Phase 2-invalid fixtures skip Phase 5/6 rather than being promoted to valid data; missing telemetry remains `None`; no baseline is fabricated; rejected policy actions/conflicts are preserved; every report and policy decision keeps `execution_performed=False`; reports keep `read_only=True`, `advisory_only=True`, `hardware_validated=False`.
- No existing phase implementation, legacy command, or legacy control path was modified or invoked. No live collection, hardware/USB/sysfs/procfs access, execution adapter, or Phase 7 functionality was added.

### 18.3 Verification

- Full unittest suite: **405 tests, 404 passed, 1 skipped** (Windows symlink test), genuine Python process exit code **0**.
- R1 adds 16 tests in `tests/test_reporting.py`; the existing Phase 1–6 and legacy regression tests remain unchanged and passing.
- No source phase rewrite, no legacy modification, and no staging/commit/push in R1.

---

## 19. R1.1 Reporting Hardening Addendum

> This addendum records the R1.1 hardening pass over `batteryos.reporting` and `battery-report`. Sections 1–18 remain historical.

### 19.1 Changes

- Hardened reporting-layer input/configuration validation: exact integer request schema, finite-number checks including overflow-safe huge-integer handling, baseline requirement domains and known condition/metric/quality names, threshold ranges, preference/constraint types, policy-state field types, strict input copying, and unknown provenance preservation.
- `build_report_from_request()` returns explicit `invalid_input` reports for malformed nested configuration; typed `analyze_report()` configuration errors raise `ValueError`/`ReportInputError`.
- `baseline_analysis` now tracks `invalid_benchmark_manifest_count` separately from `skipped_invalid_fixture_count`, and sets `complete=False` with an explicit warning when supplied baseline manifests fail Phase 1 validation.
- CLI argument parsing errors and invalid UTF-8 files now produce structured JSON on stderr with exit code `2`; ordinary input errors never print tracebacks. Exit codes remain `0` for successful/partial/deferred, `2` for invalid input/unavailable evidence or input errors, and `1` for unexpected internal processing failures.
- `pyproject.toml` was verified statically: `batteryos.reporting` is included, `battery-report` points to `batteryos.cli.report_cli:main`, existing packages/scripts remain intact, and no dependencies were added. Wheel building could not be verified because `python -m build`, `setuptools` and `wheel` are unavailable in this workspace; no build dependencies were installed.

### 19.2 Verification

- Full unittest suite: **419 tests, 418 passed, 1 skipped**, genuine Python process exit code **0**.
- Focused existing Phase 1–6 suites: 278 tests, OK (1 skipped).
- Reporting suite: 30 tests (16 R1 + 14 R1.1 hardening tests), all passing.
- No Phase 1–6 implementation, existing test, or legacy file was modified; R0.2/R1 documentation and uncommitted work remain intact.

---

## 20. R2.0 Read-Only Linux Integration Design Addendum

> This append-only entry records the R2.0 design milestone. Sections 1–19 remain historical and were not rewritten.

### 20.1 Deliverable

- Created `docs/linux-read-only-integration-design.md`: verified existing baseline interfaces; architecture and boundary contracts for proposed Phase 4 host read-only adapter → Phase 2 validation/normalization → Phase 1/3 benchmark/baseline compatibility → Phase 5 intelligence → Phase 6 advisory policy → R1 reporting; existing-versus-proposed capability matrix; strict Linux read-only acquisition allowlist and privacy rules; data contracts; safety invariants; threat model; provenance/confidence/non-promotion model; failure-handling matrix; staged testing strategy A–E; implementation sequence; open questions/unresolved risks; verified source references.
- The design is **documentation only**: it adds no live host adapter or collector, no execution adapter, no host-interface access, no hardware validation, and no system control. No Phase 1–6 or R1/R1.1 implementation, existing tests, dependencies, packaging, or runtime configuration were modified; nothing was staged, committed, pushed, stashed, reset, reverted, rebased, or amended.
- README received one concise R2.0 design-status reference linking the design document. This status document received only the R2.0 TOC entry and this append-only section.

### 20.2 Key design conclusions and blockers

- Existing Phase 2/4 are USB-only, single-root, and live-disabled by default. Host built-in battery/AC/thermal sources normally need a separately approved eligibility/transport policy and explicit multi-root bindings; mislabeling a host device as `usb` is forbidden.
- Current provenance classes cannot distinguish fixture/replay from live host observation; a future origin/replay model is required before live validation. R1 `hardware_observed` remains supplied-metadata-only today; `hardware_validated=False` remains invariant.
- The proposed host adapter is the only boundary permitted to read host files, after explicit session approval and a closed versioned allowlist. No writes, power/brightness/thermal/suspend controls, systemd/service installation, kernel/boot/firmware interaction, network access, privilege escalation, arbitrary subprocess execution, automatic probing beyond the allowlist, or automatic legacy-control fallback are permitted.
- Unresolved items documented in the design (§13) include Phase 2/4 eligibility compatibility, provenance origin/replay and report schema, multi-root binding, unit/mapping gaps (`energy_full_design`, temperature scales, thermal zone labeling, backlight ratio, stateful CPU stats), capture issue/freshness propagation, and TOCTOU hardening. Stage E Linux-host validation requires separate explicit user authorization and was not executed.

### 20.3 Verification

- Documentation-only verification: `git diff --check` exit **0**; new design document trailing-whitespace check clean; 68 referenced existing modules/symbols and referenced repository paths verified; scope check confirms no Phase 1–6/R1 implementation, existing test, dependency, runtime configuration, or legacy file changed; existing synthetic suite remains **419 tests, OK (1 skipped)**, genuine process exit **0**; no host or hardware access occurred. Git state retains the existing uncommitted work plus the new design document; nothing was staged or committed.

---

## 21. R2.1 Fixture-Only Capture Contract and Provenance Bridge Addendum

> This append-only entry records the R2.1 implementation milestone. Sections 1–20 remain historical and were not rewritten.

### 21.1 Added layer

- New package `src/batteryos/integration/` (`models.py`, `validation.py`, `mappings.py`, `phase2_adapter.py`, `report_bridge.py`, `serialization.py`, `__init__.py`) defines a versioned fixture-only Linux capture-bundle contract with schema version `1`, strict validation, immutable models, explicit multi-root source bindings, capture/source/record/field provenance, bounded metadata, and structured Phase 2 `TelemetryIssue` reuse.
- New fixture-only CLI `src/batteryos/cli/capture_cli.py` and `battery-capture` console script read one explicit user-supplied fixture JSON file, reject protected live host interface paths before reading, print deterministic strict JSON, and provide structured errors/exit codes. No live collection, host inspection, device enumeration, subprocess, network, legacy fallback, or control path was added.
- New documentation is `docs/linux-capture-bundle-contract.md`; README, `project_structure.txt`, `pyproject.toml` package list/script, and this status addendum were updated.
- New tests are `tests/test_capture_bundle.py` (36 focused tests).

### 21.2 Behavior and safety

- Provenance vocabulary distinguishes `synthetic`, `fixture`, `replay`, `host_observed`, `estimated`, `derived`, `unknown`, `unavailable`, and `mixed`. Fixture-only ingestion accepts fixture-safe classes and rejects every `host_observed` claim at capture, source, record, and field levels.
- Provenance is never promoted: fixture/replay/synthetic provenance is conservatively represented as `synthetic_fixture` in Phase 2 normalization while original provenance is preserved in `source.acquisition` and integration metadata; unknown maps conservatively to `mixed`; no path produces `kernel_reported`.
- `read_only=True`, `advisory_only=True`, `execution_performed=False`, `hardware_validated=False`, and `host_access_performed=False` are invariant in capture, validation, adaptation, bridge, serialization, and R1 report outputs.
- Validation rejects unsupported schema versions, wrong types, missing fields, unknown fields/non-string keys, duplicate source IDs, invalid bindings/units/unit conflicts, non-finite/out-of-range/oversized values, invalid timestamps/intervals, deeply nested metadata, contradictory provenance, and malformed collections with structured results; input payloads are not mutated.
- Partial/invalid/missing/unavailable sources/records remain explicit; invalid records are excluded from Phase 2 evidence; multiple battery sources require explicit `source_id` selection; auxiliary non-battery sources are preserved only in capture/integration metadata.
- The R1 bridge requires explicit workload and UUID run metadata (no fabricated workload/run ID), creates no baseline or environment evidence, preserves capture issues/metadata in `integration_metadata` and manifest `data_errors`, and returns deferred/partial results where R1 schema version 1 cannot represent capture distinctions. Existing R1 behavior for its current explicit manifest/wrapper inputs is unchanged.
- No Phase 1–6 or R1/R1.1 implementation, existing tests, legacy module, dependency, or runtime configuration was modified.

### 21.3 Verification and unresolved compatibility issues

- Focused integration tests: **36 tests, OK**, genuine exit **0**. Focused Phase 1–6 and R1/R1.1 regression tests: **308 tests, OK (1 skipped)**. Full unittest suite: **455 tests, 454 passed, 1 skipped**, genuine process exit **0**. Static safety checks cover forbidden imports/calls, writes/subprocesses/network/legacy modules/live paths, safety flags, and provenance non-promotion; `git diff --check` verified clean.
- Known unresolved issues: Phase 2/4 remain USB-only for eligibility (host platform sources fail rather than being relabeled); R1 schema version 1 cannot natively carry capture origin/replay/session/freshness/capture-level issues; fixture/replay collapse to `synthetic_fixture` in Phase 2; multiple battery sources require explicit selection; charge/health/backlight/CPU/multi-zone mappings are deferred; no live host/hardware validation or calibrated confidence was performed.

---

## 22. R2.2 Transport-Neutral Telemetry Architecture Review Addendum

> This append-only entry records the R2.2 architecture-review milestone. Sections 1–21 remain historical and were not rewritten.

### 22.1 Review outcome

- Added `docs/transport-neutral-telemetry-architecture.md` (architecture-review deliverable). R2.2 made **no implementation, dependency, test, Phase 1–6, R1/R1.1, or live-acquisition changes**.
- Code-verified findings: Phase 2 `check_device_eligibility()` is the single USB+battery gate and rejects platform/ACPI battery sources; Phase 4 is single-root/one-source, checks eligibility before policy, and its `AcquisitionPolicy` bool/reference is not an attested session origin; Phase 2 normalizes one battery and one synthetic thermal zone; R2.1 can validate/preserve multiple source roles, independent roots, AC/thermal records, and non-USB transport metadata but its Phase 2 adapter correctly preserves transport and is rejected for non-USB; R1 has only `benchmark_manifest`/`linux_telemetry_fixture` inputs, no capture origin/session/freshness/capture-issue schema, hardcoded no-live-host/safety wording/flags, and direct R1 fixture/manifest metadata can currently claim `kernel_reported` without host-origin attestation (existing behavior; R2.1 capture rejects `host_observed`).
- Compared Options A (extend Phase 2/4 transport), B (transport-neutral canonical integration model with Phase 2 specialized adapter), and C (separate host-observation model/bridge bypassing Phase 2). Recommended **Option B**, with a separate trusted host-observation producer boundary (origin attestation/sealed records) and a future reviewed transport-neutral canonical evaluation/manifest bridge; Phase 2 remains the USB-only fixture adapter. Exact future earlier-phase changes are documented in §9.2 of the review; none were made.
- Documented transport compatibility matrix, trusted provenance boundary/non-promotion rules, multi-battery/AC/thermal relationship and primary-selection rules, unit/mapping classifications (safe now / explicit conversion / additional sampling / schema change / deferred), backward-compatibility guarantees, staged R2.3+ implementation sequence, and 14 unresolved risks/decisions.
- Updated README and `project_structure.txt` only with R2.2 document references; R2.1 fixture-only guarantees and Phase 2/4 USB-only behavior remain unchanged. No live host/hardware access occurred; no R3/live acquisition was started.

### 22.2 Verification

- In-memory source-grounded checks confirmed: platform battery identity rejected by Phase 2 (`device.transport_not_usb`); R2.1 platform-battery capture validates but its Phase 2 adapter fails with no USB relabel; R2.1 `host_observed` claim rejected (`provenance.host_observed_forbidden`); direct supplied-metadata `kernel_reported` record remains accepted by legacy Phase 2 normalization (documented gap, not weakened or promoted by R2.1).
- Referenced interfaces checked against 38 source files with no missing references; full suite **455 tests, OK (1 skipped)**, genuine exit **0**; focused R2.1 suite **36 tests, OK**, exit **0**; `git diff --check` exit **0**; no implementation/test/dependency changes; no host or hardware access; existing uncommitted work preserved; nothing staged, committed, pushed, stashed, reset, reverted, rebased, or amended.

---

## 23. R2.3 Provenance Trust Boundary and Reporting Integrity Addendum

> This append-only entry records the R2.3 fixture-only/software-integrity milestone. Sections 1–22 remain historical and were not rewritten.

### 23.1 Implemented boundary

- Added `src/batteryos/reporting/provenance_trust.py` with explicit trust levels (`external_claim`, `validated_classification`, reserved unavailable `trusted_host_observation`), deterministic bounded claim scanning, kernel-claim quarantine, and trust summaries. No public `trusted=True` switch, forgeable constant, or metadata proof of host observation exists; `trusted_host_observation`/attestation status remains unavailable in R2.3.
- `batteryos.reporting.inputs.prepare_evidence()` now scans external manifest/fixture evidence (including nested metadata and dataclass records), rejects `host_observed`/attestation/`hardware_validated` claims as invalid input, preserves original `kernel_reported` claims as diagnostics, and deep-copies/sanitizes the effective analysis manifest by replacing untrusted `kernel_reported` claims with `unknown`. Caller inputs remain unmodified. Valid synthetic/fixture/unknown workflows retain existing behavior.
- `batteryos.reporting.pipeline` now emits additive `evidence_provenance["provenance_trust"]` metadata and candidate/baseline/overall trust fields; `hardware_observed`, `hardware_access_performed`, `trusted_host_observation`, and `hardware_validated` remain false for all R2.3 evidence, with visible quarantine warnings and original claim paths/classes preserved. Report schema version 1 remains backward-compatible; no wholesale R1 rewrite or historical report mutation occurred.
- Downstream Phase 3/5/6 paths receive the conservatively sanitized effective manifest: untrusted kernel claims become `unknown` (or remain synthetic/mixed by existing rules), so baseline hardware-observation requirements, Phase 5 kernel evidence quality, and Phase 6 kernel-only/hard-safety gates cannot be satisfied by supplied metadata alone. Phase 1–6 source and existing tests were not modified.
- `batteryos.integration.validation.validate_capture_bundle()` retains R2.1 schema v1 strictness and structured `host_observed` rejection, adds recursive `capture_metadata` forbidden-claim rejection, and continues rejecting structured `kernel_reported` as `provenance.invalid_class`. `phase2_adapter` acquisition metadata and `report_bridge` integration metadata carry `provenance_trust`; nested capture kernel text is retained as unverified diagnostics, not provenance evidence. `capture_to_json`/`report_to_json` round-trip trust status without any trusted-host true path.
- Added `docs/provenance-trust-boundary.md`; updated README and `project_structure.txt` with R2.3 references and test counts. Added `tests/test_provenance_trust_boundary.py` (16 adversarial/regression tests) covering direct API/CLI host claims, nested metadata, forged trust/validation flags, kernel claims, unknown/mixed/replay, serialization, baseline/intelligence/policy propagation, valid R1/R2.1 workflows, and input immutability. No dependency changes, Phase 1–6 source changes, or existing technical test changes; R1 reporting and R2.1 integration trust wiring were extended as scoped. No live host, filesystem, hardware, subprocess, network, or control access occurred.

### 23.2 Remaining trust limitations

- Direct lower-level Phase 1–6 APIs (`telemetry.linux_validation`, `baseline`, `intelligence`, `policy`) retain their historical supplied-metadata behavior by backward-compatibility design; the trust boundary applies to `batteryos.reporting` and `batteryos.integration` ingestion/reporting. Future Phase 3/5/6 trusted-origin gating requires a separately reviewed change.
- `trusted_host_observation` remains unavailable: no sealed live producer/attestation, session/allowlist binding, freshness, redaction, or TOCTOU implementation exists. A future producer must not be constructible from fixture JSON/ordinary booleans/metadata; see `docs/provenance-trust-boundary.md` §9.
- Report trust metadata is additive classification, not cryptographic proof; external consumers can ignore it. `hardware_validated` remains false; no hardware/calibration validation claim is made.

### 23.3 Verification

- Focused R2.3 tests: **16 tests, OK**, exit **0**. Combined focused R2.3 + existing R1/R2.1 tests (`test_provenance_trust_boundary`, `test_reporting`, `test_capture_bundle`): **82 tests, OK**, exit **0**. Full unittest suite: **471 tests, OK (1 skipped)**, genuine Python process exit **0**. Compile checks (`py_compile`), `git diff --check`, static provenance-promotion audit, and scope checks passed; no Phase 1–6 source or existing test changes; existing uncommitted work preserved; nothing staged, committed, pushed, stashed, reset, reverted, rebased, or amended.

---

## 24. R2.4 Trust-Aware Analysis APIs and Downstream Gating Addendum

> This append-only entry records the R2.4 software-only analysis-boundary milestone. Sections 1–23 remain historical and were not rewritten.

### 24.1 Implemented boundary

- Added `src/batteryos/reporting/trust_aware_analysis.py` with immutable `AnalysisTrustState` (frozen/slotted; host-observation/validation flags `init=False` false; `MappingProxyType` claim diagnostics; trusted trust-level construction rejected), result wrappers (`TrustAwareBaselineResult`, `TrustAwareComparisonResult`, `TrustAwareIntelligenceResult`, `TrustAwarePolicyResult`), structured `TrustBoundaryError`, and trust-aware APIs: `build_trust_aware_baseline_dataset`, `compare_trust_aware_run_to_baseline`, `analyze_trust_aware_battery_run`, `evaluate_trust_aware_policy`.
- Trust-aware inputs are scanned for forbidden host/attestation/validation claims (raising structured errors) and defensively sanitized so untrusted `kernel_reported` becomes `unknown` before existing Phase 3/5/6 calculations. Existing calculations, thresholds, profiles, hysteresis/stability, runtime/condition logic, missing/unavailable handling, and safety invariants are reused; no parallel engine or Phase 1–6 source change was made. Output guards reject untrusted results claiming `hardware_observed=True`, `kernel_reported`, or kernel-level evidence.
- Phase 3 baseline requirements (`require_hardware_observation`) cannot be satisfied by unverified metadata; useful fixture baselines remain available with explicit trust limitations. Phase 5 preserves valid fixture calculations while carrying trust state/limitations. Phase 6 requires a `TrustAwareIntelligenceResult`, rejects legacy reports/forged wrappers, and enforces `require_kernel_reported_for_safety=True` (recording requested/effective values and `trust_gate_enforced=True`); kernel-only safety evidence is denied without trusted host observation, while advisory-only/read-only/execution-false/hardware-validated-false flags remain invariant.
- R1 `reporting.pipeline` now calls the trust-aware wrappers for baseline construction/comparison, intelligence, and policy; `analyze_trust_aware_report` is the explicit reporting entry point and accepts a protected `AnalysisTrustState`. R2.1 `report_bridge` calls it with capture-derived trust state. Existing report/capture formats, CLI behavior, and valid fixture workflows remain compatible with additive `provenance_trust`, `trust_limitations`, and trust-gate diagnostics.
- Legacy Phase 1–6 entry points remain unchanged and metadata-trusting for backward compatibility (documented warning in `docs/trust-aware-analysis-apis.md`); no legacy fallback exists inside trust-aware wrappers. Added `tests/test_trust_aware_analysis.py` (18 focused tests) covering direct forged/nested provenance, baseline/intelligence/policy gating, replay/fixture/synthetic/unknown provenance, trust mutation/forgery, legacy-wrapper rejection, R1/R2.1 integration, serialization, input immutability, and legacy compatibility. Added `docs/trust-aware-analysis-apis.md`; updated README and `project_structure.txt`. No dependencies, live host access, filesystem collector, hardware, subprocess, network, or control action was added.

### 24.2 Remaining limitations

- Legacy direct Phase 1–6 APIs still accept supplied `kernel_reported` metadata and retain historical `hardware_observed`/kernel behavior; new integrations must use the trust-aware APIs/reporting boundary. Direct legacy use is documented as compatibility-only, not authenticated provenance.
- Trusted host-observation attestation remains unavailable; `trusted_host_observation` is always false. Trust states are immutable in-process classifications, not cryptographic proof; forged/mutated states and legacy wrappers are rejected by secure entry points.
- No live producer/session attestation, freshness, redaction, TOCTOU hardening, or hardware validation/calibration was implemented; future requirements are documented in `docs/trust-aware-analysis-apis.md` §12.

### 24.3 Verification

- Focused R2.4 tests: **18 tests, OK**, exit **0**. Combined focused R2.4 + R2.3/R1/R2.1 tests (`test_trust_aware_analysis`, `test_provenance_trust_boundary`, `test_reporting`, `test_capture_bundle`): **100 tests, OK**, exit **0**. Phase 3/5/6 regressions (`test_baseline_engine`, `test_battery_intelligence`, `test_battery_policy`): **122 tests, OK**, exit **0**. Full unittest suite: **489 tests, OK (1 skipped)**, genuine Python process exit **0**. Compile checks, `git diff --check`, static trust/legacy-fallback audit, and scope checks passed; no Phase 1–6 source or existing test changes; existing uncommitted work preserved; nothing staged, committed, pushed, stashed, reset, reverted, rebased, or amended.

---

## 25. R2.5 Transport-Neutral Canonical Telemetry Evaluation Addendum

> This append-only entry records the R2.5 fixture-only canonical evaluation milestone. Sections 1–24 remain historical and were not rewritten.

### 25.1 Implemented boundary

- Added `src/batteryos/integration/canonical_evaluation.py` with `evaluate_canonical_capture()` (alias `evaluate_transport_neutral_capture`), immutable canonical result/source/record models, `canonical_result_to_json()`, and explicit `CanonicalEvaluationResult.to_benchmark_manifest()` conversion. It validates the supplied R2.1 fixture bundle, reuses `convert_record_measurements()`/canonical field/unit/range rules/`analyze_sampling()`, normalizes timestamps, preserves source/record provenance/transport/source-root diagnostics, and evaluates canonical telemetry independently of transport labels. It never calls Phase 2 `check_device_eligibility()`, `validate_telemetry()`, or `evaluate_fixture_telemetry()`.
- Results distinguish `evaluated`, `partial`, `invalid`, `unsupported`, and `unavailable`; missing/unavailable values remain `None` (never zero-filled); unknown/malformed fields remain structured issues; unknown transport labels are preserved with warnings and `transport_support="not_claimed"` (no transport-support or hardware-support claim). All safety flags remain false: `hardware_observed`, `hardware_validated`, `host_access_performed`, `trusted_host_observation`; `read_only=True`, `advisory_only=True`, `execution_performed=False`.
- Added additive R2.1 bridge branch in `report_bridge.py`: exactly one supplied `role="battery"`, `device_kind="battery"` source with transport `platform` or `acpi` is evaluated canonically, converted to a benchmark manifest with explicit workload/run/test metadata, and reported through R2.4 `analyze_trust_aware_report()`. Existing USB fixture flow still uses `adapt_capture_to_phase2()`/Phase 2 eligibility unchanged; other non-USB labels keep existing compatibility behavior and remain deferred for bridge integration. `CaptureBridgeResult` carries optional `canonical_evaluation` plus `integration_metadata["canonical_evaluation"]` summary.
- Added `tests/test_canonical_evaluation.py` (13 focused tests) covering transport-label equivalence, USB eligibility non-bypass, Phase 2 rejection preservation, fixture/synthetic/replay/unknown provenance, missing/partial/unavailable/unsupported/invalid states, unknown/malformed fields, unit/alias conversion, multi-source selection/immutability, forged host claims, serialization/safety flags, R2.4 downstream consumption, and static no-USB-evaluator call checks. Added nested trust-state immutability hardening/tests (`AnalysisTrustState` deep-freezes nested mappings/sequences; serialization returns defensive copies).
- Added `docs/transport-neutral-telemetry-evaluation.md`; updated README and `project_structure.txt`. No Phase 1–6 source, existing test, dependency, live host, filesystem collector, hardware, subprocess, network, or control action changes.

### 25.2 Remaining limitations

- Canonical evaluation is fixture-only software evaluation; it does not implement live platform/ACPI acquisition, allowlisting, session attestation, or hardware validation. Transport-neutral does not mean all transports are supported.
- Only `platform`/`acpi` battery captures have a safe R2.1 bridge branch in R2.5; other non-USB transport labels remain canonical-evaluable but are not integrated into the R1 bridge and do not bypass Phase 2 USB eligibility.
- Deferred R2.2 mapping limitations (signed current direction, charge/health derivation, multi-zone thermal modeling, backlight ratio, stateful CPU utilization) remain deferred; trusted host attestation remains unavailable.
- Trust-state immutability is ordinary in-process Python immutability (frozen/slotted state, deeply read-only mappings/sequences, defensive serialization), not cryptographic security.

### 25.3 Verification

- Focused R2.5 tests: **13 tests, OK**, exit **0**. Combined focused R2.5 + R2.3/R1/R2.1/R2.4 tests: **113 tests, OK**, exit **0**. Phase 2/4 regressions (`test_linux_telemetry_validation`, `test_linux_telemetry_acquisition`): **96 tests, OK (1 skipped)**, exit **0**. Full unittest suite: **502 tests, OK (1 skipped)**, genuine Python process exit **0**. Compile checks, `git diff --check`, static safety/USB-gate/trust-aware-fallback audits, and scope checks passed; no Phase 1–6 source or existing test changes; existing uncommitted work preserved; nothing staged, committed, pushed, stashed, reset, reverted, rebased, or amended.

---

## 26. R2.6 Integration Boundary Hardening Addendum

> This append-only entry records the R2.6 fixture-only integration boundary hardening milestone. Sections 1–25 remain historical and were not rewritten.

### 26.1 Confirmed defects and fixes

- Hardened the R2.3 claim scanner/sanitizer: mapping keys and dataclass fields named `kernel_reported` are now detected; dataclass sanitizer values are cleaned and forged dataclass kernel fields are renamed to safe mapping output. This closes the gap where key-only claims were renamed by sanitization but absent from claim diagnostics.
- Hardened R2.1 capture validation: the full capture payload (not only `capture_metadata`) is scanned for forbidden host-observation/attestation/hardware-validation claims, so nested source attributes/units/record metadata cannot retain forged claims; structured issue paths/codes remain.
- Hardened R2.1 bridge metadata: `report_metadata` overrides are validated as JSON-native bounded metadata using capture metadata limits (`report.metadata_invalid_value`), forbidden claims return `invalid_input`, and report-metadata `kernel_reported` claims propagate into bridge/report trust diagnostics.
- Fixed R2.5 canonical capture-status propagation: `invalid` captures return `valid=False`, `status="invalid"`, `capture.invalid_status`, and no evaluated sources/records; `partial`/`interrupted` captures downgrade otherwise evaluated results to `partial`.
- Added deep read-only nested result containers in `src/batteryos/immutability.py` and applied them to capture bundle/validation/Phase 2/bridge models, canonical result/source/record models, and R1 `BatteryOSReport`. Nested mutation attempts now raise `TypeError`; `to_dict`/JSON exports remain defensive mutable copies.
- Hardened canonical manifest metadata: workload mappings are normalized through `describe_workload` (rejecting unknown names and dropping arbitrary caller keys), and explicit workload/environment metadata containing forbidden host/attestation/validation claims is rejected with `ValueError`.
- Fixed fixture CLI path guards: shared `batteryos.cli._path_guard` normalizes lexical paths and rejects protected host roots plus traversal segments before reads/stats in both `battery-capture` and `battery-report`.
- Extended invariant safety flags across public outputs: capture, validation, Phase 2 adaptation, bridge, and R1 report output models/serialization and `integration_metadata` expose all seven flags; R2.1 validation accepts optional `hardware_observed=False`/`trusted_host_observation=False` while rejecting truthy values.
- Added `tests/test_integration_boundary_hardening.py` (15 focused tests) covering USB -> Phase 2 -> trust-aware report, platform/ACPI canonical -> trust-aware report, unsupported/deferred routes, multiple battery/mixed sources, duplicate/missing/conflicting IDs, partial/invalid/unavailable propagation, nested/forged claims and kernel sanitization, report metadata, canonical manifest metadata, mutation resistance, serialization round trips, CLI success/error/protected paths, trust-aware routing, and safety flags.
- Added `docs/integration-boundary-hardening.md`; updated README and `project_structure.txt`. No Phase 1–6 source, existing test, dependency, Phase 2 USB eligibility gate, live host, filesystem collector, hardware, subprocess, network, transport-support expansion, or control action changes.

### 26.2 Remaining limitations

- Transports other than USB and the explicit platform/ACPI canonical bridge branch remain deferred for bridge integration; canonical evaluation is not transport-support or hardware-support evidence.
- Live acquisition, host attestation, hardware validation, freshness/redaction/TOCTOU hardening, and execution remain unimplemented; trusted host observation remains unavailable.
- R2.6 immutability is ordinary in-process defensive container immutability, not cryptographic protection.
- Existing Phase 1–6 direct APIs retain historical metadata-trusting compatibility behavior; integration/reporting boundaries must continue to be used for untrusted fixture evidence.

### 26.3 Verification

- Focused R2.6 tests: **15 tests, OK**, exit **0**.
- Combined focused R2.6 + R2.1–R2.5/R1 tests (`test_integration_boundary_hardening`, `test_capture_bundle`, `test_canonical_evaluation`, `test_provenance_trust_boundary`, `test_trust_aware_analysis`, `test_reporting`): **128 tests, OK**, exit **0**.
- Phase 2/4 regressions (`test_linux_telemetry_validation`, `test_linux_telemetry_acquisition`): **96 tests, OK (1 skipped)**, exit **0**; Phase 2/4 source diff empty.
- Full unittest suite: **517 tests, OK (1 skipped)**, genuine Python process exit **0**.
- `py_compile` on changed Python files: exit **0**; `git diff --check`: exit **0**.
- Static audit: no forbidden live-host/control/subprocess/network imports or calls in changed fixture paths; Phase 2 USB gate unchanged; bridge calls `analyze_trust_aware_report` with no legacy `analyze_report` fallback; pipeline uses trust-aware wrappers. No Phase 1–6 source or existing test changes; no dependencies; no hardware validation or execution claim.

---

## 27. R2.7 Final Architecture Audit and Closure Addendum

> This append-only entry records the R2.7 final audit and R2 closure milestone. Sections 1–26 remain historical and were not rewritten.

### 27.1 Audit result and confirmed defect

- The final audit reviewed R2.0–R2.6 capture/validation, USB Phase 2 adapter and eligibility gate, canonical evaluator, bridge routing, provenance scanning/sanitization, trust-aware Phase 3/5/6 APIs, R1 reporting/serialization, CLI guards, safety flags, legacy compatibility boundaries, and documentation. The architecture is internally consistent within the fixture-only/read-only boundary; no trust-level, transport-support, live-acquisition, hardware-validation, execution, or legacy power-control expansion was found or added.
- One remaining defect was confirmed by source inspection and executable probe: `CanonicalEvaluationResult.to_benchmark_manifest()` copied explicit `environment` and workload description/timestamp metadata without JSON-native/bounded validation. Sets or invalid timestamp values could produce non-JSON manifests and direct serialization failures; non-finite/deep/oversized metadata could bypass declared metadata bounds.
- Minimal fix: `to_benchmark_manifest()` validates explicit environment metadata through R2.1 `_validate_metadata_value` (JSON-native, finite, depth/node/string/key bounds) and validates optional workload description/timestamp metadata before emitting the manifest; failures raise `ValueError`. Existing valid fixture metadata remains accepted and no new trust/transport/execution capability was added.
- Added `tests/test_r2_architecture_closure.py` (4 focused tests) covering canonical metadata bounds, final USB/platform/unsupported/kernel trust and flag invariants, closure documentation/project-structure consistency, and static integration/reporting/CLI/Phase 2 USB-gate boundaries.
- Added `docs/r2-architecture-closure.md`; appended R2.7 status and TOC; updated README current test/status statements and `project_structure.txt` without rewriting historical milestone entries. Historical R2.1-era documentation statements superseded by R2.4–R2.6 trust-aware routing are reconciled in the closure document.

### 27.2 Remaining limitations and closure decision

- R2 remains strictly fixture-only: no live acquisition, host/hardware access, hardware validation, trusted host attestation, execution, transport-support expansion, or R3 work exists. Legacy direct Phase 1–6 APIs remain compatibility-only/metadata-trusting; integration and reporting paths use trust-aware APIs.
- All seven safety flags remain consistent where exposed: `hardware_observed=False`, `hardware_validated=False`, `host_access_performed=False`, `trusted_host_observation=False`, `read_only=True`, `advisory_only=True`, `execution_performed=False`.
- **R2 closure decision:** R2 is closed as a fixture-only, read-only integration/canonical/provenance/trust/reporting architecture. Any future live acquisition milestone requires the separately reviewed prerequisites in `docs/r2-architecture-closure.md` §8 and is out of scope for R2.

### 27.3 Verification

- Focused R2.7 tests: **4 tests, OK**, exit **0**.
- Combined focused R2.7 + R2.1–R2.6/R1 tests (`test_r2_architecture_closure`, `test_capture_bundle`, `test_canonical_evaluation`, `test_provenance_trust_boundary`, `test_trust_aware_analysis`, `test_reporting`, `test_integration_boundary_hardening`): **132 tests, OK**, exit **0**; focused R2.6 suite remains **15 tests, OK**.
- Phase 2/4 regression (`test_linux_telemetry_validation`, `test_linux_telemetry_acquisition`): **96 tests, OK (1 skipped)**, exit **0**; Phase 2/4 source unchanged and USB eligibility gate verified statically.
- Full unittest suite: **521 tests, OK (1 skipped)**, genuine Python process exit **0**.
- `py_compile` on changed Python files: exit **0**; `git diff --check`: exit **0**; staged secret audit: **0 findings**.
- Static audits: no forbidden live-host/control/subprocess/network imports or calls in R2 integration/reporting/CLI paths; no legacy `analyze_report` fallback in bridge; canonical evaluator contains no Phase 2 USB-gate calls; pipeline uses trust-aware wrappers; documentation/project-structure consistency tests pass. No Phase 1–6 source changes; no dependencies; no hardware validation or execution claim.

---

## 28. R3.0 Live Acquisition Readiness and Safety Architecture Addendum

> This append-only entry records R3.0 as design and documentation only. Sections 1–27 remain historical and were not rewritten; no live acquisition or hardware access is implemented or authorized.

### 28.1 Architecture and readiness design

- Added `docs/r3-acquisition-readiness.md` defining a proposed future Linux acquisition architecture built on R2.1 validation/capture models, R2.3/R2.4 trust-aware boundaries, R2.5 canonical evaluation, and R2.7 closure. The design distinguishes existing fixture-only capabilities, proposed capabilities, future implementation requirements, and explicit user-approval requirements.
- Covered discovery, explicit device/source identification and selection, read-only acquisition, allowlisted telemetry interfaces, field/unit normalization, sampling/freshness, missing/unavailable/malformed/partial states, source/measurement provenance, capture sessions/source identity, trust-aware reporting through R2.4, structured error handling/safe degradation, and multiple battery/multiple telemetry sources.
- Defined a layered allowlist/policy enforcement model and a detailed threat model covering incorrect identification, unexpected paths, symlink/traversal, TOCTOU races, malformed kernel data, stale readings, conflicting sources, device removal, permission failures, unexpected interfaces, forged provenance, and compromised/untrusted host data. Lexical path validation is explicitly not claimed to provide filesystem security.
- Preserved the R2 trust boundary: no trusted host observation may be claimed until a separately reviewed attestation design exists; fixture JSON/caller metadata/public booleans cannot mint trusted origin; all future outputs retain read-only/advisory/no-execution/no-hardware-validation invariants.
- Defined staged testing A–E (pure unit, synthetic fixtures, simulated filesystem, isolated integration, explicitly approved future USB-only hardware), with prohibitions/isolation/approvals/acceptance criteria. Stages D and E were not performed.
- Proposed bounded future milestones R3.1–R3.7 with objectives, scopes, dependencies, safety restrictions, tests, and completion criteria. None authorizes live acquisition or hardware access automatically; R3.7 is explicitly gated and future-only.

### 28.2 Closure decision, safety, and limitations

- **R3.0 scope:** documentation and architecture readiness only. No implementation code, acquisition/hardware code, dependency, Phase 1–6 source, Phase 2 USB gate, existing test, or R2 fixture behavior was changed. No live Linux host, USB, hardware, `/sys`, `/proc`, `/dev`, `/run`, mount/SSD, subprocess, network, privilege, or power-control access occurred.
- **R2 status:** R2 remains closed and unchanged; R3.0 builds additively on its documented fixture-only boundaries.
- **Remaining risks:** host/kernel compromise, driver/filesystem edge cases, TOCTOU/platform primitive limitations, stale/deceptive data, clock manipulation, policy misconfiguration, and missing attestation/redaction/hardware validation remain unresolved; future milestones require Gate A–E review and explicit approvals.

### 28.3 Verification

- Documentation consistency checks: closure/status/README/project-structure references and required R3 safety statements verified, exit **0**.
- Existing full unittest suite: **521 tests, OK (1 skipped)**, genuine Python process exit **0**.
- `git diff --check`: exit **0**; static audit: no acquisition/live-host/hardware/control code or R2 source changes; staged secret/credential audit: **0 findings**.
- No stage D/E or live/hardware test was performed. R3.0 stops here; no R3.1 implementation was started.

---

## 29. R3.1 Acquisition Schema, Session, and Identity Contract Addendum

> This append-only entry records the R3.1 pure software-contract milestone. Sections 1–28 remain historical and were not rewritten; no live acquisition, host access, or hardware access is implemented.

### 29.1 Implemented contract boundary

- Added package `src/batteryos/acquisition_contract/` with `models.py`, `validation.py`, `serialization.py`, and `__init__.py`, and added the package to `pyproject.toml`. It defines immutable, versioned acquisition identity/session/measurement/freshness models and strict validation/serialization only; no filesystem, device, hardware, network, subprocess, or acquisition executor exists.
- Identity contracts: `AcquisitionSessionIdentity`, `AcquisitionDeviceIdentity`, and `AcquisitionSourceIdentity` with bounded opaque identifiers, declared source↔device references, roles/statuses/provenance, lexical source-root metadata validation, and explicit non-trust semantics.
- Measurement contract: `AcquisitionMeasurement` with metric/value/unit/timestamp/source/device/status/provenance/metadata/issues; explicit `valid`, `missing`, `unavailable`, `invalid`, `malformed`, and `partial` states; finite numeric/value/overflow checks; known-unit and timezone-aware timestamp checks; no zero-filling or coercion; missing/unavailable/invalid records never promoted to valid.
- Session contract: `AcquisitionSession` with exact schema version `1`, kind `batteryos_acquisition_session`, capture origin/timing/interval, bounded device/source/measurement collections, `AcquisitionFreshness`, structured issues, duplicate/reference consistency checks, max 64 devices/64 sources/10,000 measurements, and deterministic ordering/preservation.
- Validation/serialization: strict keys, unknown/missing/non-string field rejection, R2 metadata bounds/reuse (depth/nodes/string/key/finite/integer/JSON-native), R2 external-claim scanning, immutable nested metadata via `batteryos.immutability`, defensive exports, deterministic strict JSON (`allow_nan=False`, sorted keys, trailing newline), strict JSON parsing with malformed/non-finite/deep-nesting rejection, and structured `AcquisitionContractValidationResult`.
- Trust boundary: no constructor or JSON input can set trusted host observation, hardware observation, or hardware validation; session/result safety flags are fixed; `host_observed` provenance and forged host/attestation/validation metadata claims are rejected; caller identity/session strings remain opaque labels. R2 trust assignment boundaries remain authoritative.
- Added `tests/test_acquisition_contract.py` (15 focused tests) covering valid construction/round trips, identifiers, units/timestamps, non-finite/overflow/no-coercion, missing/unavailable/invalid/malformed/partial states, multiple devices/sources, conflicts/duplicates, schema/fields, malformed JSON, metadata bounds/cycles, nested immutability, freshness, trust invariants, and aliases.
- Added `docs/r3-acquisition-contract.md`; updated README and `project_structure.txt` with current test/status/structure facts without rewriting historical milestones.

### 29.2 Deferred functionality and limitations

- R3.1 is pure contract/schema code only: no discovery, policy/allowlist enforcement, secure filesystem reader, simulated/live acquisition execution, daemon, attestation, hardware validation, R2.4/R1 live bridge, transport support expansion, execution, or control. R3.2+ remains unimplemented.
- Identity strings and valid schema never prove physical device identity or trusted host origin; in-process immutability and schema validation are not cryptographic integrity. Live acquisition requires the separate R3.0 approval gates, attestation design, isolated/simulated testing, and explicit hardware authorization.

### 29.3 Verification

- Focused R3.1 tests (`test_acquisition_contract`): **15 tests, OK**, exit **0**.
- Relevant R2/R3 regression tests (`test_capture_bundle`, `test_canonical_evaluation`, `test_provenance_trust_boundary`, `test_trust_aware_analysis`, `test_reporting`, `test_integration_boundary_hardening`, `test_r2_architecture_closure`): **132 tests, OK**, exit **0**.
- Phase 2/4 regressions (`test_linux_telemetry_validation`, `test_linux_telemetry_acquisition`): **96 tests, OK (1 skipped)**, exit **0**.
- Full unittest suite: **536 tests, OK (1 skipped)**, genuine Python process exit **0**.
- `py_compile`, `git diff --check`, static safety/acquisition-boundary audits, documentation consistency checks, and staged secret audit: exit **0** / **0 findings**. No R2 source behavior, existing test, Phase 2 USB gate, dependency, live host, hardware, or control changes; R3.1 stops here.

---

## 30. R3.2 Acquisition Policy, Allowlist and Approval Model Addendum

> This append-only entry records the R3.2 offline policy milestone. Sections 1–29 remain historical and were not rewritten; no live acquisition, filesystem/host access, hardware access, execution, or OS permission mechanism is implemented.

### 30.1 Implemented policy boundary

- Added package `src/batteryos/acquisition_policy/` with `models.py`, `validation.py`, `evaluator.py`, `serialization.py`, and `__init__.py`, and added the package to `pyproject.toml`. It is pure, deterministic, in-memory policy/allowlist/approval representation and evaluation only; no filesystem, path-resolution, device, hardware, network, subprocess, acquisition executor, or control functionality exists.
- Policy contract: immutable versioned `AcquisitionPolicy` with policy ID/version (R3.2 supports `policy_version=1`), permitted modes/device kinds/source kinds/metrics/interfaces, allowlist IDs, descriptive source roots, explicit sampling interval/session duration/measurement/payload limits, require-approval flag, validity window, bounded metadata, strict unknown-field rejection, bounded limits, duplicate/ambiguous permission rejection, and fail-closed unknown schema/policy versions.
- Allowlist contract: `AcquisitionAllowlist` and `AcquisitionAllowlistEntry` with named interface IDs, metric/device/source scope, expected format/unit, explicit denied interfaces/entries, descriptive `source_root`/`source_paths` metadata only (lexically filtered, never opened/resolved), deny-wins conflict rejection, and policy-to-allowlist consistency checks. No filesystem security is claimed; lexical checks cannot provide containment/symlink/TOCTOU security.
- Approval contract: immutable scoped `AcquisitionApproval` with operation/policy version/issuing-authority label/creation-expiry/target scope/status/revocation state; statuses `not_requested`, `pending`, `approved`, `denied`, `expired`, `revoked`; state-conflict/revocation conflicts rejected; approval is non-transferable across policy/operation/device/source/metric/interface scopes and is an offline representation only (no authentication, real authorization, or OS permission grant).
- Evaluator: pure `evaluate_acquisition_request` (aliases `evaluate_acquisition_policy`, `evaluate_policy_request`) returns deterministic `allowed`, `denied`, `approval_required`, `invalid_request`, `approval_expired` or `approval_revoked` decisions with explicit reason codes, checking request/policy/allowlist validity, policy version/validity, scope/limits, allowlist deny/scope/format/unit rules and approval scope/expiry/revocation. Invalid/ambiguous/adversarial inputs fail closed; live modes always require approval when otherwise permitted.
- Validation/serialization/trust: strict keys, bounded identifiers/lists/metadata depth/nodes/string/key lengths, non-finite rejection, R2 metadata/external-claim checks, nested immutability, defensive exports, deterministic strict JSON (`allow_nan=False`, sorted keys, trailing newline), strict JSON decode errors for malformed/non-finite/deep input; all seven safety invariants plus `grants_hardware_access=False`/`offline_only=True` fixed; no constructor/JSON path mints trusted host observation or hardware authorization.
- Added `tests/test_acquisition_policy.py` (11 focused offline tests) covering valid construction/round trips, safety invariants, unknown schema/policy versions/fields, invalid identifiers/limits/formats/units, allowlist deny/conflicts, policy consistency, scope/limit mismatches, approval states/expiry/revocation/conflicts, policy-version/scope mismatches, malformed/deep/oversized/cyclic metadata, nested immutability, malformed/non-finite JSON, descriptive source roots, deterministic/fail-closed evaluation, and adversarial malformed objects.
- Added `docs/r3-acquisition-policy.md`; updated README and `project_structure.txt` without rewriting historical milestone entries.

### 30.2 Deferred functionality and limitations

- R3.2 is offline policy/approval contract only: no live or simulated reader, filesystem reader/canonicalization/descriptor operations, symlink/TOCTOU enforcement, device discovery/USB access, execution, daemon, attestation, R2.4/R1 bridge, transport expansion, power-management or system control. R3.3+ remains unimplemented.
- Approval records and allowlist/root metadata do not authenticate an authority, prove device existence, grant OS permissions, establish filesystem containment, or authorize hardware access. A later separately reviewed R3.3+ design and explicit Gate A–E approvals remain required before any live acquisition.

### 30.3 Verification

- Focused R3.2 tests (`test_acquisition_policy`): **11 tests, OK**, genuine Python process exit **0**.
- R3.1 acquisition contract tests (`test_acquisition_contract`): **15 tests, OK**, exit **0**.
- Relevant R2 regression tests (`test_capture_bundle`, `test_canonical_evaluation`, `test_provenance_trust_boundary`, `test_trust_aware_analysis`, `test_reporting`, `test_integration_boundary_hardening`, `test_r2_architecture_closure`): **132 tests, OK**, exit **0**.
- Full unittest suite: **547 tests, OK (1 skipped on Windows)**, genuine Python process exit **0**.
- `py_compile`, `git diff --check`, static safety/acquisition-boundary audit (no forbidden imports or file/device/network/subprocess/control calls; no R2 source changes), documentation consistency check, and staged content/secret audit: exit **0** / **0 findings**.
- No live filesystem, host, USB, device, hardware, privileged, network, subprocess, power-management or system-control access occurred. R3.2 stops here; R3.3 was not started.

---

## 31. R3.3 Simulated Secure Reader and Filesystem Threat Controls Addendum

> This append-only entry records the R3.3 fixture-only simulator milestone. Sections 1–30 remain historical and were not rewritten; no real filesystem, host, USB, device, hardware, execution or system-control functionality is implemented.

### 31.1 Implemented simulator boundary

- Added package `src/batteryos/acquisition_simulator/` with `virtual_fs.py`, `sim_models.py`, `sim_reader.py`, `serialization.py`, and `__init__.py`, and registered `batteryos.acquisition_simulator` in `pyproject.toml`. It is a pure in-memory simulation package with no `os`, `pathlib`, `open`, descriptor, subprocess, network, device or hardware dependencies.
- Virtual filesystem: `VirtualFilesystem` models directory, regular-file and symlink nodes, stable node IDs/generations/handles, parent-child containment, synthetic bytes/text content, simulated `read`/`denied` permissions, bounded node/depth/file limits, file/directory replacement, subtree removal, permission changes, generation increments and `/virtual`-only path interpretation. `VirtualNodeHandle` plus `handle_is_current()` make stale handles explicit.
- Simulated reader: `SimulatedAcquisitionReader` receives an R3.2 request, evaluates R3.2 policy/allowlist/approval before touching virtual paths, enforces explicit `SimulatedSourceBinding` device/source/interface/metric/format/unit scope, resolves only simulated paths, checks node-relationship containment, rejects all symlink components (escape/nested/cyclic/root), enforces stable-handle/generation/content/type/permission checks and deterministic `race_hooks`, enforces resource/byte/read/metadata/parse bounds, strictly parses bounded content, and builds R3.1 `AcquisitionMeasurement`/`AcquisitionSession` objects with `provenance="synthetic"`/`capture_origin="synthetic"` only on success. Failed/incomplete reads never return a measurement or session.
- Results: immutable `SimulatedReadResult` distinguishes `ok`, `denied`, `invalid_virtual_path`, `containment_failure`, `symlink_rejected`, `stale_node`, `race_detected`, `permission_denied`, `malformed_content`, `resource_limit_exceeded`, `unknown_interface` and `unexpected_node_type`; includes explicit reason codes, policy decision, node/filesystem generations and a simulation limitation note. It fixes `simulated=True`, `offline_only=True`, `real_filesystem_access_performed=False`, `grants_hardware_access=False` and all seven safety invariants.
- Deterministic race simulation: `race_hooks` keyed by request ID run after validation and before read; hooks mutate virtual nodes to model file/directory replacement, removal, content mutation and failures. Rechecks classify removal as `stale_node`, replacement/generation/content changes as `race_detected`, and revoked permissions/type/containment changes as their respective failures.
- Resource bounds: virtual node count, directory depth, symlink traversal attempts (no-follow immediate rejection), file size, reads per session, total returned bytes, metadata size, parse depth and R3.2 requested payload limits; all validated as positive bounded integers and enforced before processing where possible.
- Added `tests/test_acquisition_simulator.py` (12 focused tests) covering successful synthetic reads and R3.1 compatibility, all safety invariants, virtual filesystem nodes/handles/limits/mutations, policy/allowlist/approval denials, path escapes/traversal, containment, symlink escape/nested/cyclic/root rejection, file/directory replacement/content/hook races, removal/stale handles, permissions, unknown interfaces, conflicting source identities, multiple sources/devices, malformed content, resource limits, adversarial malformed objects and deterministic fail-closed results.
- Added `docs/r3-simulated-reader.md`; updated README and `project_structure.txt` without rewriting historical milestone entries.

### 31.2 Deferred functionality, limitations and verification

- R3.3 is fixture-only simulation only: no real filesystem reader/primitives, OS canonicalization, descriptor-relative operations, symlink/TOCTOU enforcement, mount/device handling, Linux adapters, USB/device discovery, live acquisition, daemon, R3.4 session execution, R3.5 attestation, R3.6 bridge, privilege use, power-control or system control.
- Simulated node/handle/containment/permission semantics are an executable threat-model fixture, not proof of production filesystem security; future real implementation requires reviewed OS primitives, Gate C security review, isolated/simulated filesystem tests and explicit Gate D/E authorization where applicable. Simulated results never claim hardware/host observation or trusted provenance.
- Focused R3.3 tests (`test_acquisition_simulator`): **12 tests, OK**, genuine process exit **0**; R3.1: **15 tests, OK**, exit **0**; R3.2: **11 tests, OK**, exit **0**; R2 regression: **132 tests, OK**, exit **0**; full suite: **559 tests, OK (1 skipped on Windows)**, exit **0**; compile/diff/static safety/documentation audits: exit **0** / **0 findings**.
- No real filesystem, host, USB, device, hardware, privileged, network, subprocess, power-management or system-control access occurred. R3.3 stops here; R3.4 was not started.

---

## 32. R3.4 Simulated Acquisition Session Orchestrator Addendum

> This append-only entry records the R3.4 deterministic fixture-only simulator orchestration milestone. Sections 1–31 remain historical and were not rewritten; no real acquisition, daemon, filesystem, host, USB, device, hardware, execution or system-control functionality is implemented.

### 32.1 Implemented orchestration boundary

- Added package `src/batteryos/acquisition_session/` with `models.py`, `validation.py`, `orchestrator.py`, `serialization.py`, and `__init__.py`, and registered `batteryos.acquisition_session` in `pyproject.toml`. It is a pure deterministic, sequential in-memory orchestration package with no `os`, `pathlib`, `open`, descriptor, daemon, subprocess, network, device or hardware dependencies.
- Session models: immutable `SimulatedSessionRequest`, `SimulatedSessionConfig`, `SimulatedSessionRequestOutcome`, `SimulatedSessionResult` and validation-result models with lifecycle/status constants (`empty`, `complete`, `partial`, `failed`, `cancelled`, `deadline_expired`, `invalid`, plus `pending`/`running` constants) and fixed safety invariants.
- Strict validation: embedded R3.2 acquisition-request validation, duplicate `request_id` detection, duplicate request identity detection, conflicting source↔device identity detection, R3.2 policy/allowlist consistency and approval validation, positive bounded request/measurement/byte/metadata limits, ordering validation, deterministic timestamps and event thresholds, metadata bounds/claim checks and unknown-field rejection.
- Orchestrator: `SimulatedSessionOrchestrator` / `orchestrate_simulated_session` performs deterministic sequential R3.3 reads with canonical `request_id` or input ordering, cancellation/deadline thresholds after processed request counts, per-session request/measurement/total-byte/metadata limits, structured per-request outcomes and failure classifications. Empty sessions return `empty`; mixed results preserve unrelated successes (`partial`); total failures return `failed` with no measurements/session; cancellation/deadline return explicit control statuses and no unexecuted measurements.
- Measurement and contract protection: failed reads never contribute measurements/sessions; tampered failed results with embedded measurements are sanitized (`session.failed_read_measurement_rejected`); accepted successes require synthetic provenance, `valid` status, matching device/source/metric identity, simulated metadata and a valid matching R3.1 contract session. Only accepted synthetic measurements are combined into an R3.1 `AcquisitionSession` (`capture_origin="synthetic"`, status `complete`/`partial`/`interrupted`) and validated before exposure.
- Safety handling: unsafe read-result flags trigger session-wide failure, clear measurements/session and mark remaining requests `not_executed`; all result/outcome/embedded sessions preserve `hardware_observed=False`, `hardware_validated=False`, `host_access_performed=False`, `trusted_host_observation=False`, `read_only=True`, `advisory_only=True`, `execution_performed=False`, plus `simulated=True`, `offline_only=True`, `real_filesystem_access_performed=False` and `grants_hardware_access=False`.
- Serialization: deterministic strict JSON for session request/config/result artifacts; strict JSON decoding and validation for request/config; immutable nested metadata and defensive exports.
- Added `tests/test_acquisition_simulator_session.py` (9 focused tests) covering empty/single/multiple sessions, ordering, partial/total failure, duplicate/conflicting/malformed input, approval/policy denials and scope mismatches, cancellation/deadlines, per-session resource limits, failed-read measurement promotion attempts, non-synthetic provenance rejection, session-wide safety violations, strict validation, immutability, serialization and safety invariants.
- Added `docs/r3-simulated-acquisition-sessions.md`; updated README and `project_structure.txt` without rewriting historical milestone entries.

### 32.2 Deferred functionality, limitations and verification

- R3.4 is deterministic simulated orchestration only: no real acquisition daemon/scheduler/concurrency, real filesystem reader/primitives, OS containment/symlink/TOCTOU enforcement, Linux adapters, USB/device discovery, live acquisition, R3.5 attestation, R3.6 bridge, privilege use, power-control or system control.
- A successful simulated session, policy/approval and synthetic measurements do not prove device existence, hardware observation, hardware validation, trusted host provenance or production filesystem security. Future real implementation requires reviewed OS primitives, attestation, isolated/simulated tests and explicit Gate A–E approvals where applicable.
- Focused R3.4 tests (`test_acquisition_simulator_session`): **9 tests, OK**, genuine process exit **0**; R3.1: **15 tests, OK**, exit **0**; R3.2: **11 tests, OK**, exit **0**; R3.3: **12 tests, OK**, exit **0**; R2 regression: **132 tests, OK**, exit **0**; full suite: **568 tests, OK (1 skipped on Windows)**, exit **0**; compile/diff/static safety/documentation/secret audits: exit **0** / **0 findings**.
- No real filesystem, host, USB, device, hardware, privileged, network, subprocess, power-management or system-control access occurred. R3.4 stops here; R3.5 was not started.

---

## 33. R3.5 Attestation and Evidence Validation Addendum

> This append-only entry records the R3.5 fixture-only synthetic evidence and integrity-attestation milestone. Sections 1–32 remain historical and were not rewritten; no real cryptographic key management, hardware-backed attestation, TPM, certificate authority, trusted-host claim, real filesystem/host/device/hardware access or R3.6 integration is implemented.

### 33.1 Implemented evidence and integrity boundary

- Added package `src/batteryos/attestation/` with `models.py`, `canonicalization.py`, `evidence.py`, `validation.py`, `serialization.py`, and `__init__.py`, and registered `batteryos.attestation` in `pyproject.toml`. It is a pure deterministic in-memory package with no `os`, `pathlib`, `open`, descriptor, network, subprocess, device or hardware dependencies; SHA-256 is used only as an unkeyed canonical synthetic integrity digest.
- Models: immutable `SyntheticEvidenceRecord`, `EvidenceClaim`, `EvidenceClaimTrace`, `EvidenceBundle`, `EvidenceAttestation`, `EvidenceValidationResult`, `EvidenceLimits`, classifications, statuses and fixed safety invariants. Records/claims/bundles/attestations/results preserve all seven safety invariants plus `simulated=True`, `offline_only=True`, `real_filesystem_access_performed=False`, `authenticity_verified=False`, `hardware_attestation_available=False` and `grants_hardware_access=False`.
- Canonicalization/digests: deterministic compact sorted-key ASCII JSON excluding the digest field; SHA-256 digests via `compute_evidence_digest`/`seal_evidence_bundle`; bundle sealing over canonical synthetic evidence only. Matching digests prove only integrity of supplied canonical data, never hardware authenticity or trusted origin.
- Collection/traceability: `collect_evidence_from_session` accepts R3.4 `SimulatedSessionResult` or R3.1 `AcquisitionSession`; collects only accepted synthetic measurements, creates claim-to-evidence traces/completeness claims, records expected record IDs/counts/session bounds, rejects failed/cancelled/incomplete/invalid/non-synthetic/safety-violating sources and prevents failed-read measurement promotion.
- Validation: strict unknown-field/schema/limits/metadata/claim scanning, identity/provenance/completeness/consistency checks, duplicate/missing/modified/conflicting detection, SHA-256 digest and expected/attested digest verification, R2 forbidden-claim scanning, and explicit classifications (`valid_synthetic`, `invalid_malformed`, `incomplete`, `conflicting_identity`, `stale_or_inconsistent`, `unverifiable`, `digest_mismatch`, `missing_record`, `duplicate_record`, `forged_trust_claim`, `invalid_provenance`, `resource_limit_exceeded`, `future_hardware_attestation_required`).
- Integrity-only attestation: `create_evidence_attestation`/`validate_evidence_attestation` bind an attestation ID, bundle ID, digest algorithm, evidence digest and `scope="synthetic_integrity_only"` label; issuer label is not authenticated, authenticity/hardware-attestation flags remain permanently false, and `require_authenticity=True` yields `future_hardware_attestation_required` without claiming verification.
- Serialization: deterministic sorted-key ASCII strict JSON for records/claims/bundles/attestations/results with `allow_nan=False` and trailing newline; strict `evidence_bundle_from_json` rejects malformed/non-finite/deep JSON and validates bundles.
- Added `tests/test_attestation_evidence.py` (8 focused tests) covering valid R3.4/R3.1 collection, digest/sealing determinism, tampering/digest mismatch, missing digest/expected digest mismatch, incomplete/failed/empty/cancelled/invalid/non-synthetic sessions, missing/duplicate records/claims, unknown fields, conflicting identities/stale records, invalid provenance, forged bundle/record/attestation claims/flags, resource limits, malformed JSON, failed-read promotion guards, attribution/claim traceability, metadata immutability, serialization, integrity-only attestation and all safety invariants.
- Added `docs/r3-attestation-evidence.md`; updated README and `project_structure.txt` without rewriting historical milestone entries.

### 33.2 Deferred functionality, limitations and verification

- R3.5 is synthetic evidence/integrity validation only: no real cryptographic key management, signing keys, TPM, hardware-backed attestation, certificate authority, trusted producer capability, trusted host observation, hardware validation, real filesystem reader, live acquisition, daemon, R3.6 reporting bridge, privilege use, power-control or system control.
- Unkeyed SHA-256 digests can be recomputed by any party; they establish only consistency with a previously recorded/expected digest and cannot prove authenticity. Future real attestation requires a separately reviewed producer capability/key boundary, hardware validation, security review and explicit Gate A–E approvals.
- Focused R3.5 tests (`test_attestation_evidence`): **8 tests, OK**, genuine process exit **0**; R3.1: **15 tests, OK**, exit **0**; R3.2: **11 tests, OK**, exit **0**; R3.3: **12 tests, OK**, exit **0**; R3.4: **9 tests, OK**, exit **0**; R2 regression: **132 tests, OK**, exit **0**; full suite: **576 tests, OK (1 skipped on Windows)**, exit **0**; compile/diff/static safety/documentation/secret audits: exit **0** / **0 findings**.
- No real filesystem, host, USB, device, hardware, privileged, network, subprocess, power-management or system-control access occurred. R3.5 stops here; R3.6 was not started.

---

## 34. R3.6 Reporting and Integration Bridge Addendum

> This append-only entry records the R3.6 offline R3 reporting/integration milestone. Sections 1–33 remain historical and were not rewritten; no real acquisition, filesystem, Linux host, USB, device, hardware, network, subprocess, privilege, daemon or system-control functionality is implemented, and R2 behavior was not modified.

### 34.1 Implemented reporting boundary

- Extended `src/batteryos/reporting/` with `r3_models.py`, `r3_canonical.py`, `r3_bridge.py`, `r3_validation.py`, and `r3_serialization.py`. R3 exports are lazy in `reporting/__init__.py` to preserve existing R1/R2 import behavior and avoid import cycles.
- Report models: immutable `R3AcquisitionReport`, `R3SessionSummary`, `R3PolicySummary`/`R3PolicyDecisionSummary`, `R3SessionOutcomeSummary`, `R3MeasurementSummary`, `R3EvidenceSummary`, `R3ClaimReference`, `R3ReportLimits`, `R3ReportValidationResult` and data-state/failure/classification constants. Every report and nested summary preserves all seven safety invariants plus `simulated=True`, `offline_only=True`, `authenticity_verified=False`, `hardware_attestation_available=False` and `grants_hardware_access=False` (plus report `real_filesystem_access_performed=False`), and never grants hardware access, execution permission or policy approval.
- Public bridge: `build_r3_acquisition_report(session_result, evidence_validation, bundle=..., limits=..., created_at=...)` composes R3.4 `SimulatedSessionResult` with R3.5 `EvidenceValidationResult`/optional `EvidenceBundle`; validates safety/simulation flags, rejects forged trust claims, checks R3.1 contract session and R3.4 outcome/measurement/count consistency, requires compatible session/evidence classifications, revalidates supplied bundles, verifies bundle/session identity, and traces every reported measurement to a unique synthetic evidence record and claim-to-evidence reference. Missing/invalid/tampered/ambiguous/contradictory inputs produce an invalid report with explicit failure classifications and no measurement summaries.
- Reporting semantics: successful/partial/failed/cancelled/deadline-expired/empty/invalid sessions are represented with explicit outcome classifications and data states (`reported`, `absent`, `unavailable`, `invalid`, `failed`, `not_executed`); policy decisions, denials and approval failures are preserved in policy summaries; evidence integrity/validation classifications, digest fields and claim references are preserved; synthetic measurements carry explicit units and `provenance="synthetic"`; failed-read measurement promotion, missing measurements, invalid units and forged claims fail closed.
- Determinism/serialization: canonical sorted-key ASCII report payload excluding ID/digest; SHA-256 `report_digest`; deterministic `report_id` (`r3_report_<24 hex>` derived from digest); strict `r3_acquisition_report_to_json`/`r3_acquisition_report_from_json`; strict unknown-field/nested/semantic validation; `R3ReportLimits` bounds outcomes/measurements/evidence records/claims/metadata/report bytes and raises `R3ReportLimitError` from the builder when exceeded.
- Added `tests/test_r3_reporting_integration.py` (7 focused tests) covering successful report traceability/IDs/JSON/safety invariants, partial/failed/cancelled/empty/invalid sessions, missing/invalid/tampered/mismatched/untraced evidence, policy denial/approval failure, failed-read promotion/missing measurement/invalid units/forged claims, report tampering/unknown fields/resource limits/nested inconsistencies, immutability and R3.1–R3.5 integration.
- Added `docs/r3-reporting-integration.md`; updated README and `project_structure.txt` without rewriting historical entries; no pyproject package registration was needed because `batteryos.reporting` was already registered.

### 34.2 Deferred functionality, limitations and verification

- R3.6 is offline report composition only: no real filesystem/Linux/USB/device/hardware/network/subprocess/privilege/daemon/power-control/system-control access, no live acquisition, no R3.7 or R4.0 work. It preserves and reports R3.5 integrity-only semantics; report digests/IDs and evidence digests do not prove hardware authenticity or trusted host origin and authenticity/hardware attestation remain unavailable/future-gated.
- Focused R3.6 tests (`test_r3_reporting_integration`): **7 tests, OK**, genuine process exit **0**; R3.1: **15 tests, OK**, exit **0**; R3.2: **11 tests, OK**, exit **0**; R3.3: **12 tests, OK**, exit **0**; R3.4: **9 tests, OK**, exit **0**; R3.5: **8 tests, OK**, exit **0**; R2 regression: **132 tests, OK**, exit **0**; full suite: **583 tests, OK (1 skipped on Windows)**, exit **0**; compile/diff/static safety/documentation/secret audits: exit **0** / **0 findings**.
- No real filesystem, host, USB, device, hardware, privileged, network, subprocess, power-management or system-control access occurred. R3.6 stops here; R3.7 was not started.


---

## 35. R3.7 Validation Readiness and Safety Gates Addendum

> This append-only entry records the R3.7 offline software-readiness milestone. Sections 1–34 remain historical and were not rewritten; no live acquisition, host/filesystem/USB/device/hardware access, authenticity, execution, power-management or system-control functionality is implemented, and R2/R3.1–R3.6 behavior was not changed.

### 35.1 Implemented readiness boundary

- Added package `src/batteryos/validation_readiness/` with `models.py`, `reasons.py`, `requirements.py`, `limits.py`, `adapters.py`, `traceability.py`, `evaluator.py`, `canonical.py`, `validation.py`, `serialization.py`, and `__init__.py`, registered in `pyproject.toml`. It is a pure offline, synthetic, advisory package with no `os`, `pathlib`, `open`, descriptor, USB/device, network, subprocess, privilege, daemon, service, kernel, firmware, bootloader, power or system-control dependency.
- Public API: `assess_validation_readiness()` (alias `evaluate_validation_readiness()`), `ValidationReadinessInput`, `ReadinessLimits`, `ReadinessRequirementResult`, `ReadinessSummary`, `ReadinessTraceability`, `ValidationReadinessAssessment`, `ValidationReadinessValidationResult`, `validate_validation_readiness_assessment()`, `validation_readiness_to_json()`, `validation_readiness_from_json()` and canonical digest/ID helpers.
- Inputs/prerequisites: supplied R3.1 `AcquisitionSession`, R3.2 policy/allowlist/approval, R3.4 `SimulatedSessionResult` (including R3.3 read results), R3.5 sealed `EvidenceBundle`/`EvidenceValidationResult`, and R3.6 `R3AcquisitionReport`. Missing artifacts are explicit blocking prerequisites. A terminal R3.4 failed/empty/invalid/no-measurement cancelled/deadline result that legitimately has no R3.1 contract session is handled as `contract.not_applicable_no_contract_session` (`incomplete`, `not_ready`) rather than silently satisfied or misreported as a missing complete-session prerequisite.
- Requirements: 10 deterministic areas — prerequisites, R3.1 contract integrity, R3.2 policy/approval consistency, R3.3 simulated-reader consistency, R3.4 session consistency, R3.5 evidence integrity/classification, R3.6 report integrity/traceability, safety-invariant preservation, unsupported trust/authenticity claim rejection, and structural/resource validation.
- Outcomes: `ready_for_future_validation`, `not_ready`, `blocked`, `invalid_input`. `ready` requires all 10 requirements `satisfied` with no failures/missing prerequisites. Missing prerequisites block; well-formed failed/incomplete policy/session/evidence/report conditions are not ready; malformed/unknown/tampered/forged/contradictory/invalid-digest/ID/flag/resource-limited input fails closed as `invalid_input`.
- Fail-closed checks: strict unknown-field/structure handling; recursive safety-flag scanning; forged host/attestation/validation and truthy authenticity/hardware-trust claim rejection; R3.1/R3.2/R3.3/R3.4/R3.5/R3.6 revalidation and cross-checks; session/evidence/report identity, timestamp, decision, measurement, claim and digest consistency; failed-read/invalid-evidence promotion prevention; precise failure classifications/reason codes/affected components; bounded issues/metadata/sizes; preflight resource checks before deep R3.5/R3.6 validation.
- Determinism/serialization: canonical sorted-key ASCII payload excluding assessment ID/digest; SHA-256 digest; `r3_readiness_<24 hex>` ID; strict JSON output; strict input with `max_input_bytes` enforced before parsing, non-finite/deep/malformed rejection and full schema/consistency/digest/ID validation. Strict result classification: `valid`, `invalid`, `tampered`, `forged_trust_claim`, `resource_limit_exceeded`.
- Safety invariants: all models, nested results and serialized results preserve `hardware_observed=False`, `hardware_validated=False`, `host_access_performed=False`, `trusted_host_observation=False`, `read_only=True`, `advisory_only=True`, `execution_performed=False`, plus `simulated=True`, `offline_only=True`, `real_filesystem_access_performed=False`, `authenticity_verified=False`, `hardware_attestation_available=False`, `grants_hardware_access=False`. Assessment results additionally fix `software_readiness_only=True`, `separate_validation_authorization_required=True`, `hardware_validation_phase_authorized=False`. Constructors reject overrides and validation rejects modified flags.
- Added `tests/test_validation_readiness.py` (12 focused tests) covering consistent real R3.1–R3.6 integration, deterministic repeated assessment/serialization, mandatory/offline safety flags and constructor immutability, every missing individual prerequisite, invalid/contradictory contracts, policy denials/approval failure, failed/partial/cancelled/deadline/empty sessions, missing/duplicate/mismatched/tampered evidence, invalid digests, report ID/digest tampering, broken claim/evidence traceability, identity/timestamp conflicts, forged safety/authenticity/hardware-trust claims, unknown fields/malformed JSON, resource limits and precise failure/component traceability.
- Added `docs/r3-validation-readiness.md`; updated README and `project_structure.txt` without rewriting historical milestone entries. R4.0 was not started.



### 35.2 Deferred functionality, limitations and verification

- R3.7 is strictly offline software readiness over synthetic artifacts. A ready result does not mean hardware observation/validation, Linux host or origin trust, hardware access approval, authenticity verification, hardware attestation availability or execution authorization. SHA-256 digests/readiness IDs prove canonical data consistency only. Simulated R3.3 filesystem/reader controls remain a threat-model fixture, not production filesystem security.
- No real Linux host, filesystem acquisition, USB/device/hardware, network, subprocess, privileged action, service/kernel/firmware/bootloader, power-management or system-control access occurred. Any future live validation, hardware attestation/authenticity, host access or execution remains separately reviewed and gated by R3.0 A–E and later authorization.
- Focused R3.7 tests: **12 tests, OK**, genuine exit **0**; R3.1–R3.6 regression: **62 tests, OK**, exit **0**; R2 regression: **132 tests, OK**, exit **0**; full unittest suite: **595 tests, OK (1 skipped on Windows)**, genuine exit **0**; Python compilation and `git diff --check`: exit **0**; static safety audit, documentation consistency and changed/untracked-file secret audits: no prohibited access code, no unrelated modifications and **0 findings**. R3.7 stops here; R4.0 is not started.

---

## 36. R4.0 Controlled Execution Architecture Addendum

> This append-only entry records the R4.0 architecture-only, simulation-only controlled-execution milestone. Sections 1–35 remain historical and were not rewritten; no real system/power-management control, host/filesystem/USB/device/hardware access, OS permission, service, kernel/firmware/bootloader modification, network execution, subprocess, privilege escalation or real rollback is implemented. The real execution backend remains unavailable, disabled and non-operational.

### 36.1 Implemented architecture boundary

- Added package `src/batteryos/execution/` with `models.py`, `reasons.py`, `registry.py`, `limits.py`, `builders.py`, `authorization.py`, `preconditions.py`, `state_machine.py`, `simulation.py`, `disabled_executor.py`, `rollback.py`, `audit.py`, `canonical.py`, `traceability.py`, `evaluator.py`, `validation.py`, `serialization.py`, and `__init__.py`, registered in `pyproject.toml`. It is pure offline in-memory architecture/simulation code with no real execution primitive, host interface, device/network/subprocess dependency, daemon, service or control switch.
- Immutable contracts: deterministic `ExecutionRequest`/`ExecutionPlan` IDs and SHA-256 digests; `ExecutionAuthorization` exact-bound to request/plan IDs/digests, action/target/scope and action limit; `ExecutionPreconditionResult`; `ExecutionStateTransition`; `ExecutionAuditEvent`; `SimulatedActionOutcome`; sealed `ExecutionResult` and `ExecutionReport`; `RollbackPlan`/`RollbackStep`; `RecoveryProposal`; `ExecutionArchitectureInput`; `ExecutionValidationResult`; and `DisabledExecutionResult`. All preserve the seven core safety invariants plus `simulated=True`, `offline_only=True`, `real_filesystem_access_performed=False`, `authenticity_verified=False`, `hardware_attestation_available=False`, `grants_hardware_access=False`, `real_execution_available=False` and `execution_performed=False`; authorization/report models also fix `grants_os_privileges=False`.
- Action registry: finite conceptual allowlist (`propose_power_profile`, `propose_brightness_change`, `propose_thermal_profile`, `propose_sampling_adjustment`) with fixed target kinds/scopes, discrete parameters, risk/reversibility, prerequisites, timeout/action limits and rollback/verification templates. All definitions fix `real_execution_allowed=False` and `simulation_only=True`. Unknown actions, wrong targets/scopes, unlisted/missing/extra params, booleans for numeric choices, action-limit violations and real-mode requests are rejected.
- Authorization model: separate from R3.7 readiness and R3.2 acquisition approval; statuses `not_requested`/`pending`/`approved`/`denied`/`expired`/`revoked`; exact request/plan digest and action/target/scope binding; action limit; revocation/status consistency; expiry against explicit evaluation time (no live clock). No approval grants OS privileges, hardware access or execution and no READY assessment is inferred as authorization.
- Precondition evaluator: 16 fail-closed checks for R3.7 strict validation and ready outcome; R3.6 report validity/ID/digest; R3.5 bundle/validation integrity and synthetic-only/authenticity-false semantics; R3.2 policy decision allowed; exact assessment/report/evidence/policy/request/plan identity; request-plan equality; action allowlist; exact approval state/binding/expiry; resource limits; timeout/request timestamps; rollback plan validity/reversibility/steps/verification; safety invariants/forged-claim rejection; and real-execution boundary.
- State machine: `proposed`, `awaiting_approval`, `approved`, `precondition_failed`, `ready_for_simulation`, `simulating`, `simulated`, `cancelled`, `expired`, `failed`, `completed`. Explicit valid transitions and terminal states are enforced; illegal transitions raise `InvalidExecutionTransition`. `completed` is reserved for a future real-execution phase and is explicitly rejected (`state.real_execution_completion_disabled`); simulation success terminates at `simulated` and never claims real completion.
- Simulation backend: pure deterministic in-memory success/failure/timeout/cancelled scenarios with `cancellation_requested` override and deterministic outcome IDs; invalid scenarios fail closed. No real host/system access. Evaluator records disabled/not-invoked real backend.


- Disabled real executor: `ExecutionBackendProtocol` plus only `DisabledRealExecutionBackend`, with no constructor config/enable switch, fixed `real_execution_available=False`/`backend_enabled=False` and `execute(*args, **kwargs)` explicitly returning `DisabledExecutionResult(rejected=True, accepted=False, attempted_real_execution=True, reason=execution.real_execution_disabled)` without inspecting inputs. No hidden alternate execution path exists.
- Rollback/recovery modelling: reversibility classifications `fully_reversible`/`partially_reversible`/`irreversible`/`unknown`; plan/step/verification contracts; preconditions reject irreversible/unknown, missing steps, missing verification or action mismatch. Recovery proposals are `not_required` for simulated success, `proposed` for reversible failure/cancel/timeout, `incomplete` with manual verification for partially reversible actions, and `failed` when unusable. No actual rollback/recovery operation exists.
- Audit/reporting: deterministic ordered audit events (`request_received`, `plan_validated`, `authorization_checked`, `precondition_evaluated`, `state_transition`, `simulation_started`, `simulation_completed`, `recovery_evaluated`, `input_rejected`) with deterministic IDs/digests; sealed report with request/plan/auth/readiness/R3.6/R3.5/policy references, precondition outcome, state history, simulation-only result/outcome, rollback/recovery, failures/reasons/issues and limitations. Canonical sorted ASCII JSON/SHA-256 IDs/digests are unkeyed integrity identifiers only, not authenticity proof.
- Strict validation/serialization: unknown-field/schema/flag/claim checks, nested identity/transition/outcome/result/audit/recovery consistency, digest/ID recomputation, reserved-`completed` rejection, strict JSON round-trips, malformed/non-finite/deep JSON rejection and `ExecutionLimits` bounds (4 actions/request, 16 params, 256-char params, 4096 metadata bytes, 64 audit events, 16 transitions, 8 rollback steps, 128 issues, 0.1–300s timeout, 65536 report bytes, 131072 input bytes).
- Added `tests/test_execution.py` (13 focused tests) covering valid/invalid requests, action allowlisting/unknown actions/parameters/real mode, tampered IDs/digests, missing/pending/denied/expired/revoked/mismatched approvals, readiness/report/evidence/policy/identity failures, request-plan mismatch, illegal/reserved transitions, success/failure/timeout/cancellation simulation, incomplete/irreversible/unverified recovery, audit ordering/digests, strict serialization/unknown fields/resource limits, deterministic repeated runs, disabled real executor, fixed safety flags and real R3.1–R3.7 integration.
- Added `docs/r4-controlled-execution-architecture.md`; updated README and `project_structure.txt` without rewriting historical milestone entries. No live execution or deployment/validation phase was started.

### 36.2 Deferred functionality, limitations and verification

- R4.0 is architecture and executable simulation only. It does not inspect a Linux host/kernel/sysfs/procfs/ACPI/cgroup/dev/run/USB/device, does not execute commands/daemons/services, does not alter CPU/governor/frequency, charging, thermal/fan, brightness, sleep/shutdown or power settings, does not perform real rollback/recovery and provides no enable switch or real backend.
- R3.7 readiness, R3.2 policy decisions and R4.0 authorization are distinct: none implies hardware observation/validation, host/origin trust, authenticity, OS privilege, hardware access, execution authority or rollback success. SHA-256 digests/IDs and approval labels are unkeyed/offline metadata, not authenticated signatures or real capability grants.
- Any future live-execution phase requires separate threat modeling, least-privilege backend design, reviewed OS containment, keyed/producer-authenticated attestation, real rollback implementation/drills, explicit Linux/hardware validation and fresh Gate A–E/deployment approvals. R4.0 stops at architecture/simulation; no live execution, deployment or validation phase was started.
- Focused R4.0 tests: **13 tests, OK**, genuine exit **0**; R3.1–R3.7 regression: **74 tests, OK**, exit **0**; R2 regression: **132 tests, OK**, exit **0**; full unittest suite: **608 tests, OK (1 skipped on Windows)**, genuine exit **0**; Python compilation and `git diff --check`: exit **0**; static safety audit, documentation consistency and changed/untracked-file secret audits: no prohibited access code, no unrelated modifications and **0 findings**.
- No real host, filesystem acquisition, USB/device, hardware, privileged, network, subprocess, power-management or system-control access occurred. R4.0 stops here; no live execution or deployment/validation phase was started.

## 37. V0.3 Trust Chain and Authorization Integrity Addendum

> This append-only entry records the V0.3 software trust-chain milestone. Sections 1–36 remain historical and were not rewritten. No production key custody, trusted wall clock, hardware authenticity, host access, live acquisition, real execution backend or system-control path is implemented or enabled.

### 37.1 Implemented trust-chain boundary

- Added `src/batteryos/trust/` with `models.py`, `canonical.py`, `signing.py`, `provenance.py`, `host_authorization.py`, `readiness.py` and `__init__.py`, registered in `pyproject.toml`.
- Added canonical `SignatureEnvelope`, `TrustedKeyStore`, `HmacSha256Signer`, signed evidence/artifact provenance, signed `TrustedTimeRecord`, `HostAccessAuthorization`, `TrustVerificationResult` and stable `v03.*` failure reason codes.
- Authentication is explicitly synthetic software authentication: deterministic HMAC-SHA-256 keys are confined to tests, trust anchors are supplied independently of artifacts, and no artifact-supplied key material is trusted. Unknown, untrusted, revoked, malformed, modified, mismatched, missing-key and missing-config cases fail closed.
- Integrity, software authenticity and authorization are separated. Trust results always fix `authorization_granted=False`; legacy Phase 4 `AcquisitionPolicy.host_access_approved()` always returns false.
- R4.0 now constructs `ValidationReadinessInput` from actual supplied R3.1–R3.6 artifacts, invokes the real `assess_validation_readiness()` evaluator, validates it and compares digest, outcome, requirement/traceability content, identifiers and safety flags with the supplied assessment. H-3 and M-2 are closed at the offline software boundary.
- `ExecutionAuthorization` now binds canonical `authorization_digest`, request/plan/report/evidence/readiness/policy identities and digests, issuance/validity/expiry fields and a signed-trusted-time clock assumption. Reused, modified, resealed-mismatch, future-dated, expired, revoked, inconsistent and missing-trusted-time records fail closed. H-5, M-1 and M-5 are addressed at the offline software boundary.
- Added `docs/v0.3-trust-chain-authorization-integrity.md`; appended V0.3 addendum to `docs/architecture-closure-review.md`; updated README and project structure. Added V0.3 tests in `tests/test_v03_trust_provenance.py`, `tests/test_v03_readiness_authorization.py` and synthetic-only fixture support `tests/v03_trust_support.py`.

### 37.2 Limitations and verification

- HMAC is symmetric and suitable only for offline synthetic verification; no production key custody, key rotation, public-key infrastructure, hardware root of trust, trusted time service or real-world producer identity exists. Production trust configuration must fail closed until separately reviewed.
- Software signature authenticity proves canonical offline artifact consistency and synthetic-key provenance only; it is not hardware provenance, trusted kernel observation, trusted wall-clock authority, OS privilege, Linux hardware validation or permission to access a real host.
- V0.1 findings closed at the offline software boundary: H-2 (with production trust configuration unavailable), H-3, H-5, M-1, M-2, M-5 and M-3. V0.2 H-1 quarantine remains unchanged. H-4, M-4 Linux CI execution, L-1–L-6/L-8 remain unresolved; L-7 remains partial.
- Local Windows verification: 31 V0.3 focused tests, 102 R2 regression tests, 87 R3.1–R4.0 regression tests, 19 V0.2 quarantine/import-boundary tests and 659 full-suite tests passed with genuine exit code 0 (one existing Windows symlink skip); compilation, static forbidden-execution/import-boundary, `git diff --check`, documentation-consistency and secret audits passed. Linux CI was not executed from this Windows workspace and no Linux success is claimed.
- No real host, filesystem acquisition, USB/device, hardware, `/sys`, `/proc`, `/dev`, network, subprocess, privilege, service, kernel, firmware, bootloader, power-management or system-control action was performed or enabled. R4.0 remains simulation-only with `real_execution_available=False`.

## 38. V0.4 Secure Acquisition Boundary and Linux Validation Addendum

> This append-only entry records the V0.4 secure-acquisition architecture, trust-anchor design, CI execution diagnosis and engineering-hygiene milestone. Sections 1–37 remain historical and were not rewritten. No real filesystem acquisition, `openat`/`fstat`/device/descriptor access, live host inspection, production key custody, live execution or deployment is implemented or enabled.

### 38.1 Implemented offline boundary

- Added package `src/batteryos/acquisition_security/` (`models.py`, `descriptor.py`, `__init__.py`) and registered it in `pyproject.toml`. It implements a pure in-memory descriptor-relative contract with simulated file/directory identity (device/inode/generation/owner/mode/size), open descriptor registration, lexical traversal rejection, mandatory no-follow semantics, containment, path-node identity snapshots, content-digest verification, deterministic race hooks, resource limits, cancellation, descriptor close and failure isolation.
- Extended `batteryos.acquisition_simulator.virtual_fs` with simulated device ID, inode, owner UID/GID and mode metadata; file/directory replacements allocate new inode generations while preserving existing R3.3 behavior. No real OS filesystem imports/calls are added.
- Added `docs/v0.4-secure-acquisition-linux-validation.md` with H-4 threat model, proposed Linux/POSIX descriptor-relative architecture (`openat`, `O_NOFOLLOW`, `O_DIRECTORY`, `O_CLOEXEC`, `fstat`, optional `statx`/`openat2`), TOCTOU analysis, platform differences, primitive assumptions/failure/residual-risk table, trust-anchor/key-management design and CI/validation distinction.
- H-4 is closed only at the offline architecture and simulated-contract boundary. Real filesystem adapter implementation and real-host adversarial validation remain future blocked work.
- Extended `TrustedKeyStore` with auditable public `store_id`, `version` and `configuration_digest` metadata and verification-result metadata; added tests for version changes, rotation/expiry, unknown/disabled/revoked/compromised keys and no-secret exposure. Production trust remains unavailable/fail-closed and V0.3 verification rules are unchanged; trust-store version is explicitly documented as not cryptographically bound by the existing envelope schema.
- Added `docs/engineering-hygiene.md` and `docs/licensing.md`: documented Python 3.10–3.14 support, stdlib-only tooling decision, subprocess scope and deferred owner license decision. No production secrets, `LICENSE`, open-source license claim or third-party lint/type dependency stack was added.

### 38.2 CI and verification

- Observed public GitHub Actions runs `52163249438` (V0.2 commit), `52169670883` (V0.3 commit) and initial V0.4 run `52175441879`: Python 3.14 passed; Python 3.10–3.13 failed in the full unittest/focused V0.3 steps. The follow-up fix identified the missing `Iterable` import in runtime annotations (masked by Python 3.14 lazy annotations) and the cross-version `dataclasses.replace` exception assertion; temporary Python 3.10.11 and 3.12.10 full suites passed 671 tests after the fix.
- Updated `.github/workflows/software-validation.yml` to V0.4 with Ubuntu Python 3.10–3.14 matrix, compileall, V0.4/V0.3/V0.2 focused tests, R2 regression, R3.1–R4.0 regression, full discovery, `git diff --check`, verbose test output and per-test `::error` annotations. Added `.github/scripts/run_unittest.sh`. The corrective V0.4 push-triggered run ID and all matrix conclusions are recorded in the final delivery report; M-4 remains open until all five jobs pass.
- Added `tests/test_v04_secure_acquisition.py` and `tests/test_v04_trust_anchor_management.py`. Local Windows verification: 12 V0.4 focused tests, 31 V0.3 tests, 19 V0.2 tests, 102 R2 tests, 87 R3.1–R4.0 tests and 671 full-suite tests passed with genuine exit code 0 (one existing Windows symlink skip) under Python 3.14.3, with full suites also passing under temporary Python 3.10.11 and 3.12.10; compilation, static forbidden-execution/import-boundary, documentation consistency, secret and diff checks passed. Linux CI is not claimed from local execution.

### 38.3 Status and safety

- H-4: closed at offline architecture/simulated-contract boundary; real filesystem security implementation remains unresolved.
- M-4: partially addressed; CI workflow expanded and prior failures observed, V0.4 matrix result pending.
- L-7: partially addressed; hygiene/workflow docs added, license choice remains owner decision and lint/type stack deferred.
- No real host, filesystem acquisition, USB/device, hardware, `/sys`, `/proc`, `/dev`, network application access, subprocess application path, privilege, service, kernel, firmware, bootloader, deployment or real power-management action was performed or enabled. R4.0 remains simulation-only with `real_execution_available=False`.

## 39. V0.5 Production Trust Architecture and Remaining Hardening Addendum

> This append-only entry records the V0.5 offline trust, lifecycle, trusted-time, configuration and Linux-adapter-interface milestone. Sections 1–38 remain historical and were not rewritten. Production trust, production trusted time, real filesystem acquisition, real execution, deployment and private-key custody remain unavailable and fail-closed.

### 39.1 Implemented offline boundary

- Added `batteryos.trust.provider` with explicit signing/verification provider protocols, descriptor metadata, algorithm policy (`hmac-sha256` synthetic-only; Ed25519/ECDSA-P256 production-planned/unavailable), fail-closed provider selection, synthetic HMAC verification provider and `UnavailableProductionTrustProvider`. No cryptographic dependency, custom cipher/signature implementation, private key or production anchor was added.
- Added `batteryos.trust.lifecycle` with versioned immutable `TrustedKeyStore` snapshots/chain digests, store integrity verification, rollback/fork/configuration-modification rejection, anchor registration/activation/deactivation/rotation/revocation/compromise/expiration and historical verification against archived stores. `TrustedKey` records key version, replacement links, revocation/compromise metadata; artifact-supplied key material never establishes trust.
- Added `batteryos.trust.time_authority` with independent authority stores, signed synthetic assertions, validity windows, freshness, per-authority sequence monotonicity, nonce/assertion replay state, clock rollback/drift policies, authority rotation/revocation/compromise and an unavailable production time provider. Caller/local/unsigned/artifact timestamps are never treated as independently trusted; no wall clock, network time service or external time access exists.
- Added `batteryos.trust.audit` deterministic trust-decision/lifecycle audit events (`allow`/`deny`, subject, provider/key/algorithm, store identity/version/digest, reason codes, canonical `event_id`) without secret material or clock access.
- Added `batteryos.deployment_policy` with explicit `development`, `synthetic_testing`, `software_validation` and fail-closed `production` modes. Safety flags are fixed false; unknown configuration keys, `BATTERYOS_*` environment overrides and arbitrary CLI switches are rejected; production mode cannot activate acquisition/execution/legacy/untrusted/unverified paths.
- Documented future read-only Linux adapter interface requirements (responsibilities, telemetry source allowlist, validation/provenance, permissions, failure behavior, resource limits, platform compatibility, security tests) without implementing an adapter or accessing `/sys`, `/proc`, `/dev`, USB or hardware.
- Removed the L-1 unreachable return in `execution/preconditions.py`; added the historical-snapshot notice above for L-6 mitigation. Licensing remains an explicit owner decision; no LICENSE/open-source claim or third-party lint/type/cryptography stack was added.

### 39.2 Verification and findings

- Added `tests/test_v05_trust_provider_lifecycle.py`, `tests/test_v05_trusted_time.py` and `tests/test_v05_production_configuration.py`; updated `.github/workflows/software-validation.yml` with a V0.5 focused step while retaining V0.4/V0.3/V0.2/R2/R3–R4/full suites. Added `docs/v0.5-production-trust-architecture.md`, updated README/project structure and appended the V0.5 closure addendum.
- Local Windows verification (genuine exit codes): V0.5 focused **18 tests, OK**; V0.4 **12, OK**; V0.3 **31, OK**; V0.2 **19, OK**; R2 **102, OK**; R3.1–R4.0 **87, OK**; full discovery **689 tests, OK (skipped=1)**; Python compilation **OK**; static/secret/documentation/diff audits and V0.5 GitHub Actions matrix result are recorded in the delivery report. The one skipped test is the existing Windows symlink test; no Linux/hardware validation is inferred locally.
- Finding status: H-2 remains partially addressed with production trust/custody open (V05-N1); H-4 remains open for real adapter/Linux validation despite offline design; L-1 closed; L-6 mitigated/partially addressed by historical notice; L-2/L-3/L-4/L-5/L-8 remain open; L-7 licensing remains an explicit owner decision; M-4 CI automation remains partial pending the current matrix result; new V05-N1–N7 findings document production provider/custody, trusted-time/replay persistence, envelope store-version binding, deployment provisioning, durable audit sink and signed store-update gaps.
- No real host, filesystem acquisition, USB/device, hardware, `/sys`, `/proc`, `/dev`, network application access, subprocess application path, privilege, service, kernel, firmware, bootloader, deployment or real power-management action was performed or enabled. Production trust and production time remain unavailable and fail-closed; R4.0 remains simulation-only with `real_execution_available=False`.

## 40. V0.6 Trust Integrity, Durable State and Audit Architecture Addendum

> This append-only entry records the V0.6 offline signed-update, durable replay, authenticated audit-chain, production-custody boundary and hygiene milestone. Sections 1–39 remain historical and were not rewritten. Production asymmetric trust/custody, production trusted time, durable host storage, production audit sink, provisioning, real Linux acquisition and real execution remain unavailable and fail-closed.

### 40.1 Implemented offline boundary

- Added `batteryos.trust.store_updates` with canonical `SignedTrustStoreUpdate`, update/bootstrap policies, signing/verification and replay guard integration. Statements bind artifact canonical/statement digest, policy, store identity/version/configuration/chain, candidate snapshot digest, key ID/version, signer identity, algorithm, schema and validity time. Bootstrap requires explicit external root authority/policy; candidate stores cannot trust their own new anchor; rollback/replay/fork/same-version modification/invalid or revoked/compromised signatures fail closed.
- Added `batteryos.trust.replay_state` with immutable state/version/digest, monotonic watermark/sequence/nonce checks, duplicate nonce/event rejection, atomic in-memory commit, simulated crash-before-commit/response-loss, version conflicts, corrupted snapshot/rollback restore rejection and legacy V0.5 time-state migration. Added `verify_time_assertion_with_durable_replay`; no file-backed or host-persistent state exists.
- Added `batteryos.trust.audit_chain` with signed append-only events/checkpoints, chain sequence/link/digest/signature checks, missing/reordered/modified/truncated detection, checkpoint verification, key rotation/historical trust-store versions, current key-status reporting and in-memory backend. In-memory chain is not claimed tamper-proof against privileged process control; durable sink remains an interface.
- Added fail-closed `batteryos.trust.production` assessment and documented production algorithm/dependency/custody/signing-service/public-key/rotation/recovery/provisioning/decommissioning requirements. No cryptographic dependency, custom algorithm, production private key, production activation or deployment script was added.
- Closed L-2 (distinct `STATE_TIMED_OUT`), L-3 (neutral `batteryos.provenance_trust` plus reporting compatibility shim and import updates), L-4 (explicit `real_execution_rejection_marker` alias/comment) and L-5 (`Phase4HostAccessPolicy` with `AcquisitionPolicy` alias). L-6 historical banner updated; L-7 license remains open owner decision with no new tooling dependency; L-8 remains deferred/approval-gated.

### 40.2 Verification and findings

- Added `tests/test_v06_signed_store_updates.py`, `test_v06_replay_state.py`, `test_v06_audit_chain.py`, `test_v06_hygiene_production.py`; added V0.6 CI focused step; added `docs/v0.6-trust-integrity-durable-state.md`; appended closure addendum and updated README/project structure/hygiene/licensing.
- Local Windows verification (genuine exit codes): V0.6 focused **18 tests, OK**; V0.5 **18, OK**; V0.4 **12, OK**; V0.3 **31, OK**; V0.2 **19, OK**; R2 **102, OK**; R3.1–R4.0 **87, OK**; full discovery **707 tests, OK (skipped=1)**; compilation **OK**; static audit **17 files/0 violations**; secret/documentation/diff audits and V0.6 GitHub Actions matrix result recorded in delivery report. One skipped test is the existing Windows symlink test.
- Finding status: N1 production provider/custody remains open (offline readiness fail-closed); N2 production time authority remains open (offline durable replay done); N3/N7 closed for offline signed-update contracts; N4 design documented/production blocked; N5 closed at offline replay abstraction, production storage open; N6 closed at offline audit chain, durable sink open. L-2/L-3/L-4/L-5 closed; L-6 mitigated; L-7 open owner license decision; L-8 deferred.
- No real host, filesystem acquisition, persistent application-state write, USB/device, hardware, `/sys`, `/proc`, `/dev`, network application access, subprocess application path, privilege, service, kernel, firmware, bootloader, deployment, production key custody or real power-management action was performed or enabled. Production trust/time and real execution remain unavailable/fail-closed.

## 41. V0.7 Production Trust Decisions and Adapter Architecture Addendum

> This append-only entry records the V0.7 documentation/decision-preparation milestone. Sections 1–40 remain historical and were not rewritten. No application source, test, dependency manifest, CI workflow, production key, provisioning/deployment script or license was changed. Production signing/custody, production trusted time, durable host-backed state, production audit storage, real Linux acquisition, deployment and real execution remain unavailable/fail-closed.

### 41.1 Decision and design package

- Added `docs/v0.7-production-trust-decisions-and-adapter-architecture.md` with:
  - cryptographic dependency decision package (N1): algorithm/library comparison matrix, recommendation for owner review only (`cryptography` if production signing is pursued, Ed25519 primary/ECDSA-P256 compatibility, HMAC never production), assumptions/disadvantages/unresolved questions, no dependency added;
  - custody/signing-service architecture: root/intermediate roles, private-key isolation, signing-service request/response contract, workload/operator authorization, public-key distribution, key creation/registration, rotation/revocation/compromise response, backup/recovery, audit/separation and custody threat model;
  - production trusted-time architecture (N2): independent authority/transport, signed assertions, identity/rotation, freshness/sequence/nonce/drift/replay coordination, outage/recovery/threats and exact synthetic/offline/production distinction;
  - durable replay adapter specification (N5) and authenticated audit adapter specification (N6): interface proposal, data model, transaction semantics, threat model, failure matrix, acceptance criteria, adversarial tests and explicit limitations; only in-memory implementations exist;
  - Linux read-only adapter design (H-4): explicit allowlist, identity validation, descriptor-relative/no-follow/TOCTOU requirements, permissions/privilege minimization, limits/timeouts, validation/provenance, partial/error behavior, platform/legacy isolation, required security properties and acceptance tests; no implementation;
  - provisioning/deployment lifecycle and independent responsibility table (N4);
  - authorization/safety separation review (H-1/H-5/R4.0) with remaining gaps and recommendations, no live mechanism implemented;
  - owner decision register D-01–D-09 (crypto dependency, license, custody, trusted time, replay storage, audit storage, Linux adapter, deployment model, live-host/hardware validation), all pending explicit owner approval;
  - updated blocker/finding register and implementation-versus-design-only status.
- Updated README/project structure/hygiene/licensing/closure addendum; preserved append-only historical findings.

### 41.2 Verification and status

- V0.7 is documentation-only; no focused code tests were added because no software contract changed. Full unittest discovery: **707 tests, OK (skipped=1)**, genuine exit **0**; Python compilation exit **0**; static security/import audit 17 files/0 violations; secret/private-data audit 0 hits; documentation consistency OK; `git diff --check` exit **0**.
- Owner decisions still pending: D-01 cryptographic dependency/algorithm; D-02 license; D-03 custody model; D-04 trusted-time authority; D-05 durable replay storage; D-06 durable audit storage; D-07 future Linux adapter implementation; D-08 production deployment model; D-09 future live-host/hardware validation.
- N1/N2/N4/N5/N6: design/decision packages complete, production blockers remain pending owner decisions and implementation. N3/N7 remain closed at V0.6 offline signed-update boundary. H-1/H-4/H-5 preserved/open for image/OS/live validation; L-6 mitigated; L-7 license/tooling unresolved; L-8 deferred.
- No real host, filesystem acquisition, persistent application-state write, USB/device, hardware, `/sys`, `/proc`, `/dev`, network application access, subprocess application path, privilege, service, kernel, firmware, bootloader, deployment, production key custody or real power-management action was performed or enabled. All V0.2–V0.6 fail-closed controls and `real_execution_available=False` remain intact.
