# BatteryOS — Telemetry, Baseline and Advisory Analysis Prototype

BatteryOS is a Linux userspace power-management research project. Its intended contribution is a measurable, adaptive policy that improves energy efficiency while preserving acceptable performance, responsiveness, and thermal behavior.

**Current status:** BatteryOS is a telemetry/measurement and advisory-analysis prototype. **It has not demonstrated improved battery life, has not been validated on real Linux/USB battery hardware from this workspace, and is not production-ready.** The `battery-d`/`batteryctl` core is read-only with respect to system power settings; the legacy prototype's state-changing commands are quarantined in V0.2 and reject execution with explicit reason codes (see [Legacy Prototype](#legacy-prototype)). Phase 2–6 libraries are software-tested with fixtures only and are not yet integrated into the production CLI/daemon; R1 adds a separate fixture-first `batteryos.reporting` layer and standalone `battery-report` CLI that compose them for explicit files without live collection or execution. R3.0–R3.7 add offline synthetic acquisition and readiness layers; an R3.7 ready result is software-readiness only and never authorizes hardware access, host trust, authenticity or execution. R4.0 adds the offline architecture-only, simulation-only controlled-execution layer; the real execution backend remains unavailable, disabled and incapable of host operations. V0.2 adds legacy-control quarantine, AST import-boundary tests for all eight R3/R4 packages, and an Ubuntu/Python CI workflow (not yet executed from this Windows workspace). V0.3 adds offline `batteryos.trust` synthetic-key provenance, independently verified signed time, real R4.0 readiness recomputation, explicit host-authorization verification and canonical execution-authorization temporal binding; it does not claim production key custody, trusted wall-clock authority, hardware authenticity or live host access. V0.4 adds an offline descriptor-relative secure-acquisition contract and Linux/POSIX primitive design for H-4, trust-anchor/key-management architecture, expanded Ubuntu/Python CI with failure annotations, and engineering-hygiene/licensing documentation; it does not implement real `openat`/filesystem access, live acquisition, trusted hardware provenance or production key custody. V0.5 adds explicit trust signing/verification provider contracts, versioned trust-anchor lifecycle/rotation/revocation/compromise/rollback protection, independent signed trusted-time contracts with replay/clock-anomaly checks, fail-closed deployment-mode boundaries and Linux read-only adapter interface requirements; production asymmetric trust, production trusted time, real filesystem access and real execution remain unavailable and fail-closed. V0.6 adds cryptographically bound signed trust-store updates/bootstrap, durable in-memory replay/watermark contracts, authenticated append-only audit-chain/checkpoint contracts, production provider/custody deployment blockers and offline hygiene closures; production trust/custody, production time, durable host state, deployment and real execution remain unavailable and fail-closed. V0.7 is documentation/decision-preparation only: it adds the production cryptographic dependency matrix/recommendation, isolated custody/signing-service architecture, production trusted-time design, durable replay/audit adapter specifications, Linux read-only adapter design, provisioning lifecycle, authorization-boundary review and owner decision register D-01–D-09; no code, dependency, license, key, deployment or live host validation is added and production operations remain unavailable/fail-closed.

## Architecture

```text
Linux kernel interfaces
        |
        +-- battery-d: read telemetry and write structured events
        |      +-- battery, AC, CPU, thermal, and supported device telemetry
        |      +-- current profile inspection (read-only)
        |
        +-- batteryctl: read-only status, telemetry, log, and stats CLI
        |
        +-- JSONL event log in the user's state directory
```

The new implementation is under `src/batteryos/`. It reuses the existing mockable Linux readers in `sensors/` and `thermal/` rather than replacing them. It uses only the Python standard library and existing project modules.

### Implementation status and phase numbering

The table below records verified implementation status in the development-phase sequence. Focused counts are per phase; the full-suite result follows the table.

The development phases used in the documentation (`P1`–`P8`) are separate from:

- the original 13-phase roadmap in `battery-os-spec.md` (where Phase 7 is a minimal settings app, Phase 8 is the lightweight app layer, and Phase 13 is packaging), and
- the high-level eight-step roadmap under "Current Status and Roadmap" below.

| Development phase | Status | Location | Verification |
| --- | --- | --- | --- |
| P1 — Benchmark validation | Committed in `04f1551`; current core CLI/daemon path | `src/batteryos/benchmark/` | 60 focused tests |
| P2 — Linux telemetry validation | Committed locally in `510c35a`; fixture-only library | `src/batteryos/telemetry/linux_validation/` | 49 tests; no hardware access |
| P3 — Controlled baseline engine | Committed locally in `1cbeaf9`; synthetic-manifest library | `src/batteryos/baseline/` | 61 tests |
| P4 — Linux read-only acquisition | Committed locally in `867a88b`; live host gate disabled by default | `src/batteryos/telemetry/linux_acquisition/` | 47 tests, 1 skipped on Windows |
| P5 — Battery intelligence engine | Committed locally in `cbec250`; advisory heuristics, not hardware-calibrated | `src/batteryos/intelligence/` | 35 tests |
| P6 — Advisory battery policy engine | Committed locally in `954e131`; advisory only, `execution_performed=False` | `src/batteryos/policy/` | 26 tests |
| P7 — Controlled execution layer | Not implemented | — | No execution adapters or rollback |
| P8 — Hardware validation / production readiness | Not performed | — | Checklist/script only |

Full test suite at R3.1: **536 tests, 535 passed, 1 skipped**, genuine Python process exit code **0** (Windows development host; the skipped test is symlink creation in Phase 4). Phase 2–6 libraries are **not yet integrated into `battery-d`/`batteryctl`** and have no daemon entry points; they are library APIs exercised by tests with synthetic fixtures. R1 adds a standalone fixture-first composition layer (`batteryos.reporting` / `battery-report`) that reads only explicit JSON evidence and performs no execution; R1.1 hardens its input/configuration validation, CLI error semantics and packaging checks. R2.0–R2.7 add and close the fixture-only capture, canonical telemetry, provenance-trust, trust-aware analysis, reporting, and CLI architecture; no live acquisition or hardware validation is implemented. See [docs/r2-architecture-closure.md](docs/r2-architecture-closure.md). R3.0–R3.7 add the offline synthetic acquisition contract/policy/simulator/session/evidence/reporting/readiness architecture; R3.7 readiness is software-level and advisory only, and no live acquisition or hardware validation is implemented. The full suite at R4.0 is **608 tests, 607 passed, 1 skipped**, genuine exit **0**. R4.0 adds the offline controlled-execution architecture/simulation layer and explicitly fixes `real_execution_available=False`. V0.2 adds legacy-control quarantine, AST R3/R4 import-boundary tests and an Ubuntu/Python CI workflow; the local Windows suite is **628 tests, 627 passed, 1 skipped**, genuine exit **0** (the Linux CI run is not claimed from this workspace). V0.3 adds synthetic-key provenance, signed time, independent R4.0 readiness recomputation and strengthened host/execution authorization binding; the local Windows suite is **659 tests, 658 passed, 1 skipped**, genuine exit **0** (the Linux CI run remains unexecuted/unclaimed). V0.4 adds the offline secure-acquisition contract, trust-anchor/key-management architecture, CI matrix failure annotations and hygiene/licensing documentation; the local Windows suite is **671 tests, 670 passed, 1 skipped**, genuine exit **0** (Linux CI results are recorded in the V0.4 documentation/final report; no success is inferred locally). V0.5 adds production trust-provider/lifecycle/time contracts, fail-closed deployment policies and Linux adapter interface requirements; the local Windows suite is **689 tests, 688 passed, 1 skipped**, genuine exit **0** (one existing Windows symlink skip; Linux matrix results are recorded in the V0.5 documentation/final report). V0.6 adds signed trust-store updates/bootstrap, durable in-memory replay state, authenticated audit-chain/checkpoint contracts, fail-closed production provider/custody assessment and L-2/L-3/L-4/L-5 hygiene fixes; the local Windows suite is **707 tests, 706 passed, 1 skipped**, genuine exit **0** (Linux matrix results are recorded in the V0.6 documentation/final report). V0.7 is documentation/decision-preparation only (no source/test/dependency/CI change): it adds production trust/custody/time/adapter/provisioning specifications and owner decision register; the full suite remains **707 tests, 706 passed, 1 skipped**, genuine exit **0**.

**Repository state:** the six Phase 2–6 preservation commits (`510c35a`, `1cbeaf9`, `867a88b`, `cbec250`, `954e131`, `4ce9203`) and the R2.0–R2.7/R3.0–R3.7/R4.0 plus V0.2–V0.7 milestones are on `main` and synchronized with `origin/main` (`https://github.com/singhgarv/BatteryOS`). R2 is closed as fixture-only; R3.7 closes offline synthetic readiness assessment; R4.0 closes the currently planned simulation-only execution architecture; V0.5 closes the offline trust-provider/lifecycle/time contract boundary; V0.6 closes offline signed-update/replay/audit contracts; V0.7 prepares production decisions/adapter specifications and owner approval gates while production trust/custody, production time, durable host state, deployment and any future live-execution phase remain unimplemented and separately gated.

### Telemetry and event schema

Each `telemetry.sample` log event has this stable envelope:

```json
{
  "schema_version": 1,
  "timestamp": "2026-09-28T12:00:00Z",
  "event_type": "telemetry.sample",
  "data": { "snapshot": {} }
}
```

The snapshot carries observed battery values/capacities, explicit AC state, CPU utilization/load/frequency, enumerated thermal zones, supported Wi-Fi/backlight state, current profile when available, and per-source errors. `telemetry.error` events record individual source errors. Capacity values are read from the host at runtime; development-laptop specifications are not used as battery readings.

Default logs are written to `$XDG_STATE_HOME/batteryos/events.jsonl`, or `~/.local/state/batteryos/events.jsonl` when `XDG_STATE_HOME` is unset. On Windows development hosts, the fallback is under `%LOCALAPPDATA%\state\batteryos\events.jsonl`. Pass `--log-file` to either command to choose another location.

## Development Setup

From the repository root, using PowerShell:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e .
```

On Linux, create and activate a virtual environment with `python3 -m venv .venv`, activate it, then run `python -m pip install -e .`. Installation is into the active environment; it does not install a system service or change host power settings.

## Run

Collect one sample and exit:

```text
battery-d --once
```

Run continuous foreground sampling every 10 seconds; stop with Ctrl-C:

```text
battery-d
battery-d --interval 5
battery-d --interval 5 --benchmark-directory /path/to/benchmarks
```

Without installing the console scripts, from the repository root use `PYTHONPATH=src python -m batteryos.cli.battery_d` (module name uses underscore) and `PYTHONPATH=src python -m batteryos.cli.batteryctl`.

Inspect the latest logged sample or query one fresh read-only snapshot:

```text
batteryctl status
batteryctl status --refresh
batteryctl battery
batteryctl cpu
batteryctl thermal
batteryctl logs
batteryctl logs --limit 100
batteryctl stats
batteryctl profile
```

Telemetry subcommands display the newest sample written by `battery-d`; `--refresh` collects a fresh in-memory read without changing the system or writing a log. `batteryctl logs` reads the event log, and `batteryctl stats` computes descriptive summaries from logged samples. `batteryctl profile` only queries `powerprofilesctl get` on Linux. It never selects or changes a profile. If no sample is logged yet, run `battery-d --once` first or use `batteryctl status --refresh`.

Run the full test suite:

```text
python -m unittest discover -v
```

## Hardware and Permissions

- Battery, AC/online power-supply, CPU, thermal-zone, Wi-Fi, and backlight data are read from standard Linux interfaces when present.
- Battery design/full-charge capacity and current energy are observed from sysfs per machine. No current laptop capacity is hardcoded into this telemetry path.
- CPU utilization needs consecutive samples; its first value may be unavailable. Frequency, load, per-core readings, thermal zones, and devices may be absent depending on kernel, firmware, driver, or permissions.
- Missing or unreadable sources are reported as `null`/unavailable with source errors; one failed sensor does not stop other collection.
- Telemetry and current-profile inspection are designed to run without root. Reading particular hardware attributes may be restricted by the host.
- Logs require write access only to the selected user log directory.
- The `battery-d`/`batteryctl` core is read-only: it performs no sysfs writes, profile changes, CPU-frequency changes, USB autosuspend, PCIe changes, kernel parameter changes, bootloader changes, or systemd installation. Log files and benchmark manifests in the user state directory are its only writes. The legacy prototype's state-changing commands (`power auto apply`, `thermal tune`, `settings display set|apply`, `sleep`, `shutdown`) are **not connected to Phase 6** and are quarantined in V0.2: they reject with explicit `legacy.control.*.disabled` reason codes and never invoke command runners or write interfaces. Do not treat them as part of the read-only workflow. See [docs/v0.2-safety-boundary-hardening.md](docs/v0.2-safety-boundary-hardening.md).

## Measurement and Benchmarking

BatteryOS does not yet claim to improve battery life. This milestone adds a reproducible way to record telemetry during controlled runs; it does not optimize the machine or launch workloads.

Start the foreground sampler in one terminal:

```text
battery-d --interval 5
```

Start, inspect, and finish a run from another terminal:

```text
batteryctl benchmark start --workload idle --test-name idle-on-battery --description "Idle, screen at 40%, Wi-Fi connected"
batteryctl benchmark status
batteryctl benchmark stop
batteryctl benchmark list
batteryctl benchmark report
```

For a user-controlled workload, mark its exact boundaries without asking BatteryOS to launch anything:

```text
batteryctl benchmark start --workload manual --test-name browser-1080p
batteryctl benchmark workload-start
# Start the workload yourself; leave battery-d sampling in the other terminal.
batteryctl benchmark workload-stop
batteryctl benchmark stop
```

Idle runs begin their workload boundary at `benchmark start` and end it at `benchmark stop`. `cpu-placeholder` is metadata only and does not start a stress process. Manual runs require explicit workload markers; run duration and workload duration are reported separately.

To select a specific completed run, use `batteryctl benchmark report RUN_ID`. Run manifests are stored under the user's BatteryOS state directory in `benchmarks/runs/`; `active.json` identifies the in-progress run. Pass `--benchmark-directory PATH` to both `battery-d` and `batteryctl` to use a separate location. They must use the same benchmark directory (default or explicit) for periodic daemon samples to be associated with the run.

Supported workload labels are `idle`, `cpu-placeholder`, and `manual`. The CPU workload is only a placeholder and does not create CPU load. Manual means the user runs the workload separately. BatteryOS never executes arbitrary commands. `benchmark start` and `stop` take telemetry boundary snapshots; keep `battery-d` running during the test to collect periodic samples between them.

Each JSON run manifest contains a unique run ID, schema version, start/end timestamps, test name and description, workload start/end markers, initial/final battery states, raw telemetry samples, configuration, and environment metadata (OS/kernel/architecture, CPU model, RAM, observed battery capacities, brightness, AC/network state, and BatteryOS version). No hostname, username, serial number, or other machine identity is recorded by the environment collector.

Reports include battery percentage-point and energy changes, measured elapsed time, average CPU utilization and temperature, sample count, and missing-data percentage. Average power uses available battery power samples (with their kernel-reported/calculated provenance); when those are missing but energy and duration exist, it labels the energy-delta calculation as an estimate. Missing/corrupt samples are counted, not replaced with zero. `stats` are descriptive summaries, not a controlled cross-OS comparison or a battery-life claim.

For reproducibility, manually record/control workload, brightness, network state, AC/battery state, background applications, and measurement duration. The run captures available state at start, but does not lock those conditions during a run.

## Battery Policy Engine (Phase 6)

`batteryos.policy` is an advisory policy evaluation layer over Phase 5 intelligence reports: built-in Battery Saver, Balanced, and Performance profiles, configurable triggers with activation/deactivation hysteresis, minimum recommendation persistence, documented conflict resolution, explicit rejected actions, and deterministic JSON-serializable reports. It only recommends behaviour; `execution_performed` is always `False` and no system setting, device, subprocess, or power action is used. It is a library API only and is not yet wired into `battery-d` or `batteryctl`. See [docs/battery-policy-engine.md](docs/battery-policy-engine.md).

## Battery Intelligence Engine (Phase 5)

`batteryos.intelligence` is a read-only advisory analysis layer over Phase 1–4 outputs: deterministic performance assessment, telemetry-derived condition indicators, runtime estimation with explicit assumptions and confidence, configurable threshold-based anomaly detection, traceable structured insights, and JSON-serializable reports. It never accesses devices, writes files, executes commands, or changes power settings, and makes no production-readiness, hardware-compatibility, or battery-life claims. It is a library API only and is not yet wired into `battery-d` or `batteryctl`. See [docs/battery-intelligence-engine.md](docs/battery-intelligence-engine.md).

## Linux Read-Only Telemetry Acquisition (Phase 4)

`batteryos.telemetry.linux_acquisition` is a read-only backend behind the Phase 2 acquisition protocol: explicit source configuration, reused USB-only eligibility, bounded attribute reads with strict path containment, declared unit conversions with preserved metadata, and honest provenance. It never enumerates devices, writes, or changes power settings, and live host paths (`/sys`, `/proc`, `/dev`, `/run`) are blocked by default without an approved session policy. No hardware compatibility is claimed. See [docs/linux-telemetry-acquisition.md](docs/linux-telemetry-acquisition.md).

## Controlled Battery Baseline Engine (Phase 3)

`batteryos.baseline` compiles validated benchmark run manifests into deterministic baseline datasets: explicit measurement conditions, configurable eligibility rules, descriptive between-run statistics kept separate from within-run sample dispersion, compatible/inconclusive comparisons against an eligible reference baseline, and deterministic reports. It is software-only, uses synthetic fixtures, never reads hardware or changes power settings, and makes no real-world battery-life claim. See [docs/controlled-battery-baseline-engine.md](docs/controlled-battery-baseline-engine.md).

## Linux Telemetry Validation Layer (Phase 2)

`batteryos.telemetry.linux_validation` is a fixture-only preparation layer for future Linux/USB telemetry validation: device eligibility, read-only acquisition interface checks, parsing with explicit valid/unavailable/invalid states, deterministic validation, and benchmark-compatible normalization. It never enumerates USB devices, reads sysfs or `/dev`, executes commands, or changes power settings, and no hardware compatibility or battery-life claim is made. See [docs/linux-telemetry-validation.md](docs/linux-telemetry-validation.md).

## Consolidated Reporting Layer (R1)

`batteryos.reporting` composes Phases 1–6 into one deterministic, JSON-serializable advisory report. It accepts explicitly supplied benchmark manifests or Phase 2 `linux_telemetry_fixture` wrappers, optionally with explicit baseline runs, and produces sections for input metadata, validation results, sampling quality, baseline analysis, battery intelligence, policy evaluation, evidence provenance, warnings/limitations, and overall status. It preserves missing values, provenance, confidence, rejected actions/conflicts, and `execution_performed=False`; it performs no live telemetry collection, hardware access, sysfs writes, or system-control action.

```python
from batteryos.reporting import analyze_report, report_to_json
from batteryos.policy import UserPreferences

report = analyze_report(
    candidate_fixture_or_manifest,
    baseline_runs=[baseline_1, baseline_2, baseline_3],
    preferences=UserPreferences(profile="battery_saver"),
)
print(report_to_json(report))
```

The standalone CLI reads only explicit files:

```powershell
$env:PYTHONPATH = "$PWD\src"
python -m batteryos.cli.report_cli --input request.json `
  --baseline-run baseline-1.json --baseline-run baseline-2.json --baseline-run baseline-3.json
```

After installation, the console script is `battery-report`. Report JSON goes to stdout; invalid input/unavailable evidence exits with code 2 (with a deterministic JSON report for invalid requests/evidence, or structured JSON on stderr for argument/file/encoding/JSON errors), and unexpected processing failure exits 1. Ordinary user input errors do not print tracebacks. Existing legacy commands and `battery-d`/`batteryctl` behavior are unchanged. See [docs/batteryos-integration-report.md](docs/batteryos-integration-report.md) for the input format, report schema, status classification, evidence semantics, hardening notes, and limitations.

## Read-Only Linux Integration Design (R2.0)

R2.0 is a design-and-documentation-only milestone. [docs/linux-read-only-integration-design.md](docs/linux-read-only-integration-design.md) specifies the proposed allowlisted future Linux read-only acquisition contract, Phase 4/2/1/3/5/6/R1 data flow, provenance and confidence rules, safety invariants, threat model, failure behavior, testing stages, implementation sequence, and unresolved architectural blockers. It adds **no live collector, execution adapter, host access, hardware validation, or system control**; the fixture/reporting path remains explicit-files-only and live host validation requires separate explicit authorization.

## Fixture-Only Capture Bundle Layer (R2.1)

`batteryos.integration` adds a versioned, fixture-only Linux capture-bundle contract with strict validation, multi-source bindings, provenance preservation/non-promotion, a Phase 2 adapter, an R1 reporting bridge, and the explicit-file `battery-capture` CLI. It rejects `host_observed` claims at ingestion, preserves partial/missing/unavailable status, never fabricates workloads/baselines/measurements, and performs no live acquisition, host inspection, filesystem discovery, subprocess execution, legacy fallback, or system control. See [docs/linux-capture-bundle-contract.md](docs/linux-capture-bundle-contract.md) for the schema, unit/mapping limits, Phase 2/R1 boundaries, CLI exit codes, and unresolved compatibility issues.

## Transport-Neutral Telemetry Architecture Review (R2.2)

R2.2 is an architecture-review-only milestone. [docs/transport-neutral-telemetry-architecture.md](docs/transport-neutral-telemetry-architecture.md) documents the code-verified Phase 2/4 USB-only constraints, transport compatibility matrix, Option A/B/C comparison, recommended canonical transport-neutral architecture with Phase 2 retained as a USB-fixture adapter, trusted host-observation provenance boundary, multi-source identity/selection rules, unit/mapping audit, backward-compatibility plan, and unresolved decisions. It adds **no live acquisition, transport-policy change, Phase 1–6/R1/R1.1 edits, or hardware-validation claim**; R2.1 fixture-only guarantees remain unchanged.

## Provenance Trust Boundary and Reporting Integrity (R2.3)

R2.3 closes the reporting/integration gap where supplied `kernel_reported` metadata could be treated as host-observed evidence. It adds explicit external-claim/validated-classification/unavailable-attestation trust metadata, rejects externally supplied `host_observed`/trust/validation claims (including nested metadata), preserves original claims as diagnostics, quarantines untrusted `kernel_reported` claims to `unknown` in the effective analysis copy before Phase 3/5/6/R1, and keeps trusted host-observation attestation unavailable. See [docs/provenance-trust-boundary.md](docs/provenance-trust-boundary.md). No live host access, Phase 1–6 source/test changes, hardware validation, or `trusted_host_observation=True` path was added; existing Phase 1–6 direct APIs retain their historical supplied-metadata semantics and are documented as a remaining limitation.

## Trust-Aware Analysis APIs and Downstream Gating (R2.4)

R2.4 adds immutable `AnalysisTrustState`, trust-aware Phase 3/5/6 entry points, and R1/R2.1 integration so direct API callers can avoid legacy metadata-only provenance evaluation. Unverified `kernel_reported` claims are quarantined before analysis, baseline hardware-observation requirements and kernel-only intelligence/policy evidence gates remain denied, and forged/mutated trust states or legacy wrappers are rejected by secure entry points. Legacy Phase 1–6 APIs remain compatibility-only and metadata-trusting; trusted host attestation remains unavailable. See [docs/trust-aware-analysis-apis.md](docs/trust-aware-analysis-apis.md). No live host access, Phase 1–6 source/test changes, hardware validation, or `trusted_host_observation=True` path was added.

## Transport-Neutral Canonical Telemetry Evaluation (R2.5)

R2.5 adds a fixture-only canonical telemetry evaluator that validates R2.1 capture bundles, reuses canonical field/unit/range/sampling logic, preserves transport and provenance diagnostics, and never calls Phase 2's USB eligibility gate. Platform/ACPI battery fixture captures have a safe canonical R2.1 bridge branch into R2.4 trust-aware R1 reporting; USB fixtures retain the existing Phase 2 path, and other transports remain deferred. See [docs/transport-neutral-telemetry-evaluation.md](docs/transport-neutral-telemetry-evaluation.md). No live acquisition, host access, hardware validation, transport-support claim, or Phase 2 USB-gate weakening was added.

## End-to-End Integration Boundary Hardening (R2.6)

R2.6 adversarially tests and hardens the fixture-only integration path across capture validation, Phase 2 USB adaptation, canonical evaluation, the report bridge, provenance trust scanning/sanitization, trust-aware analysis, reporting, serialization, and both fixture CLIs. Confirmed fixes include key/dataclass `kernel_reported` claim detection and quarantine, full-payload forbidden-claim checks, report-metadata validation, canonical capture-status propagation, deep read-only nested result models, normalized/claim-checked canonical manifest metadata, and traversal-resistant protected-path guards for `battery-capture` and `battery-report`. USB and platform/ACPI fixture workflows remain supported; unsupported transports remain deferred/no-support-claimed, and all safety flags remain invariant. See [docs/integration-boundary-hardening.md](docs/integration-boundary-hardening.md). No live acquisition, host/hardware access, dependency, Phase 2 USB-gate change, transport-support expansion, execution, or hardware-validation claim was added.

## R2 Architecture Closure (R2.7)

R2.7 completes the final audit of R2.0–R2.6 and closes R2 as a fixture-only, read-only integration, canonical telemetry, provenance/trust, reporting, and CLI architecture. The audit confirmed one remaining metadata defect: canonical `to_benchmark_manifest()` now validates explicit environment/workload metadata as JSON-native and bounded before producing a manifest. All USB, platform/ACPI, partial/unavailable/invalid, provenance, serialization, immutability, CLI, and trust-aware workflows remain covered by regression tests. See [docs/r2-architecture-closure.md](docs/r2-architecture-closure.md). No live acquisition, host/hardware access, dependency, Phase 2 USB-gate change, transport-support expansion, execution, hardware validation, or R3 work was added.

## Live Acquisition Readiness and Safety Architecture (R3.0)

R3.0 is a design-and-documentation-only milestone. [docs/r3-acquisition-readiness.md](docs/r3-acquisition-readiness.md) defines a future Linux acquisition architecture built on the R2 fixture-only foundation, including discovery/identity selection, allowlisted read-only acquisition, normalization, freshness, partial/error states, provenance/session identity, trust-aware reporting integration, multi-source handling, a detailed threat model, layered allowlist enforcement, and staged approval-gated testing and R3.1+ roadmap. No live acquisition implementation, hardware access, trusted host attestation, hardware validation, execution, dependency, or R2 behavior change was added; Stages D/E were not performed.

## Acquisition Schema, Session and Identity Contract (R3.1)

R3.1 adds the pure software-contract package `batteryos.acquisition_contract` for future acquisition: immutable source/device/session identities, versioned measurement and freshness records, explicit missing/unavailable/malformed/invalid/partial states, strict reference/unit/timestamp/metadata validation, deterministic strict JSON serialization, nested immutability, and no trusted-host-observation minting. It reuses R2 validation and trust boundaries and performs no live acquisition, filesystem/device/hardware access, USB discovery, subprocess, network, control, attestation, or execution; R3.2+ remains deferred. See [docs/r3-acquisition-contract.md](docs/r3-acquisition-contract.md).

## Acquisition Policy, Allowlist and Approval Model (R3.2)

R3.2 adds the offline `batteryos.acquisition_policy` package: immutable versioned policy, explicit allowlist/denied-interface and scoped approval models, synthetic request contracts, deterministic fail-closed evaluation with explicit decisions/reason codes, and strict JSON serialization. It reuses R2 validation/metadata/trust boundaries, keeps all seven safety invariants plus `grants_hardware_access=False` fixed, and performs no filesystem/path resolution, symlink/TOCTOU enforcement, host/hardware access, acquisition, control, or OS permission grant. Source paths/roots are descriptive policy metadata only; R3.3+ remains deferred. See [docs/r3-acquisition-policy.md](docs/r3-acquisition-policy.md).

## Simulated Secure Reader and Filesystem Threat Controls (R3.3)

R3.3 adds the fixture-only `batteryos.acquisition_simulator` package: an in-memory virtual filesystem (directories, files, symlinks, stable node handles/generations, permissions, replacement/removal), a policy-gated deterministic simulated reader, explicit race-condition hooks and containment/no-follow checks, bounded resources/parsing, R3.1 synthetic measurement/session construction and structured untrusted results. It reuses R3.2 evaluation and R3.1 contracts, keeps all seven safety invariants plus `simulated=True`, `real_filesystem_access_performed=False` and `grants_hardware_access=False`, and performs no real filesystem, host, USB, device, hardware or control access. Simulated security is an executable threat-model fixture, not production filesystem security; R3.4+ remains deferred. See [docs/r3-simulated-reader.md](docs/r3-simulated-reader.md).

## Simulated Acquisition Session Orchestrator (R3.4)

R3.4 adds the deterministic fixture-only `batteryos.acquisition_session` package: immutable session request/config/outcome/result models, strict duplicate/conflict/scope validation, sequential orchestration over the R3.3 simulated reader, bounded request/measurement/byte/metadata limits, deterministic cancellation/deadline handling, partial/total/empty session handling, failure isolation, failed-read promotion prevention and validated R3.1 synthetic session construction. It reuses R3.2 policy/approval validation and R3.1 contracts, preserves all seven safety invariants plus `simulated=True`, `offline_only=True`, `real_filesystem_access_performed=False` and `grants_hardware_access=False`, and performs no real acquisition, filesystem, host, USB, device, hardware or control access. R3.5+ remains deferred. See [docs/r3-simulated-acquisition-sessions.md](docs/r3-simulated-acquisition-sessions.md).

## Synthetic Attestation and Evidence Validation (R3.5)

R3.5 adds the offline fixture-only `batteryos.attestation` package: immutable synthetic evidence records/claims/bundles/attestations, R3.4/R3.1 evidence collection, claim-to-evidence traceability, deterministic canonical JSON, SHA-256 integrity digests, strict identity/provenance/completeness/consistency validation, explicit failure classifications and integrity-only attestation verification. It preserves all seven safety invariants plus `simulated=True`, `offline_only=True`, `authenticity_verified=False`, `hardware_attestation_available=False` and `grants_hardware_access=False`, performs no real filesystem/host/USB/device/hardware/crypto-key/TPM/CA access or trusted-origin claim, and explicitly separates digest integrity from authenticity. R3.6 remains deferred. See [docs/r3-attestation-evidence.md](docs/r3-attestation-evidence.md).

## R3 Reporting and Integration Bridge (R3.6)

R3.6 adds the offline `batteryos.reporting` R3 integration layer: immutable acquisition reports, session/policy/outcome/measurement/evidence/claim summaries, deterministic report IDs and SHA-256 report digests, canonical strict JSON serialization/deserialization, strict report validation and resource limits. `build_r3_acquisition_report()` composes R3.4 session results with R3.5 evidence-validation/bundle results, traces every reported synthetic measurement to its evidence and claims, preserves policy denials/approvals/failures and evidence classifications, rejects mismatches/forgery/tampering, keeps authenticity and hardware attestation false, and preserves all seven safety invariants. It performs no real filesystem/host/USB/device/hardware/network/subprocess/control access and does not modify R2 behavior; R3.7/R4.0 remain deferred. See [docs/r3-reporting-integration.md](docs/r3-reporting-integration.md).

## Validation Readiness and Safety Gates (R3.7)

R3.7 adds the offline `batteryos.validation_readiness` package: immutable readiness input/requirement/summary/traceability/assessment/validation models, 10 explicit requirement areas, R3.1–R3.6 integration adapters, deterministic fail-closed assessment, canonical readiness IDs/digests and strict serialization/validation. Outcomes are `ready_for_future_validation`, `not_ready`, `blocked` and `invalid_input`; missing prerequisites block, contradictions/tampering/forgery/resource-limit violations fail closed, and failed/incomplete conditions are not ready. Every result preserves the seven core safety invariants plus `simulated=True`, `offline_only=True`, `real_filesystem_access_performed=False`, `authenticity_verified=False`, `hardware_attestation_available=False` and `grants_hardware_access=False`, and fixes `software_readiness_only=True`, `separate_validation_authorization_required=True`, `hardware_validation_phase_authorized=False`. A ready result means only that supplied offline synthetic software artifacts pass the defined checks; it never means hardware was observed/validated, a Linux host or origin is trusted, hardware access is approved, authenticity is verified or execution is authorized. It performs no real filesystem/host/USB/device/hardware/network/subprocess/control access; R4.0 is not started. See [docs/r3-validation-readiness.md](docs/r3-validation-readiness.md).

## Controlled Execution Architecture (R4.0)

R4.0 adds the offline `batteryos.execution` package: immutable execution request/plan/authorization/result/report models, a finite conceptual action registry, exact-binding offline authorization separate from readiness, fail-closed preconditions over R3.7/R3.6/R3.5/R3.2, a simulation-only state machine, deterministic in-memory simulation for success/failure/timeout/cancellation, rollback/recovery proposals, ordered audit events and sealed deterministic reports. The only real-executor implementation is a non-operational `DisabledRealExecutionBackend` with no enable switch; every attempt is explicitly rejected. No real host, filesystem acquisition, USB/device, hardware, OS, kernel, service, network, subprocess, privilege, power-management or system-control action exists or is invoked. Every model/result fixes `execution_performed=False` and `real_execution_available=False` alongside the seven core and additional offline safety invariants; authorization/report metadata cannot grant OS privileges or execution. SHA-256 digests/IDs remain unkeyed integrity identifiers, not authenticity proof. R4.0 stops at architecture/simulation; a future live-execution phase requires separate review, authorization and validation. See [docs/r4-controlled-execution-architecture.md](docs/r4-controlled-execution-architecture.md).

## V0.3 Trust Chain and Authorization Integrity

V0.3 adds the offline `batteryos.trust` package and strengthens the R4.0 boundary:

- **H-2 provenance:** canonical signature envelopes verified against an independently configured synthetic HMAC-SHA-256 `TrustedKeyStore`; unknown, revoked, untrusted, malformed, modified and mismatched signatures fail closed. Artifact-supplied key material is never trusted. HMAC test keys are synthetic and confined to tests; no production key custody or hardware authenticity is claimed.
- **H-3/M-2 readiness:** R4.0 now recomputes readiness from actual supplied R3.1–R3.6 artifacts using the real R3.7 `assess_validation_readiness()` logic and compares outcome, digest, requirement/traceability content, identifiers and safety flags with the supplied assessment.
- **H-5 host authorization:** explicit `HostAccessAuthorization` contract binds request, operation/scope, policy, verified approval, evidence/readiness identities, validity interval, revocation and signed time source. The legacy Phase 4 boolean gate always returns false; no live host path is enabled.
- **M-1/M-5 execution authorization:** canonical `authorization_digest`, upstream artifact identities/digests, `issued_at`/`valid_from`/`expires_at`, revocation and signed-trusted-time requirement make request reuse, modification, inconsistent timing, expiry/revocation and missing trust evidence fail closed.

All trust results keep `authorization_granted=False`, `execution_performed=False`, `host_access_performed=False` and `real_execution_available=False`. No trusted wall clock, production key storage, hardware provenance, Linux validation or real execution is claimed. See [docs/v0.3-trust-chain-authorization-integrity.md](docs/v0.3-trust-chain-authorization-integrity.md). The historical [architecture closure review](docs/architecture-closure-review.md) now includes the V0.3, V0.4, V0.5, V0.6 and V0.7 addenda.

## V0.4 Secure Acquisition Boundary and Linux Validation

V0.4 adds `batteryos.acquisition_security`, an offline descriptor-relative contract for H-4:

- Simulated device/inode/generation identity, descriptor registration, no-follow resolution, containment, owner/mode checks, path-node identity snapshots, content digests, deterministic race hooks, resource limits, cancellation and failure isolation.
- A documented future Linux/POSIX design using `openat`, `O_NOFOLLOW`, `O_DIRECTORY`, `O_CLOEXEC`, `fstat`, optional `statx` mount identity and optional `openat2`, with TOCTOU and Windows/POSIX limitations.
- **No real filesystem acquisition or host access:** no `openat`, `fstat`, real descriptor, `/sys`, `/proc`, `/dev`, USB/device, live collector or real execution backend is implemented or enabled.
- Trust-anchor/key-management architecture documenting production asymmetric signing, private-key isolation, rotation/revocation, algorithm agility and trusted-time requirements without adding production secrets; `TrustedKeyStore` now exposes auditable `store_id`/`version`/`configuration_digest` metadata.
- Expanded Ubuntu/Python 3.10–3.14 CI steps with verbose unittest output, per-test failure annotations and `git diff --check`; prior runs `52163249438` and `52169670883` are recorded as 3.14 success and 3.10–3.13 full-suite failures, initial V0.4 run `52175441879` exposed the eager-annotation/missing-`Iterable` issue fixed in the follow-up, and the corrective matrix result is recorded in the final report.
- Hygiene/licensing notes: [docs/engineering-hygiene.md](docs/engineering-hygiene.md), [docs/licensing.md](docs/licensing.md). No open-source license or third-party lint/type stack is added in V0.4.
- See [docs/v0.4-secure-acquisition-linux-validation.md](docs/v0.4-secure-acquisition-linux-validation.md) for the full threat model, primitive table, CI evidence and remaining risks.

## V0.5 Production Trust Architecture and Remaining Hardening

V0.5 adds offline trust architecture contracts while keeping production trust, production trusted time and all live operations unavailable:

- **Provider architecture:** explicit `TrustSigningProvider`/`TrustVerificationProvider` interfaces, algorithm policy, provider selection and audit events. HMAC-SHA-256 remains synthetic-test-only; Ed25519/ECDSA-P256 descriptors are production-planned but unavailable. Production selection and production HMAC are rejected with fail-closed reasons.
- **Trust-anchor lifecycle:** immutable versioned `TrustedKeyStore` snapshots with linked `configuration_digest`/`chain_digest`, register/activate/deactivate/rotate/revoke/compromise/expire operations, rollback/fork detection, historical verification against archived stores and deterministic lifecycle/audit events.
- **Trusted-time contracts:** independent authority store, signed synthetic assertions, validity-window/freshness/sequence/nonce/replay checks, clock rollback/drift simulation, authority rotation/revocation/compromise and an unavailable production time provider. No local/caller/artifact timestamp is treated as independently trusted.
- **Deployment boundary:** `development`, `synthetic_testing`, `software_validation` and fail-closed `production` modes; no environment variable, configuration override or CLI option can enable real acquisition, real execution, legacy controls, untrusted anchors or unverified authorization.
- **Linux adapter requirements:** responsibilities, telemetry allowlist, validation/provenance, permissions, failure states, resource limits, platform compatibility and security-test requirements are documented in [docs/v0.5-production-trust-architecture.md](docs/v0.5-production-trust-architecture.md). No real adapter or `/sys`/`/proc`/`/dev` access is implemented.
- **Findings/licensing/tooling:** complete V0.1–V0.5 register including H-2/H-4, L-1–L-8 and new V05-N1–N7 findings; L-1 is closed; L-6 is mitigated by a historical-snapshot notice; the owner license decision remains open; no third-party lint/type/cryptography dependency was added.
- Focused V0.5 tests: **18 tests, OK**; V0.4 12, V0.3 31, V0.2 19, R2 102, R3.1–R4.0 87 and full discovery **689 tests, OK (1 skipped on Windows)**, genuine exit code **0**. V0.5 does not claim production readiness, production key custody, hardware authenticity, live Linux compatibility or real-world acquisition validation.

## V0.6 Trust Integrity, Durable State and Audit Architecture

V0.6 closes the offline signed-update/replay/audit contracts and safe hygiene findings while keeping production operations unavailable:

- **Signed trust-store updates (N3/N7):** canonical `SignedTrustStoreUpdate` binds statement/artifact digest, policy, store identity/version/configuration/chain, candidate snapshot digest, key ID/version, signer identity, algorithm, schema and time. Verification requires an independent previous or bootstrap authority; rejects unsigned/invalid/forged/replayed/rolled-back/forked/same-version-modified updates and revoked/compromised or self-introduced signing anchors. Bootstrap requires explicit `BootstrapTrustPolicy` plus external root-authority store.
- **Durable replay and trusted-time state (N2/N5):** immutable `ReplayState` implements monotonic watermark/sequence, nonce/event replay rejection, atomic in-memory commits, crash-before-commit/response-loss simulation, version conflict, corruption/rollback restore rejection, V0.5 state migration and `verify_time_assertion_with_durable_replay`. No file-backed or host-persistent state exists; production trusted time remains unavailable.
- **Authenticated audit chain (N6):** signed append-only events and checkpoints bind sequence, previous/current digest, event type, timestamp-evidence reference, actor/key, trust-store version/config and request/artifact digests. Verification detects missing/reordered/modified/truncated events and validates checkpoints across historical trust-store versions while reporting current key status separately. In-memory backend is not privileged-attacker tamper-proof; durable `AuditSink` remains future work.
- **Production provider/custody and provisioning (N1/N4):** fail-closed production readiness assessment always fixes production signing/custody false; documented algorithm/dependency, HSM/key-store/signing-service boundary, public-key distribution, rotation/revocation/recovery and ten production deployment blockers. No production private keys, cryptographic dependency or provisioning script was added.
- **Offline hygiene:** L-2 distinct `STATE_TIMED_OUT` state; L-3 neutral `batteryos.provenance_trust` with reporting compatibility shim; L-4 explicit `real_execution_rejection_marker` alias; L-5 `Phase4HostAccessPolicy` with `AcquisitionPolicy` alias. L-6 historical banner updated; L-7 license remains an owner decision; L-8 deferred/approval-gated.
- See [docs/v0.6-trust-integrity-durable-state.md](docs/v0.6-trust-integrity-durable-state.md). Focused V0.6 tests: **18 tests, OK**; V0.5 18, V0.4 12, V0.3 31, V0.2 19, R2 102, R3.1–R4.0 87 and full discovery **707 tests, OK (1 skipped on Windows)**, genuine exit code **0**. Production readiness, key custody, hardware authenticity, durable host storage, live Linux validation and real execution are not claimed.

## V0.7 Production Trust Decisions and Adapter Architecture

V0.7 is **documentation and decision-preparation only**; it changes no source, tests, dependency manifest, CI workflow, key or deployment script:

- **Cryptographic dependency package (N1):** algorithm/library comparison matrix and owner-review recommendation (`cryptography` if production signing is pursued, Ed25519 primary/ECDSA-P256 compatibility, HMAC never production), assumptions, disadvantages and unresolved questions. No dependency installed/added.
- **Custody/signing service (N1):** root/intermediate responsibilities, private-key isolation, signing-service request/response contract, workload/operator auth, public-key distribution, key creation/registration, rotation/revocation/compromise, backup/recovery, audit/separation and threats. Production readiness remains false.
- **Trusted-time architecture (N2):** independent authority/transport, signed assertions, identity/rotation, freshness/sequence/nonce/drift/replay coordination, outage/recovery/threats, explicit synthetic/offline/production distinction.
- **Durable replay and audit adapter specifications (N5/N6):** interface proposals, data models, atomic/CAS/transaction/crash/backup/migration semantics, threat models, failure matrices, acceptance criteria, required adversarial tests and limitations. Only V0.6 in-memory implementations exist.
- **Linux read-only adapter design (H-4):** explicit allowlist, identity validation, descriptor-relative/no-follow/TOCTOU, permissions/privilege minimization, limits/timeouts, validation/provenance, partial/error behavior, platform/legacy isolation and acceptance tests. No adapter/system call/host access.
- **Provisioning/deployment architecture (N4):** lifecycle and independent root/HSM/public-key/time/storage/deployment/incident responsibilities; no scripts/images/activation utilities.
- **Authorization/safety review (H-1/H-5/R4.0):** separation matrix, remaining gaps and future decision-context recommendations; no live mechanism; `real_execution_available=False` preserved.
- **Owner decision register D-01–D-09:** cryptographic dependency, license, custody, trusted time, replay storage, audit storage, Linux adapter implementation, deployment/provisioning model and future live-host/hardware validation. **All decisions remain pending explicit owner approval.**
- See [docs/v0.7-production-trust-decisions-and-adapter-architecture.md](docs/v0.7-production-trust-decisions-and-adapter-architecture.md). Full suite remains **707 tests, OK (1 skipped on Windows)**, exit 0; V0.7 is design-only and does not claim production readiness, key custody, hardware authenticity, durable tamper-proof storage, live Linux compatibility or real-world acquisition validation.

## V0.3 Linux Hardware Validation

The development workspace runs on Windows, not the MX Linux USB. No real MX/MSI hardware interfaces have been inspected here, and no Linux hardware validation is claimed. The separate deferred hardware-validation checklist is at [docs/mx-linux-v0.3-validation.md](docs/mx-linux-v0.3-validation.md); it was not executed by the V0.3 software trust-chain milestone. It describes read-only inventory and an idle benchmark plan, and explicitly skips automated CPU stress because no safe CPU workload is implemented.

## Current Status and Roadmap

The repository retains an earlier CLI/taskbar/apps prototype and an Ubuntu Casper live-USB recipe. These are not the BatteryOS core architecture. The Ubuntu image has not been built or boot-tested and is deferred; the existing MX USB and its boot/persistence configuration have not been modified. MX/Ubuntu packaging must wait until telemetry runs correctly on ordinary Linux.

The eight-item list below is the original high-level roadmap. It is not the same numbering as the development phases (`P1`–`P8`) in "Implementation status and phase numbering" above or the 13-phase specification roadmap in `battery-os-spec.md`.

1. **Current: telemetry and measurement prototype (implemented core).** Read-only collectors, foreground daemon, versioned logs, benchmark runs/reports, read-only `batteryctl`, and mockable tests.
2. **Validate on Linux.** Not done: verify observed interfaces and permissions on the MSI hardware and another Linux machine; V0.5 production trust/time and read-only adapter contracts remain offline/fail-closed until separately authorized.
3. **Controlled baseline.** Phase 3 baseline engine is implemented as a software library with synthetic fixtures; real Linux baseline runs/measurements are not done.
4. **Cross-OS comparison.** Not implemented.
5. **Policy design.** Phase 5 intelligence and Phase 6 advisory policy libraries are implemented and software-tested only; they are not hardware-calibrated, not integrated with the CLI/daemon, and do not execute system changes.
6. **Reversible control integration.** Not implemented (Phase 7 absent). Legacy prototype commands that could change profiles, brightness, sleep or shutdown are outside Phase 6 and are quarantined in V0.2; they must not be treated as this layer.
7. **MX integration and packaging.** Not done; deferred until the daemon and measurement model are reliable. Preserve MX kernel, standard Bash/userspace, persistence, recovery path, and boot configuration.
8. **Long-term adaptation.** Future; consider workload-aware policy only when measurements justify it; no unmeasured battery-life claims.

## Simulation-Only Policy Milestone

`batteryos.simulation.policy.simulate_policy(snapshot)` evaluates deterministic hypothetical recommendations from a supplied telemetry snapshot. It never collects telemetry, imports the legacy power policy, invokes host controls, writes sysfs, changes profiles, or claims energy savings. Thresholds are explicit in the result: low battery at 20% (critical at 10%), high CPU at 80%, and high temperature at 85 C. Missing or malformed inputs produce conservative recommendations and are listed as unavailable.

## Legacy Prototype

The older `shell/`, `ui/`, `apps/`, `settings/`, and related command handlers implement a custom prompt, taskbar, notes/browser actions, and prototype power controls. They are retained during migration for compatibility with the original project baseline (the historical 72-test baseline has grown to the current 707-test suite, with 1 skipped on Windows), but are out of the telemetry-first core and should not be expanded.

Before V0.2, the legacy prototype contained **state-changing commands outside the Phase 6 advisory policy engine**:

- `power auto apply` / `thermal tune` could invoke `powerprofilesctl set` through `power/automatic.py` and `thermal/manager.py`.
- `settings display set <1-100>` / `settings display apply` could write `/sys/class/backlight/<device>/brightness` through `settings/backlight.py`.
- `sleep` and `shutdown` could invoke `systemctl suspend` / `systemctl poweroff` through `boot/sleep.py` and `boot/shutdown.py`; the legacy interactive shell loop could also auto-suspend when its idle timeout expired.

V0.2 **quarantines all of those state-changing paths**. Direct calls raise `LegacyControlDisabledError` with explicit `legacy.control.*.disabled` reason codes before any runner, backend, device or write interface is used; legacy shell commands return the rejection text, and the shell idle loop no longer suspends. Read-only telemetry remains available through `sensors/backlight.py::BacklightSensor` (used by the collector and read-only validation inventory) and the existing read-only `power auto` status, `thermal status` and `settings display` status paths. Legacy read-only in-memory profile/idle configuration remains process-local. See [docs/v0.2-safety-boundary-hardening.md](docs/v0.2-safety-boundary-hardening.md) for the complete list, reason codes, tests, CI configuration and limitations; the historical V0.1 review is preserved in [docs/architecture-closure-review.md](docs/architecture-closure-review.md).

## Simulation Runner

From the repository root, run all deterministic synthetic policy scenarios with:

```powershell
$env:PYTHONPATH = "$PWD\src"
python scripts/run_policy_simulation.py
```

Run one scenario:

```powershell
python scripts/run_policy_simulation.py --scenario low-battery
```

Produce machine-readable JSON:

```powershell
python scripts/run_policy_simulation.py --json
```

The runner uses synthetic snapshots only. It does not collect telemetry, change power settings, or claim energy savings.
