# BatteryOS Battery Policy Engine (Phase 6)

## Status and Scope

This document describes the advisory policy evaluation layer under
`src/batteryos/policy/`.

The engine converts Phase 5 `BatteryIntelligenceReport` outputs, user
preferences, operating constraints, configurable thresholds, and an optional
caller-carried previous state into deterministic, explainable policy
**recommendations**. Recommendations describe desired behaviour abstractly; they
never configure operating-system settings.

## Safety Boundaries

- Evaluation and recommendation only. Every policy report and decision carries
  `execution_performed=False` as a non-overridable guarantee.
- No CPU frequency/governor changes, charging limits, thermal settings,
  suspend/shutdown, kernel parameters, sysfs/procfs/device writes, shell
  commands or subprocesses, hardware access, or execution adapters.
- Phase 7 execution functionality is intentionally absent. No capability is
  presented as applied; unsupported or rejected actions are listed explicitly.
- Production code in the package uses only `typing`, `dataclasses`, `math`, and
  read-only reuse of `batteryos.intelligence` and `batteryos.policy` modules.

## Architecture and Data Flow

```text
Phase 5 BatteryIntelligenceReport
   + UserPreferences (profile, soft requests, requested action)
   + OperatingConstraints (supported actions/profiles, safety provenance gate)
   + PolicyThresholds (activation/deactivation thresholds, persistence)
   + optional previous PolicyState (hysteresis / persistence carry-over)
        |
        v
engine.evaluate_policy() / evaluate_policy_context()
   |-- profile resolution and explicit rejections/conflicts
   |-- evidence/validity gates (invalid telemetry, insufficient evidence)
   |-- trigger evaluation with hysteresis (stability.py)
   |-- hard safety constraint precedence (reliable kernel evidence only)
   |-- profile candidate (Battery Saver / Balanced / Performance)
   |-- preference conflict resolution and action constraints
   |-- minimum persistence state transition
        |
        v
PolicyEvaluationReport (decision, stability, rejected actions, conflicts, state)
```

| Module | Responsibility |
| --- | --- |
| `models.py` | Immutable serializable models: preferences, constraints, decisions, reasons, conflicts, state, report |
| `thresholds.py` | `PolicyThresholds` and documented `POLICY_THRESHOLD_RATIONALE` |
| `profiles.py` | Built-in profile definitions (`ProfileDefinition`) |
| `stability.py` | Deterministic triggers, activation/deactivation hysteresis, previous-state carry |
| `engine.py` | Evaluation pipeline, conflict resolution, persistence, report assembly |
| `__init__.py` | Public exports |

The engine reuses Phase 5 `EvidenceReference` for supporting evidence and embeds
the complete `BatteryIntelligenceReport.to_dict()` in the policy report.

## Inputs

- **Intelligence report**: must be a `BatteryIntelligenceReport` instance.
  Missing values remain unavailable; invalid telemetry is never turned into
  assumed measurements.
- **`UserPreferences`**: `profile` (built-in profile name),
  `battery_saver_requested`, `performance_requested`, and optional
  `requested_action` (an advisory action category).
- **`OperatingConstraints`**: `supported_actions` (advisory actions allowed by
  the caller), `supported_profiles`, `require_kernel_reported_for_safety`
  (default true), and `performance_requires_high_evidence` (default true).
- **`PolicyThresholds`**: all trigger and persistence thresholds.
- **`previous_state`**: optional `PolicyState` from the previous evaluation of
  the same profile. Stale, invalid, missing, or profile-mismatched state is
  handled explicitly and never silently assumed.

## Built-in Profiles

| Profile | Priority | Preferred action | Evidence requirement |
| --- | --- | --- | --- |
| `battery_saver` | 60 | `energy_saving_advisory` | valid report, evidence quality at least `low`; hard safety needs kernel evidence |
| `balanced` | 50 | `balanced_advisory` | valid report, evidence quality `medium` or `high`; lower evidence defers |
| `performance` | 40 | `performance_advisory` | `kernel_reported` provenance and `high` evidence by default (configurable to `medium`) |

**Battery Saver** — objectives: reduce discretionary energy consumption and
extend time between charges without claiming guaranteed runtime. Triggers:
explicit profile selection; low battery, low runtime, high power, or baseline
regression raise priority (base 60, +5 per active trigger, capped at 80 so hard
safety stays higher). Constraints: advisory only; hard safety respected;
`insufficient` evidence defers. Trade-offs: reduced responsiveness, lower power
does not prove battery-life improvement.

**Balanced** — objectives: balance runtime and responsiveness; avoid aggressive
bias without cause. Default/fallback profile. Triggers: low battery, low
runtime, high power, or baseline regression switch the advisory to
`policy.balanced.recommend_energy_saving_due_to_high_consumption` (priority 70);
otherwise balanced advisory (priority 50). Constraints: evidence quality must be
`medium` or `high`, otherwise defer; hard safety respected. Trade-offs: neither
extreme is targeted; low evidence defers rather than guessing.

**Performance** — objectives: prioritize performance only with reliable
evidence and safety allowance; never override hard safety constraints. Triggers:
explicit selection; requires `kernel_reported` provenance and `high` evidence by
default (`constraints.performance_requires_high_evidence=false` permits
`medium`). Reliable high temperature or low battery rejects performance.
Trade-offs: higher energy consumption and heat; baseline regression trade-off is
recorded when observed.

## Priority and Decision Codes

Priority values express advisory urgency, not execution order: invalid
telemetry/high-temperature safety 100, low-battery safety 90, evidence or
constraint deferral 80, balanced high-consumption saving 70, saver base 60-80,
balanced 50, performance 40.

Decision codes: `policy.saver.recommend_energy_saving`,
`policy.balanced.recommend_balanced_operation`,
`policy.balanced.recommend_energy_saving_due_to_high_consumption`,
`policy.performance.recommend_performance_priority`,
`policy.safety.high_temperature_caution`,
`policy.safety.low_battery_energy_saving`,
`policy.evidence.invalid_telemetry`, `policy.evidence.insufficient`,
`policy.evidence.insufficient_for_profile`,
`policy.evidence.insufficient_for_performance`, and
`policy.constraints.action_not_supported`.

Action categories: `energy_saving_advisory`, `balanced_advisory`,
`performance_advisory`, `conservative_caution`, `defer_decision`,
`verify_telemetry`. Deferral and verification are always allowed system
responses; `supported_actions` restricts recommended advisory actions.

## Triggers and Thresholds

| Trigger | Activate | Deactivate | Notes |
| --- | --- | --- | --- |
| `low_battery` | level `<= 20%` | released only `> 25%` | suppressed while charging or AC-connected; missing level retains a previously active trigger conservatively |
| `low_runtime` | `<= 0.5 h` | released only `> 0.75 h` | only from Phase 5 estimated runtime |
| `high_temperature` | `>= 45 C` | released only `< 40 C` | critical marker `>= 55 C`; requires reliable kernel_reported temperature |
| `high_power` | `>= 30 W` | released only `< 24 W` | average power from Phase 5 assessment |
| `baseline_power_regression` | `>= +20%` | released only `< +10%` | from compatible Phase 3 comparison percentage only |

Rationale for every threshold is stored in `POLICY_THRESHOLD_RATIONALE` and the
test suite asserts full coverage of `PolicyThresholds` fields. All values are
configurable. `high_temperature` readings from non-kernel provenance or
insufficient evidence are explicitly ignored for hard safety and noted in
limitations; they cannot trigger thermal caution.

## Hysteresis and Stability

- **Hysteresis**: each trigger keeps its own activation/deactivation band. A
  previously active trigger stays active inside the band, is released beyond the
  deactivation value, and records explanatory `stability.notes`.
- **Minimum persistence**: a newly adopted non-safety recommendation is retained
  for `minimum_persistence_evaluations` (default 2) consecutive evaluations
  before a different non-safety advisory may replace it. While held, the report
  emits the retained action, sets `persistence_held=True`, and lists
  `pending_action`/`pending_decision_code`.
- **Immediate transitions**: hard safety escalations, invalid/insufficient
  evidence deferral, profile-evidence rejection, and unsupported-action deferral
  bypass minimum persistence.
- **Previous state handling**: the caller supplies a `PolicyState` and receives
  the next state in `report.state`. States are classified as `applied`,
  `missing`, `invalid`, `stale`, or `profile_changed`. Non-applied statuses skip
  hysteresis/persistence carry-over and are explained in stability notes and
  limitations. No background scheduling, wall clock, or hidden history is used.
- **Determinism**: identical report, preferences, constraints, thresholds, and
  previous state always produce identical output.

## Conflict Resolution

Documented precedence order:

1. **Hard safety constraints** (reliable kernel evidence only): high temperature
   (conservative caution, priority 100) and low battery on battery power
   (energy-saving advisory, priority 90). These reject conflicting profile
   actions; identical actions are aligned and elevated to the safety decision
   code.
2. **Evidence requirements**: invalid telemetry defers to `verify_telemetry`;
   `insufficient` evidence defers; profile-specific minimum evidence can reject
   the profile action.
3. **Explicit selected profile** (`preferences.profile`), with explicit
   rejection and fallback when unknown or not in `supported_profiles`.
4. **Soft preference requests** (`battery_saver_requested`,
   `performance_requested`): lower precedence than the selected profile; when
   both are set, battery saver precedes performance. Conflicts are recorded as
   `PolicyConflict` entries and rejected requests as `RejectedAction` entries.
5. **Explicit requested action**: must be a supported advisory action; matching
   the recommendation is aligned, conflicting requests are rejected with the
   governing precedence (hard safety or selected profile), unknown actions are
   rejected as `unsupported_action`.
6. **Operating constraints**: any recommended advisory action not in
   `supported_actions` is rejected explicitly and the decision becomes
   `defer_decision` (`policy.constraints.action_not_supported`). An unavailable
   capability is never presented as applied.

Non-kernel provenance cannot trigger hard safety overrides (default
`require_kernel_reported_for_safety=true`), and synthetic or low-evidence
reports remain low-confidence advisories or deferrals with explicit
limitations.

## Explainability and Report

Every `PolicyDecision` contains: decision code, profile, action category,
priority, title, recommended behaviour, status (`recommendation` or
`deferred`), triggering conditions, constraints applied, supporting evidence
references (Phase 5 `EvidenceReference` with source path, value, unit,
provenance, note), confidence/evidence quality, trade-offs, structured
`DecisionReason` entries, rejected alternatives, limitations, assumptions,
previous action, change/hysteresis/persistence flags, and pending action/code
when persistence holds a change. Decisions and reports carry
`execution_performed=False` (non-overridable field).

`PolicyEvaluationReport.to_dict()` is deterministic and JSON-serializable. It
contains schema version, scope (`battery_policy_advisory_only`), read-only and
advisory-only flags, `execution_performed=False`, `hardware_validated=False`,
measured provenance summary, run id, requested/effective profile, profile
definition, decision and decisions, rejected actions, conflicts, stability
assessment, next `PolicyState`, previous state payload, preferences,
constraints, thresholds, full `intelligence_report`, and known limitations.

## Decision Examples (Synthetic Fixtures)

Kernel-reported clean fixture, default Balanced profile:

```python
report = analyze_battery_run(kernel_manifest)
result = evaluate_policy(report)
result.decision.action_category      # "balanced_advisory"
result.decision.decision_code        # "policy.balanced.recommend_balanced_operation"
result.decision.priority             # 50
result.execution_performed           # False
```

Kernel-reported hot fixture (50 C) with Performance selected:

```python
result = evaluate_policy(hot_report, preferences=UserPreferences(profile="performance"))
result.decision.action_category      # "conservative_caution"
result.decision.decision_code        # "policy.safety.high_temperature_caution"
result.decision.priority             # 100
[item.reason_code for item in result.rejected_actions]  # ["hard_safety_constraint", ...]
[item.code for item in result.conflicts]                # ["conflict.hard_safety_precedence", ...]
```

Synthetic fixture with Battery Saver: still `energy_saving_advisory`, but
confidence `low`, limitations state non-hardware provenance, and hard-safety
triggers are not applied. Synthetic Balanced/Performance reports defer because
their evidence requirements are not met.

Low battery (18%) on kernel battery power: `policy.safety.low_battery_energy_saving`
(priority 90) with `hard_safety.low_battery_guard`; at 22% the trigger is
retained by hysteresis; at 26% it is released and the profile recommendation
returns once minimum persistence is satisfied.

Unsupported capability (`supported_actions=("balanced_advisory",)` with
Performance profile): performance action rejected with
`action_not_supported_by_constraints`, decision becomes `defer_decision`
(`policy.constraints.action_not_supported`); nothing is presented as applied.

## Known Limitations

- Policy decisions are advisory proposals only; no execution, verification of
  applied state, or production readiness is claimed.
- Hysteresis and minimum persistence depend entirely on caller-supplied
  `PolicyState`; no persistence service, scheduling, or clock exists here.
- Hard safety constraints rely on Phase 5 evidence reliability; non-kernel
  readings are intentionally ignored for safety. Thresholds are documented
  heuristics, not hardware limits.
- Profile evidence requirements (e.g., Balanced >= medium, Performance
  kernel + high) are conservative defaults; low-confidence evidence yields
  deferral rather than inferred measurements.
- Conflicts and rejections are recorded but recommendation quality still depends
  on the completeness of caller preferences and constraints.
- Phase 7 execution adapters and any operating-system control remain out of
  scope.
