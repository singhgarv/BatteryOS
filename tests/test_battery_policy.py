import copy
import dataclasses
import json
import unittest
from datetime import datetime, timedelta, timezone

from batteryos.baseline import BaselineRequirements, build_baseline_dataset
from batteryos.intelligence import BatteryIntelligenceReport, analyze_battery_run
from batteryos.policy import (
    ACTION_BALANCED,
    ACTION_CONSERVATIVE,
    ACTION_DEFER,
    ACTION_ENERGY_SAVING,
    ACTION_PERFORMANCE,
    ACTION_VERIFY,
    ACTIONS,
    BUILTIN_PROFILES,
    DECISION_STATUS_DEFERRED,
    DECISION_STATUS_RECOMMENDATION,
    DEFAULT_PROFILE,
    POLICY_THRESHOLD_RATIONALE,
    PRIORITY_HIGH_TEMPERATURE,
    PRIORITY_LOW_BATTERY,
    PROFILE_BALANCED,
    PROFILE_BATTERY_SAVER,
    PROFILE_PERFORMANCE,
    PROFILES,
    OperatingConstraints,
    PolicyEvaluationContext,
    PolicyState,
    PolicyThresholds,
    TriggerMetrics,
    UserPreferences,
    evaluate_policy,
    evaluate_policy_context,
    evaluate_triggers,
    get_profile_definition,
    profile_definitions,
)

RUN_ID_1 = "11111111-1111-4111-8111-111111111111"
RUN_ID_2 = "22222222-2222-4222-8222-222222222222"
RUN_ID_3 = "33333333-3333-4333-8333-333333333333"
RUN_ID_4 = "44444444-4444-4444-8444-444444444444"
DEFAULT_HEALTH = 63.5
DEFAULT_FULL = 24.0
DEFAULT_DESIGN = 37.8


def _series(value, count):
    if isinstance(value, (list, tuple)):
        items = list(value)
        if not items:
            return [None] * count
        return items + [items[-1]] * max(0, count - len(items))
    return [value] * count


def make_sample(
    timestamp,
    *,
    level=80,
    health=DEFAULT_HEALTH,
    energy=20.0,
    full=DEFAULT_FULL,
    design=DEFAULT_DESIGN,
    voltage=12.0,
    current=1.0,
    power=12.0,
    temperature=40.0,
    charging=False,
    ac_connected=False,
    provenance="kernel_reported",
    record_source=None,
):
    if record_source is None:
        record_source = provenance
    battery = {
        "battery_level": level,
        "battery_health": health,
        "charging": charging,
        "ac_connected": ac_connected,
        "energy_now_wh": energy,
        "energy_full_wh": full,
        "energy_design_wh": design,
        "voltage_v": voltage,
        "current_a": current,
        "power_w": power,
        "measurement_provenance": {
            "battery_level": provenance if level is not None else None,
            "battery_health": provenance if health is not None else None,
            "energy_now_wh": provenance if energy is not None else None,
            "power_w": provenance if power is not None else None,
        },
    }
    return {
        "schema_version": 1,
        "timestamp": timestamp,
        "battery": battery,
        "cpu": {
            "utilization_percent": 10.0,
            "frequency": {"current_khz": 1_600_000},
            "load_average": {"1m": 0.5, "5m": 0.4, "15m": 0.3},
        },
        "thermal": {"zones": [{"name": "synthetic", "temperature_c": temperature}]},
        "devices": {"wifi_connected": True, "backlight_percent": 40},
        "errors": [],
        "source": {
            "device_id": "usb-battery-01",
            "transport": "usb",
            "device_kind": "battery",
            "record_source": record_source,
        },
    }


def make_run(
    run_id=RUN_ID_1,
    *,
    levels=(80, 79, 78),
    energies=(20.0, 19.9, 19.8),
    health=DEFAULT_HEALTH,
    full=DEFAULT_FULL,
    design=DEFAULT_DESIGN,
    voltage=12.0,
    current=1.0,
    power=12.0,
    temperature=40.0,
    charging=False,
    ac_connected=False,
    provenance="kernel_reported",
    record_source=None,
    workload="idle",
    interval=10.0,
):
    count = len(levels)
    levels = _series(levels, count)
    energies = _series(energies, count)
    healths = _series(health, count)
    fulls = _series(full, count)
    designs = _series(design, count)
    voltages = _series(voltage, count)
    currents = _series(current, count)
    powers = _series(power, count)
    temperatures = _series(temperature, count)
    chargings = _series(charging, count)
    access = _series(ac_connected, count)
    base = datetime(2026, 10, 22, 12, 0, 0, tzinfo=timezone.utc)
    samples = []
    for index in range(count):
        timestamp = (
            (base + timedelta(seconds=interval * index))
            .isoformat()
            .replace("+00:00", "Z")
        )
        samples.append(
            make_sample(
                timestamp,
                level=levels[index],
                health=healths[index],
                energy=energies[index],
                full=fulls[index],
                design=designs[index],
                voltage=voltages[index],
                current=currents[index],
                power=powers[index],
                temperature=temperatures[index],
                charging=chargings[index],
                ac_connected=access[index],
                provenance=provenance,
                record_source=record_source,
            )
        )
    start = samples[0]["timestamp"]
    end = samples[-1]["timestamp"]
    return {
        "schema_version": 1,
        "run_id": run_id,
        "state": "completed",
        "start_timestamp": start,
        "end_timestamp": end,
        "test_name": "policy-fixture",
        "description": "synthetic policy analysis fixture",
        "workload": {
            "name": workload,
            "description": "fixture workload",
            "execution": "observe_only",
            "start_timestamp": start,
            "end_timestamp": end,
        },
        "initial_battery_state": samples[0]["battery"],
        "final_battery_state": samples[-1]["battery"],
        "telemetry_samples": samples,
        "configuration": {
            "telemetry_schema_version": 1,
            "telemetry_interval_seconds": interval,
        },
        "environment": {
            "os_name": "Linux",
            "os_release": "fixture",
            "kernel_version": "fixture",
            "architecture": "x86_64",
            "cpu_model": "Fixture CPU",
            "memory_total_bytes": 1024,
            "battery_design_energy_wh_at_start": 37.8,
            "battery_full_energy_wh_at_start": 24.0,
            "screen_brightness_percent_at_start": 40,
            "ac_connected_at_start": ac_connected,
            "network_state_at_start": True,
            "batteryos_version": "0.1.0",
            "ambient_temperature_c": 25.0,
        },
        "data_errors": [],
    }


def synthetic_run(run_id=RUN_ID_1, **overrides):
    overrides.setdefault("provenance", "synthetic_fixture")
    return make_run(run_id, **overrides)


def intelligence_report(**run_overrides):
    return analyze_battery_run(make_run(**run_overrides))


def synthetic_report(**run_overrides):
    overrides = dict(run_overrides)
    overrides.setdefault("provenance", "synthetic_fixture")
    return analyze_battery_run(make_run(**overrides))


def kernel_baseline():
    return build_baseline_dataset(
        [make_run(RUN_ID_1), make_run(RUN_ID_2), make_run(RUN_ID_3)]
    )


def make_medium_evidence_report():
    run = make_run()
    for sample in run["telemetry_samples"]:
        sample["timestamp"] = sample["timestamp"].rstrip("Z")
    for key in ("start_timestamp", "end_timestamp"):
        run[key] = run[key].rstrip("Z")
        run["workload"][key] = run["workload"][key].rstrip("Z")
    return analyze_battery_run(run)


def rejected_codes(result):
    return [item.reason_code for item in result.rejected_actions]


def conflict_codes(result):
    return [item.code for item in result.conflicts]


def decision_reason_codes(result):
    return [item.code for item in result.decision.reasons]


class PolicyProfileTests(unittest.TestCase):
    def test_builtin_profiles_are_documented_and_serializable(self) -> None:
        self.assertEqual(tuple(BUILTIN_PROFILES), PROFILES)
        definitions = profile_definitions()
        json.dumps(definitions)
        for name in PROFILES:
            definition = get_profile_definition(name)
            self.assertEqual(definition.profile, name)
            self.assertTrue(definition.title)
            self.assertTrue(definition.objectives)
            self.assertTrue(definition.trigger_conditions)
            self.assertTrue(definition.constraints)
            self.assertTrue(definition.trade_offs)
            self.assertTrue(definition.evidence_requirements)
            self.assertIn(definition.preferred_action, ACTIONS)
            self.assertIsInstance(definition.priority, int)
        with self.assertRaises(ValueError):
            get_profile_definition("unknown-profile")

    def test_threshold_rationale_and_profile_vocabulary(self) -> None:
        fields = set(dataclasses.asdict(PolicyThresholds()))
        self.assertEqual(fields, set(POLICY_THRESHOLD_RATIONALE))
        self.assertTrue(all(POLICY_THRESHOLD_RATIONALE[f].strip() for f in fields))
        self.assertEqual(PROFILES, ("battery_saver", "balanced", "performance"))
        self.assertEqual(DEFAULT_PROFILE, PROFILE_BALANCED)


class PolicyEvaluationTests(unittest.TestCase):
    def test_balanced_profile_default_kernel_evaluation(self) -> None:
        report = intelligence_report()

        result = evaluate_policy(report)

        self.assertEqual(result.schema_version, 1)
        self.assertEqual(result.scope, "battery_policy_advisory_only")
        self.assertTrue(result.read_only)
        self.assertTrue(result.advisory_only)
        self.assertFalse(result.execution_performed)
        self.assertFalse(result.hardware_validated)
        self.assertFalse(result.decision.execution_performed)
        self.assertEqual(result.requested_profile, "balanced")
        self.assertEqual(result.effective_profile, PROFILE_BALANCED)
        self.assertEqual(result.profile_definition["title"], "Balanced")
        self.assertEqual(result.decision.action_category, ACTION_BALANCED)
        self.assertEqual(
            result.decision.decision_code, "policy.balanced.recommend_balanced_operation"
        )
        self.assertEqual(result.decision.priority, 50)
        self.assertEqual(result.decision.decision_status, DECISION_STATUS_RECOMMENDATION)
        self.assertEqual(result.decision.confidence, "high")
        self.assertEqual(result.rejected_actions, ())
        self.assertEqual(result.conflicts, ())
        self.assertEqual(result.stability.previous_state_status, "missing")
        self.assertFalse(result.stability.hysteresis_applied)
        self.assertFalse(result.stability.persistence_held)
        self.assertFalse(result.stability.changed_from_previous)
        self.assertEqual(result.stability.consecutive_active, 1)
        self.assertEqual(result.stability.active_triggers, ())
        self.assertEqual(result.state.profile, PROFILE_BALANCED)
        self.assertEqual(result.state.active_action, ACTION_BALANCED)
        self.assertEqual(result.state.consecutive_active, 1)
        self.assertEqual(result.state.active_triggers, ())
        self.assertIn("profile.selected", decision_reason_codes(result))
        self.assertTrue(result.decision.evidence)
        self.assertTrue(result.decision.limitations)
        self.assertTrue(result.decision.assumptions)
        self.assertTrue(result.known_limitations)
        self.assertEqual(result.intelligence_report, report.to_dict())

    def test_battery_saver_profile_and_synthetic_provenance(self) -> None:
        kernel_result = evaluate_policy(
            intelligence_report(),
            preferences=UserPreferences(profile=PROFILE_BATTERY_SAVER),
        )
        synthetic_result = evaluate_policy(
            synthetic_report(),
            preferences=UserPreferences(profile=PROFILE_BATTERY_SAVER),
        )

        self.assertEqual(kernel_result.decision.action_category, ACTION_ENERGY_SAVING)
        self.assertEqual(
            kernel_result.decision.decision_code, "policy.saver.recommend_energy_saving"
        )
        self.assertEqual(kernel_result.decision.confidence, "high")
        self.assertEqual(kernel_result.decision.priority, 60)
        self.assertFalse(synthetic_result.hardware_observed)
        self.assertEqual(synthetic_result.decision.action_category, ACTION_ENERGY_SAVING)
        self.assertEqual(synthetic_result.decision.confidence, "low")
        self.assertTrue(
            any(
                "not a hardware observation" in item
                for item in synthetic_result.decision.limitations
            )
        )
        self.assertTrue(
            any("synthetic_fixture" in item for item in synthetic_result.known_limitations)
        )
        self.assertIn(
            "Energy saving may reduce performance or responsiveness.",
            synthetic_result.decision.trade_offs,
        )

    def test_low_battery_safety_overrides_profiles_on_kernel_evidence(self) -> None:
        low_report = intelligence_report(
            levels=(30, 25, 18), energies=(20.0, 19.9, 19.8)
        )

        balanced = evaluate_policy(low_report)
        performance = evaluate_policy(
            low_report, preferences=UserPreferences(profile=PROFILE_PERFORMANCE)
        )
        saver = evaluate_policy(
            low_report, preferences=UserPreferences(profile=PROFILE_BATTERY_SAVER)
        )

        for result in (balanced, saver, performance):
            self.assertEqual(result.decision.action_category, ACTION_ENERGY_SAVING)
            self.assertEqual(
                result.decision.decision_code,
                "policy.safety.low_battery_energy_saving",
            )
            self.assertEqual(result.decision.priority, PRIORITY_LOW_BATTERY)
            self.assertIn("low_battery", result.stability.active_triggers)
            self.assertIn(
                "hard_safety.low_battery_guard", result.decision.constraints_applied
            )
            self.assertIn("safety.low_battery_guard", decision_reason_codes(result))
            self.assertIn("trigger.low_battery", decision_reason_codes(result))
        self.assertIn("hard_safety_constraint", rejected_codes(performance))
        self.assertIn("conflict.hard_safety_precedence", conflict_codes(performance))
        self.assertEqual(balanced.conflicts, ())
        self.assertEqual(saver.conflicts, ())
        self.assertIn("safety.profile_aligned", decision_reason_codes(balanced))
        self.assertIn("safety.profile_aligned", decision_reason_codes(saver))

    def test_performance_profile_evidence_requirements(self) -> None:
        kernel_high = evaluate_policy(
            intelligence_report(),
            preferences=UserPreferences(profile=PROFILE_PERFORMANCE),
        )
        medium_report = make_medium_evidence_report()
        self.assertEqual(medium_report.evidence_quality, "medium")
        medium_default = evaluate_policy(
            medium_report, preferences=UserPreferences(profile=PROFILE_PERFORMANCE)
        )
        medium_relaxed = evaluate_policy(
            medium_report,
            preferences=UserPreferences(profile=PROFILE_PERFORMANCE),
            constraints=OperatingConstraints(performance_requires_high_evidence=False),
        )
        synthetic_result = evaluate_policy(
            synthetic_report(),
            preferences=UserPreferences(profile=PROFILE_PERFORMANCE),
        )

        self.assertEqual(kernel_high.decision.action_category, ACTION_PERFORMANCE)
        self.assertEqual(
            kernel_high.decision.decision_code,
            "policy.performance.recommend_performance_priority",
        )
        self.assertEqual(kernel_high.decision.confidence, "high")
        self.assertEqual(medium_default.decision.action_category, ACTION_DEFER)
        self.assertEqual(
            medium_default.decision.decision_code,
            "policy.evidence.insufficient_for_performance",
        )
        self.assertEqual(medium_default.decision.decision_status, DECISION_STATUS_DEFERRED)
        self.assertEqual(medium_default.decision.confidence, "medium")
        self.assertIn("evidence_requirement_not_met", rejected_codes(medium_default))
        self.assertIn("conflict.evidence_requirement", conflict_codes(medium_default))
        self.assertEqual(medium_relaxed.decision.action_category, ACTION_PERFORMANCE)
        self.assertEqual(medium_relaxed.decision.confidence, "medium")
        self.assertEqual(synthetic_result.decision.action_category, ACTION_DEFER)
        self.assertEqual(
            synthetic_result.decision.decision_code,
            "policy.evidence.insufficient_for_performance",
        )
        self.assertIn("evidence_requirement_not_met", rejected_codes(synthetic_result))

    def test_high_consumption_triggers_energy_saving_under_balanced(self) -> None:
        result = evaluate_policy(intelligence_report(power=35.0))

        self.assertEqual(result.decision.action_category, ACTION_ENERGY_SAVING)
        self.assertEqual(
            result.decision.decision_code,
            "policy.balanced.recommend_energy_saving_due_to_high_consumption",
        )
        self.assertEqual(result.decision.priority, 70)
        self.assertEqual(result.stability.active_triggers, ("high_power",))
        self.assertIn("trigger.high_power", decision_reason_codes(result))
        self.assertEqual(result.decision.confidence, "high")

    def test_baseline_regression_trigger_and_unavailable_baseline(self) -> None:
        baseline = kernel_baseline()
        regression_report = analyze_battery_run(
            make_run(RUN_ID_4, power=15.0), baseline=baseline
        )

        balanced = evaluate_policy(regression_report)
        performance = evaluate_policy(
            regression_report,
            preferences=UserPreferences(profile=PROFILE_PERFORMANCE),
        )
        saver = evaluate_policy(
            regression_report,
            preferences=UserPreferences(profile=PROFILE_BATTERY_SAVER),
        )

        self.assertIn("baseline_power_regression", balanced.stability.active_triggers)
        self.assertEqual(
            balanced.decision.decision_code,
            "policy.balanced.recommend_energy_saving_due_to_high_consumption",
        )
        self.assertIn(
            "trigger.baseline_power_regression", decision_reason_codes(balanced)
        )
        self.assertEqual(
            saver.decision.decision_code, "policy.saver.recommend_energy_saving"
        )
        self.assertEqual(saver.decision.priority, 65)
        self.assertEqual(performance.decision.action_category, ACTION_PERFORMANCE)
        self.assertIn(
            "trigger.baseline_power_regression", decision_reason_codes(performance)
        )
        self.assertTrue(
            any(
                "baseline power regression" in item
                for item in performance.decision.trade_offs
            )
        )

        ineligible = build_baseline_dataset([make_run(RUN_ID_1), make_run(RUN_ID_2)])
        unavailable_report = analyze_battery_run(
            make_run(RUN_ID_4), baseline=ineligible
        )
        unavailable = evaluate_policy(unavailable_report)
        self.assertEqual(unavailable.decision.action_category, ACTION_BALANCED)
        self.assertEqual(unavailable.stability.active_triggers, ())
        self.assertTrue(
            any(
                "Baseline comparison was not compatible" in item
                for item in unavailable.known_limitations
            )
        )

    def test_high_temperature_warning_overrides_profiles_for_kernel_only(self) -> None:
        hot_report = intelligence_report(temperature=50.0)
        results = (
            evaluate_policy(hot_report),
            evaluate_policy(
                hot_report,
                preferences=UserPreferences(profile=PROFILE_BATTERY_SAVER),
            ),
            evaluate_policy(
                hot_report,
                preferences=UserPreferences(profile=PROFILE_PERFORMANCE),
            ),
        )
        for result in results:
            self.assertEqual(result.decision.action_category, ACTION_CONSERVATIVE)
            self.assertEqual(
                result.decision.decision_code, "policy.safety.high_temperature_caution"
            )
            self.assertEqual(result.decision.priority, PRIORITY_HIGH_TEMPERATURE)
            self.assertIn("high_temperature", result.stability.active_triggers)
            self.assertIn(
                "hard_safety.temperature_guard", result.decision.constraints_applied
            )
            self.assertIn("safety.high_temperature_guard", decision_reason_codes(result))
            self.assertIn("hard_safety_constraint", rejected_codes(result))
            self.assertIn("conflict.hard_safety_precedence", conflict_codes(result))
            self.assertEqual(result.decision.confidence, "high")

        critical = evaluate_policy(intelligence_report(temperature=60.0))
        critical_reason = next(
            item
            for item in critical.decision.reasons
            if item.code == "safety.high_temperature_guard"
        )
        self.assertIn("critical threshold 55.0 C", critical_reason.message)

        synthetic_hot = evaluate_policy(
            synthetic_report(temperature=50.0),
            preferences=UserPreferences(profile=PROFILE_BATTERY_SAVER),
        )
        self.assertEqual(
            synthetic_hot.decision.decision_code, "policy.saver.recommend_energy_saving"
        )
        self.assertEqual(synthetic_hot.decision.confidence, "low")
        self.assertEqual(synthetic_hot.stability.active_triggers, ())
        self.assertTrue(
            any(
                "Temperature reading was not treated as reliable hard-safety evidence"
                in item
                for item in synthetic_hot.decision.limitations
            )
        )
        self.assertTrue(
            any(
                "Hard safety constraints require kernel_reported evidence" in item
                for item in synthetic_hot.known_limitations
            )
        )
        synthetic_balanced = evaluate_policy(synthetic_report(temperature=50.0))
        self.assertEqual(synthetic_balanced.decision.action_category, ACTION_DEFER)

    def test_charging_and_ac_state_suppress_low_battery_trigger(self) -> None:
        charging_report = intelligence_report(
            levels=(30, 22, 15),
            energies=(20.0, 19.9, 19.8),
            charging=True,
            ac_connected=True,
        )
        ac_report = intelligence_report(
            levels=(30, 22, 15),
            energies=(20.0, 19.9, 19.8),
            charging=False,
            ac_connected=True,
        )

        for report in (charging_report, ac_report):
            result = evaluate_policy(report)
            self.assertEqual(result.decision.action_category, ACTION_BALANCED)
            self.assertNotIn("low_battery", result.stability.active_triggers)
            self.assertNotIn(
                "hard_safety.low_battery_guard", result.decision.constraints_applied
            )
        self.assertTrue(
            any(
                "Runtime estimate status" in item
                for item in evaluate_policy(charging_report).known_limitations
            )
        )

    def test_invalid_insufficient_and_low_confidence_evidence(self) -> None:
        invalid_run = make_run()
        invalid_run["telemetry_samples"][0]["battery"]["battery_level"] = 101
        invalid_report = analyze_battery_run(invalid_run)
        self.assertFalse(invalid_report.assessment.valid)
        invalid = evaluate_policy(
            invalid_report, preferences=UserPreferences(profile=PROFILE_PERFORMANCE)
        )
        self.assertEqual(invalid.decision.action_category, ACTION_VERIFY)
        self.assertEqual(
            invalid.decision.decision_code, "policy.evidence.invalid_telemetry"
        )
        self.assertEqual(invalid.decision.priority, 100)
        self.assertEqual(invalid.decision.decision_status, DECISION_STATUS_DEFERRED)
        self.assertEqual(invalid.decision.confidence, "insufficient")
        self.assertIn("invalid_telemetry", rejected_codes(invalid))
        self.assertIn("conflict.invalid_telemetry", conflict_codes(invalid))

        insufficient_report = analyze_battery_run(
            make_run(levels=(80,), energies=(20.0,))
        )
        self.assertEqual(insufficient_report.evidence_quality, "insufficient")
        insufficient = evaluate_policy(
            insufficient_report,
            preferences=UserPreferences(profile=PROFILE_BATTERY_SAVER),
        )
        self.assertEqual(insufficient.decision.action_category, ACTION_DEFER)
        self.assertEqual(
            insufficient.decision.decision_code, "policy.evidence.insufficient"
        )
        self.assertEqual(insufficient.decision.decision_status, DECISION_STATUS_DEFERRED)
        self.assertEqual(insufficient.decision.confidence, "insufficient")
        self.assertIn("evidence_insufficient", rejected_codes(insufficient))
        self.assertIn("conflict.evidence_insufficient", conflict_codes(insufficient))

        synthetic_balanced = evaluate_policy(synthetic_report())
        self.assertEqual(synthetic_balanced.decision.action_category, ACTION_DEFER)
        self.assertEqual(
            synthetic_balanced.decision.decision_code,
            "policy.evidence.insufficient_for_profile",
        )
        self.assertEqual(synthetic_balanced.decision.confidence, "low")
        self.assertIn("evidence_requirement_not_met", rejected_codes(synthetic_balanced))

        sparse_run = make_run()
        for sample in sparse_run["telemetry_samples"]:
            sample.pop("cpu", None)
            sample.pop("thermal", None)
            sample.pop("devices", None)
        sparse_report = analyze_battery_run(sparse_run)
        self.assertEqual(sparse_report.evidence_quality, "low")
        sparse_balanced = evaluate_policy(sparse_report)
        sparse_saver = evaluate_policy(
            sparse_report,
            preferences=UserPreferences(profile=PROFILE_BATTERY_SAVER),
        )
        self.assertEqual(sparse_balanced.decision.action_category, ACTION_DEFER)
        self.assertEqual(
            sparse_balanced.decision.decision_code,
            "policy.evidence.insufficient_for_profile",
        )
        self.assertEqual(sparse_saver.decision.action_category, ACTION_ENERGY_SAVING)
        self.assertEqual(sparse_saver.decision.confidence, "low")
        self.assertTrue(
            any(
                "Evidence quality is low" in item
                for item in sparse_saver.decision.limitations
            )
        )


class ConflictResolutionTests(unittest.TestCase):
    def test_hard_safety_precedence_over_performance_preference_and_request(self) -> None:
        hot_report = intelligence_report(temperature=50.0)

        result = evaluate_policy(
            hot_report,
            preferences=UserPreferences(
                profile=PROFILE_PERFORMANCE,
                performance_requested=True,
                requested_action=ACTION_PERFORMANCE,
            ),
        )

        self.assertEqual(result.decision.action_category, ACTION_CONSERVATIVE)
        self.assertEqual(
            result.decision.decision_code, "policy.safety.high_temperature_caution"
        )
        self.assertTrue(
            any(
                item.target == ACTION_PERFORMANCE
                and item.source == "profile"
                and item.reason_code == "hard_safety_constraint"
                for item in result.rejected_actions
            )
        )
        self.assertTrue(
            any(
                item.target == ACTION_PERFORMANCE
                and item.source == "preference"
                and item.reason_code == "hard_safety_constraint"
                for item in result.rejected_actions
            )
        )
        self.assertIn("conflict.hard_safety_precedence", conflict_codes(result))
        self.assertIn("preference.requested_action_overridden", conflict_codes(result))
        self.assertIn("safety.profile_overridden", decision_reason_codes(result))
        self.assertIn("preference.performance_request_limited", decision_reason_codes(result))
        self.assertIn("preference.requested_action_overridden", decision_reason_codes(result))
        self.assertFalse(result.execution_performed)

    def test_conflicting_preferences_use_documented_priority(self) -> None:
        clean = intelligence_report()

        both = evaluate_policy(
            clean,
            preferences=UserPreferences(
                profile=PROFILE_BALANCED,
                battery_saver_requested=True,
                performance_requested=True,
            ),
        )
        saver_vs_performance = evaluate_policy(
            clean,
            preferences=UserPreferences(
                profile=PROFILE_BATTERY_SAVER, performance_requested=True
            ),
        )
        performance_vs_saver = evaluate_policy(
            clean,
            preferences=UserPreferences(
                profile=PROFILE_PERFORMANCE, battery_saver_requested=True
            ),
        )

        self.assertEqual(both.decision.action_category, ACTION_BALANCED)
        self.assertTrue(
            any(
                item.target == ACTION_PERFORMANCE
                and item.source == "preference"
                and item.reason_code == "selected_profile_precedence"
                for item in both.rejected_actions
            )
        )
        self.assertTrue(
            any(
                item.target == ACTION_ENERGY_SAVING
                and item.source == "preference"
                and item.reason_code == "selected_profile_precedence"
                for item in both.rejected_actions
            )
        )
        self.assertIn("preference.performance_request_rejected", conflict_codes(both))
        self.assertIn("preference.battery_saver_request_rejected", conflict_codes(both))
        self.assertIn("conflict.soft_request_priority", conflict_codes(both))
        self.assertIn("preference.soft_request_priority", decision_reason_codes(both))

        self.assertEqual(saver_vs_performance.decision.action_category, ACTION_ENERGY_SAVING)
        self.assertTrue(
            any(
                item.target == ACTION_PERFORMANCE
                and item.reason_code == "selected_profile_precedence"
                for item in saver_vs_performance.rejected_actions
            )
        )
        self.assertIn(
            "preference.performance_request_rejected",
            conflict_codes(saver_vs_performance),
        )
        self.assertEqual(performance_vs_saver.decision.action_category, ACTION_PERFORMANCE)
        self.assertTrue(
            any(
                item.target == ACTION_ENERGY_SAVING
                and item.reason_code == "selected_profile_precedence"
                for item in performance_vs_saver.rejected_actions
            )
        )
        self.assertIn(
            "preference.battery_saver_request_rejected",
            conflict_codes(performance_vs_saver),
        )

    def test_requested_action_alignment_override_and_unsupported(self) -> None:
        clean = intelligence_report()

        aligned = evaluate_policy(
            clean,
            preferences=UserPreferences(
                profile=PROFILE_BALANCED, requested_action=ACTION_BALANCED
            ),
        )
        overridden = evaluate_policy(
            clean,
            preferences=UserPreferences(
                profile=PROFILE_BALANCED, requested_action=ACTION_PERFORMANCE
            ),
        )
        unsupported = evaluate_policy(
            clean,
            preferences=UserPreferences(
                profile=PROFILE_BALANCED, requested_action="magic_action"
            ),
        )

        self.assertEqual(aligned.decision.action_category, ACTION_BALANCED)
        self.assertEqual(aligned.rejected_actions, ())
        self.assertIn(
            "preference.requested_action_aligned", decision_reason_codes(aligned)
        )
        self.assertEqual(overridden.decision.action_category, ACTION_BALANCED)
        self.assertTrue(
            any(
                item.target == ACTION_PERFORMANCE
                and item.source == "preference"
                and item.reason_code == "selected_profile_precedence"
                for item in overridden.rejected_actions
            )
        )
        self.assertIn(
            "preference.requested_action_overridden", conflict_codes(overridden)
        )
        self.assertEqual(unsupported.decision.action_category, ACTION_BALANCED)
        self.assertTrue(
            any(
                item.target == "magic_action"
                and item.reason_code == "unsupported_action"
                for item in unsupported.rejected_actions
            )
        )
        self.assertIn(
            "preference.unsupported_action_requested", conflict_codes(unsupported)
        )

    def test_unsupported_action_by_constraints_is_rejected_and_deferred(self) -> None:
        constraints = OperatingConstraints(supported_actions=(ACTION_BALANCED,))

        performance = evaluate_policy(
            intelligence_report(),
            preferences=UserPreferences(profile=PROFILE_PERFORMANCE),
            constraints=constraints,
        )
        saver = evaluate_policy(
            intelligence_report(),
            preferences=UserPreferences(profile=PROFILE_BATTERY_SAVER),
            constraints=constraints,
        )

        for result in (performance, saver):
            self.assertEqual(result.decision.action_category, ACTION_DEFER)
            self.assertEqual(
                result.decision.decision_code,
                "policy.constraints.action_not_supported",
            )
            self.assertEqual(result.decision.decision_status, DECISION_STATUS_DEFERRED)
            self.assertIn("constraint.action_not_supported", conflict_codes(result))
            self.assertIn("constraints.action_not_supported", decision_reason_codes(result))
            self.assertIn("action_not_supported_by_constraints", rejected_codes(result))
            self.assertFalse(result.execution_performed)
            self.assertTrue(
                any(
                    "unsupported" in item.lower() and "rejected" in item.lower()
                    for item in result.decision.limitations
                )
            )

        empty = evaluate_policy(
            intelligence_report(),
            constraints=OperatingConstraints(supported_actions=()),
        )
        self.assertEqual(empty.decision.action_category, ACTION_DEFER)
        self.assertIn("constraint.action_not_supported", conflict_codes(empty))

    def test_unknown_profile_and_unsupported_profile_fallback(self) -> None:
        unknown = evaluate_policy(
            intelligence_report(), preferences=UserPreferences(profile="turbo")
        )
        unsupported = evaluate_policy(
            intelligence_report(),
            preferences=UserPreferences(profile=PROFILE_PERFORMANCE),
            constraints=OperatingConstraints(
                supported_profiles=(PROFILE_BATTERY_SAVER,)
            ),
        )

        self.assertEqual(unknown.requested_profile, "turbo")
        self.assertEqual(unknown.effective_profile, PROFILE_BALANCED)
        self.assertEqual(unknown.decision.action_category, ACTION_BALANCED)
        self.assertTrue(
            any(
                item.target == "turbo"
                and item.target_type == "profile"
                and item.reason_code == "unsupported_profile"
                for item in unknown.rejected_actions
            )
        )
        self.assertIn("profile.unsupported_requested", conflict_codes(unknown))
        self.assertEqual(unsupported.effective_profile, PROFILE_BATTERY_SAVER)
        self.assertEqual(unsupported.decision.action_category, ACTION_ENERGY_SAVING)
        self.assertTrue(
            any(
                item.target == PROFILE_PERFORMANCE
                and item.target_type == "profile"
                and item.reason_code == "profile_not_supported_by_constraints"
                for item in unsupported.rejected_actions
            )
        )
        self.assertIn("profile.not_supported_by_constraints", conflict_codes(unsupported))

    def test_invalid_argument_validation(self) -> None:
        report = intelligence_report()
        with self.assertRaises(ValueError):
            evaluate_policy("not-a-report")
        with self.assertRaises(ValueError):
            evaluate_policy(report, preferences="bad")
        with self.assertRaises(ValueError):
            evaluate_policy(report, constraints="bad")
        with self.assertRaises(ValueError):
            evaluate_policy(report, thresholds="bad")
        with self.assertRaises(ValueError):
            evaluate_policy_context("bad-context")
        with self.assertRaises(ValueError):
            evaluate_policy_context(PolicyEvaluationContext(report="bad-report"))


class TriggerHysteresisTests(unittest.TestCase):
    def test_low_battery_and_runtime_hysteresis_boundaries(self) -> None:
        thresholds = PolicyThresholds()

        active = evaluate_triggers(TriggerMetrics(battery_level=20.0), thresholds)
        inactive = evaluate_triggers(TriggerMetrics(battery_level=20.1), thresholds)
        retained = evaluate_triggers(
            TriggerMetrics(battery_level=25.0),
            thresholds,
            previous_active_triggers=("low_battery",),
            previous_state_applicable=True,
        )
        released = evaluate_triggers(
            TriggerMetrics(battery_level=25.1),
            thresholds,
            previous_active_triggers=("low_battery",),
            previous_state_applicable=True,
        )
        suppressed = evaluate_triggers(
            TriggerMetrics(battery_level=10.0, charging=True),
            thresholds,
            previous_active_triggers=("low_battery",),
            previous_state_applicable=True,
        )
        missing_retained = evaluate_triggers(
            TriggerMetrics(battery_level=None),
            thresholds,
            previous_active_triggers=("low_battery",),
            previous_state_applicable=True,
        )
        runtime_active = evaluate_triggers(
            TriggerMetrics(runtime_hours=0.5), thresholds
        )
        runtime_retained = evaluate_triggers(
            TriggerMetrics(runtime_hours=0.75),
            thresholds,
            previous_active_triggers=("low_runtime",),
            previous_state_applicable=True,
        )
        runtime_released = evaluate_triggers(
            TriggerMetrics(runtime_hours=0.76),
            thresholds,
            previous_active_triggers=("low_runtime",),
            previous_state_applicable=True,
        )
        runtime_missing = evaluate_triggers(
            TriggerMetrics(runtime_hours=None),
            thresholds,
            previous_active_triggers=("low_runtime",),
            previous_state_applicable=True,
        )

        self.assertEqual(active.active, ("low_battery",))
        self.assertFalse(active.hysteresis_applied)
        self.assertEqual(inactive.active, ())
        self.assertEqual(retained.active, ("low_battery",))
        self.assertTrue(retained.hysteresis_applied)
        self.assertTrue(any("retained by hysteresis" in note for note in retained.notes))
        self.assertEqual(released.active, ())
        self.assertTrue(any("trigger released" in note for note in released.notes))
        self.assertEqual(suppressed.active, ())
        self.assertTrue(any("charging or AC-connected" in note for note in suppressed.notes))
        self.assertEqual(missing_retained.active, ("low_battery",))
        self.assertTrue(missing_retained.hysteresis_applied)
        self.assertTrue(
            any("retained conservatively" in note for note in missing_retained.notes)
        )
        self.assertEqual(runtime_active.active, ("low_runtime",))
        self.assertEqual(runtime_retained.active, ("low_runtime",))
        self.assertTrue(runtime_retained.hysteresis_applied)
        self.assertEqual(runtime_released.active, ())
        self.assertEqual(runtime_missing.active, ())
        self.assertTrue(any("released" in note for note in runtime_missing.notes))

    def test_high_temperature_power_baseline_hysteresis_and_reliability(self) -> None:
        thresholds = PolicyThresholds()

        temp_active = evaluate_triggers(
            TriggerMetrics(temperature_c=45.0, temperature_reliable=True), thresholds
        )
        temp_retained = evaluate_triggers(
            TriggerMetrics(temperature_c=40.0, temperature_reliable=True),
            thresholds,
            previous_active_triggers=("high_temperature",),
            previous_state_applicable=True,
        )
        temp_released = evaluate_triggers(
            TriggerMetrics(temperature_c=39.9, temperature_reliable=True),
            thresholds,
            previous_active_triggers=("high_temperature",),
            previous_state_applicable=True,
        )
        temp_unreliable = evaluate_triggers(
            TriggerMetrics(temperature_c=50.0, temperature_reliable=False),
            thresholds,
        )
        temp_unreliable_release = evaluate_triggers(
            TriggerMetrics(temperature_c=50.0, temperature_reliable=False),
            thresholds,
            previous_active_triggers=("high_temperature",),
            previous_state_applicable=True,
        )
        power_active = evaluate_triggers(TriggerMetrics(average_power_w=30.0), thresholds)
        power_retained = evaluate_triggers(
            TriggerMetrics(average_power_w=24.0),
            thresholds,
            previous_active_triggers=("high_power",),
            previous_state_applicable=True,
        )
        power_released = evaluate_triggers(
            TriggerMetrics(average_power_w=23.9),
            thresholds,
            previous_active_triggers=("high_power",),
            previous_state_applicable=True,
        )
        baseline_retained = evaluate_triggers(
            TriggerMetrics(baseline_regression_percent=10.0),
            thresholds,
            previous_active_triggers=("baseline_power_regression",),
            previous_state_applicable=True,
        )
        baseline_released = evaluate_triggers(
            TriggerMetrics(baseline_regression_percent=9.9),
            thresholds,
            previous_active_triggers=("baseline_power_regression",),
            previous_state_applicable=True,
        )
        combined = evaluate_triggers(
            TriggerMetrics(
                battery_level=10.0,
                runtime_hours=0.2,
                temperature_c=50.0,
                temperature_reliable=True,
                average_power_w=40.0,
                baseline_regression_percent=30.0,
            ),
            thresholds,
        )

        self.assertEqual(temp_active.active, ("high_temperature",))
        self.assertEqual(temp_retained.active, ("high_temperature",))
        self.assertTrue(temp_retained.hysteresis_applied)
        self.assertEqual(temp_released.active, ())
        self.assertEqual(temp_unreliable.active, ())
        self.assertTrue(
            any("ignored for hard safety" in note for note in temp_unreliable.notes)
        )
        self.assertEqual(temp_unreliable_release.active, ())
        self.assertTrue(
            any("not reliable" in note for note in temp_unreliable_release.notes)
        )
        self.assertEqual(power_active.active, ("high_power",))
        self.assertEqual(power_retained.active, ("high_power",))
        self.assertEqual(power_released.active, ())
        self.assertEqual(baseline_retained.active, ("baseline_power_regression",))
        self.assertEqual(baseline_released.active, ())
        self.assertEqual(
            combined.active,
            (
                "low_battery",
                "low_runtime",
                "high_temperature",
                "high_power",
                "baseline_power_regression",
            ),
        )
        self.assertFalse(combined.hysteresis_applied)


class PolicyStabilityTests(unittest.TestCase):
    def test_policy_hysteresis_retains_and_releases_low_battery(self) -> None:
        low_result = evaluate_policy(
            intelligence_report(levels=(30, 25, 18), energies=(20.0, 19.9, 19.8))
        )
        self.assertEqual(
            low_result.decision.decision_code, "policy.safety.low_battery_energy_saving"
        )
        self.assertEqual(low_result.state.consecutive_active, 1)
        self.assertEqual(low_result.state.active_triggers, ("low_battery",))

        mid_result = evaluate_policy(
            intelligence_report(levels=(27, 25, 22), energies=(20.0, 19.9, 19.8)),
            previous_state=low_result.state,
        )
        self.assertEqual(
            mid_result.decision.decision_code, "policy.safety.low_battery_energy_saving"
        )
        self.assertTrue(mid_result.decision.hysteresis_applied)
        self.assertIn("low_battery", mid_result.stability.active_triggers)
        self.assertEqual(mid_result.stability.consecutive_active, 2)
        self.assertFalse(mid_result.stability.changed_from_previous)
        self.assertTrue(
            any("retained by hysteresis" in note for note in mid_result.stability.notes)
        )
        self.assertEqual(
            mid_result.state.active_action, ACTION_ENERGY_SAVING
        )
        self.assertEqual(mid_result.state.consecutive_active, 2)
        self.assertEqual(mid_result.state.active_triggers, ("low_battery",))

        release_result = evaluate_policy(
            intelligence_report(levels=(30, 28, 26), energies=(20.0, 19.9, 19.8)),
            previous_state=mid_result.state,
        )
        self.assertEqual(release_result.decision.action_category, ACTION_BALANCED)
        self.assertEqual(
            release_result.decision.decision_code,
            "policy.balanced.recommend_balanced_operation",
        )
        self.assertFalse(release_result.decision.hysteresis_applied)
        self.assertTrue(release_result.stability.changed_from_previous)
        self.assertEqual(release_result.stability.active_triggers, ())
        self.assertTrue(
            any("trigger released" in note for note in release_result.stability.notes)
        )

    def test_minimum_persistence_holds_then_switches_and_safety_bypasses(self) -> None:
        clean_result = evaluate_policy(intelligence_report())
        self.assertEqual(clean_result.state.consecutive_active, 1)

        held = evaluate_policy(
            intelligence_report(power=35.0), previous_state=clean_result.state
        )
        self.assertTrue(held.stability.persistence_held)
        self.assertEqual(held.decision.action_category, ACTION_BALANCED)
        self.assertEqual(
            held.decision.decision_code,
            "policy.balanced.recommend_balanced_operation",
        )
        self.assertEqual(held.decision.pending_action, ACTION_ENERGY_SAVING)
        self.assertEqual(
            held.decision.pending_decision_code,
            "policy.balanced.recommend_energy_saving_due_to_high_consumption",
        )
        self.assertFalse(held.stability.changed_from_previous)
        self.assertEqual(held.stability.consecutive_active, 2)
        self.assertIn("stability.persistence_held", decision_reason_codes(held))
        self.assertEqual(held.state.active_action, ACTION_BALANCED)
        self.assertEqual(held.state.consecutive_active, 2)
        self.assertEqual(held.state.active_triggers, ("high_power",))

        switched = evaluate_policy(
            intelligence_report(power=35.0), previous_state=held.state
        )
        self.assertFalse(switched.stability.persistence_held)
        self.assertTrue(switched.stability.changed_from_previous)
        self.assertEqual(switched.decision.action_category, ACTION_ENERGY_SAVING)
        self.assertEqual(
            switched.decision.decision_code,
            "policy.balanced.recommend_energy_saving_due_to_high_consumption",
        )
        self.assertIsNone(switched.decision.pending_action)
        self.assertEqual(switched.stability.consecutive_active, 1)

        bypass = evaluate_policy(
            intelligence_report(levels=(30, 25, 18), energies=(20.0, 19.9, 19.8)),
            previous_state=clean_result.state,
        )
        self.assertFalse(bypass.stability.persistence_held)
        self.assertTrue(bypass.stability.changed_from_previous)
        self.assertEqual(
            bypass.decision.decision_code, "policy.safety.low_battery_energy_saving"
        )
        self.assertEqual(bypass.stability.consecutive_active, 1)

    def test_previous_state_missing_invalid_stale_and_profile_changed(self) -> None:
        clean = intelligence_report()
        clean_result = evaluate_policy(clean)
        stale_state = PolicyState(
            profile=PROFILE_BALANCED,
            active_action=ACTION_PERFORMANCE,
            active_decision_code="policy.performance.recommend_performance_priority",
            consecutive_active=5,
            active_triggers=("low_battery",),
            stale=True,
            active_priority=40,
            active_title="old title",
            active_behaviour="old behaviour",
            active_status=DECISION_STATUS_RECOMMENDATION,
            active_confidence="high",
        )

        missing = evaluate_policy(clean)
        invalid = evaluate_policy(clean, previous_state="not-a-state")
        stale = evaluate_policy(clean, previous_state=stale_state)
        changed = evaluate_policy(
            clean,
            preferences=UserPreferences(profile=PROFILE_BATTERY_SAVER),
            previous_state=clean_result.state,
        )

        self.assertEqual(missing.stability.previous_state_status, "missing")
        self.assertIsNone(missing.previous_state)
        self.assertIn(
            "No previous state was supplied",
            " ".join(missing.stability.notes),
        )
        self.assertEqual(invalid.stability.previous_state_status, "invalid")
        self.assertIsNone(invalid.previous_state)
        self.assertIn("Previous state object was invalid", " ".join(invalid.stability.notes))
        self.assertEqual(stale.stability.previous_state_status, "stale")
        self.assertEqual(stale.stability.previous_action, ACTION_PERFORMANCE)
        self.assertEqual(stale.stability.active_triggers, ())
        self.assertEqual(stale.decision.action_category, ACTION_BALANCED)
        self.assertFalse(stale.decision.hysteresis_applied)
        self.assertFalse(stale.decision.persistence_held)
        self.assertFalse(stale.decision.is_change_from_previous)
        self.assertEqual(stale.previous_state, stale_state.to_dict())
        self.assertTrue(
            any(
                "Previous policy state status was 'stale'" in item
                for item in stale.known_limitations
            )
        )
        self.assertEqual(changed.stability.previous_state_status, "profile_changed")
        self.assertEqual(changed.effective_profile, PROFILE_BATTERY_SAVER)
        self.assertEqual(changed.decision.action_category, ACTION_ENERGY_SAVING)
        self.assertTrue(changed.stability.changed_from_previous)
        self.assertFalse(changed.decision.persistence_held)
        self.assertIn(
            "differs from effective profile",
            " ".join(changed.stability.notes),
        )

    def test_configurable_hysteresis_and_persistence_thresholds(self) -> None:
        report = intelligence_report(
            levels=(60, 50, 40), energies=(20.0, 19.9, 19.8)
        )
        default = evaluate_policy(report)
        custom = evaluate_policy(
            report,
            thresholds=PolicyThresholds(
                low_battery_activate_percent=50.0,
                low_battery_deactivate_percent=55.0,
            ),
        )

        self.assertEqual(default.decision.action_category, ACTION_BALANCED)
        self.assertEqual(
            custom.decision.decision_code, "policy.safety.low_battery_energy_saving"
        )
        self.assertEqual(custom.stability.active_triggers, ("low_battery",))

        clean_result = evaluate_policy(intelligence_report())
        immediate = evaluate_policy(
            intelligence_report(power=35.0),
            previous_state=clean_result.state,
            thresholds=PolicyThresholds(minimum_persistence_evaluations=1),
        )
        self.assertTrue(immediate.stability.changed_from_previous)
        self.assertFalse(immediate.stability.persistence_held)
        self.assertEqual(immediate.decision.action_category, ACTION_ENERGY_SAVING)
        self.assertEqual(immediate.stability.consecutive_active, 1)


class ExplainabilityAndSerializationTests(unittest.TestCase):
    def test_decision_report_explainability_and_serialization(self) -> None:
        report = intelligence_report(temperature=50.0)
        preferences = UserPreferences(profile=PROFILE_PERFORMANCE)
        constraints = OperatingConstraints()
        thresholds = PolicyThresholds()

        result = evaluate_policy(
            report,
            preferences=preferences,
            constraints=constraints,
            thresholds=thresholds,
        )
        payload = result.to_dict()
        json.dumps(payload)

        self.assertEqual(payload["schema_version"], 1)
        self.assertEqual(payload["scope"], "battery_policy_advisory_only")
        self.assertTrue(payload["read_only"])
        self.assertTrue(payload["advisory_only"])
        self.assertFalse(payload["execution_performed"])
        self.assertFalse(payload["hardware_validated"])
        self.assertEqual(payload["decision"], payload["decisions"][0])
        self.assertFalse(payload["decision"]["execution_performed"])
        self.assertEqual(payload["requested_profile"], PROFILE_PERFORMANCE)
        self.assertEqual(payload["effective_profile"], PROFILE_PERFORMANCE)
        self.assertEqual(
            payload["profile_definition"]["objectives"],
            list(get_profile_definition(PROFILE_PERFORMANCE).objectives),
        )
        decision = result.decision
        self.assertEqual(decision.action_category, ACTION_CONSERVATIVE)
        self.assertTrue(decision.title)
        self.assertTrue(decision.recommended_behaviour)
        self.assertEqual(decision.decision_status, DECISION_STATUS_RECOMMENDATION)
        self.assertEqual(decision.triggering_conditions, ("high_temperature",))
        self.assertTrue(decision.constraints_applied)
        self.assertTrue(decision.evidence)
        self.assertTrue(decision.trade_offs)
        self.assertTrue(decision.reasons)
        self.assertTrue(decision.rejected_alternatives)
        self.assertTrue(decision.limitations)
        self.assertTrue(decision.assumptions)
        self.assertIsNone(decision.previous_action)
        self.assertFalse(decision.hysteresis_applied)
        self.assertFalse(decision.persistence_held)
        self.assertFalse(decision.is_change_from_previous)
        self.assertIsNone(decision.pending_action)
        self.assertEqual(payload["thresholds"], thresholds.to_dict())
        self.assertEqual(payload["preferences"], preferences.to_dict())
        self.assertEqual(payload["constraints"], constraints.to_dict())
        self.assertEqual(payload["intelligence_report"], report.to_dict())
        self.assertEqual(payload["state"]["active_action"], ACTION_CONSERVATIVE)
        self.assertEqual(payload["stability"]["effective_action"], ACTION_CONSERVATIVE)
        self.assertIsNone(payload["previous_state"])
        self.assertTrue(payload["known_limitations"])

    def test_deterministic_evaluation_and_input_unmutated(self) -> None:
        baseline = kernel_baseline()
        report = analyze_battery_run(
            make_run(RUN_ID_4, power=15.0), baseline=baseline
        )
        snapshot = copy.deepcopy(report.to_dict())
        preferences = UserPreferences(
            profile=PROFILE_BALANCED,
            battery_saver_requested=True,
            requested_action=ACTION_ENERGY_SAVING,
        )

        first = evaluate_policy(report, preferences=preferences)
        second = evaluate_policy(report, preferences=preferences)

        self.assertEqual(first.to_dict(), second.to_dict())
        self.assertEqual(report.to_dict(), snapshot)
        json.dumps(first.to_dict())
        self.assertFalse(first.execution_performed)
        self.assertEqual(first.decision.action_category, ACTION_ENERGY_SAVING)
        self.assertIn(
            "preference.battery_saver_aligned", decision_reason_codes(first)
        )
        self.assertIn(
            "preference.requested_action_aligned", decision_reason_codes(first)
        )
        feedback = evaluate_policy(
            report, preferences=preferences, previous_state=first.state
        )
        self.assertEqual(feedback.stability.previous_state_status, "applied")
        self.assertEqual(feedback.stability.consecutive_active, 2)
        self.assertFalse(feedback.stability.changed_from_previous)
        self.assertEqual(
            feedback.decision.decision_code, first.decision.decision_code
        )

    def test_phase5_integration_evidence_traceability_and_context(self) -> None:
        report = intelligence_report()
        preferences = UserPreferences(profile=PROFILE_BALANCED)
        constraints = OperatingConstraints()
        thresholds = PolicyThresholds()
        context = PolicyEvaluationContext(
            report=report,
            preferences=preferences,
            constraints=constraints,
            thresholds=thresholds,
            previous_state=None,
        )

        context_payload = context.to_dict()
        json.dumps(context_payload)
        via_context = evaluate_policy_context(context)
        direct = evaluate_policy(
            report,
            preferences=preferences,
            constraints=constraints,
            thresholds=thresholds,
        )

        self.assertEqual(via_context.to_dict(), direct.to_dict())
        self.assertEqual(context_payload["report"], report.to_dict())
        self.assertEqual(via_context.intelligence_report, report.to_dict())
        sources = {item.source for item in via_context.decision.evidence}
        for expected_source in (
            "intelligence.report.evidence_quality",
            "intelligence.report.measurement_class",
            "intelligence.runtime.status",
            "intelligence.runtime.runtime_hours",
            "intelligence.assessment.average_temperature_c",
            "intelligence.assessment.average_power_w",
            "intelligence.primary_condition.battery_level",
            "intelligence.assessment.conditions.charging_at_start",
            "intelligence.assessment.conditions.ac_connected_at_start",
            "policy.triggers.active",
        ):
            self.assertIn(expected_source, sources)
        allowed_provenance = {
            "kernel_reported",
            "synthetic_fixture",
            "calculated_estimate",
            "unknown",
            "mixed",
        }
        for item in via_context.decision.evidence:
            self.assertIn(item.provenance, allowed_provenance)
            self.assertIsInstance(item.to_dict(), dict)
        self.assertIn("profile.selected", decision_reason_codes(via_context))

        baseline_report = analyze_battery_run(
            make_run(RUN_ID_4, power=15.0), baseline=kernel_baseline()
        )
        comparison_result = evaluate_policy(baseline_report)
        comparison_sources = {
            item.source for item in comparison_result.decision.evidence
        }
        self.assertIn(
            "intelligence.comparison.average_power_w.percentage_difference",
            comparison_sources,
        )
        comparison_evidence = next(
            item
            for item in comparison_result.decision.evidence
            if item.source
            == "intelligence.comparison.average_power_w.percentage_difference"
        )
        self.assertEqual(comparison_evidence.provenance, "calculated_estimate")
        self.assertEqual(
            comparison_result.intelligence_report, baseline_report.to_dict()
        )


if __name__ == "__main__":
    unittest.main()
