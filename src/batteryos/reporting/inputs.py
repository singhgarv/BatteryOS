"""Explicit input loading for the fixture-first consolidated reporting layer.

Inputs are either existing benchmark manifests or explicit Phase 2 Linux
telemetry fixture wrappers. The loader only deserializes supplied data and
reuses Phase 2 validation/normalization; it never collects host telemetry,
accesses devices, or generates timestamps.
"""

from collections.abc import Mapping
import copy
from dataclasses import dataclass, fields, is_dataclass
import math
from typing import Any

from batteryos.baseline import (
    CONDITION_FIELDS,
    RUN_METRICS,
    BaselineRequirements,
    ConditionPolicy,
)
from batteryos.benchmark.workloads import describe_workload
from batteryos.intelligence import IntelligenceThresholds
from batteryos.policy import (
    OperatingConstraints,
    PolicyState,
    PolicyThresholds,
    UserPreferences,
)
from batteryos.reporting.provenance_trust import (
    ClaimFinding,
    build_external_trust_summary,
    forbidden_claim_findings,
    inspect_external_claims,
    sanitize_kernel_reported_claims,
    unavailable_trust_summary,
)
from batteryos.telemetry.linux_validation import (
    DeviceIdentity,
    RawTelemetryRecord,
    evaluate_fixture_telemetry,
)

INPUT_KIND_BENCHMARK_MANIFEST = "benchmark_manifest"
INPUT_KIND_LINUX_TELEMETRY_FIXTURE = "linux_telemetry_fixture"
INPUT_KIND_INVALID = "invalid"

REQUEST_SCHEMA_VERSION = 1
_ALLOWED_REQUEST_KEYS = frozenset(
    {
        "schema_version",
        "candidate",
        "baseline_runs",
        "preferences",
        "constraints",
        "baseline_requirements",
        "intelligence_thresholds",
        "policy_thresholds",
    }
)


class ReportInputError(ValueError):
    """Raised when an explicit report input does not follow the supported format."""


@dataclass(frozen=True)
class PreparedEvidence:
    """One candidate or baseline evidence item after explicit input preparation."""

    input_kind: str
    manifest: dict[str, Any] | None = None
    phase2_validation: dict[str, Any] | None = None
    phase2_valid: bool | None = None
    input_errors: tuple[str, ...] = ()
    provenance_trust: dict[str, Any] | None = None


@dataclass(frozen=True)
class PreparedReportRequest:
    """Parsed report request plus typed configuration or explicit input errors."""

    candidate: PreparedEvidence | None
    baseline_runs: tuple[PreparedEvidence, ...]
    preferences: UserPreferences
    constraints: OperatingConstraints
    requirements: BaselineRequirements
    intelligence_thresholds: IntelligenceThresholds
    policy_thresholds: PolicyThresholds
    request_errors: tuple[str, ...] = ()


def _copy(value: Any) -> Any:
    try:
        return copy.deepcopy(value)
    except Exception as error:
        raise ReportInputError(
            f"input value could not be copied safely: {type(error).__name__}"
        ) from error


RUN_QUALITY_VALUES = (
    "acceptable",
    "acceptable_with_warnings",
    "insufficient",
    "invalid",
)


def _finite_float(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ReportInputError(f"{label} must be a finite number")
    try:
        number = float(value)
    except (OverflowError, ValueError, TypeError) as error:
        raise ReportInputError(f"{label} must be a finite number") from error
    if not math.isfinite(number):
        raise ReportInputError(f"{label} must be a finite number")
    return number


def _nonnegative_number(value: Any, label: str) -> float:
    number = _finite_float(value, label)
    if number < 0:
        raise ReportInputError(f"{label} must be non-negative")
    return number


def _positive_number(value: Any, label: str) -> float:
    number = _finite_float(value, label)
    if number <= 0:
        raise ReportInputError(f"{label} must be greater than zero")
    return number


def _percentage(value: Any, label: str) -> float:
    number = _finite_float(value, label)
    if not 0 <= number <= 100:
        raise ReportInputError(f"{label} must be between 0 and 100")
    return number


def _nonnegative_integer(value: Any, label: str, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ReportInputError(f"{label} must be an integer")
    if value < minimum:
        raise ReportInputError(f"{label} must be at least {minimum}")
    return value


def _string_sequence(value: Any, label: str) -> tuple[str, ...]:
    if not isinstance(value, (list, tuple)) or any(
        not isinstance(item, str) for item in value
    ):
        raise ReportInputError(f"{label} must be a list of strings")
    return tuple(value)


def _validate_finite_evidence(
    value: Any,
    label: str,
    *,
    seen: set[int] | None = None,
    path: str = "",
) -> None:
    if seen is None:
        seen = set()
    location = f"{label}{path}"
    if value is None or isinstance(value, (str, bytes, bool)):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ReportInputError(f"{location} contains a non-finite number")
        return
    if isinstance(value, int):
        try:
            float(value)
        except OverflowError as error:
            raise ReportInputError(
                f"{location} contains an out-of-range integer"
            ) from error
        return
    if isinstance(value, Mapping):
        identity = id(value)
        if identity in seen:
            raise ReportInputError(f"{location} contains a cyclic object structure")
        seen.add(identity)
        try:
            for key, item in value.items():
                key_text = key if isinstance(key, str) else repr(key)
                _validate_finite_evidence(
                    item,
                    label,
                    seen=seen,
                    path=f"{path}.{key_text}",
                )
        finally:
            seen.remove(identity)
        return
    if isinstance(value, (list, tuple)):
        identity = id(value)
        if identity in seen:
            raise ReportInputError(f"{location} contains a cyclic object structure")
        seen.add(identity)
        try:
            for index, item in enumerate(value):
                _validate_finite_evidence(
                    item,
                    label,
                    seen=seen,
                    path=f"{path}[{index}]",
                )
        finally:
            seen.remove(identity)
        return
    if is_dataclass(value) and not isinstance(value, type):
        identity = id(value)
        if identity in seen:
            raise ReportInputError(f"{location} contains a cyclic object structure")
        seen.add(identity)
        try:
            for data_field in fields(value):
                _validate_finite_evidence(
                    getattr(value, data_field.name),
                    label,
                    seen=seen,
                    path=f"{path}.{data_field.name}",
                )
        finally:
            seen.remove(identity)


def validate_preferences(preferences: UserPreferences) -> None:
    if not isinstance(preferences.profile, str):
        raise ReportInputError("preferences.profile must be a string")
    for name in ("battery_saver_requested", "performance_requested"):
        if not isinstance(getattr(preferences, name), bool):
            raise ReportInputError(f"preferences.{name} must be a boolean")
    requested_action = preferences.requested_action
    if requested_action is not None and not isinstance(requested_action, str):
        raise ReportInputError("preferences.requested_action must be a string or null")


def validate_constraints(constraints: OperatingConstraints) -> None:
    for name in ("supported_actions", "supported_profiles"):
        _string_sequence(getattr(constraints, name), f"constraints.{name}")
    for name in (
        "require_kernel_reported_for_safety",
        "performance_requires_high_evidence",
    ):
        if not isinstance(getattr(constraints, name), bool):
            raise ReportInputError(f"constraints.{name} must be a boolean")


def validate_condition_policy(policy: ConditionPolicy) -> None:
    if not isinstance(policy, ConditionPolicy):
        raise ReportInputError(
            "baseline_requirements.condition_policy must be a ConditionPolicy"
        )
    for name in (
        "duration_relative_tolerance",
        "interval_relative_tolerance",
        "brightness_absolute_tolerance",
        "ambient_temperature_tolerance_c",
    ):
        _nonnegative_number(
            getattr(policy, name),
            f"baseline_requirements.condition_policy.{name}",
        )


def validate_baseline_requirements(requirements: BaselineRequirements) -> None:
    _nonnegative_integer(
        requirements.minimum_independent_runs,
        "baseline_requirements.minimum_independent_runs",
        minimum=1,
    )
    _percentage(
        requirements.maximum_missing_data_percentage,
        "baseline_requirements.maximum_missing_data_percentage",
    )
    _nonnegative_number(
        requirements.maximum_variability_cv_percent,
        "baseline_requirements.maximum_variability_cv_percent",
    )
    variability_metrics = _string_sequence(
        requirements.variability_metrics,
        "baseline_requirements.variability_metrics",
    )
    for metric in variability_metrics:
        if metric not in RUN_METRICS:
            raise ReportInputError(
                "baseline_requirements.variability_metrics contains unknown "
                f"metric {metric!r}"
            )
    allowed_quality = _string_sequence(
        requirements.allowed_run_quality,
        "baseline_requirements.allowed_run_quality",
    )
    if not allowed_quality:
        raise ReportInputError(
            "baseline_requirements.allowed_run_quality must not be empty"
        )
    for quality in allowed_quality:
        if quality not in RUN_QUALITY_VALUES:
            raise ReportInputError(
                "baseline_requirements.allowed_run_quality contains unknown "
                f"value {quality!r}"
            )
    required_conditions = _string_sequence(
        requirements.required_condition_fields,
        "baseline_requirements.required_condition_fields",
    )
    for field_name in required_conditions:
        if field_name not in CONDITION_FIELDS:
            raise ReportInputError(
                "baseline_requirements.required_condition_fields contains unknown "
                f"condition {field_name!r}"
            )
    for name in (
        "require_sampling_sufficient",
        "require_suitable_for_comparison",
        "require_hardware_observation",
    ):
        if not isinstance(getattr(requirements, name), bool):
            raise ReportInputError(f"baseline_requirements.{name} must be a boolean")
    minimum_duration = requirements.minimum_duration_seconds
    if minimum_duration is not None:
        _nonnegative_number(
            minimum_duration, "baseline_requirements.minimum_duration_seconds"
        )
    validate_condition_policy(requirements.condition_policy)


def validate_intelligence_thresholds(thresholds: IntelligenceThresholds) -> None:
    if not isinstance(thresholds, IntelligenceThresholds):
        raise ReportInputError(
            "intelligence_thresholds must be an IntelligenceThresholds instance"
        )
    for name in (
        "baseline_power_warning_percent",
        "baseline_power_critical_percent",
        "baseline_energy_deviation_percent",
        "power_variability_cv_warning_percent",
        "power_variability_cv_critical_percent",
        "sudden_capacity_step_points",
        "sudden_energy_step_ratio",
        "minimum_plausible_runtime_hours",
        "full_design_warning_ratio",
        "full_design_critical_ratio",
        "full_design_max_plausible_ratio",
        "health_consistency_tolerance_points",
    ):
        _nonnegative_number(
            getattr(thresholds, name), f"intelligence_thresholds.{name}"
        )
    _percentage(
        thresholds.max_missing_data_percentage,
        "intelligence_thresholds.max_missing_data_percentage",
    )
    for name in ("minimum_samples_for_assessment", "minimum_runtime_samples"):
        _nonnegative_integer(
            getattr(thresholds, name),
            f"intelligence_thresholds.{name}",
            minimum=1,
        )
    _positive_number(
        thresholds.maximum_plausible_power_w,
        "intelligence_thresholds.maximum_plausible_power_w",
    )
    _positive_number(
        thresholds.maximum_plausible_runtime_hours,
        "intelligence_thresholds.maximum_plausible_runtime_hours",
    )


def validate_policy_thresholds(thresholds: PolicyThresholds) -> None:
    if not isinstance(thresholds, PolicyThresholds):
        raise ReportInputError("policy_thresholds must be a PolicyThresholds instance")
    for name in ("low_battery_activate_percent", "low_battery_deactivate_percent"):
        _percentage(getattr(thresholds, name), f"policy_thresholds.{name}")
    for name in (
        "low_runtime_activate_hours",
        "low_runtime_deactivate_hours",
        "high_temperature_activate_c",
        "high_temperature_deactivate_c",
        "high_temperature_critical_c",
        "high_power_activate_w",
        "high_power_deactivate_w",
        "baseline_power_regression_activate_percent",
        "baseline_power_regression_deactivate_percent",
    ):
        _nonnegative_number(getattr(thresholds, name), f"policy_thresholds.{name}")
    _nonnegative_integer(
        thresholds.minimum_persistence_evaluations,
        "policy_thresholds.minimum_persistence_evaluations",
        minimum=1,
    )


def validate_policy_state(state: PolicyState) -> None:
    if not isinstance(state, PolicyState):
        raise ReportInputError("previous_state must be a PolicyState instance")
    for name in (
        "profile",
        "active_action",
        "active_decision_code",
        "active_title",
        "active_behaviour",
        "active_status",
        "active_confidence",
    ):
        if not isinstance(getattr(state, name), str):
            raise ReportInputError(f"previous_state.{name} must be a string")
    for name in ("consecutive_active", "active_priority"):
        _nonnegative_integer(getattr(state, name), f"previous_state.{name}")
    _string_sequence(state.active_triggers, "previous_state.active_triggers")
    source_run_id = state.source_run_id
    if source_run_id is not None and not isinstance(source_run_id, str):
        raise ReportInputError(
            "previous_state.source_run_id must be a string or null"
        )
    if not isinstance(state.stale, bool):
        raise ReportInputError("previous_state.stale must be a boolean")


def _detect_input_kind(item: Any, label: str) -> str:
    if not isinstance(item, Mapping):
        raise ReportInputError(
            f"{label}: evidence must be a benchmark manifest object or a "
            "linux_telemetry_fixture wrapper object"
        )
    explicit_kind = item.get("kind")
    if explicit_kind is not None:
        if explicit_kind not in {
            INPUT_KIND_BENCHMARK_MANIFEST,
            INPUT_KIND_LINUX_TELEMETRY_FIXTURE,
        }:
            raise ReportInputError(
                f"{label}: unsupported evidence kind {explicit_kind!r}; expected "
                f"'{INPUT_KIND_BENCHMARK_MANIFEST}' or "
                f"'{INPUT_KIND_LINUX_TELEMETRY_FIXTURE}'"
            )
        return explicit_kind
    if "records" in item:
        return INPUT_KIND_LINUX_TELEMETRY_FIXTURE
    if "run_id" in item or "telemetry_samples" in item:
        return INPUT_KIND_BENCHMARK_MANIFEST
    raise ReportInputError(
        f"{label}: cannot determine evidence kind; supply a benchmark manifest "
        "or a linux_telemetry_fixture wrapper"
    )


def _device_identity(value: Any) -> DeviceIdentity | None:
    if isinstance(value, DeviceIdentity):
        return value
    if not isinstance(value, Mapping):
        return None
    return DeviceIdentity(
        device_id=_copy(value.get("device_id")),
        transport=_copy(value.get("transport")),
        device_kind=_copy(value.get("device_kind")),
        vendor_id=_copy(value.get("vendor_id")),
        product_id=_copy(value.get("product_id")),
        model=_copy(value.get("model")),
    )


def _raw_record(value: Any) -> Any:
    if isinstance(value, RawTelemetryRecord):
        return _copy(value)
    if not isinstance(value, Mapping):
        return value
    return RawTelemetryRecord(
        device=_device_identity(value.get("device")),
        timestamp=_copy(value.get("timestamp")),
        measurements=_copy(value.get("measurements")),
        source=(
            _copy(value.get("source"))
            if "source" in value
            else "synthetic_fixture"
        ),
    )


def _fixture_workload(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            return describe_workload(value)
        except ValueError as error:
            raise ReportInputError(str(error)) from error
    if not isinstance(value, Mapping):
        raise ReportInputError("workload must be a workload name string or an object")
    name = value.get("name")
    if not isinstance(name, str) or not name.strip():
        raise ReportInputError("workload.name must be a non-empty string")
    description = value.get("description")
    if description is not None and not isinstance(description, str):
        raise ReportInputError("workload.description must be a string when supplied")
    try:
        workload = describe_workload(name, description)
    except ValueError as error:
        raise ReportInputError(str(error)) from error
    for timestamp_key in ("start_timestamp", "end_timestamp"):
        if timestamp_key in value:
            workload[timestamp_key] = _copy(value.get(timestamp_key))
    return workload


def _phase2_summary(evaluation: Mapping[str, Any]) -> dict[str, Any]:
    validation = evaluation.get("validation")
    validation = validation if isinstance(validation, Mapping) else {}
    normalized = evaluation.get("normalized_samples")
    normalized_samples = normalized if isinstance(normalized, list) else []
    return {
        "scope": evaluation.get("scope"),
        "read_only": evaluation.get("read_only"),
        "usb_only_eligibility_enforced": evaluation.get("usb_only_eligibility_enforced"),
        "hardware_validated": evaluation.get("hardware_validated"),
        "record_count": evaluation.get("record_count"),
        "normalized_sample_count": len(normalized_samples),
        "valid": validation.get("valid") is True,
        "sampling": _copy(validation.get("sampling")),
        "summary": _copy(validation.get("summary")),
        "issues": _copy(validation.get("issues", [])),
    }


def _merge_claim_findings(*groups: Any) -> tuple[ClaimFinding, ...]:
    merged: dict[tuple[str, str, str], ClaimFinding] = {}
    for group in groups:
        for finding in group or ():
            if not isinstance(finding, ClaimFinding):
                continue
            key = (finding.code, finding.path, str(finding.claim))
            merged.setdefault(key, finding)
    return tuple(merged[key] for key in sorted(merged))


def _raise_forbidden_claims(findings: tuple[ClaimFinding, ...], label: str) -> None:
    for finding in forbidden_claim_findings(findings):
        raise ReportInputError(f"{label}: {finding.message} at {finding.path}")


def _fixture_manifest(
    item: Mapping[str, Any],
    normalized_samples: list[dict[str, Any]],
    workload: dict[str, Any],
) -> dict[str, Any]:
    samples = _copy(normalized_samples)
    first_timestamp = (
        samples[0].get("timestamp")
        if samples and isinstance(samples[0], Mapping)
        else None
    )
    last_timestamp = (
        samples[-1].get("timestamp")
        if samples and isinstance(samples[-1], Mapping)
        else None
    )
    configuration: dict[str, Any] = {"telemetry_schema_version": 1}
    if "interval_seconds" in item and item.get("interval_seconds") is not None:
        configuration["telemetry_interval_seconds"] = _copy(item.get("interval_seconds"))
    manifest: dict[str, Any] = {
        "schema_version": 1,
        "run_id": _copy(item.get("run_id")),
        "state": "completed",
        "start_timestamp": first_timestamp,
        "end_timestamp": last_timestamp,
        "test_name": _copy(item.get("test_name")),
        "workload": _copy(workload),
        "initial_battery_state": (
            _copy(samples[0].get("battery"))
            if samples and isinstance(samples[0], Mapping)
            else None
        ),
        "final_battery_state": (
            _copy(samples[-1].get("battery"))
            if samples and isinstance(samples[-1], Mapping)
            else None
        ),
        "telemetry_samples": samples,
        "configuration": configuration,
        "data_errors": (
            _copy(item.get("data_errors")) if "data_errors" in item else []
        ),
    }
    if "description" in item:
        manifest["description"] = _copy(item.get("description"))
    if "environment" in item:
        manifest["environment"] = _copy(item.get("environment"))
    return manifest


def _prepare_fixture(
    item: Mapping[str, Any],
    *,
    label: str = "candidate",
    findings: tuple[ClaimFinding, ...] = (),
) -> PreparedEvidence:
    run_id = item.get("run_id")
    if not isinstance(run_id, str) or not run_id.strip():
        raise ReportInputError("run_id must be a non-empty string")
    test_name = item.get("test_name")
    if not isinstance(test_name, str) or not test_name.strip():
        raise ReportInputError("test_name must be a non-empty string")
    if "workload" not in item:
        raise ReportInputError("workload is required for a telemetry fixture wrapper")
    workload = _fixture_workload(item.get("workload"))
    records_value = item.get("records")
    if not isinstance(records_value, (list, tuple)):
        raise ReportInputError("records must be a list of raw telemetry record objects")
    raw_records = [_raw_record(record) for record in records_value]
    expected_interval = item.get("interval_seconds") if "interval_seconds" in item else None
    try:
        evaluation = evaluate_fixture_telemetry(
            raw_records, expected_interval_seconds=expected_interval
        )
    except (TypeError, ValueError, OverflowError) as error:
        raise ReportInputError(
            f"fixture telemetry evaluation failed: {type(error).__name__}: {error}"
        ) from error
    normalized = evaluation.get("normalized_samples")
    normalized_samples = normalized if isinstance(normalized, list) else []
    manifest = _fixture_manifest(item, normalized_samples, workload)
    sanitized_manifest, manifest_findings = sanitize_kernel_reported_claims(
        manifest, path=f"{label}.manifest"
    )
    trust = build_external_trust_summary(
        _merge_claim_findings(findings, manifest_findings),
        input_kind=INPUT_KIND_LINUX_TELEMETRY_FIXTURE,
    )
    phase2 = _phase2_summary(evaluation)
    return PreparedEvidence(
        input_kind=INPUT_KIND_LINUX_TELEMETRY_FIXTURE,
        manifest=sanitized_manifest,
        phase2_validation=phase2,
        phase2_valid=phase2["valid"] is True,
        provenance_trust=trust,
    )


def prepare_evidence(item: Any, *, label: str = "candidate") -> PreparedEvidence:
    """Prepare one explicit manifest or fixture wrapper without touching the host."""
    try:
        _validate_finite_evidence(item, label)
        input_kind = _detect_input_kind(item, label)
        findings = inspect_external_claims(item, path=label)
        _raise_forbidden_claims(findings, label)
        if input_kind == INPUT_KIND_BENCHMARK_MANIFEST:
            manifest = _copy(dict(item))
            manifest.pop("kind", None)
            sanitized_manifest, manifest_findings = sanitize_kernel_reported_claims(
                manifest, path=f"{label}.manifest"
            )
            trust = build_external_trust_summary(
                _merge_claim_findings(findings, manifest_findings),
                input_kind=INPUT_KIND_BENCHMARK_MANIFEST,
            )
            return PreparedEvidence(
                input_kind=INPUT_KIND_BENCHMARK_MANIFEST,
                manifest=sanitized_manifest,
                provenance_trust=trust,
            )
        return _prepare_fixture(item, label=label, findings=findings)
    except ReportInputError as error:
        message = str(error)
        if not message.startswith(f"{label}:"):
            message = f"{label}: {message}"
        return PreparedEvidence(
            input_kind=INPUT_KIND_INVALID,
            input_errors=(message,),
            provenance_trust=unavailable_trust_summary(message),
        )


def _parse_preferences(value: Any) -> UserPreferences:
    if value is None:
        return UserPreferences()
    if not isinstance(value, Mapping):
        raise ReportInputError("preferences must be an object")
    allowed = {
        "profile",
        "battery_saver_requested",
        "performance_requested",
        "requested_action",
    }
    unknown = sorted(str(key) for key in set(value) - allowed)
    if unknown:
        raise ReportInputError(
            "preferences contains unknown field(s): " + ", ".join(unknown)
        )
    kwargs: dict[str, Any] = {}
    if "profile" in value:
        if not isinstance(value.get("profile"), str):
            raise ReportInputError("preferences.profile must be a string")
        kwargs["profile"] = value.get("profile")
    for name in ("battery_saver_requested", "performance_requested"):
        if name in value:
            if not isinstance(value.get(name), bool):
                raise ReportInputError(f"preferences.{name} must be a boolean")
            kwargs[name] = value.get(name)
    if "requested_action" in value:
        requested = value.get("requested_action")
        if requested is not None and not isinstance(requested, str):
            raise ReportInputError(
                "preferences.requested_action must be a string or null"
            )
        kwargs["requested_action"] = requested
    preferences = UserPreferences(**kwargs)
    validate_preferences(preferences)
    return preferences


def _parse_constraints(value: Any) -> OperatingConstraints:
    if value is None:
        return OperatingConstraints()
    if not isinstance(value, Mapping):
        raise ReportInputError("constraints must be an object")
    allowed = {
        "supported_actions",
        "supported_profiles",
        "require_kernel_reported_for_safety",
        "performance_requires_high_evidence",
    }
    unknown = sorted(str(key) for key in set(value) - allowed)
    if unknown:
        raise ReportInputError(
            "constraints contains unknown field(s): " + ", ".join(unknown)
        )
    kwargs: dict[str, Any] = {}
    for name in ("supported_actions", "supported_profiles"):
        if name in value:
            raw = value.get(name)
            if not isinstance(raw, (list, tuple)) or any(
                not isinstance(item, str) for item in raw
            ):
                raise ReportInputError(
                    f"constraints.{name} must be a list of strings"
                )
            kwargs[name] = tuple(raw)
    for name in (
        "require_kernel_reported_for_safety",
        "performance_requires_high_evidence",
    ):
        if name in value:
            if not isinstance(value.get(name), bool):
                raise ReportInputError(f"constraints.{name} must be a boolean")
            kwargs[name] = value.get(name)
    constraints = OperatingConstraints(**kwargs)
    validate_constraints(constraints)
    return constraints


def _parse_numeric_dataclass(
    cls: type,
    value: Any,
    label: str,
    validator: Any = None,
) -> Any:
    if value is None:
        return cls()
    if not isinstance(value, Mapping):
        raise ReportInputError(f"{label} must be an object")
    field_defs = {field.name: field for field in fields(cls)}
    unknown = sorted(str(key) for key in set(value) - set(field_defs))
    if unknown:
        raise ReportInputError(
            f"{label} contains unknown field(s): " + ", ".join(unknown)
        )
    kwargs: dict[str, Any] = {}
    for name, raw in value.items():
        default = field_defs[name].default
        if isinstance(default, bool):
            if not isinstance(raw, bool):
                raise ReportInputError(f"{label}.{name} must be a boolean")
            kwargs[name] = raw
        elif isinstance(default, int):
            if isinstance(raw, bool) or not isinstance(raw, int):
                raise ReportInputError(f"{label}.{name} must be an integer")
            kwargs[name] = raw
        elif isinstance(default, float):
            kwargs[name] = _finite_float(raw, f"{label}.{name}")
        else:
            raise ReportInputError(
                f"{label}.{name} has an unsupported configuration type"
            )
    result = cls(**kwargs)
    if validator is not None:
        validator(result)
    return result


def _parse_baseline_requirements(value: Any) -> BaselineRequirements:
    if value is None:
        return BaselineRequirements()
    if not isinstance(value, Mapping):
        raise ReportInputError("baseline_requirements must be an object")
    field_defs = {field.name: field for field in fields(BaselineRequirements)}
    unknown = sorted(str(key) for key in set(value) - set(field_defs))
    if unknown:
        raise ReportInputError(
            "baseline_requirements contains unknown field(s): " + ", ".join(unknown)
        )
    kwargs: dict[str, Any] = {}
    tuple_fields = {
        "variability_metrics",
        "allowed_run_quality",
        "required_condition_fields",
    }
    for name, raw in value.items():
        if name == "condition_policy":
            kwargs[name] = _parse_numeric_dataclass(
                ConditionPolicy,
                raw,
                "baseline_requirements.condition_policy",
                validate_condition_policy,
            )
            continue
        if name in tuple_fields:
            if not isinstance(raw, (list, tuple)) or any(
                not isinstance(item, str) for item in raw
            ):
                raise ReportInputError(
                    f"baseline_requirements.{name} must be a list of strings"
                )
            kwargs[name] = tuple(raw)
            continue
        if name == "minimum_duration_seconds":
            if raw is None:
                kwargs[name] = None
            else:
                kwargs[name] = _nonnegative_number(
                    raw, "baseline_requirements.minimum_duration_seconds"
                )
            continue
        default = field_defs[name].default
        if isinstance(default, bool):
            if not isinstance(raw, bool):
                raise ReportInputError(
                    f"baseline_requirements.{name} must be a boolean"
                )
            kwargs[name] = raw
        elif isinstance(default, int):
            if isinstance(raw, bool) or not isinstance(raw, int):
                raise ReportInputError(
                    f"baseline_requirements.{name} must be an integer"
                )
            kwargs[name] = raw
        elif isinstance(default, float):
            kwargs[name] = _finite_float(raw, f"baseline_requirements.{name}")
        else:
            raise ReportInputError(
                f"baseline_requirements.{name} has an unsupported configuration type"
            )
    requirements = BaselineRequirements(**kwargs)
    validate_baseline_requirements(requirements)
    return requirements


def prepare_report_request(payload: Any) -> PreparedReportRequest:
    """Parse an explicit report request document without running any analysis."""
    preferences = UserPreferences()
    constraints = OperatingConstraints()
    requirements = BaselineRequirements()
    intelligence_thresholds = IntelligenceThresholds()
    policy_thresholds = PolicyThresholds()
    if not isinstance(payload, Mapping):
        return PreparedReportRequest(
            candidate=None,
            baseline_runs=(),
            preferences=preferences,
            constraints=constraints,
            requirements=requirements,
            intelligence_thresholds=intelligence_thresholds,
            policy_thresholds=policy_thresholds,
            request_errors=("request: report request must be a JSON object",),
        )

    errors: list[str] = []
    unknown = sorted(str(key) for key in set(payload) - _ALLOWED_REQUEST_KEYS)
    if unknown:
        errors.append(
            "request: unknown field(s): " + ", ".join(unknown)
        )
    if "schema_version" not in payload:
        errors.append("schema_version: required field is missing (expected 1)")
    else:
        schema_version = payload.get("schema_version")
        if (
            isinstance(schema_version, bool)
            or not isinstance(schema_version, int)
            or schema_version != REQUEST_SCHEMA_VERSION
        ):
            errors.append("schema_version: must be the integer 1")

    candidate: PreparedEvidence | None = None
    if "candidate" not in payload:
        errors.append("candidate: required field is missing")
    else:
        candidate = prepare_evidence(payload.get("candidate"), label="candidate")
        if candidate.input_errors:
            errors.extend(candidate.input_errors)

    baseline_runs: list[PreparedEvidence] = []
    if "baseline_runs" in payload:
        raw_baselines = payload.get("baseline_runs")
        if not isinstance(raw_baselines, list):
            errors.append("baseline_runs: must be a list of evidence objects")
        else:
            for index, raw in enumerate(raw_baselines):
                prepared = prepare_evidence(raw, label=f"baseline_runs[{index}]")
                baseline_runs.append(prepared)
                errors.extend(prepared.input_errors)

    def _parse_config(
        label: str,
        key: str,
        parser: Any,
        fallback: Any,
    ) -> Any:
        if key not in payload:
            return fallback
        try:
            return parser(payload.get(key))
        except ReportInputError as error:
            errors.append(f"{label}: {error}")
            return fallback

    preferences = _parse_config(
        "preferences", "preferences", _parse_preferences, preferences
    )
    constraints = _parse_config(
        "constraints", "constraints", _parse_constraints, constraints
    )
    requirements = _parse_config(
        "baseline_requirements",
        "baseline_requirements",
        _parse_baseline_requirements,
        requirements,
    )
    intelligence_thresholds = _parse_config(
        "intelligence_thresholds",
        "intelligence_thresholds",
        lambda value: _parse_numeric_dataclass(
            IntelligenceThresholds,
            value,
            "intelligence_thresholds",
            validate_intelligence_thresholds,
        ),
        intelligence_thresholds,
    )
    policy_thresholds = _parse_config(
        "policy_thresholds",
        "policy_thresholds",
        lambda value: _parse_numeric_dataclass(
            PolicyThresholds,
            value,
            "policy_thresholds",
            validate_policy_thresholds,
        ),
        policy_thresholds,
    )
    return PreparedReportRequest(
        candidate=candidate,
        baseline_runs=tuple(baseline_runs),
        preferences=preferences,
        constraints=constraints,
        requirements=requirements,
        intelligence_thresholds=intelligence_thresholds,
        policy_thresholds=policy_thresholds,
        request_errors=tuple(errors),
    )
