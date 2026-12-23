"""Pure validation for BatteryOS benchmark run manifests."""

from datetime import datetime, timezone
import math
from typing import Any
import uuid

SUPPORTED_SCHEMA_VERSIONS = {1}
TEMPERATURE_MIN_C = -40.0
TEMPERATURE_MAX_C = 150.0
REQUIRED_MANIFEST_FIELDS = (
    "schema_version",
    "run_id",
    "state",
    "start_timestamp",
    "test_name",
    "workload",
    "configuration",
    "telemetry_samples",
    "data_errors",
)
ENVIRONMENT_FIELDS = (
    "os_name",
    "os_release",
    "kernel_version",
    "architecture",
    "cpu_model",
    "memory_total_bytes",
    "battery_design_energy_wh_at_start",
    "battery_full_energy_wh_at_start",
    "screen_brightness_percent_at_start",
    "ac_connected_at_start",
    "network_state_at_start",
    "batteryos_version",
)
ENVIRONMENT_STRING_FIELDS = (
    "os_name",
    "os_release",
    "kernel_version",
    "architecture",
    "cpu_model",
    "batteryos_version",
)
ENVIRONMENT_BOOLEAN_FIELDS = ("ac_connected_at_start", "network_state_at_start")
ENVIRONMENT_ENERGY_FIELDS = (
    "battery_design_energy_wh_at_start",
    "battery_full_energy_wh_at_start",
)
BATTERY_ENERGY_FIELDS = (
    "energy_now_wh",
    "energy_full_wh",
    "energy_design_wh",
    "remaining_energy_wh",
)
BATTERY_POWER_FIELDS = ("power_w", "discharge_rate_w")
NESTED_BATTERY_ENERGY_FIELDS = (
    "remaining_energy_wh",
    "energy_now_wh",
    "energy_full_wh",
    "energy_design_wh",
    "energy_now_uwh",
    "energy_full_uwh",
    "energy_design_uwh",
)
NESTED_BATTERY_CHARGE_FIELDS = (
    "charge_now_uah",
    "charge_full_uah",
    "charge_design_uah",
)
NESTED_BATTERY_FINITE_FIELDS = (
    "voltage_v",
    "current_a",
    "voltage_uv",
    "current_ua",
    "power_uw",
)


def _issue(code: str, severity: str, path: str, message: str) -> dict[str, str]:
    return {"code": code, "severity": severity, "path": path, "message": message}


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except (OverflowError, ValueError, TypeError):
        return None
    return number if math.isfinite(number) else None


def _parse_timestamp(value: Any) -> tuple[datetime | None, bool]:
    if not isinstance(value, str) or not value:
        return None, False
    if "T" not in value and "t" not in value and " " not in value:
        return None, False
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        was_naive = parsed.tzinfo is None
        if was_naive:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc), was_naive
    except (ValueError, OverflowError, TypeError):
        return None, False


def _section(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        return {}
    section = value.get(name)
    return section if isinstance(section, dict) else {}


def _check_percentage(
    value: Any,
    path: str,
    label: str,
    issues: list[dict[str, str]],
) -> None:
    if value is None:
        return
    number = _number(value)
    if number is None:
        issues.append(_issue("measurement.invalid_number", "error", path, f"{label} must be a finite number"))
    elif not 0 <= number <= 100:
        issues.append(_issue("measurement.out_of_range", "error", path, f"{label} must be between 0 and 100"))


def _check_finite_number(
    value: Any,
    path: str,
    label: str,
    issues: list[dict[str, str]],
    *,
    code: str = "measurement.invalid_number",
) -> None:
    if value is None:
        return
    if _number(value) is None:
        issues.append(_issue(code, "error", path, f"{label} must be a finite number"))


def _check_nonnegative_number(
    value: Any,
    path: str,
    label: str,
    issues: list[dict[str, str]],
    *,
    code: str,
) -> None:
    if value is None:
        return
    number = _number(value)
    if number is None or number < 0:
        issues.append(_issue(code, "error", path, f"{label} must be a finite non-negative number"))


def _check_temperature(value: Any, path: str, issues: list[dict[str, str]]) -> None:
    if value is None:
        return
    number = _number(value)
    if number is None:
        issues.append(_issue("temperature.invalid_number", "error", path, "temperature must be a finite number"))
    elif not TEMPERATURE_MIN_C <= number <= TEMPERATURE_MAX_C:
        issues.append(
            _issue(
                "temperature.out_of_range",
                "error",
                path,
                f"temperature must be between {TEMPERATURE_MIN_C:g} and {TEMPERATURE_MAX_C:g} C",
            )
        )


def _check_nested_battery(
    battery: Any,
    path: str,
    issues: list[dict[str, str]],
) -> bool:
    if not isinstance(battery, dict):
        issues.append(_issue("battery.invalid_structure", "error", path, "battery entry must be an object"))
        return False

    structural_ok = True
    _check_percentage(battery.get("level"), f"{path}.level", "battery percentage", issues)
    _check_percentage(battery.get("health"), f"{path}.health", "battery health", issues)
    for field in NESTED_BATTERY_ENERGY_FIELDS:
        _check_nonnegative_number(
            battery.get(field),
            f"{path}.{field}",
            field,
            issues,
            code="energy.invalid",
        )
    for field in NESTED_BATTERY_CHARGE_FIELDS:
        _check_nonnegative_number(
            battery.get(field),
            f"{path}.{field}",
            field,
            issues,
            code="charge.invalid",
        )
    for field in BATTERY_POWER_FIELDS:
        _check_nonnegative_number(
            battery.get(field),
            f"{path}.{field}",
            field,
            issues,
            code="power.invalid",
        )
    for field in NESTED_BATTERY_FINITE_FIELDS:
        _check_finite_number(battery.get(field), f"{path}.{field}", field, issues)

    for field in ("name", "status"):
        value = battery.get(field)
        if value is not None and not isinstance(value, str):
            issues.append(_issue("battery.invalid_structure", "error", f"{path}.{field}", f"{field} must be a string"))
            structural_ok = False
    charging = battery.get("charging")
    if charging is not None and not isinstance(charging, bool):
        issues.append(
            _issue(
                "power_state.invalid",
                "warning",
                f"{path}.charging",
                "charging must be true, false, or null",
            )
        )
        structural_ok = False
    provenance = battery.get("measurement_provenance")
    if provenance is not None and not isinstance(provenance, dict):
        issues.append(
            _issue(
                "battery.invalid_structure",
                "error",
                f"{path}.measurement_provenance",
                "measurement_provenance must be an object",
            )
        )
        structural_ok = False
    return structural_ok


def _check_battery_state(
    battery: Any,
    path: str,
    issues: list[dict[str, str]],
) -> bool:
    if battery is None:
        return True
    if not isinstance(battery, dict):
        issues.append(_issue("battery.invalid_structure", "error", path, "battery state must be an object"))
        return False

    structural_ok = True
    _check_percentage(battery.get("battery_level"), f"{path}.battery_level", "battery percentage", issues)
    _check_percentage(battery.get("battery_health"), f"{path}.battery_health", "battery health", issues)
    for state_name in ("ac_connected", "charging"):
        value = battery.get(state_name)
        if value is not None and not isinstance(value, bool):
            issues.append(
                _issue(
                    "power_state.invalid",
                    "warning",
                    f"{path}.{state_name}",
                    f"{state_name} must be true, false, or null",
                )
            )
            structural_ok = False

    for field in BATTERY_ENERGY_FIELDS:
        _check_nonnegative_number(
            battery.get(field),
            f"{path}.{field}",
            field,
            issues,
            code="energy.invalid",
        )
    for field in BATTERY_POWER_FIELDS:
        _check_nonnegative_number(
            battery.get(field),
            f"{path}.{field}",
            field,
            issues,
            code="power.invalid",
        )
    for field in ("voltage_v", "current_a"):
        _check_finite_number(battery.get(field), f"{path}.{field}", field, issues)
    if "estimated_runtime_hours" in battery:
        _check_nonnegative_number(
            battery.get("estimated_runtime_hours"),
            f"{path}.estimated_runtime_hours",
            "estimated runtime hours",
            issues,
            code="runtime.invalid",
        )

    batteries = battery.get("batteries")
    if batteries is not None:
        if not isinstance(batteries, list):
            issues.append(
                _issue(
                    "battery.invalid_structure",
                    "error",
                    f"{path}.batteries",
                    "batteries must be a list",
                )
            )
            structural_ok = False
        else:
            for index, entry in enumerate(batteries):
                if not _check_nested_battery(entry, f"{path}.batteries[{index}]", issues):
                    structural_ok = False

    external_supplies = battery.get("external_power_supplies")
    if external_supplies is not None:
        if not isinstance(external_supplies, list):
            issues.append(
                _issue(
                    "battery.invalid_structure",
                    "error",
                    f"{path}.external_power_supplies",
                    "external_power_supplies must be a list",
                )
            )
            structural_ok = False
        else:
            for index, supply in enumerate(external_supplies):
                supply_path = f"{path}.external_power_supplies[{index}]"
                if not isinstance(supply, dict):
                    issues.append(
                        _issue(
                            "battery.invalid_structure",
                            "error",
                            supply_path,
                            "external power supply entry must be an object",
                        )
                    )
                    structural_ok = False
                    continue
                online = supply.get("online")
                if online is not None and not isinstance(online, bool):
                    issues.append(
                        _issue(
                            "power_state.invalid",
                            "warning",
                            f"{supply_path}.online",
                            "online must be true, false, or null",
                        )
                    )
                    structural_ok = False

    provenance = battery.get("measurement_provenance")
    if provenance is not None and not isinstance(provenance, dict):
        issues.append(
            _issue(
                "battery.invalid_structure",
                "error",
                f"{path}.measurement_provenance",
                "measurement_provenance must be an object",
            )
        )
        structural_ok = False
    return structural_ok


def _check_cpu(cpu: Any, path: str, issues: list[dict[str, str]]) -> bool:
    if cpu is None:
        return True
    if not isinstance(cpu, dict):
        issues.append(_issue("cpu.invalid_structure", "error", path, "CPU telemetry must be an object"))
        return False

    structural_ok = True
    _check_percentage(
        cpu.get("utilization_percent"),
        f"{path}.utilization_percent",
        "CPU utilization",
        issues,
    )
    per_core = cpu.get("per_core_utilization_percent")
    if per_core is not None:
        if not isinstance(per_core, dict):
            issues.append(
                _issue(
                    "cpu.invalid_structure",
                    "error",
                    f"{path}.per_core_utilization_percent",
                    "per-core utilization must be an object",
                )
            )
            structural_ok = False
        else:
            for core_name, value in per_core.items():
                _check_percentage(
                    value,
                    f"{path}.per_core_utilization_percent.{core_name}",
                    "CPU utilization",
                    issues,
                )

    load_average = cpu.get("load_average")
    if load_average is not None:
        if not isinstance(load_average, dict):
            issues.append(
                _issue("cpu.invalid_structure", "error", f"{path}.load_average", "load_average must be an object")
            )
            structural_ok = False
        else:
            for field in ("1m", "5m", "15m"):
                _check_nonnegative_number(
                    load_average.get(field),
                    f"{path}.load_average.{field}",
                    f"CPU load average {field}",
                    issues,
                    code="measurement.out_of_range",
                )

    frequency = cpu.get("frequency")
    if frequency is not None:
        if not isinstance(frequency, dict):
            issues.append(
                _issue("cpu.invalid_structure", "error", f"{path}.frequency", "frequency must be an object")
            )
            structural_ok = False
        else:
            for field in ("current_khz", "minimum_khz", "maximum_khz"):
                _check_nonnegative_number(
                    frequency.get(field),
                    f"{path}.frequency.{field}",
                    f"CPU frequency {field}",
                    issues,
                    code="measurement.out_of_range",
                )
            available = frequency.get("available_khz")
            if available is not None:
                if not isinstance(available, list):
                    issues.append(
                        _issue(
                            "cpu.invalid_structure",
                            "error",
                            f"{path}.frequency.available_khz",
                            "available_khz must be a list",
                        )
                    )
                    structural_ok = False
                else:
                    for index, value in enumerate(available):
                        _check_nonnegative_number(
                            value,
                            f"{path}.frequency.available_khz[{index}]",
                            "CPU available frequency",
                            issues,
                            code="measurement.out_of_range",
                        )
    return structural_ok


def _check_thermal(thermal: Any, path: str, issues: list[dict[str, str]]) -> bool:
    if thermal is None:
        return True
    if not isinstance(thermal, dict):
        issues.append(_issue("thermal.invalid_structure", "error", path, "thermal telemetry must be an object"))
        return False

    structural_ok = True
    _check_temperature(thermal.get("hottest_temperature_c"), f"{path}.hottest_temperature_c", issues)
    zones = thermal.get("zones")
    if zones is not None:
        if not isinstance(zones, list):
            issues.append(_issue("thermal.invalid_structure", "error", f"{path}.zones", "thermal zones must be a list"))
            structural_ok = False
        else:
            for zone_index, zone in enumerate(zones):
                zone_path = f"{path}.zones[{zone_index}]"
                if not isinstance(zone, dict):
                    issues.append(
                        _issue(
                            "thermal.invalid_structure",
                            "error",
                            zone_path,
                            "thermal zone must be an object",
                        )
                    )
                    structural_ok = False
                else:
                    _check_temperature(zone.get("temperature_c"), f"{zone_path}.temperature_c", issues)
    throttling = thermal.get("throttling")
    if throttling is not None and not isinstance(throttling, dict):
        issues.append(
            _issue("thermal.invalid_structure", "error", f"{path}.throttling", "throttling must be an object")
        )
        structural_ok = False
    return structural_ok


def _check_devices(devices: Any, path: str, issues: list[dict[str, str]]) -> bool:
    if devices is None:
        return True
    if not isinstance(devices, dict):
        issues.append(_issue("devices.invalid_structure", "error", path, "device telemetry must be an object"))
        return False

    structural_ok = True
    wifi = devices.get("wifi_connected")
    if wifi is not None and not isinstance(wifi, bool):
        issues.append(
            _issue(
                "devices.field_invalid",
                "warning",
                f"{path}.wifi_connected",
                "wifi_connected must be true, false, or null",
            )
        )
        structural_ok = False
    _check_percentage(devices.get("backlight_percent"), f"{path}.backlight_percent", "backlight percentage", issues)
    return structural_ok


def _check_sample(sample: Any, index: int, issues: list[dict[str, str]]) -> tuple[datetime | None, bool]:
    path = f"telemetry_samples[{index}]"
    if not isinstance(sample, dict):
        issues.append(_issue("sample.invalid_structure", "error", path, "sample must be an object"))
        return None, False

    structural_ok = True
    timestamp, naive = _parse_timestamp(sample.get("timestamp"))
    if timestamp is None:
        issues.append(
            _issue("timestamp.invalid", "error", f"{path}.timestamp", "sample timestamp is invalid or missing")
        )
        structural_ok = False
    elif naive:
        issues.append(_issue("timestamp.naive", "warning", f"{path}.timestamp", "naive timestamp treated as UTC"))

    if not _check_battery_state(sample.get("battery"), f"{path}.battery", issues):
        structural_ok = False
    if not _check_cpu(sample.get("cpu"), f"{path}.cpu", issues):
        structural_ok = False
    if not _check_thermal(sample.get("thermal"), f"{path}.thermal", issues):
        structural_ok = False
    if not _check_devices(sample.get("devices"), f"{path}.devices", issues):
        structural_ok = False

    errors = sample.get("errors")
    if errors is not None:
        if not isinstance(errors, list):
            issues.append(_issue("sample.errors_invalid", "warning", f"{path}.errors", "sample errors must be a list"))
            structural_ok = False
        else:
            for error_index, error in enumerate(errors):
                if isinstance(error, dict):
                    source = error.get("source")
                    detail = error.get("error")
                    message = f"{source}: {detail}" if source is not None or detail is not None else str(error)
                else:
                    message = str(error)
                issues.append(
                    _issue(
                        "sample.telemetry_error",
                        "warning",
                        f"{path}.errors[{error_index}]",
                        message,
                    )
                )
    return timestamp, structural_ok


def _check_energy_consistency(samples: list[Any], issues: list[dict[str, str]]) -> None:
    previous_energy: float | None = None
    previous_battery: dict[str, Any] = {}
    for index, sample in enumerate(samples):
        if not isinstance(sample, dict):
            previous_energy = None
            previous_battery = {}
            continue
        battery_value = sample.get("battery")
        if not isinstance(battery_value, dict):
            previous_energy = None
            previous_battery = {}
            continue
        battery = battery_value
        energy = _number(battery.get("energy_now_wh"))
        if energy is None:
            previous_energy = None
            previous_battery = {}
            continue
        if previous_energy is not None and energy > previous_energy:
            ac = battery.get("ac_connected")
            charging = battery.get("charging")
            if (
                ac is False
                and charging is False
                and previous_battery.get("ac_connected") is False
                and previous_battery.get("charging") is False
            ):
                issues.append(
                    _issue(
                        "energy.increased_while_discharging",
                        "warning",
                        f"telemetry_samples[{index}].battery.energy_now_wh",
                        "energy increased while consecutive samples reported battery operation and not charging",
                    )
                )
        previous_energy = energy
        previous_battery = battery


def _check_workload(workload: Any, issues: list[dict[str, str]]) -> None:
    if not isinstance(workload, dict):
        issues.append(_issue("workload.invalid_structure", "error", "workload", "workload must be an object"))
        return

    for field in ("name", "execution"):
        value = workload.get(field)
        if not isinstance(value, str):
            issues.append(
                _issue("workload.field_invalid", "error", f"workload.{field}", f"{field} must be a string")
            )
    description = workload.get("description")
    if description is not None and not isinstance(description, str):
        issues.append(
            _issue("workload.field_invalid", "error", "workload.description", "description must be a string")
        )

    start_timestamp: datetime | None = None
    end_timestamp: datetime | None = None
    for field in ("start_timestamp", "end_timestamp"):
        if field not in workload or workload.get(field) is None:
            continue
        timestamp, naive = _parse_timestamp(workload.get(field))
        if timestamp is None:
            issues.append(
                _issue("timestamp.invalid", "error", f"workload.{field}", f"workload {field} is invalid")
            )
        elif naive:
            issues.append(
                _issue(
                    "timestamp.naive",
                    "warning",
                    f"workload.{field}",
                    "naive timestamp treated as UTC",
                )
            )
        if field == "start_timestamp":
            start_timestamp = timestamp
        else:
            end_timestamp = timestamp
    if start_timestamp is not None and end_timestamp is not None and end_timestamp < start_timestamp:
        issues.append(
            _issue(
                "timestamp.order_invalid",
                "error",
                "workload.end_timestamp",
                "workload end timestamp precedes start timestamp",
            )
        )


def _check_configuration(configuration: Any, issues: list[dict[str, str]]) -> None:
    if not isinstance(configuration, dict):
        issues.append(
            _issue("configuration.invalid_structure", "error", "configuration", "configuration must be an object")
        )
        return

    if "telemetry_schema_version" in configuration:
        schema_version = configuration.get("telemetry_schema_version")
        if isinstance(schema_version, bool) or not isinstance(schema_version, int):
            issues.append(
                _issue(
                    "configuration.schema_invalid",
                    "error",
                    "configuration.telemetry_schema_version",
                    "telemetry_schema_version must be an integer",
                )
            )
        elif schema_version not in SUPPORTED_SCHEMA_VERSIONS:
            issues.append(
                _issue(
                    "configuration.schema_unsupported",
                    "error",
                    "configuration.telemetry_schema_version",
                    f"unsupported telemetry_schema_version: {schema_version}",
                )
            )

    if "telemetry_interval_seconds" in configuration:
        interval = configuration.get("telemetry_interval_seconds")
        number = _number(interval)
        if number is None or number <= 0:
            issues.append(
                _issue(
                    "configuration.interval_invalid",
                    "error",
                    "configuration.telemetry_interval_seconds",
                    "telemetry_interval_seconds must be a finite number greater than zero",
                )
            )


def _check_data_errors(data_errors: Any, issues: list[dict[str, str]]) -> None:
    if not isinstance(data_errors, list):
        issues.append(
            _issue("data_errors.invalid_structure", "error", "data_errors", "data_errors must be a list")
        )
        return
    for index, entry in enumerate(data_errors):
        if not isinstance(entry, dict):
            issues.append(
                _issue(
                    "data_errors.invalid_entry",
                    "error",
                    f"data_errors[{index}]",
                    "data_errors entries must be objects",
                )
            )


def _check_environment(environment: Any, present: bool, issues: list[dict[str, str]]) -> None:
    if not present or environment is None:
        issues.append(_issue("environment.missing", "warning", "environment", "environment metadata is missing"))
        return
    if not isinstance(environment, dict):
        issues.append(
            _issue("environment.invalid_structure", "error", "environment", "environment metadata must be an object")
        )
        return

    for field in ENVIRONMENT_FIELDS:
        value = environment.get(field)
        if field not in environment or value is None or value == "":
            issues.append(
                _issue(
                    "environment.missing_field",
                    "warning",
                    f"environment.{field}",
                    "environment metadata is unavailable",
                )
            )
            continue
        path = f"environment.{field}"
        if field in ENVIRONMENT_STRING_FIELDS:
            if not isinstance(value, str):
                issues.append(_issue("environment.field_invalid", "error", path, f"{field} must be a string"))
        elif field == "memory_total_bytes":
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                issues.append(
                    _issue(
                        "environment.field_invalid",
                        "error",
                        path,
                        "memory_total_bytes must be a non-negative integer",
                    )
                )
        elif field in ENVIRONMENT_ENERGY_FIELDS:
            number = _number(value)
            if number is None:
                issues.append(
                    _issue("environment.field_invalid", "error", path, f"{field} must be a finite number")
                )
            elif number < 0:
                issues.append(
                    _issue(
                        "environment.out_of_range",
                        "error",
                        path,
                        f"{field} must be non-negative",
                    )
                )
        elif field == "screen_brightness_percent_at_start":
            number = _number(value)
            if number is None:
                issues.append(
                    _issue(
                        "environment.field_invalid",
                        "error",
                        path,
                        "screen_brightness_percent_at_start must be a finite number",
                    )
                )
            elif not 0 <= number <= 100:
                issues.append(
                    _issue(
                        "environment.out_of_range",
                        "error",
                        path,
                        "screen_brightness_percent_at_start must be between 0 and 100",
                    )
                )
        elif field in ENVIRONMENT_BOOLEAN_FIELDS:
            if not isinstance(value, bool):
                issues.append(
                    _issue("environment.field_invalid", "error", path, f"{field} must be true, false, or null")
                )


def validate_run(run: dict[str, Any]) -> dict[str, Any]:
    """Validate a benchmark manifest without mutating it or accessing the host."""
    issues: list[dict[str, str]] = []
    if not isinstance(run, dict):
        issues.append(_issue("manifest.invalid_structure", "error", "run", "run must be an object"))
        return {
            "valid": False,
            "summary": {
                "sample_count": 0,
                "usable_sample_count": 0,
                "malformed_sample_count": 0,
                "error_count": 1,
                "warning_count": 0,
            },
            "issues": issues,
        }

    for field in REQUIRED_MANIFEST_FIELDS:
        if field not in run:
            issues.append(_issue("manifest.missing_field", "error", field, f"required field is missing: {field}"))

    schema_version = run.get("schema_version")
    if isinstance(schema_version, bool) or not isinstance(schema_version, int):
        issues.append(_issue("manifest.schema_invalid", "error", "schema_version", "schema_version must be an integer"))
    elif schema_version not in SUPPORTED_SCHEMA_VERSIONS:
        issues.append(_issue("manifest.schema_unsupported", "error", "schema_version", f"unsupported schema_version: {schema_version}"))

    for field in ("run_id", "state", "test_name"):
        if field in run and not isinstance(run.get(field), str):
            issues.append(_issue("manifest.field_invalid", "error", field, f"{field} must be a string"))
    description = run.get("description")
    if "description" in run and description is not None and not isinstance(description, str):
        issues.append(_issue("manifest.field_invalid", "error", "description", "description must be a string"))
    run_id = run.get("run_id")
    if isinstance(run_id, str):
        try:
            uuid.UUID(run_id)
        except (ValueError, AttributeError, TypeError):
            issues.append(_issue("manifest.run_id_invalid", "error", "run_id", "run_id must be a UUID"))

    start_timestamp: datetime | None = None
    if "start_timestamp" in run:
        start_timestamp, naive = _parse_timestamp(run.get("start_timestamp"))
        if start_timestamp is None:
            issues.append(_issue("timestamp.invalid", "error", "start_timestamp", "start_timestamp timestamp is invalid"))
        elif naive:
            issues.append(_issue("timestamp.naive", "warning", "start_timestamp", "naive timestamp treated as UTC"))
    end_timestamp: datetime | None = None
    if run.get("end_timestamp") is not None:
        end_timestamp, naive = _parse_timestamp(run.get("end_timestamp"))
        if end_timestamp is None:
            issues.append(_issue("timestamp.invalid", "error", "end_timestamp", "end_timestamp timestamp is invalid"))
        elif naive:
            issues.append(_issue("timestamp.naive", "warning", "end_timestamp", "naive timestamp treated as UTC"))
    if start_timestamp is not None and end_timestamp is not None and end_timestamp < start_timestamp:
        issues.append(
            _issue(
                "timestamp.order_invalid",
                "error",
                "end_timestamp",
                "end_timestamp precedes start_timestamp",
            )
        )

    if "workload" in run:
        _check_workload(run.get("workload"), issues)
    if "configuration" in run:
        _check_configuration(run.get("configuration"), issues)
    if "data_errors" in run:
        _check_data_errors(run.get("data_errors"), issues)
    if "initial_battery_state" in run and run.get("initial_battery_state") is not None:
        _check_battery_state(run.get("initial_battery_state"), "initial_battery_state", issues)
    if "final_battery_state" in run and run.get("final_battery_state") is not None:
        _check_battery_state(run.get("final_battery_state"), "final_battery_state", issues)

    samples = run.get("telemetry_samples")
    if not isinstance(samples, list):
        samples = []
        if "telemetry_samples" in run:
            issues.append(_issue("manifest.samples_invalid", "error", "telemetry_samples", "telemetry_samples must be a list"))

    sample_timestamps: list[tuple[int, datetime]] = []
    usable_sample_count = 0
    malformed_sample_count = 0
    for index, sample in enumerate(samples):
        timestamp, structural_ok = _check_sample(sample, index, issues)
        if timestamp is not None:
            sample_timestamps.append((index, timestamp))
        if timestamp is not None and structural_ok:
            usable_sample_count += 1
        else:
            malformed_sample_count += 1

    seen_timestamps: set[datetime] = set()
    previous_timestamp: datetime | None = None
    for index, timestamp in sample_timestamps:
        if timestamp in seen_timestamps:
            issues.append(_issue("timestamp.duplicate", "error", f"telemetry_samples[{index}].timestamp", "sample timestamp is duplicated"))
        if previous_timestamp is not None and timestamp < previous_timestamp:
            issues.append(_issue("timestamp.non_monotonic", "error", f"telemetry_samples[{index}].timestamp", "sample timestamps are not monotonic"))
        seen_timestamps.add(timestamp)
        previous_timestamp = timestamp

    _check_environment(run.get("environment"), "environment" in run, issues)
    _check_energy_consistency(samples, issues)
    error_count = sum(issue["severity"] == "error" for issue in issues)
    warning_count = sum(issue["severity"] == "warning" for issue in issues)
    summary = {
        "sample_count": len(samples),
        "usable_sample_count": usable_sample_count,
        "malformed_sample_count": malformed_sample_count,
        "error_count": error_count,
        "warning_count": warning_count,
    }
    return {"valid": error_count == 0, "summary": summary, "issues": issues}
