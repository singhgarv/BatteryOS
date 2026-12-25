"""Configurable attribute mappings and unit conversion metadata (Phase 4).

Each mapping declares the logical source attribute, the target Phase 2 field,
the declared source/target units, the conversion factor, and how non-numeric
values are interpreted. Defaults follow common Linux ``power_supply`` class
conventions; they are written contracts, not assumptions about a specific
device. Unknown unit pairs are accepted only with an explicit divisor and are
flagged as unverified conversions.
"""

from collections.abc import Mapping
from dataclasses import dataclass, field
import math
from typing import Any

from batteryos.telemetry.linux_validation.model import TelemetryIssue
from batteryos.telemetry.linux_validation.parser import FIELD_SPECS

# Known (source_unit, target_unit) -> divisor pairs. Declared divisors that
# contradict a known pair are rejected; see validate_mappings().
KNOWN_UNIT_DIVISORS: dict[tuple[str, str], float] = {
    ("percent", "percent"): 1.0,
    ("unitless", "unitless"): 1.0,
    ("microvolt", "V"): 1_000_000.0,
    ("millivolt", "V"): 1_000.0,
    ("volt", "V"): 1.0,
    ("microampere", "A"): 1_000_000.0,
    ("milliampere", "A"): 1_000.0,
    ("ampere", "A"): 1.0,
    ("microwatt", "W"): 1_000_000.0,
    ("milliwatt", "W"): 1_000.0,
    ("watt", "W"): 1.0,
    ("microwatt_hour", "Wh"): 1_000_000.0,
    ("milliwatt_hour", "Wh"): 1_000.0,
    ("watt_hour", "Wh"): 1.0,
    ("tenth_degree_celsius", "C"): 10.0,
    ("degree_celsius", "C"): 1.0,
    ("millidegree_celsius", "C"): 1_000.0,
    ("microampere_hour", "microampere_hour"): 1.0,
    ("milliampere_hour", "microampere_hour"): 1_000.0,
}

MAPPING_KINDS = ("number", "flag", "status", "text")
FLAG_LIKE_TARGETS = ("flag", "status")


@dataclass(frozen=True)
class FieldMapping:
    """One declared mapping from a logical attribute to a measured field."""

    field: str
    logical_attribute: str
    kind: str = "number"
    source_unit: str = "unitless"
    target_unit: str = "unitless"
    divisor: float = 1.0
    absolute: bool = False
    value_map: Mapping[str, bool] = field(default_factory=dict)
    unavailable_values: tuple[str, ...] = ("unknown",)


# Default mappings for an explicitly configured USB battery source. Each entry
# uses a logical attribute name that the source configuration must map to a
# validated relative path inside the approved source root.
DEFAULT_FIELD_MAPPINGS: dict[str, FieldMapping] = {
    "battery_percent": FieldMapping(
        "battery_percent", "capacity", source_unit="percent", target_unit="percent"
    ),
    "energy_now_wh": FieldMapping(
        "energy_now_wh",
        "energy_now",
        source_unit="microwatt_hour",
        target_unit="Wh",
        divisor=1_000_000.0,
    ),
    "energy_full_wh": FieldMapping(
        "energy_full_wh",
        "energy_full",
        source_unit="microwatt_hour",
        target_unit="Wh",
        divisor=1_000_000.0,
    ),
    "energy_design_wh": FieldMapping(
        "energy_design_wh",
        "energy_design",
        source_unit="microwatt_hour",
        target_unit="Wh",
        divisor=1_000_000.0,
    ),
    "voltage_v": FieldMapping(
        "voltage_v",
        "voltage_now",
        source_unit="microvolt",
        target_unit="V",
        divisor=1_000_000.0,
    ),
    "current_a": FieldMapping(
        "current_a",
        "current_now",
        source_unit="microampere",
        target_unit="A",
        divisor=1_000_000.0,
        absolute=True,
    ),
    "power_w": FieldMapping(
        "power_w",
        "power_now",
        source_unit="microwatt",
        target_unit="W",
        divisor=1_000_000.0,
    ),
    "temperature_c": FieldMapping(
        "temperature_c",
        "temp",
        source_unit="tenth_degree_celsius",
        target_unit="C",
        divisor=10.0,
    ),
    "charging": FieldMapping(
        "charging",
        "status",
        kind="status",
        value_map={
            "charging": True,
            "discharging": False,
            "full": False,
            "not charging": False,
        },
    ),
    "ac_connected": FieldMapping(
        "ac_connected",
        "ac_online",
        kind="flag",
        value_map={"1": True, "0": False},
    ),
}

# Supplementary observations are preserved with metadata for reporting and
# traceability, but are not part of the Phase 2 measurement schema. They never
# feed Phase 2 normalization.
DEFAULT_SUPPLEMENTARY_MAPPINGS: dict[str, FieldMapping] = {
    "charge_now_uah": FieldMapping(
        "charge_now_uah",
        "charge_now",
        source_unit="microampere_hour",
        target_unit="microampere_hour",
    ),
    "charge_full_uah": FieldMapping(
        "charge_full_uah",
        "charge_full",
        source_unit="microampere_hour",
        target_unit="microampere_hour",
    ),
    "charge_design_uah": FieldMapping(
        "charge_design_uah",
        "charge_design",
        source_unit="microampere_hour",
        target_unit="microampere_hour",
    ),
    "status_text": FieldMapping("status_text", "status", kind="text"),
}


def resolve_mappings(
    field_overrides: Any = None,
    supplementary_overrides: Any = None,
) -> tuple[dict[str, FieldMapping], dict[str, FieldMapping], list[TelemetryIssue]]:
    """Merge defaults with explicit overrides; a ``None`` value removes a mapping."""
    issues: list[TelemetryIssue] = []
    field_mappings = dict(DEFAULT_FIELD_MAPPINGS)
    supplementary_mappings = dict(DEFAULT_SUPPLEMENTARY_MAPPINGS)

    def _apply(target: dict[str, FieldMapping], overrides: Any, label: str) -> None:
        if overrides is None:
            return
        if not isinstance(overrides, Mapping):
            issues.append(
                TelemetryIssue(
                    "mapping.invalid_structure",
                    "error",
                    label,
                    f"{label} must be a mapping of names to FieldMapping values or null",
                )
            )
            return
        for name, mapping in overrides.items():
            if mapping is None:
                target.pop(name, None)
            elif not isinstance(mapping, FieldMapping):
                issues.append(
                    TelemetryIssue(
                        "mapping.invalid_structure",
                        "error",
                        f"{label}.{name}",
                        "mapping override must be a FieldMapping or null",
                    )
                )
            elif name != mapping.field:
                issues.append(
                    TelemetryIssue(
                        "mapping.invalid_key",
                        "error",
                        f"{label}.{name}",
                        f"mapping key {name!r} must match mapping.field {mapping.field!r}",
                    )
                )
            else:
                target[name] = mapping

    _apply(field_mappings, field_overrides, "field_mapping")
    _apply(supplementary_mappings, supplementary_overrides, "supplementary_mapping")
    return field_mappings, supplementary_mappings, issues


def _mapping_issues(
    mapping: Any, *, phase2_target: bool, name: str
) -> list[TelemetryIssue]:
    path = f"field_mapping.{name}"
    if not isinstance(mapping, FieldMapping):
        return [
            TelemetryIssue(
                "mapping.invalid_structure", "error", path, "mapping must be a FieldMapping"
            )
        ]
    issues: list[TelemetryIssue] = []
    if not isinstance(mapping.logical_attribute, str) or not mapping.logical_attribute.strip():
        issues.append(
            TelemetryIssue(
                "mapping.invalid_attribute",
                "error",
                path,
                "logical_attribute must be a non-empty string",
            )
        )
    if mapping.kind not in MAPPING_KINDS:
        issues.append(
            TelemetryIssue(
                "mapping.invalid_kind", "error", path, f"unsupported mapping kind {mapping.kind!r}"
            )
        )
        return issues

    if phase2_target:
        spec = FIELD_SPECS.get(mapping.field)
        if spec is None:
            issues.append(
                TelemetryIssue(
                    "mapping.invalid_target",
                    "error",
                    path,
                    f"target field {mapping.field!r} is not a Phase 2 measurement field",
                )
            )
        elif spec["kind"] == "number" and mapping.kind != "number":
            issues.append(
                TelemetryIssue(
                    "mapping.invalid_kind",
                    "error",
                    path,
                    f"numeric field {mapping.field!r} requires a 'number' mapping",
                )
            )
        elif spec["kind"] == "boolean" and mapping.kind not in FLAG_LIKE_TARGETS:
            issues.append(
                TelemetryIssue(
                    "mapping.invalid_kind",
                    "error",
                    path,
                    f"boolean field {mapping.field!r} requires a flag or status mapping",
                )
            )
    elif mapping.kind in FLAG_LIKE_TARGETS:
        issues.append(
            TelemetryIssue(
                "mapping.invalid_kind",
                "error",
                path,
                "supplementary mappings support only number or text kinds",
            )
        )

    if mapping.kind == "number":
        divisor = mapping.divisor
        if (
            isinstance(divisor, bool)
            or not isinstance(divisor, (int, float))
            or not math.isfinite(float(divisor))
            or float(divisor) <= 0
        ):
            issues.append(
                TelemetryIssue(
                    "mapping.invalid_conversion",
                    "error",
                    path,
                    "divisor must be a finite positive number",
                )
            )
        else:
            expected = KNOWN_UNIT_DIVISORS.get((mapping.source_unit, mapping.target_unit))
            if expected is None:
                issues.append(
                    TelemetryIssue(
                        "mapping.conversion_unverified",
                        "warning",
                        path,
                        f"unit pair {mapping.source_unit!r} -> {mapping.target_unit!r} "
                        f"has no known conversion; declared divisor {float(divisor):g} "
                        "is used as supplied",
                    )
                )
            elif not math.isclose(float(divisor), expected):
                issues.append(
                    TelemetryIssue(
                        "mapping.invalid_conversion",
                        "error",
                        path,
                        f"unit pair {mapping.source_unit!r} -> {mapping.target_unit!r} "
                        f"requires divisor {expected:g}, got {float(divisor):g}",
                    )
                )
    elif mapping.kind in FLAG_LIKE_TARGETS:
        value_map = mapping.value_map
        if not isinstance(value_map, Mapping) or not value_map:
            issues.append(
                TelemetryIssue(
                    "mapping.invalid_value_map",
                    "error",
                    path,
                    "flag/status mappings require a non-empty value_map",
                )
            )
        else:
            for key, value in value_map.items():
                if not isinstance(key, str) or not key.strip() or not isinstance(value, bool):
                    issues.append(
                        TelemetryIssue(
                            "mapping.invalid_value_map",
                            "error",
                            path,
                            "value_map keys must be non-empty strings and values must be booleans",
                        )
                    )
                    break

    unavailable = mapping.unavailable_values
    if not isinstance(unavailable, tuple) or any(
        not isinstance(value, str) for value in unavailable
    ):
        issues.append(
            TelemetryIssue(
                "mapping.invalid_value_map",
                "error",
                path,
                "unavailable_values must be a tuple of strings",
            )
        )
    return issues


def validate_mappings(
    field_mappings: Mapping[str, Any],
    supplementary_mappings: Mapping[str, Any],
) -> list[TelemetryIssue]:
    """Validate all resolved mappings deterministically."""
    issues: list[TelemetryIssue] = []
    for name in sorted(field_mappings):
        issues.extend(_mapping_issues(field_mappings[name], phase2_target=True, name=name))
    for name in sorted(supplementary_mappings):
        issues.extend(
            _mapping_issues(supplementary_mappings[name], phase2_target=False, name=name)
        )
    return issues
