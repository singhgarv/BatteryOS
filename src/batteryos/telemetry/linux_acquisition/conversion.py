"""Attribute text parsing and unit conversion with preserved metadata (Phase 4).

Conversions never invent values: malformed text is invalid, states such as
"Unknown" are unavailable, and every converted value keeps its raw text, raw
numeric value, declared units, divisor, and conversion method.
"""

from dataclasses import dataclass
import math
import re
from typing import Any

from batteryos.telemetry.linux_validation.model import INVALID, UNAVAILABLE, VALID
from batteryos.telemetry.linux_acquisition.mapping import FieldMapping

_PLAIN_DECIMAL = re.compile(r"^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$")


@dataclass(frozen=True)
class ConversionResult:
    """Outcome of interpreting one raw attribute value."""

    state: str
    value: Any = None
    metadata: dict[str, Any] | None = None
    code: str | None = None
    message: str | None = None


def parse_numeric_text(text: Any) -> tuple[str, float | None, str | None]:
    """Parse plain decimal attribute text; exponents, hex, and words are invalid."""
    if not isinstance(text, str):
        return INVALID, None, "attribute value is not text"
    stripped = text.strip()
    if not stripped:
        return UNAVAILABLE, None, None
    if _PLAIN_DECIMAL.match(stripped) is None:
        return INVALID, None, f"value {stripped[:40]!r} is not a plain decimal number"
    try:
        number = float(stripped)
    except (OverflowError, ValueError):
        return INVALID, None, "value could not be represented as a finite number"
    if not math.isfinite(number):
        return INVALID, None, "value is not finite"
    return VALID, number, None


def _numeric_metadata(
    mapping: FieldMapping,
    text: Any,
    raw_value: float,
    converted: float,
) -> dict[str, Any]:
    divisor = float(mapping.divisor)
    if mapping.absolute:
        conversion = "absolute_divide_by" if divisor != 1.0 else "absolute_identity"
    else:
        conversion = "divide_by" if divisor != 1.0 else "identity"
    return {
        "logical_attribute": mapping.logical_attribute,
        "source_unit": mapping.source_unit,
        "target_unit": mapping.target_unit,
        "raw_text": text,
        "raw_value": raw_value,
        "divisor": divisor,
        "absolute": bool(mapping.absolute),
        "converted_value": converted,
        "conversion": conversion,
    }


def convert_attribute_value(mapping: FieldMapping, text: Any) -> ConversionResult:
    """Convert raw attribute text according to a validated mapping."""
    kind = mapping.kind
    if kind == "text":
        if not isinstance(text, str):
            return ConversionResult(
                INVALID, None, None, "attribute.invalid_value", "attribute value is not text"
            )
        stripped = text.strip()
        if not stripped:
            return ConversionResult(UNAVAILABLE)
        metadata = {
            "logical_attribute": mapping.logical_attribute,
            "raw_text": text,
            "converted_value": stripped,
            "conversion": "identity_text",
        }
        return ConversionResult(VALID, stripped, metadata)

    if kind == "number":
        state, number, reason = parse_numeric_text(text)
        if state == UNAVAILABLE:
            return ConversionResult(UNAVAILABLE)
        if state == INVALID or number is None:
            return ConversionResult(
                INVALID,
                None,
                None,
                "attribute.invalid_value",
                reason or "attribute value is invalid",
            )
        divisor = float(mapping.divisor)
        try:
            converted = number / divisor
            if mapping.absolute:
                converted = abs(converted)
        except (OverflowError, ZeroDivisionError):
            converted = math.inf
        if not math.isfinite(converted):
            return ConversionResult(
                INVALID,
                None,
                None,
                "attribute.invalid_value",
                "converted value is not finite",
            )
        metadata = _numeric_metadata(mapping, text, number, converted)
        return ConversionResult(VALID, converted, metadata)

    # flag / status mappings
    if not isinstance(text, str):
        return ConversionResult(
            INVALID, None, None, "attribute.invalid_value", "attribute value is not text"
        )
    stripped = text.strip()
    if not stripped:
        return ConversionResult(UNAVAILABLE)
    folded = stripped.casefold()
    unavailable_values = {
        str(value).strip().casefold() for value in mapping.unavailable_values
    }
    if folded in unavailable_values:
        return ConversionResult(
            UNAVAILABLE,
            None,
            {
                "logical_attribute": mapping.logical_attribute,
                "raw_text": text,
                "normalized_text": folded,
                "conversion": f"{kind}_unavailable",
            },
        )
    for key, mapped in mapping.value_map.items():
        if (
            isinstance(key, str)
            and key.strip().casefold() == folded
            and isinstance(mapped, bool)
        ):
            metadata = {
                "logical_attribute": mapping.logical_attribute,
                "raw_text": text,
                "normalized_text": folded,
                "mapped_value": mapped,
                "conversion": f"{kind}_value_map",
            }
            return ConversionResult(VALID, mapped, metadata)
    return ConversionResult(
        INVALID,
        None,
        None,
        "attribute.unmapped_value",
        f"value {stripped[:40]!r} is not a recognized {mapping.field} state",
    )


def derive_power_from_voltage_current(voltage_v: Any, current_a: Any) -> ConversionResult:
    """Estimate power from voltage and current; always labelled as an estimate."""
    for value in (voltage_v, current_a):
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return ConversionResult(
                INVALID,
                None,
                None,
                "observation.derivation_failed",
                "derived power requires finite numeric voltage and current",
            )
        if not math.isfinite(float(value)):
            return ConversionResult(
                INVALID,
                None,
                None,
                "observation.derivation_failed",
                "derived power requires finite numeric voltage and current",
            )
    product = float(voltage_v) * float(current_a)
    if not math.isfinite(product):
        return ConversionResult(
            INVALID,
            None,
            None,
            "observation.derivation_failed",
            "derived power is not finite",
        )
    value = abs(product)
    metadata = {
        "derived": True,
        "method": "voltage_times_current_magnitude",
        "source_fields": ["voltage_v", "current_a"],
        "source_values": {"voltage_v": float(voltage_v), "current_a": float(current_a)},
        "converted_value": value,
        "conversion": "derived_product",
    }
    return ConversionResult(VALID, value, metadata)
