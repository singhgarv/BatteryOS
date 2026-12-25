"""Structured value models for the advisory Battery Intelligence Engine (Phase 5).

All models are immutable value objects. The engine is analysis-only: nothing
here reads hardware, executes commands, writes files, or changes power settings.
"""

from typing import Any

from dataclasses import dataclass

SCHEMA_VERSION = 1
SCOPE = "battery_intelligence_advisory_only"

INFO = "info"
WARNING = "warning"
CRITICAL = "critical"
SEVERITIES = (INFO, WARNING, CRITICAL)

CONFIDENCE_INSUFFICIENT = "insufficient"
CONFIDENCE_LOW = "low"
CONFIDENCE_MEDIUM = "medium"
CONFIDENCE_HIGH = "high"
CONFIDENCE_LEVELS = (
    CONFIDENCE_INSUFFICIENT,
    CONFIDENCE_LOW,
    CONFIDENCE_MEDIUM,
    CONFIDENCE_HIGH,
)

CATEGORY_PERFORMANCE = "performance"
CATEGORY_CONDITION = "condition"
CATEGORY_RUNTIME = "runtime"
CATEGORY_DATA_QUALITY = "data_quality"
CATEGORY_BASELINE = "baseline"
CATEGORY_PROVENANCE = "provenance"
CATEGORIES = (
    CATEGORY_PERFORMANCE,
    CATEGORY_CONDITION,
    CATEGORY_RUNTIME,
    CATEGORY_DATA_QUALITY,
    CATEGORY_BASELINE,
    CATEGORY_PROVENANCE,
)

PROVENANCE_SYNTHETIC = "synthetic_fixture"
PROVENANCE_KERNEL = "kernel_reported"
PROVENANCE_ESTIMATE = "calculated_estimate"
PROVENANCE_UNKNOWN = "unknown"
PROVENANCE_MIXED = "mixed"
PROVENANCE_UNAVAILABLE = "unavailable"

RUNTIME_ESTIMATED = "estimated"
RUNTIME_INSUFFICIENT = "insufficient_evidence"
RUNTIME_NOT_APPLICABLE = "not_applicable"
RUNTIME_IMPLAUSIBLE = "implausible_input"

OVERALL_INVALID = "invalid_telemetry"
OVERALL_INCONCLUSIVE = "inconclusive"
OVERALL_ATTENTION = "attention_recommended"
OVERALL_NORMAL = "no_concerns_detected"


@dataclass(frozen=True)
class EvidenceReference:
    """Traceable pointer to one supporting value used by an insight or anomaly."""

    source: str
    value: Any
    unit: Any = None
    provenance: str = PROVENANCE_UNKNOWN
    note: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "value": self.value,
            "unit": self.unit,
            "provenance": self.provenance,
            "note": self.note,
        }


@dataclass(frozen=True)
class BatteryPerformanceAssessment:
    """Structured interpretation of one validated benchmark run's metrics."""

    run_id: Any
    valid: bool
    validation_error_count: int
    validation_error_codes: tuple[str, ...]
    validation_warning_codes: tuple[str, ...]
    quality_overall: Any
    suitable_for_comparison: Any
    sampling_sufficient: Any
    sample_count: Any
    invalid_sample_count: Any
    duration_seconds: Any
    missing_data_percentage: Any
    average_power_w: Any
    power_value_class: str
    power_method: Any
    power_basis: str
    energy_change_wh: Any
    energy_change_class: str
    battery_percentage_point_change: Any
    average_cpu_utilization_percent: Any
    average_temperature_c: Any
    measurement_class: str
    conditions: dict[str, Any]
    diagnostics: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "valid": self.valid,
            "validation_error_count": self.validation_error_count,
            "validation_error_codes": list(self.validation_error_codes),
            "validation_warning_codes": list(self.validation_warning_codes),
            "quality_overall": self.quality_overall,
            "suitable_for_comparison": self.suitable_for_comparison,
            "sampling_sufficient": self.sampling_sufficient,
            "sample_count": self.sample_count,
            "invalid_sample_count": self.invalid_sample_count,
            "duration_seconds": self.duration_seconds,
            "missing_data_percentage": self.missing_data_percentage,
            "average_power_w": self.average_power_w,
            "power_value_class": self.power_value_class,
            "power_method": self.power_method,
            "power_basis": self.power_basis,
            "energy_change_wh": self.energy_change_wh,
            "energy_change_class": self.energy_change_class,
            "battery_percentage_point_change": self.battery_percentage_point_change,
            "average_cpu_utilization_percent": self.average_cpu_utilization_percent,
            "average_temperature_c": self.average_temperature_c,
            "measurement_class": self.measurement_class,
            "conditions": self.conditions,
            "diagnostics": self.diagnostics,
        }


@dataclass(frozen=True)
class ConditionAssessment:
    """Capacity/energy indicators derived from one battery state snapshot."""

    source: str
    measurement_class: str
    battery_level: Any
    battery_health: Any
    energy_now_wh: Any
    energy_full_wh: Any
    energy_design_wh: Any
    full_to_design_ratio: Any
    remaining_to_full_ratio: Any
    remaining_to_design_ratio: Any
    implied_health_percent: Any
    flags: tuple[str, ...]
    suspicious: bool
    confidence: str
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "measurement_class": self.measurement_class,
            "battery_level": self.battery_level,
            "battery_health": self.battery_health,
            "energy_now_wh": self.energy_now_wh,
            "energy_full_wh": self.energy_full_wh,
            "energy_design_wh": self.energy_design_wh,
            "full_to_design_ratio": self.full_to_design_ratio,
            "remaining_to_full_ratio": self.remaining_to_full_ratio,
            "remaining_to_design_ratio": self.remaining_to_design_ratio,
            "implied_health_percent": self.implied_health_percent,
            "flags": list(self.flags),
            "suspicious": self.suspicious,
            "confidence": self.confidence,
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True)
class RuntimeEstimate:
    """Estimated remaining runtime with explicit status, assumptions, and confidence."""

    status: str
    runtime_hours: Any
    energy_wh: Any
    power_w: Any
    energy_source: str
    power_source: str
    power_basis: str
    confidence: str
    assumptions: tuple[str, ...]
    limitations: tuple[str, ...]
    warnings: tuple[str, ...]
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "runtime_hours": self.runtime_hours,
            "energy_wh": self.energy_wh,
            "power_w": self.power_w,
            "energy_source": self.energy_source,
            "power_source": self.power_source,
            "power_basis": self.power_basis,
            "confidence": self.confidence,
            "assumptions": list(self.assumptions),
            "limitations": list(self.limitations),
            "warnings": list(self.warnings),
            "reasons": list(self.reasons),
        }


@dataclass(frozen=True)
class BatteryAnomaly:
    """One explainable anomaly signal with supporting evidence."""

    code: str
    category: str
    severity: str
    title: str
    explanation: str
    confidence: str
    evidence: tuple[EvidenceReference, ...]
    details: dict[str, Any]
    limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "explanation": self.explanation,
            "confidence": self.confidence,
            "evidence": [item.to_dict() for item in self.evidence],
            "details": self.details,
            "limitations": list(self.limitations),
        }


@dataclass(frozen=True)
class BatteryInsight:
    """Structured advisory insight, traceable to supporting data."""

    code: str
    category: str
    severity: str
    title: str
    explanation: str
    confidence: str
    evidence: tuple[EvidenceReference, ...]
    limitations: tuple[str, ...]
    recommendation: Any
    source_anomaly: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "category": self.category,
            "severity": self.severity,
            "title": self.title,
            "explanation": self.explanation,
            "confidence": self.confidence,
            "evidence": [item.to_dict() for item in self.evidence],
            "limitations": list(self.limitations),
            "recommendation": self.recommendation,
            "source_anomaly": self.source_anomaly,
        }


@dataclass(frozen=True)
class BatteryIntelligenceReport:
    """Deterministic advisory report for one analyzed run."""

    schema_version: int
    scope: str
    read_only: bool
    hardware_validated: bool
    hardware_observed: bool
    measurement_class: str
    run_id: Any
    overall_status: str
    evidence_quality: str
    assessment: Any
    conditions: tuple[ConditionAssessment, ...]
    primary_condition: Any
    runtime: RuntimeEstimate
    comparison: Any
    anomalies: tuple[BatteryAnomaly, ...]
    insights: tuple[BatteryInsight, ...]
    provenance: dict[str, Any]
    thresholds: dict[str, Any]
    known_limitations: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "scope": self.scope,
            "read_only": self.read_only,
            "hardware_validated": self.hardware_validated,
            "hardware_observed": self.hardware_observed,
            "measurement_class": self.measurement_class,
            "run_id": self.run_id,
            "overall_status": self.overall_status,
            "evidence_quality": self.evidence_quality,
            "assessment": self.assessment.to_dict()
            if hasattr(self.assessment, "to_dict")
            else self.assessment,
            "conditions": [item.to_dict() for item in self.conditions],
            "primary_condition": self.primary_condition.to_dict()
            if self.primary_condition is not None
            else None,
            "runtime": self.runtime.to_dict(),
            "comparison": self.comparison,
            "anomalies": [item.to_dict() for item in self.anomalies],
            "insights": [item.to_dict() for item in self.insights],
            "provenance": self.provenance,
            "thresholds": self.thresholds,
            "known_limitations": list(self.known_limitations),
        }
