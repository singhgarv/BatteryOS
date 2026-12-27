"""Fixture-first consolidated reporting layer (R1).

This package composes the existing benchmark, telemetry validation, baseline,
intelligence, and advisory policy APIs into one deterministic report. It accepts
only explicitly supplied evidence and never accesses hardware, sysfs, procfs,
devices, legacy controls, or execution adapters. ``execution_performed`` is
always ``False``.
"""

from batteryos.reporting.inputs import (
    INPUT_KIND_BENCHMARK_MANIFEST,
    INPUT_KIND_INVALID,
    INPUT_KIND_LINUX_TELEMETRY_FIXTURE,
    ReportInputError,
    PreparedEvidence,
    PreparedReportRequest,
    prepare_evidence,
    prepare_report_request,
)
from batteryos.reporting.models import (
    PIPELINE_DEFERRED,
    PIPELINE_INVALID_INPUT,
    PIPELINE_PARTIAL,
    PIPELINE_STATUSES,
    PIPELINE_SUCCESSFUL,
    PIPELINE_UNAVAILABLE_EVIDENCE,
    REPORT_SCHEMA_VERSION,
    REPORT_SCOPE,
    BatteryOSReport,
)
from batteryos.reporting.pipeline import (
    GLOBAL_LIMITATIONS,
    analyze_report,
    analyze_trust_aware_report,
    build_report_from_request,
)
from batteryos.reporting.provenance_trust import (
    ATTESTATION_STATUS_UNAVAILABLE,
    TRUST_LEVEL_EXTERNAL_CLAIM,
    TRUST_LEVEL_TRUSTED_HOST_ATTESTATION,
    TRUST_LEVEL_VALIDATED_CLASSIFICATION,
    TRUST_LEVELS,
    build_external_trust_summary,
    inspect_external_claims,
    unavailable_trust_summary,
)
from batteryos.reporting.serialization import report_to_json
from batteryos.reporting.trust_aware_analysis import (
    ANALYSIS_BOUNDARY,
    AnalysisTrustState,
    TrustAwareBaselineResult,
    TrustAwareComparisonResult,
    TrustAwareIntelligenceResult,
    TrustAwarePolicyResult,
    TrustBoundaryError,
    analyze_trust_aware_battery_run,
    build_trust_aware_baseline_dataset,
    compare_trust_aware_run_to_baseline,
    evaluate_trust_aware_policy,
)
# R3.6 reporting exports are loaded lazily in __getattr__ below so importing
# this package during R2/R3 module initialization never introduces a cycle.

__all__ = [
    "ANALYSIS_BOUNDARY",
    "ATTESTATION_STATUS_UNAVAILABLE",
    "GLOBAL_LIMITATIONS",
    "TRUST_LEVELS",
    "TRUST_LEVEL_EXTERNAL_CLAIM",
    "TRUST_LEVEL_TRUSTED_HOST_ATTESTATION",
    "TRUST_LEVEL_VALIDATED_CLASSIFICATION",
    "AnalysisTrustState",
    "TrustAwareBaselineResult",
    "TrustAwareComparisonResult",
    "TrustAwareIntelligenceResult",
    "TrustAwarePolicyResult",
    "TrustBoundaryError",
    "analyze_trust_aware_battery_run",
    "analyze_trust_aware_report",
    "build_external_trust_summary",
    "build_trust_aware_baseline_dataset",
    "compare_trust_aware_run_to_baseline",
    "evaluate_trust_aware_policy",
    "inspect_external_claims",
    "unavailable_trust_summary",
    "INPUT_KIND_BENCHMARK_MANIFEST",
    "INPUT_KIND_INVALID",
    "INPUT_KIND_LINUX_TELEMETRY_FIXTURE",
    "PIPELINE_DEFERRED",
    "PIPELINE_INVALID_INPUT",
    "PIPELINE_PARTIAL",
    "PIPELINE_STATUSES",
    "PIPELINE_SUCCESSFUL",
    "PIPELINE_UNAVAILABLE_EVIDENCE",
    "REPORT_SCHEMA_VERSION",
    "REPORT_SCOPE",
    "BatteryOSReport",
    "PreparedEvidence",
    "PreparedReportRequest",
    "ReportInputError",
    "analyze_report",
    "build_report_from_request",
    "prepare_evidence",
    "prepare_report_request",
    "report_to_json",
    "R3_DATA_STATE_ABSENT",
    "R3_DATA_STATE_FAILED",
    "R3_DATA_STATE_INVALID",
    "R3_DATA_STATE_NOT_EXECUTED",
    "R3_DATA_STATE_REPORTED",
    "R3_DATA_STATE_UNAVAILABLE",
    "R3_DATA_STATES",
    "R3_OUTCOME_CANCELLED",
    "R3_OUTCOME_CLASSIFICATIONS",
    "R3_OUTCOME_COMPLETE_EVIDENCE_ISSUE",
    "R3_OUTCOME_COMPLETE_VALID",
    "R3_OUTCOME_DEADLINE_EXPIRED",
    "R3_OUTCOME_EMPTY",
    "R3_OUTCOME_FAILED",
    "R3_OUTCOME_INVALID_REPORT",
    "R3_OUTCOME_INVALID_SESSION",
    "R3_OUTCOME_PARTIAL",
    "R3_REPORT_KIND",
    "R3_REPORT_SCHEMA_VERSION",
    "R3_REPORT_STATUS_INVALID",
    "R3_REPORT_STATUS_VALID",
    "R3_REPORT_STATUSES",
    "R3_VALIDATION_CLASSIFICATIONS",
    "R3_VALIDATION_FORGED_TRUST_CLAIM",
    "R3_VALIDATION_INVALID",
    "R3_VALIDATION_RESOURCE_LIMIT",
    "R3_VALIDATION_TAMPERED",
    "R3_VALIDATION_VALID",
    "R3AcquisitionReport",
    "R3ClaimReference",
    "R3EvidenceSummary",
    "R3MeasurementSummary",
    "R3PolicyDecisionSummary",
    "R3PolicySummary",
    "R3ReportLimitError",
    "R3ReportLimits",
    "R3ReportValidationResult",
    "R3SessionOutcomeSummary",
    "R3SessionSummary",
    "build_r3_acquisition_report",
    "canonical_r3_report_text",
    "compute_r3_report_digest",
    "r3_acquisition_report_from_json",
    "r3_acquisition_report_to_json",
    "r3_report_id_for_digest",
    "r3_report_validation_result_to_json",
    "seal_r3_acquisition_report",
    "validate_r3_acquisition_report",
    "validate_r3_acquisition_report_json",
]


def __getattr__(name: str):
    if name in __all__:
        from importlib import import_module

        for submodule in (
            "r3_models",
            "r3_canonical",
            "r3_bridge",
            "r3_serialization",
            "r3_validation",
        ):
            module = import_module(f"batteryos.reporting.{submodule}")
            if hasattr(module, name):
                value = getattr(module, name)
                globals()[name] = value
                return value
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
