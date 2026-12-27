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
]
