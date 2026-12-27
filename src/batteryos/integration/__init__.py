"""Fixture-only Linux capture bundle integration layer (R2.1).

This package defines a versioned fixture-only boundary between future
multi-source Linux acquisition and the existing Phase 2–6 and R1/R1.1
analysis/reporting pipeline. It performs no live host collection, hardware
access, filesystem discovery, subprocess execution, or control action.
"""

from batteryos.integration.canonical_evaluation import (
    CANONICAL_BOUNDARY,
    CANONICAL_EVALUATION_KIND,
    CANONICAL_SCHEMA_VERSION,
    CanonicalEvaluationResult,
    CanonicalRecordEvaluation,
    CanonicalSourceEvaluation,
    canonical_result_to_json,
    evaluate_canonical_capture,
    evaluate_transport_neutral_capture,
)
from batteryos.integration.models import (
    CAPTURE_KIND,
    CAPTURE_STATUSES,
    FIXTURE_ORIGINS,
    FIXTURE_PROVENANCE,
    ISSUE_SEVERITIES,
    ORIGINS,
    PROVENANCE_VALUES,
    RECORD_STATUSES,
    SCHEMA_VERSION,
    SOURCE_ROLES,
    SOURCE_STATUSES,
    CaptureBridgeResult,
    CaptureBundle,
    CapturePhase2Result,
    CaptureRecord,
    CaptureSource,
    CaptureValidationResult,
)
from batteryos.integration.phase2_adapter import (
    BACKEND as PHASE2_ADAPTER_BACKEND,
    PHASE2_PROVENANCE,
    adapt_capture_to_phase2,
)
from batteryos.integration.report_bridge import (
    BRIDGE_LIMITATIONS,
    adapt_capture_to_report,
    bridge_capture_to_report,
)
from batteryos.integration.serialization import (
    capture_bundle_to_json,
    capture_to_json,
)
from batteryos.integration.validation import (
    classify_capture_provenance,
    capture_bundle_from_dict,
    validate_capture_bundle,
)

__all__ = [
    "BRIDGE_LIMITATIONS",
    "CANONICAL_BOUNDARY",
    "CANONICAL_EVALUATION_KIND",
    "CANONICAL_SCHEMA_VERSION",
    "CAPTURE_KIND",
    "CAPTURE_STATUSES",
    "FIXTURE_ORIGINS",
    "FIXTURE_PROVENANCE",
    "ISSUE_SEVERITIES",
    "ORIGINS",
    "PHASE2_ADAPTER_BACKEND",
    "PHASE2_PROVENANCE",
    "PROVENANCE_VALUES",
    "RECORD_STATUSES",
    "SCHEMA_VERSION",
    "SOURCE_ROLES",
    "SOURCE_STATUSES",
    "CaptureBridgeResult",
    "CanonicalEvaluationResult",
    "CanonicalRecordEvaluation",
    "CanonicalSourceEvaluation",
    "CaptureBundle",
    "CapturePhase2Result",
    "CaptureRecord",
    "CaptureSource",
    "CaptureValidationResult",
    "adapt_capture_to_phase2",
    "adapt_capture_to_report",
    "bridge_capture_to_report",
    "capture_bundle_from_dict",
    "capture_bundle_to_json",
    "canonical_result_to_json",
    "capture_to_json",
    "classify_capture_provenance",
    "evaluate_canonical_capture",
    "evaluate_transport_neutral_capture",
    "validate_capture_bundle",
]
