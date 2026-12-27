"""R3.1 transport-neutral acquisition contracts (fixture-only, no live access).

This package defines immutable, versioned source/device/session/measurement
contracts, strict validation, and deterministic JSON serialization. It performs
no filesystem, device, hardware, network, subprocess, or legacy-acquisition
work and never mints trusted host observation.
"""

from batteryos.acquisition_contract.models import (
    ACQUISITION_CONTRACT_KIND,
    ACQUISITION_SCHEMA_VERSION,
    ACQUISITION_SESSION_KIND,
    FRESHNESS_STATUSES,
    MEASUREMENT_STATUSES,
    ORIGINS,
    PROVENANCE_VALUES,
    SOURCE_ROLES,
    SOURCE_STATUSES,
    SESSION_STATUSES,
    UNVERIFIED_PROVENANCE_NOTE,
    AcquisitionContractValidationResult,
    AcquisitionDeviceIdentity,
    AcquisitionFreshness,
    AcquisitionMeasurement,
    AcquisitionSession,
    AcquisitionSessionIdentity,
    AcquisitionSessionValidationResult,
    AcquisitionSourceIdentity,
    AcquisitionValidationResult,
)
from batteryos.acquisition_contract.serialization import (
    acquisition_contract_from_json,
    acquisition_contract_to_json,
    acquisition_session_from_json,
    acquisition_session_to_json,
    validate_acquisition_session_json,
)
from batteryos.acquisition_contract.validation import (
    acquisition_session_from_dict,
    validate_acquisition_contract,
    validate_acquisition_session,
)

__all__ = [
    "ACQUISITION_CONTRACT_KIND",
    "ACQUISITION_SCHEMA_VERSION",
    "ACQUISITION_SESSION_KIND",
    "FRESHNESS_STATUSES",
    "MEASUREMENT_STATUSES",
    "ORIGINS",
    "PROVENANCE_VALUES",
    "SOURCE_ROLES",
    "SOURCE_STATUSES",
    "SESSION_STATUSES",
    "UNVERIFIED_PROVENANCE_NOTE",
    "AcquisitionContractValidationResult",
    "AcquisitionDeviceIdentity",
    "AcquisitionFreshness",
    "AcquisitionMeasurement",
    "AcquisitionSession",
    "AcquisitionSessionIdentity",
    "AcquisitionSessionValidationResult",
    "AcquisitionSourceIdentity",
    "AcquisitionValidationResult",
    "acquisition_contract_from_json",
    "acquisition_contract_to_json",
    "acquisition_session_from_dict",
    "acquisition_session_from_json",
    "acquisition_session_to_json",
    "validate_acquisition_contract",
    "validate_acquisition_session",
    "validate_acquisition_session_json",
]
