"""Synthetic evidence collection, sealing and integrity attestation helpers."""

from collections.abc import Mapping
from typing import Any

from batteryos.acquisition_contract.models import AcquisitionSession
from batteryos.acquisition_contract.validation import validate_acquisition_session
from batteryos.acquisition_session.models import SimulatedSessionResult
from batteryos.attestation.canonicalization import (
    canonical_evidence_bytes,
    compute_evidence_digest,
    seal_evidence_bundle,
)
from batteryos.attestation.models import (
    EVIDENCE_ATTESTATION_SCOPE,
    EVIDENCE_DIGEST_ALGORITHM,
    EvidenceAttestation,
    EvidenceBundle,
    EvidenceClaim,
    EvidenceLimitError,
    EvidenceLimits,
    SyntheticEvidenceRecord,
)


def _source_is_safe(source: Any) -> bool:
    expected = (
        ("simulated", True),
        ("offline_only", True),
        ("real_filesystem_access_performed", False),
        ("hardware_observed", False),
        ("hardware_validated", False),
        ("host_access_performed", False),
        ("trusted_host_observation", False),
        ("read_only", True),
        ("advisory_only", True),
        ("execution_performed", False),
        ("grants_hardware_access", False),
    )
    return all(getattr(source, name, object()) is value for name, value in expected)


def build_evidence_bundle(
    records: tuple[SyntheticEvidenceRecord, ...] | list[SyntheticEvidenceRecord] = (),
    claims: tuple[EvidenceClaim, ...] | list[EvidenceClaim] = (),
    *,
    bundle_id: str = "evidence-bundle-1",
    session_id: str = "unknown-session",
    source_kind: str = "simulated_session_result",
    source_session_status: str = "complete",
    source_session_success: bool = True,
    source_simulated: bool = True,
    source_collection_valid: bool = True,
    collection_issue_codes: tuple[str, ...] | list[str] = (),
    expected_record_count: int | None = None,
    expected_record_ids: tuple[str, ...] | list[str] | None = None,
    session_start_timestamp: str | None = None,
    session_end_timestamp: str | None = None,
    created_at: str | None = None,
    metadata: dict[str, Any] | None = None,
    limits: EvidenceLimits | None = None,
) -> EvidenceBundle:
    limits = limits or EvidenceLimits()
    record_tuple = tuple(records)
    claim_tuple = tuple(claims)
    if len(record_tuple) > limits.max_records:
        raise EvidenceLimitError("evidence record limit exceeded")
    if len(claim_tuple) > limits.max_claims:
        raise EvidenceLimitError("evidence claim limit exceeded")
    for record in record_tuple:
        if not isinstance(record, SyntheticEvidenceRecord):
            raise TypeError("records must contain SyntheticEvidenceRecord values")
    for claim in claim_tuple:
        if not isinstance(claim, EvidenceClaim):
            raise TypeError("claims must contain EvidenceClaim values")
    expected_ids = (
        tuple(expected_record_ids)
        if expected_record_ids is not None
        else tuple(record.evidence_id for record in record_tuple)
    )
    if expected_record_count is None:
        expected_record_count = len(record_tuple)
    bundle = EvidenceBundle(
        bundle_id=bundle_id,
        session_id=session_id,
        records=record_tuple,
        claims=claim_tuple,
        source_kind=source_kind,
        source_session_status=source_session_status,
        source_session_success=source_session_success,
        source_simulated=source_simulated,
        source_collection_valid=source_collection_valid,
        collection_issue_codes=tuple(collection_issue_codes),
        expected_record_count=expected_record_count,
        expected_record_ids=expected_ids,
        session_start_timestamp=session_start_timestamp,
        session_end_timestamp=session_end_timestamp,
        created_at=created_at,
        metadata=metadata or {},
    )
    sealed = seal_evidence_bundle(bundle)
    if len(canonical_evidence_bytes(sealed)) > limits.max_bundle_bytes:
        raise EvidenceLimitError("evidence bundle byte limit exceeded")
    return sealed


def create_evidence_attestation(
    bundle: EvidenceBundle,
    *,
    attestation_id: str = "evidence-attestation-1",
    issuer_label: str = "synthetic-fixture",
    created_at: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> EvidenceAttestation:
    if not isinstance(bundle, EvidenceBundle):
        raise TypeError("bundle must be an EvidenceBundle")
    return EvidenceAttestation(
        attestation_id=attestation_id,
        bundle_id=bundle.bundle_id,
        evidence_digest=compute_evidence_digest(bundle),
        digest_algorithm=EVIDENCE_DIGEST_ALGORITHM,
        scope=EVIDENCE_ATTESTATION_SCOPE,
        issuer_label=issuer_label,
        created_at=created_at,
        metadata=metadata or {},
    )


def _record_for_measurement(
    index: int,
    *,
    session_id: str,
    measurement: Any,
    request_id: str | None,
    interface_id: str | None,
    outcome_status: str | None = None,
) -> SyntheticEvidenceRecord:
    metadata: dict[str, Any] = {"simulated": True}
    if outcome_status is not None:
        metadata["outcome_status"] = outcome_status
    return SyntheticEvidenceRecord(
        evidence_id=f"evidence-{index}",
        session_id=session_id,
        request_id=request_id,
        device_id=measurement.device_id,
        source_id=measurement.source_id,
        interface_id=interface_id,
        metric=measurement.metric,
        timestamp=measurement.timestamp
        or "1970-01-01T00:00:00Z",
        value=measurement.value,
        unit=measurement.unit,
        status=measurement.status,
        provenance=measurement.provenance,
        metadata=metadata,
    )


def _claim_for_record(index: int, record: SyntheticEvidenceRecord) -> EvidenceClaim:
    return EvidenceClaim(
        claim_id=f"claim-{index}",
        claim_type="synthetic_measurement",
        subject_id=record.request_id or record.evidence_id,
        evidence_ids=(record.evidence_id,),
        statement="synthetic simulated acquisition measurement evidence",
    )


def _collect_from_result(
    source: SimulatedSessionResult,
    *,
    bundle_id: str,
    limits: EvidenceLimits,
    created_at: str | None,
) -> EvidenceBundle:
    issues: list[str] = []
    records: list[SyntheticEvidenceRecord] = []
    claims: list[EvidenceClaim] = []
    accepted_measurements: list[Any] = []
    safe = _source_is_safe(source)
    source_simulated = getattr(source, "simulated", False) is True
    if not safe:
        issues.append("evidence.source_safety_violation")
    if not source_simulated:
        issues.append("evidence.source_not_simulated")
    if safe and source_simulated:
        for outcome in source.outcomes:
            measurement = outcome.measurement
            if (
                not outcome.success
                and (measurement is not None or outcome.read_result is not None)
            ):
                if measurement is not None:
                    issues.append("evidence.failed_read_measurement_rejected")
                continue
            if not outcome.success or measurement is None:
                continue
            if measurement.provenance != "synthetic":
                issues.append("evidence.invalid_provenance")
                continue
            if measurement.status != "valid":
                issues.append("evidence.record_status_not_valid")
            record = _record_for_measurement(
                len(records) + 1,
                session_id=source.session_id,
                measurement=measurement,
                request_id=outcome.request_id,
                interface_id=outcome.interface_id,
                outcome_status=outcome.status,
            )
            records.append(record)
            claims.append(_claim_for_record(len(records), record))
            accepted_measurements.append(measurement)
    source_measurements = tuple(source.measurements)
    if tuple(
        measurement.to_dict() for measurement in accepted_measurements
    ) != tuple(measurement.to_dict() for measurement in source_measurements):
        issues.append("evidence.source_measurement_inconsistency")
    acquisition_session = source.acquisition_session
    start_timestamp = None
    end_timestamp = None
    if acquisition_session is not None:
        if not isinstance(acquisition_session, AcquisitionSession):
            issues.append("evidence.source_contract_invalid")
        else:
            validation = validate_acquisition_session(acquisition_session)
            if not validation.valid:
                issues.append("evidence.source_contract_invalid")
            start_timestamp = acquisition_session.start_timestamp
            end_timestamp = acquisition_session.end_timestamp
    if source.status == "complete" and records:
        all_ids = tuple(record.evidence_id for record in records)
        claims.append(
            EvidenceClaim(
                claim_id="claim-completeness-1",
                claim_type="synthetic_completeness",
                subject_id=source.session_id,
                evidence_ids=all_ids,
                statement="synthetic simulated session completed with collected evidence",
            )
        )
    collection_valid = not issues
    return build_evidence_bundle(
        records=records,
        claims=claims,
        bundle_id=bundle_id,
        session_id=source.session_id,
        source_kind="simulated_session_result",
        source_session_status=source.status,
        source_session_success=source.success,
        source_simulated=source_simulated,
        source_collection_valid=collection_valid,
        collection_issue_codes=tuple(dict.fromkeys(issues)),
        expected_record_count=len(records),
        expected_record_ids=tuple(record.evidence_id for record in records),
        session_start_timestamp=start_timestamp,
        session_end_timestamp=end_timestamp,
        created_at=created_at,
        metadata={
            "simulated": True,
            "source": "simulated_session_result",
        },
        limits=limits,
    )


def _collect_from_acquisition_session(
    source: AcquisitionSession,
    *,
    bundle_id: str,
    limits: EvidenceLimits,
    created_at: str | None,
) -> EvidenceBundle:
    issues: list[str] = []
    records: list[SyntheticEvidenceRecord] = []
    claims: list[EvidenceClaim] = []
    source_simulated = source.capture_origin == "synthetic"
    validation = validate_acquisition_session(source)
    if not validation.valid or validation.session is None:
        issues.append("evidence.source_session_invalid")
        issues.extend(issue.code for issue in validation.issues)
    if not source_simulated:
        issues.append("evidence.source_not_simulated")
    if validation.valid and source_simulated:
        for measurement in source.measurements:
            metadata = measurement.metadata if isinstance(measurement.metadata, Mapping) else {}
            request_id = metadata.get("request_id")
            interface_id = metadata.get("interface_id")
            record = _record_for_measurement(
                len(records) + 1,
                session_id=source.session_id,
                measurement=measurement,
                request_id=request_id if isinstance(request_id, str) else None,
                interface_id=interface_id if isinstance(interface_id, str) else None,
            )
            records.append(record)
            claims.append(_claim_for_record(len(records), record))
        if source.status == "complete" and records:
            claims.append(
                EvidenceClaim(
                    claim_id="claim-completeness-1",
                    claim_type="synthetic_completeness",
                    subject_id=source.session_id,
                    evidence_ids=tuple(record.evidence_id for record in records),
                    statement="synthetic acquisition session completed with collected evidence",
                )
            )
    collection_valid = not issues
    return build_evidence_bundle(
        records=records,
        claims=claims,
        bundle_id=bundle_id,
        session_id=source.session_id,
        source_kind="acquisition_session",
        source_session_status=source.status if validation.valid else "invalid",
        source_session_success=source.status == "complete",
        source_simulated=source_simulated,
        source_collection_valid=collection_valid,
        collection_issue_codes=tuple(dict.fromkeys(issues)),
        expected_record_count=len(records),
        expected_record_ids=tuple(record.evidence_id for record in records),
        session_start_timestamp=source.start_timestamp,
        session_end_timestamp=source.end_timestamp,
        created_at=created_at,
        metadata={
            "simulated": source_simulated,
            "source": "acquisition_session",
        },
        limits=limits,
    )


def collect_evidence_from_session(
    source: Any,
    *,
    bundle_id: str = "evidence-bundle-1",
    limits: EvidenceLimits | None = None,
    created_at: str | None = None,
) -> EvidenceBundle:
    """Collect bounded synthetic evidence from an R3.4 result or R3.1 session."""
    limits = limits or EvidenceLimits()
    if isinstance(source, SimulatedSessionResult):
        return _collect_from_result(
            source, bundle_id=bundle_id, limits=limits, created_at=created_at
        )
    if isinstance(source, AcquisitionSession):
        return _collect_from_acquisition_session(
            source, bundle_id=bundle_id, limits=limits, created_at=created_at
        )
    raise TypeError(
        "source must be a SimulatedSessionResult or AcquisitionSession"
    )
