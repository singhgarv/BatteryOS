"""Deterministic fixture-only R3.4 simulated session orchestrator."""

from collections.abc import Mapping
from typing import Any

from batteryos.acquisition_contract.models import (
    AcquisitionDeviceIdentity,
    AcquisitionMeasurement,
    AcquisitionSession,
    AcquisitionSourceIdentity,
)
from batteryos.acquisition_contract.validation import validate_acquisition_session
from batteryos.acquisition_session.models import (
    OUTCOME_STATUS_CANCELLED,
    OUTCOME_STATUS_DEADLINE_EXPIRED,
    OUTCOME_STATUS_NOT_EXECUTED,
    OUTCOME_STATUS_RESOURCE_LIMIT,
    OUTCOME_STATUS_SAFETY_VIOLATION,
    OUTCOME_STATUS_SUCCESS,
    SESSION_LIMITATION_NOTE,
    SESSION_ORDER_REQUEST_ID,
    SESSION_STATUS_CANCELLED,
    SESSION_STATUS_COMPLETE,
    SESSION_STATUS_DEADLINE_EXPIRED,
    SESSION_STATUS_EMPTY,
    SESSION_STATUS_FAILED,
    SESSION_STATUS_INVALID,
    SESSION_STATUS_PARTIAL,
    SimulatedSessionConfig,
    SimulatedSessionRequest,
    SimulatedSessionRequestOutcome,
    SimulatedSessionResult,
)
from batteryos.acquisition_session.validation import (
    validate_simulated_session_config,
    validate_simulated_session_request,
)
from batteryos.acquisition_simulator.sim_models import SimulatedReadResult
from batteryos.acquisition_simulator.sim_reader import SimulatedAcquisitionReader
from batteryos.telemetry.linux_validation.model import TelemetryIssue

_SESSION_FLAGS = (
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


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _unique(values: Any) -> tuple[str, ...]:
    return tuple(dict.fromkeys(value for value in values if value))


def _session_id_hint(payload: Any) -> str:
    if isinstance(payload, SimulatedSessionRequest):
        return payload.session_id
    if isinstance(payload, Mapping) and isinstance(payload.get("session_id"), str):
        return payload["session_id"]
    return "invalid-session"


def _outcome(
    request: Any,
    index: int,
    *,
    status: str,
    success: bool,
    reason_codes: tuple[str, ...] = (),
    issues: tuple[TelemetryIssue, ...] = (),
    read_result: SimulatedReadResult | None = None,
    measurement: AcquisitionMeasurement | None = None,
    metadata: dict[str, Any] | None = None,
) -> SimulatedSessionRequestOutcome:
    return SimulatedSessionRequestOutcome(
        request_id=getattr(request, "request_id", None),
        index=index,
        status=status,
        success=success and status == OUTCOME_STATUS_SUCCESS,
        reason_codes=reason_codes,
        issues=issues,
        read_result=read_result,
        measurement=measurement if success else None,
        device_id=getattr(request, "device_id", None),
        source_id=getattr(request, "source_id", None),
        metric=getattr(request, "metric", None),
        interface_id=getattr(request, "interface_id", None),
        metadata=metadata or {},
    )


def _is_safe_read_result(result: Any) -> bool:
    if not isinstance(result, SimulatedReadResult):
        return False
    for name, expected in _SESSION_FLAGS:
        if getattr(result, name, object()) is not expected:
            return False
    return True


def _validate_success_read(
    request: Any, result: SimulatedReadResult
) -> tuple[AcquisitionMeasurement | None, AcquisitionSession | None, tuple[str, ...]]:
    measurement = result.measurement
    if measurement is None or not isinstance(measurement, AcquisitionMeasurement):
        return None, None, ("session.measurement_missing",)
    if measurement.provenance != "synthetic":
        return None, None, ("session.measurement_provenance_rejected",)
    if measurement.status != "valid":
        return None, None, ("session.measurement_status_rejected",)
    if (
        measurement.device_id != request.device_id
        or measurement.source_id != request.source_id
        or measurement.metric != request.metric
    ):
        return None, None, ("session.measurement_identity_mismatch",)
    if (
        not isinstance(measurement.metadata, Mapping)
        or measurement.metadata.get("simulated") is not True
    ):
        return None, None, ("session.measurement_simulation_marker_missing",)
    if result.session is None:
        return None, None, ("session.read_contract_session_missing",)
    validation = validate_acquisition_session(result.session)
    if not validation.valid or validation.session is None:
        codes = tuple(issue.code for issue in validation.issues)
        return None, None, ("session.read_contract_invalid",) + codes
    if not any(
        candidate.to_dict() == measurement.to_dict()
        for candidate in validation.session.measurements
    ):
        return None, None, ("session.measurement_not_in_contract_session",)
    return measurement, validation.session, ()


def _result(
    *,
    session_id: str,
    status: str,
    outcomes: tuple[SimulatedSessionRequestOutcome, ...] = (),
    measurements: tuple[AcquisitionMeasurement, ...] = (),
    acquisition_session: AcquisitionSession | None = None,
    issues: tuple[TelemetryIssue, ...] = (),
    reason_codes: tuple[str, ...] = (),
    config: SimulatedSessionConfig | None = None,
    request_count: int = 0,
    processed_count: int = 0,
    cancelled: bool = False,
    deadline_expired: bool = False,
    resource_limit_exceeded: bool = False,
    metadata: dict[str, Any] | None = None,
) -> SimulatedSessionResult:
    success_count = len(measurements)
    failure_count = sum(
        1
        for index, outcome in enumerate(outcomes)
        if index < processed_count
        and not outcome.success
        and outcome.status
        not in {
            OUTCOME_STATUS_CANCELLED,
            OUTCOME_STATUS_DEADLINE_EXPIRED,
            OUTCOME_STATUS_RESOURCE_LIMIT,
            OUTCOME_STATUS_NOT_EXECUTED,
        }
    )
    result_metadata = {
        "simulated": True,
        "limitation": SESSION_LIMITATION_NOTE,
        "orchestration": "deterministic_sequential",
    }
    if metadata:
        result_metadata.update(metadata)
    policy = config.policy if config is not None else None
    approval = config.approval if config is not None else None
    return SimulatedSessionResult(
        session_id=session_id,
        status=status,
        success=status in {SESSION_STATUS_COMPLETE, SESSION_STATUS_EMPTY},
        request_count=request_count,
        processed_count=processed_count,
        success_count=success_count,
        failure_count=failure_count,
        cancelled_count=sum(
            1 for outcome in outcomes if outcome.status == OUTCOME_STATUS_CANCELLED
        ),
        deadline_expired_count=sum(
            1
            for outcome in outcomes
            if outcome.status == OUTCOME_STATUS_DEADLINE_EXPIRED
        ),
        resource_limited_count=sum(
            1
            for outcome in outcomes
            if outcome.status == OUTCOME_STATUS_RESOURCE_LIMIT
        ),
        not_executed_count=sum(
            1
            for outcome in outcomes
            if outcome.status == OUTCOME_STATUS_NOT_EXECUTED
        ),
        outcomes=outcomes,
        measurements=measurements,
        acquisition_session=acquisition_session,
        issues=issues,
        reason_codes=reason_codes,
        policy_id=getattr(policy, "policy_id", None),
        policy_version=getattr(policy, "policy_version", None),
        approval_id=getattr(approval, "approval_id", None),
        evaluated_at=config.evaluated_at if config is not None else None,
        cancelled=cancelled,
        deadline_expired=deadline_expired,
        resource_limit_exceeded=resource_limit_exceeded,
        metadata=result_metadata,
    )


def _combine_contract_session(
    *,
    session_id: str,
    session_status: str,
    outcomes: list[SimulatedSessionRequestOutcome],
    measurements: list[AcquisitionMeasurement],
    requests: list[Any],
    config: SimulatedSessionConfig,
) -> tuple[AcquisitionSession | None, tuple[str, ...]]:
    if not measurements:
        return None, ()
    devices: dict[str, AcquisitionDeviceIdentity] = {}
    sources: dict[str, AcquisitionSourceIdentity] = {}
    for outcome in outcomes:
        if not outcome.success or outcome.read_result is None:
            continue
        source_session = outcome.read_result.session
        if source_session is None:
            return None, ("session.contract_session_missing",)
        for device in source_session.devices:
            existing = devices.get(device.device_id)
            if existing is not None and existing.to_dict() != device.to_dict():
                return None, ("session.conflicting_device_identity",)
            devices[device.device_id] = device
        for source in source_session.sources:
            existing = sources.get(source.source_id)
            if existing is not None and existing.to_dict() != source.to_dict():
                return None, ("session.conflicting_source_identity",)
            sources[source.source_id] = source
    timestamp = config.evaluated_at
    if timestamp is None:
        timestamp = next(
            (
                request.request_timestamp
                for request in requests
                if request.request_timestamp
            ),
            None,
        )
    sampling_interval = next(
        (
            request.requested_sampling_interval_seconds
            for request in requests
            if request.requested_sampling_interval_seconds is not None
        ),
        None,
    )
    r31_status = (
        "complete"
        if session_status == SESSION_STATUS_COMPLETE
        else "interrupted"
        if session_status in {SESSION_STATUS_CANCELLED, SESSION_STATUS_DEADLINE_EXPIRED}
        else "partial"
    )
    contract_session = AcquisitionSession(
        session_id=session_id,
        capture_origin="synthetic",
        start_timestamp=timestamp,
        end_timestamp=timestamp,
        sampling_interval_seconds=sampling_interval,
        status=r31_status,
        devices=tuple(devices.values()),
        sources=tuple(sources.values()),
        measurements=tuple(measurements),
        metadata={
            "simulated": True,
            "orchestration": "deterministic_sequential",
            "session_status": session_status,
        },
    )
    validation = validate_acquisition_session(contract_session)
    if not validation.valid or validation.session is None:
        codes = tuple(issue.code for issue in validation.issues)
        return None, ("session.contract_validation_failed",) + codes
    return validation.session, ()


class SimulatedSessionOrchestrator:
    """Coordinate deterministic sequential R3.3 reads into a simulated session."""

    def __init__(self, reader: SimulatedAcquisitionReader, config: Any) -> None:
        if not isinstance(reader, SimulatedAcquisitionReader):
            raise TypeError("reader must be a SimulatedAcquisitionReader")
        self.reader = reader
        self.config = config

    def _unexecuted_outcomes(
        self,
        requests: list[Any],
        start_index: int,
        *,
        status: str,
        reason: str,
    ) -> list[SimulatedSessionRequestOutcome]:
        outcomes: list[SimulatedSessionRequestOutcome] = []
        for offset, request in enumerate(requests[start_index:]):
            outcomes.append(
                _outcome(
                    request,
                    start_index + offset,
                    status=status,
                    success=False,
                    reason_codes=(reason,),
                )
            )
        return outcomes

    def run(self, session_request: Any) -> SimulatedSessionResult:
        session_id_hint = _session_id_hint(session_request)
        request_result = validate_simulated_session_request(session_request)
        config_result = validate_simulated_session_config(self.config)
        if not request_result.valid or not config_result.valid:
            issues = tuple(request_result.issues) + tuple(config_result.issues)
            reasons = _unique(issue.code for issue in issues) + ("session.invalid",)
            return _result(
                session_id=session_id_hint or "invalid-session",
                status=SESSION_STATUS_INVALID,
                issues=issues,
                reason_codes=reasons,
                config=config_result.config,
            )
        request_model = request_result.request
        config = config_result.config
        if request_model is None or config is None:
            return _result(
                session_id=session_id_hint or "invalid-session",
                status=SESSION_STATUS_INVALID,
                reason_codes=("session.invalid",),
                config=config_result.config,
            )
        session_id = request_model.session_id
        requests = list(request_model.requests)
        if not requests:
            return _result(
                session_id=session_id,
                status=SESSION_STATUS_EMPTY,
                reason_codes=("session.empty",),
                config=config,
                request_count=0,
            )
        if (
            len(str(request_model.metadata)) > config.max_metadata_size
            or any(
                len(str(request.metadata)) > config.max_metadata_size
                for request in requests
            )
        ):
            return _result(
                session_id=session_id,
                status=SESSION_STATUS_FAILED,
                issues=(
                    _issue(
                        "session.metadata_limit_exceeded",
                        "session_request.metadata",
                        "session request metadata exceeds configured limit",
                    ),
                ),
                reason_codes=(
                    "session.metadata_limit_exceeded",
                    "session.failed",
                ),
                config=config,
                request_count=len(requests),
            )
        if len(requests) > config.max_requests:
            outcomes = tuple(
                _outcome(
                    request,
                    index,
                    status=OUTCOME_STATUS_RESOURCE_LIMIT,
                    success=False,
                    reason_codes=("session.request_limit_exceeded",),
                )
                for index, request in enumerate(requests)
            )
            return _result(
                session_id=session_id,
                status=SESSION_STATUS_FAILED,
                outcomes=outcomes,
                issues=(
                    _issue(
                        "session.request_limit_exceeded",
                        "session.requests",
                        "request count exceeds configured session limit",
                    ),
                ),
                reason_codes=(
                    "session.request_limit_exceeded",
                    "session.failed",
                ),
                config=config,
                request_count=len(requests),
                resource_limit_exceeded=True,
            )
        ordered = (
            sorted(requests, key=lambda request: request.request_id)
            if config.order_by == SESSION_ORDER_REQUEST_ID
            else list(requests)
        )
        outcomes: list[SimulatedSessionRequestOutcome] = []
        measurements: list[AcquisitionMeasurement] = []
        issues: list[TelemetryIssue] = []
        processed = 0
        total_bytes = 0
        cancelled = False
        deadline_expired = False
        resource_limit_exceeded = False
        safety_violation = False
        for position, request in enumerate(ordered):
            if (
                config.cancel_after_requests is not None
                and processed >= config.cancel_after_requests
            ):
                cancelled = True
                outcomes.extend(
                    self._unexecuted_outcomes(
                        ordered,
                        position,
                        status=OUTCOME_STATUS_CANCELLED,
                        reason="session.cancelled",
                    )
                )
                break
            if (
                config.deadline_after_requests is not None
                and processed >= config.deadline_after_requests
            ):
                deadline_expired = True
                outcomes.extend(
                    self._unexecuted_outcomes(
                        ordered,
                        position,
                        status=OUTCOME_STATUS_DEADLINE_EXPIRED,
                        reason="session.deadline_expired",
                    )
                )
                break
            if len(measurements) >= config.max_measurements:
                resource_limit_exceeded = True
                outcomes.extend(
                    self._unexecuted_outcomes(
                        ordered,
                        position,
                        status=OUTCOME_STATUS_RESOURCE_LIMIT,
                        reason="session.measurement_limit_exceeded",
                    )
                )
                break
            if total_bytes >= config.max_total_bytes:
                resource_limit_exceeded = True
                outcomes.extend(
                    self._unexecuted_outcomes(
                        ordered,
                        position,
                        status=OUTCOME_STATUS_RESOURCE_LIMIT,
                        reason="session.total_bytes_limit_exceeded",
                    )
                )
                break
            try:
                read_result = self.reader.read(
                    request,
                    config.policy,
                    config.allowlist,
                    config.approval,
                    evaluated_at=config.evaluated_at,
                    session_id=session_id,
                )
            except Exception as error:
                processed += 1
                outcomes.append(
                    _outcome(
                        request,
                        len(outcomes),
                        status=SESSION_STATUS_FAILED,
                        success=False,
                        reason_codes=("session.reader_error",),
                        issues=(
                            _issue(
                                "session.reader_error",
                                "session.reader",
                                f"simulated reader raised: {type(error).__name__}",
                            ),
                        ),
                    )
                )
                continue
            processed += 1
            if not _is_safe_read_result(read_result):
                safety_violation = True
                outcomes.append(
                    _outcome(
                        request,
                        len(outcomes),
                        status=OUTCOME_STATUS_SAFETY_VIOLATION,
                        success=False,
                        reason_codes=("session.safety_invariant_violation",),
                        issues=(
                            _issue(
                                "session.safety_invariant_violation",
                                "session.read_result",
                                "simulated read result failed safety invariant checks",
                            ),
                        ),
                    )
                )
                outcomes.extend(
                    self._unexecuted_outcomes(
                        ordered,
                        position + 1,
                        status=OUTCOME_STATUS_NOT_EXECUTED,
                        reason="session.safety_invariant_violation",
                    )
                )
                break
            if not read_result.success:
                reasons = tuple(read_result.reason_codes) or ("session.read_failed",)
                if (
                    read_result.measurement is not None
                    or read_result.session is not None
                ):
                    outcomes.append(
                        _outcome(
                            request,
                            len(outcomes),
                            status=read_result.status or SESSION_STATUS_FAILED,
                            success=False,
                            reason_codes=_unique(
                                reasons + ("session.failed_read_measurement_rejected",)
                            ),
                            issues=read_result.issues,
                            read_result=None,
                            measurement=None,
                            metadata={"failed_read_measurement_rejected": True},
                        )
                    )
                else:
                    outcomes.append(
                        _outcome(
                            request,
                            len(outcomes),
                            status=read_result.status or SESSION_STATUS_FAILED,
                            success=False,
                            reason_codes=reasons,
                            issues=read_result.issues,
                            read_result=read_result,
                            measurement=None,
                        )
                    )
                continue
            measurement, contract_session, errors = _validate_success_read(
                request, read_result
            )
            if errors or measurement is None:
                outcomes.append(
                    _outcome(
                        request,
                        len(outcomes),
                        status="failed",
                        success=False,
                        reason_codes=_unique(
                            errors + ("session.success_read_rejected",)
                        ),
                        issues=read_result.issues,
                        read_result=None,
                        measurement=None,
                    )
                )
                continue
            content_bytes = (
                read_result.content_bytes
                if isinstance(read_result.content_bytes, int)
                and not isinstance(read_result.content_bytes, bool)
                and read_result.content_bytes >= 0
                else len(read_result.content)
            )
            if total_bytes + content_bytes > config.max_total_bytes:
                resource_limit_exceeded = True
                outcomes.append(
                    _outcome(
                        request,
                        len(outcomes),
                        status=OUTCOME_STATUS_RESOURCE_LIMIT,
                        success=False,
                        reason_codes=("session.total_bytes_limit_exceeded",),
                        issues=read_result.issues,
                        read_result=None,
                        measurement=None,
                    )
                )
                outcomes.extend(
                    self._unexecuted_outcomes(
                        ordered,
                        position + 1,
                        status=OUTCOME_STATUS_RESOURCE_LIMIT,
                        reason="session.total_bytes_limit_exceeded",
                    )
                )
                break
            outcomes.append(
                _outcome(
                    request,
                    len(outcomes),
                    status=OUTCOME_STATUS_SUCCESS,
                    success=True,
                    reason_codes=tuple(read_result.reason_codes) or ("simulator.read_ok",),
                    issues=read_result.issues,
                    read_result=read_result,
                    measurement=measurement,
                )
            )
            measurements.append(measurement)
            total_bytes += content_bytes
        request_count = len(ordered)
        success_count = sum(1 for outcome in outcomes if outcome.success)
        if safety_violation:
            status = SESSION_STATUS_FAILED
            session_reason = "session.safety_invariant_violation"
        elif cancelled:
            status = SESSION_STATUS_CANCELLED
            session_reason = "session.cancelled"
        elif deadline_expired:
            status = SESSION_STATUS_DEADLINE_EXPIRED
            session_reason = "session.deadline_expired"
        elif (
            success_count == request_count
            and processed == request_count
            and success_count > 0
        ):
            status = SESSION_STATUS_COMPLETE
            session_reason = "session.complete"
        elif success_count > 0:
            status = SESSION_STATUS_PARTIAL
            session_reason = "session.partial"
        else:
            status = SESSION_STATUS_FAILED
            session_reason = "session.failed"
        reason_codes = [session_reason]
        if resource_limit_exceeded:
            reason_codes.append("session.resource_limit_exceeded")
        for outcome in outcomes:
            reason_codes.extend(outcome.reason_codes)
        for issue in tuple(issue for outcome in outcomes for issue in outcome.issues):
            issues.append(issue)
        if safety_violation:
            issues.append(
                _issue(
                    "session.safety_invariant_violation",
                    "session",
                    "session-wide safety invariant violation prevented result exposure",
                )
            )
        if resource_limit_exceeded:
            issues.append(
                _issue(
                    "session.resource_limit_exceeded",
                    "session",
                    "one or more requests exceeded configured session resource limits",
                )
            )
        acquisition_session: AcquisitionSession | None = None
        final_measurements = tuple(measurements)
        if safety_violation:
            final_measurements = ()
        elif measurements:
            contract_session, contract_errors = _combine_contract_session(
                session_id=session_id,
                session_status=status,
                outcomes=outcomes,
                measurements=measurements,
                requests=ordered,
                config=config,
            )
            if contract_errors:
                status = SESSION_STATUS_FAILED
                final_measurements = ()
                reason_codes.extend(("session.contract_validation_failed",))
                reason_codes.extend(contract_errors)
                issues.append(
                    _issue(
                        "session.contract_validation_failed",
                        "session.contract",
                        "combined R3.1 synthetic session failed validation",
                    )
                )
            else:
                acquisition_session = contract_session
        return _result(
            session_id=session_id,
            status=status,
            outcomes=tuple(outcomes),
            measurements=final_measurements,
            acquisition_session=acquisition_session,
            issues=tuple(issues),
            reason_codes=_unique(reason_codes),
            config=config,
            request_count=request_count,
            processed_count=processed,
            cancelled=cancelled,
            deadline_expired=deadline_expired,
            resource_limit_exceeded=resource_limit_exceeded,
            metadata={
                "ordering": config.order_by,
                "total_bytes_returned": total_bytes,
            },
        )


def orchestrate_simulated_session(
    session_request: Any,
    config: Any,
    reader: SimulatedAcquisitionReader,
) -> SimulatedSessionResult:
    return SimulatedSessionOrchestrator(reader, config).run(session_request)


def run_simulated_session(
    session_request: Any,
    config: Any,
    reader: SimulatedAcquisitionReader,
) -> SimulatedSessionResult:
    return orchestrate_simulated_session(session_request, config, reader)


def run_simulated_acquisition_session(
    session_request: Any,
    config: Any,
    reader: SimulatedAcquisitionReader,
) -> SimulatedSessionResult:
    return orchestrate_simulated_session(session_request, config, reader)
