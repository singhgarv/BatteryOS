"""Deterministic in-memory simulated secure reader (R3.3, no real I/O)."""

from collections.abc import Callable, Mapping
import re
from typing import Any

from batteryos.acquisition_contract.models import (
    AcquisitionDeviceIdentity,
    AcquisitionMeasurement,
    AcquisitionSession,
    AcquisitionSourceIdentity,
)
from batteryos.acquisition_policy.models import AcquisitionPolicyDecision
from batteryos.acquisition_contract.validation import (
    validate_acquisition_session,
)
from batteryos.acquisition_policy.evaluator import evaluate_acquisition_request
from batteryos.acquisition_policy.validation import validate_acquisition_request
from batteryos.acquisition_simulator.sim_models import (
    SIMULATED_LIMITATION_NOTE,
    SIMULATED_READ_CONTAINMENT_FAILURE,
    SIMULATED_READ_DENIED,
    SIMULATED_READ_INVALID_PATH,
    SIMULATED_READ_MALFORMED,
    SIMULATED_READ_OK,
    SIMULATED_READ_PERMISSION_DENIED,
    SIMULATED_READ_RACE_DETECTED,
    SIMULATED_READ_RESOURCE_LIMIT,
    SIMULATED_READ_STALE_NODE,
    SIMULATED_READ_SYMLINK_REJECTED,
    SIMULATED_READ_UNEXPECTED_NODE,
    SIMULATED_READ_UNKNOWN_INTERFACE,
    SimulatedReadLimits,
    SimulatedReadResult,
    SimulatedSourceBinding,
)
from batteryos.acquisition_simulator.virtual_fs import (
    VirtualFilesystem,
    VirtualFilesystemLimitError,
    VirtualNodeHandle,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue

_DECIMAL_PATTERN = re.compile(r"^[+-]?(?:\d+(?:\.\d+)?|\.\d+)$")
_INTEGER_PATTERN = re.compile(r"^[+-]?\d+$")
_TEXT_UNITS = {"status", "text", "enum", "unitless"}


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _result(
    status: str,
    reasons: tuple[str, ...],
    *,
    issues: tuple[TelemetryIssue, ...] = (),
    session_id: str | None = None,
    request_id: str | None = None,
    policy_decision: AcquisitionPolicyDecision | None = None,
    request: Any = None,
    binding: SimulatedSourceBinding | None = None,
    virtual_path: str | None = None,
    node_id: str | None = None,
    node_generation: int | None = None,
    filesystem_generation: int | None = None,
    content: bytes = b"",
    measurement: AcquisitionMeasurement | None = None,
    session: AcquisitionSession | None = None,
    metadata: dict[str, Any] | None = None,
) -> SimulatedReadResult:
    clean_reasons = tuple(dict.fromkeys(code for code in reasons if code))
    result_metadata = {"simulated": True, "limitation": SIMULATED_LIMITATION_NOTE}
    if metadata:
        result_metadata.update(metadata)
    return SimulatedReadResult(
        status=status,
        success=status == SIMULATED_READ_OK,
        reason_codes=clean_reasons,
        issues=issues,
        session_id=session_id,
        request_id=request_id or getattr(request, "request_id", None),
        policy_id=(policy_decision.policy_id if policy_decision is not None else None),
        policy_version=(
            policy_decision.policy_version if policy_decision is not None else None
        ),
        policy_decision=policy_decision,
        approval_id=(
            policy_decision.approval_id if policy_decision is not None else None
        ),
        device_id=(
            binding.device_id
            if binding is not None
            else getattr(request, "device_id", None)
        ),
        source_id=(
            binding.source_id
            if binding is not None
            else getattr(request, "source_id", None)
        ),
        metric=(
            binding.metric if binding is not None else getattr(request, "metric", None)
        ),
        interface_id=(
            binding.interface_id
            if binding is not None
            else getattr(request, "interface_id", None)
        ),
        virtual_path=virtual_path
        or (binding.virtual_path if binding is not None else None),
        node_id=node_id,
        node_generation=node_generation,
        filesystem_generation=filesystem_generation,
        content=content,
        content_bytes=len(content),
        measurement=measurement,
        session=session,
        metadata=result_metadata,
    )


def _parse_simulated_value(
    content: bytes,
    expected_format: str,
    expected_unit: str | None,
    max_parse_depth: int,
) -> tuple[Any, str | None, tuple[str, ...]]:
    """Parse bounded synthetic content; never coerce malformed data."""
    depth = 0
    for byte in content:
        if byte in (123, 91):
            depth += 1
            if depth > max_parse_depth:
                return None, None, ("simulator.parse_depth_exceeded",)
        elif byte in (125, 93):
            depth = max(0, depth - 1)
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return None, None, ("simulator.content_encoding_invalid",)
    stripped = text.strip()
    if not stripped:
        return None, None, ("simulator.content_empty",)
    if expected_format == "decimal":
        if _DECIMAL_PATTERN.match(stripped) is None:
            return None, None, ("simulator.content_malformed",)
        try:
            value = float(stripped)
        except ValueError:
            return None, None, ("simulator.content_malformed",)
        if value != value or value in (float("inf"), float("-inf")):
            return None, None, ("simulator.content_malformed",)
        return value, expected_unit or "unitless", ()
    if expected_format == "integer":
        if _INTEGER_PATTERN.match(stripped) is None:
            return None, None, ("simulator.content_malformed",)
        value = int(stripped)
        if value.bit_length() > 128:
            return None, None, ("simulator.content_malformed",)
        return value, expected_unit or "count", ()
    if expected_format in {"boolean", "flag"}:
        lowered = stripped.lower()
        if lowered in {"1", "true", "yes", "on"}:
            return True, "bool", ()
        if lowered in {"0", "false", "no", "off"}:
            return False, "bool", ()
        return None, None, ("simulator.content_malformed",)
    if expected_format in {"status", "text", "enum"}:
        if len(stripped) > 512 or any(
            ord(char) < 32 and char not in "\t\n\r" for char in stripped
        ):
            return None, None, ("simulator.content_malformed",)
        unit = expected_unit if expected_unit in _TEXT_UNITS else expected_format
        return stripped, unit, ()
    return None, None, ("simulator.format_unsupported",)


class SimulatedAcquisitionReader:
    """Policy-gated simulated reader over an in-memory virtual filesystem."""

    def __init__(
        self,
        filesystem: VirtualFilesystem,
        *,
        limits: SimulatedReadLimits | None = None,
        source_bindings: tuple[SimulatedSourceBinding, ...]
        | list[SimulatedSourceBinding] = (),
        race_hooks: Mapping[str, Callable[[VirtualFilesystem], Any]] | None = None,
        session_id: str = "sim-session-1",
    ) -> None:
        if not isinstance(filesystem, VirtualFilesystem):
            raise TypeError("filesystem must be a VirtualFilesystem")
        self.filesystem = filesystem
        self.limits = limits or SimulatedReadLimits()
        self._validate_limits()
        self.source_bindings = tuple(source_bindings)
        self._race_hooks: dict[str, Callable[[VirtualFilesystem], Any]] = dict(
            race_hooks or {}
        )
        self.session_id = session_id
        self._reads = 0
        self._total_bytes_returned = 0
        self._binding_conflicts = self._find_binding_conflicts()

    def _validate_limits(self) -> None:
        for name, value in self.limits.to_dict().items():
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")

    def _find_binding_conflicts(self) -> tuple[str, ...]:
        conflicts: list[str] = []
        seen_keys: set[tuple[str, str, str, str]] = set()
        source_to_device: dict[str, str] = {}
        device_to_source: dict[str, str] = {}
        binding_ids: set[str] = set()
        for binding in self.source_bindings:
            if not isinstance(binding, SimulatedSourceBinding):
                conflicts.append("simulator.binding_invalid")
                continue
            if not binding.binding_id or binding.binding_id in binding_ids:
                conflicts.append("simulator.binding_conflict")
            binding_ids.add(binding.binding_id)
            key = (
                binding.device_id,
                binding.source_id,
                binding.interface_id,
                binding.metric,
            )
            if key in seen_keys:
                conflicts.append("simulator.binding_conflict")
            seen_keys.add(key)
            previous_device = source_to_device.get(binding.source_id)
            if previous_device is not None and previous_device != binding.device_id:
                conflicts.append("simulator.source_identity_conflict")
            source_to_device[binding.source_id] = binding.device_id
            previous_source = device_to_source.get(binding.device_id)
            if previous_source is not None and previous_source != binding.source_id:
                conflicts.append("simulator.source_identity_conflict")
            device_to_source[binding.device_id] = binding.source_id
        return tuple(dict.fromkeys(conflicts))

    def register_race_hook(
        self, request_id: str, hook: Callable[[VirtualFilesystem], Any]
    ) -> None:
        self._race_hooks[request_id] = hook

    def _binding_for(
        self, request: Any
    ) -> tuple[SimulatedSourceBinding | None, tuple[str, ...], str]:
        interface_bindings = [
            binding
            for binding in self.source_bindings
            if isinstance(binding, SimulatedSourceBinding)
            and binding.interface_id == request.interface_id
        ]
        if not interface_bindings:
            return None, ("simulator.unknown_interface",), SIMULATED_READ_UNKNOWN_INTERFACE
        identity_matches = [
            binding
            for binding in interface_bindings
            if binding.device_id == request.device_id
            and binding.source_id == request.source_id
        ]
        if not identity_matches:
            return (
                None,
                ("simulator.source_identity_mismatch",),
                SIMULATED_READ_DENIED,
            )
        metric_matches = [
            binding for binding in identity_matches if binding.metric == request.metric
        ]
        if not metric_matches:
            return None, ("simulator.unknown_metric",), SIMULATED_READ_UNKNOWN_INTERFACE
        if len(metric_matches) > 1:
            return None, ("simulator.binding_ambiguous",), SIMULATED_READ_DENIED
        binding = metric_matches[0]
        if (
            request.device_kind != binding.device_kind
            or request.source_kind != binding.source_kind
        ):
            return None, ("simulator.binding_identity_mismatch",), SIMULATED_READ_DENIED
        if (
            request.expected_format is not None
            and request.expected_format != binding.expected_format
        ) or (
            request.expected_unit is not None
            and request.expected_unit != binding.expected_unit
        ):
            return None, ("simulator.binding_scope_mismatch",), SIMULATED_READ_DENIED
        return binding, (), SIMULATED_READ_OK

    def _permission_denied(self, node_id: str, root_id: str) -> bool:
        seen: set[str] = set()
        current = node_id
        while current:
            if current in seen:
                return True
            seen.add(current)
            node = self.filesystem.nodes.get(current)
            if node is None or node.permissions == "denied":
                return True
            current = node.parent_id
        return False

    def _resolve(
        self, virtual_path: str, *, role: str
    ) -> tuple[str | None, str, tuple[str, ...]]:
        try:
            return self.filesystem.resolve_virtual_path(virtual_path), SIMULATED_READ_OK, ()
        except VirtualFilesystemLimitError:
            return None, SIMULATED_READ_RESOURCE_LIMIT, (
                "simulator.path_depth_exceeded",
            )
        except PermissionError:
            return None, SIMULATED_READ_PERMISSION_DENIED, (
                "simulator.permission_denied",
            )
        except ValueError as error:
            if "symlink" in str(error):
                return None, SIMULATED_READ_SYMLINK_REJECTED, (
                    "simulator.symlink_traversal",
                )
            code = (
                "simulator.source_root_invalid"
                if role == "root"
                else "simulator.invalid_virtual_path"
            )
            return None, SIMULATED_READ_INVALID_PATH, (code,)
        except (KeyError, TypeError):
            code = (
                "simulator.source_root_missing"
                if role == "root"
                else "simulator.virtual_path_missing"
            )
            return None, SIMULATED_READ_INVALID_PATH, (code,)

    def _try_resolve_id(self, virtual_path: str) -> str | None:
        try:
            return self.filesystem.resolve_virtual_path(virtual_path)
        except (ValueError, KeyError, TypeError, VirtualFilesystemLimitError):
            return None

    def _verify_after_hook(
        self,
        *,
        binding: SimulatedSourceBinding,
        root_id: str,
        target_id: str,
        root_handle: VirtualNodeHandle,
        target_handle: VirtualNodeHandle,
        filesystem_generation: int,
        content_before: bytes,
    ) -> tuple[str | None, tuple[str, ...]]:
        fs = self.filesystem
        root_now = fs.get_node(root_id)
        target_now = fs.get_node(target_id)
        if root_now is None:
            replacement = self._try_resolve_id(binding.source_root)
            if replacement is not None and replacement != root_id:
                return SIMULATED_READ_RACE_DETECTED, (
                    "simulator.directory_replaced",
                )
            return SIMULATED_READ_STALE_NODE, ("simulator.source_root_removed",)
        if target_now is None:
            replacement = self._try_resolve_id(binding.virtual_path)
            if replacement is not None and replacement != target_id:
                return SIMULATED_READ_RACE_DETECTED, ("simulator.target_replaced",)
            return SIMULATED_READ_STALE_NODE, ("simulator.node_removed",)
        if (
            root_now.generation != root_handle.generation
            or target_now.generation != target_handle.generation
        ):
            return SIMULATED_READ_RACE_DETECTED, ("simulator.handle_stale",)
        if fs.generation != filesystem_generation:
            return SIMULATED_READ_RACE_DETECTED, (
                "simulator.filesystem_generation_changed",
            )
        if root_now.kind != "directory" or root_now.permissions == "denied":
            if root_now.permissions == "denied":
                return SIMULATED_READ_PERMISSION_DENIED, (
                    "simulator.permission_denied",
                )
            return SIMULATED_READ_UNEXPECTED_NODE, ("simulator.unexpected_node_type",)
        if target_now.kind == "symlink":
            return SIMULATED_READ_SYMLINK_REJECTED, ("simulator.symlink_traversal",)
        if target_now.kind != "file":
            return SIMULATED_READ_UNEXPECTED_NODE, (
                "simulator.target_not_regular_file",
            )
        if not fs.is_within(target_id, root_id):
            return SIMULATED_READ_CONTAINMENT_FAILURE, (
                "simulator.outside_source_root",
            )
        if self._permission_denied(target_id, root_id):
            return SIMULATED_READ_PERMISSION_DENIED, (
                "simulator.permission_denied",
            )
        if bytes(target_now.content) != content_before:
            return SIMULATED_READ_RACE_DETECTED, ("simulator.content_changed",)
        return None, ()

    def _build_measurement_and_session(
        self,
        *,
        binding: SimulatedSourceBinding,
        request: Any,
        decision: AcquisitionPolicyDecision,
        value: Any,
        unit: str | None,
        timestamp: str | None,
    ) -> tuple[
        AcquisitionMeasurement | None,
        AcquisitionSession | None,
        tuple[str, ...],
    ]:
        if timestamp is None:
            return None, None, ("simulator.timestamp_missing",)
        measurement = AcquisitionMeasurement(
            metric=binding.metric,
            source_id=binding.source_id,
            device_id=binding.device_id,
            value=value,
            unit=unit,
            timestamp=timestamp,
            status="valid",
            provenance="synthetic",
            metadata={
                "simulated": True,
                "origin": "in_memory_virtual_filesystem",
            },
        )
        source_role = (
            binding.source_kind
            if binding.source_kind
            in ("battery", "ac", "thermal", "thermal_primary", "environment", "other")
            else "other"
        )
        device = AcquisitionDeviceIdentity(
            device_id=binding.device_id,
            device_kind=binding.device_kind,
            transport="simulated",
            metadata={"simulated": True},
        )
        source = AcquisitionSourceIdentity(
            source_id=binding.source_id,
            device_id=binding.device_id,
            role=source_role,
            status="supplied",
            provenance="synthetic",
            source_root=binding.source_root,
            metadata={"simulated": True},
        )
        session = AcquisitionSession(
            session_id="simulated-measurement-session",
            capture_origin="synthetic",
            start_timestamp=timestamp,
            end_timestamp=timestamp,
            sampling_interval_seconds=request.requested_sampling_interval_seconds,
            status="partial",
            devices=(device,),
            sources=(source,),
            measurements=(measurement,),
            metadata={
                "simulated": True,
                "policy_id": decision.policy_id,
                "policy_version": decision.policy_version,
            },
        )
        validation = validate_acquisition_session(session)
        if not validation.valid or validation.session is None:
            codes = tuple(issue.code for issue in validation.issues)
            return None, None, ("simulator.measurement_contract_invalid",) + codes
        return validation.session.measurements[0], validation.session, ()

    def read(
        self,
        request: Any,
        policy: Any,
        allowlist: Any,
        approval: Any = None,
        *,
        evaluated_at: str | None = None,
        session_id: str | None = None,
    ) -> SimulatedReadResult:
        """Evaluate policy, then read one virtual regular file in memory."""
        sid = session_id or self.session_id
        request_model = None
        try:
            decision = evaluate_acquisition_request(
                request,
                policy,
                allowlist,
                approval,
                evaluated_at=evaluated_at,
            )
            request_result = validate_acquisition_request(request)
            request_model = request_result.request if request_result.valid else None
            if not decision.allowed or request_model is None:
                reasons = tuple(decision.reason_codes) or ("simulator.policy_denied",)
                return _result(
                    SIMULATED_READ_DENIED,
                    reasons,
                    issues=decision.issues,
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model or request,
                )
            if self._binding_conflicts:
                return _result(
                    SIMULATED_READ_DENIED,
                    self._binding_conflicts,
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                )
            fs = self.filesystem
            if fs.node_count() > self.limits.max_nodes:
                return _result(
                    SIMULATED_READ_RESOURCE_LIMIT,
                    ("simulator.node_limit_exceeded",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                )
            binding, binding_reasons, binding_status = self._binding_for(request_model)
            if binding is None:
                return _result(
                    binding_status,
                    binding_reasons,
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                )
            if len(str(binding.metadata)) > self.limits.max_metadata_size:
                return _result(
                    SIMULATED_READ_RESOURCE_LIMIT,
                    ("simulator.metadata_limit_exceeded",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                )
            if max(
                len([part for part in binding.source_root.split("/") if part]),
                len([part for part in binding.virtual_path.split("/") if part]),
            ) > self.limits.max_directory_depth:
                return _result(
                    SIMULATED_READ_RESOURCE_LIMIT,
                    ("simulator.path_depth_exceeded",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                )
            self._reads += 1
            if self._reads > self.limits.max_reads_per_session:
                return _result(
                    SIMULATED_READ_RESOURCE_LIMIT,
                    ("simulator.read_limit_exceeded",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                )
            root_id, root_status, root_reasons = self._resolve(
                binding.source_root, role="root"
            )
            if root_id is None:
                return _result(
                    root_status,
                    root_reasons,
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                )
            root_node = fs.get_node(root_id)
            if root_node is None:
                return _result(
                    SIMULATED_READ_STALE_NODE,
                    ("simulator.source_root_removed",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=root_id,
                )
            if root_node.kind != "directory":
                return _result(
                    SIMULATED_READ_UNEXPECTED_NODE,
                    ("simulator.source_root_not_directory",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=root_id,
                )
            if self._permission_denied(root_id, root_id):
                return _result(
                    SIMULATED_READ_PERMISSION_DENIED,
                    ("simulator.permission_denied",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=root_id,
                )
            target_id, target_status, target_reasons = self._resolve(
                binding.virtual_path, role="target"
            )
            if target_id is None:
                return _result(
                    target_status,
                    target_reasons,
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                )
            if not fs.is_within(target_id, root_id):
                return _result(
                    SIMULATED_READ_CONTAINMENT_FAILURE,
                    ("simulator.outside_source_root",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                )
            target_node = fs.get_node(target_id)
            if target_node is None:
                return _result(
                    SIMULATED_READ_STALE_NODE,
                    ("simulator.node_removed",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                )
            if target_node.kind == "symlink":
                return _result(
                    SIMULATED_READ_SYMLINK_REJECTED,
                    ("simulator.symlink_traversal",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                )
            if target_node.kind != "file":
                return _result(
                    SIMULATED_READ_UNEXPECTED_NODE,
                    ("simulator.target_not_regular_file",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                )
            if self._permission_denied(target_id, root_id):
                return _result(
                    SIMULATED_READ_PERMISSION_DENIED,
                    ("simulator.permission_denied",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                )
            root_handle = fs.handle(root_id)
            target_handle = fs.handle(target_id)
            filesystem_generation = fs.generation
            content_before = bytes(target_node.content)
            if len(content_before) > self.limits.max_file_size:
                return _result(
                    SIMULATED_READ_RESOURCE_LIMIT,
                    ("simulator.file_size_limit_exceeded",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                )
            if len(content_before) > request_model.requested_payload_bytes:
                return _result(
                    SIMULATED_READ_RESOURCE_LIMIT,
                    ("simulator.request_payload_exceeded",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                )
            if (
                self._total_bytes_returned + len(content_before)
                > self.limits.max_total_bytes
            ):
                return _result(
                    SIMULATED_READ_RESOURCE_LIMIT,
                    ("simulator.total_bytes_limit_exceeded",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                )
            hook = self._race_hooks.get(request_model.request_id)
            if hook is not None:
                try:
                    hook(fs)
                except Exception:
                    return _result(
                        SIMULATED_READ_RACE_DETECTED,
                        ("simulator.race_hook_error",),
                        session_id=sid,
                        policy_decision=decision,
                        request=request_model,
                        binding=binding,
                        node_id=target_id,
                        filesystem_generation=fs.generation,
                    )
            race_status, race_reasons = self._verify_after_hook(
                binding=binding,
                root_id=root_id,
                target_id=target_id,
                root_handle=root_handle,
                target_handle=target_handle,
                filesystem_generation=filesystem_generation,
                content_before=content_before,
            )
            if race_status is not None:
                return _result(
                    race_status,
                    race_reasons,
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                    filesystem_generation=fs.generation,
                )
            current_target = fs.get_node(target_id)
            if current_target is None:
                return _result(
                    SIMULATED_READ_STALE_NODE,
                    ("simulator.node_removed",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                    filesystem_generation=fs.generation,
                )
            content = bytes(current_target.content)
            if len(content) > self.limits.max_file_size:
                return _result(
                    SIMULATED_READ_RESOURCE_LIMIT,
                    ("simulator.file_size_limit_exceeded",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                    filesystem_generation=fs.generation,
                )
            if len(content) > request_model.requested_payload_bytes:
                return _result(
                    SIMULATED_READ_RESOURCE_LIMIT,
                    ("simulator.request_payload_exceeded",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                    filesystem_generation=fs.generation,
                )
            if self._total_bytes_returned + len(content) > self.limits.max_total_bytes:
                return _result(
                    SIMULATED_READ_RESOURCE_LIMIT,
                    ("simulator.total_bytes_limit_exceeded",),
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                    filesystem_generation=fs.generation,
                )
            value, unit, parse_reasons = _parse_simulated_value(
                content,
                binding.expected_format,
                binding.expected_unit,
                self.limits.max_parse_depth,
            )
            if parse_reasons:
                parse_status = (
                    SIMULATED_READ_RESOURCE_LIMIT
                    if "simulator.parse_depth_exceeded" in parse_reasons
                    else SIMULATED_READ_MALFORMED
                )
                return _result(
                    parse_status,
                    parse_reasons,
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                    node_generation=current_target.generation,
                    filesystem_generation=fs.generation,
                )
            timestamp = (
                request_model.request_timestamp
                or evaluated_at
                or decision.evaluation_time
            )
            measurement, session, build_reasons = self._build_measurement_and_session(
                binding=binding,
                request=request_model,
                decision=decision,
                value=value,
                unit=unit,
                timestamp=timestamp,
            )
            if build_reasons:
                build_status = (
                    SIMULATED_READ_DENIED
                    if "simulator.timestamp_missing" in build_reasons
                    else SIMULATED_READ_MALFORMED
                )
                return _result(
                    build_status,
                    build_reasons,
                    session_id=sid,
                    policy_decision=decision,
                    request=request_model,
                    binding=binding,
                    node_id=target_id,
                    node_generation=current_target.generation,
                    filesystem_generation=fs.generation,
                )
            self._total_bytes_returned += len(content)
            return _result(
                SIMULATED_READ_OK,
                ("simulator.read_ok",),
                session_id=sid,
                policy_decision=decision,
                request=request_model,
                binding=binding,
                node_id=target_id,
                node_generation=current_target.generation,
                filesystem_generation=fs.generation,
                content=content,
                measurement=measurement,
                session=session,
                metadata={
                    "binding_id": binding.binding_id,
                    "virtual_source_root": binding.source_root,
                    "policy_decision": decision.decision,
                },
            )
        except Exception as error:
            return _result(
                SIMULATED_READ_DENIED,
                ("simulator.internal_failure",),
                issues=(
                    _issue(
                        "simulator.internal_failure",
                        "simulator",
                        f"simulated reader failed closed: {type(error).__name__}",
                    ),
                ),
                session_id=sid,
                request=request_model or request,
            )
