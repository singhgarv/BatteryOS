"""Pure in-memory descriptor-relative secure-acquisition contract simulation.

This module models identity checks, no-follow resolution, TOCTOU verification,
resource bounds and cancellation without calling any real filesystem API.
"""

from collections.abc import Callable
import hashlib
import re
from typing import Any

from batteryos.acquisition_security.models import (
    FileIdentity,
    SECURE_ACQUISITION_SCOPE,
    SECURE_LIMITATION_NOTE,
    SECURE_REASON_CANCELLED,
    SECURE_REASON_CONTAINMENT,
    SECURE_REASON_CONTENT_CHANGED,
    SECURE_REASON_DESCRIPTOR_CLOSED,
    SECURE_REASON_DESCRIPTOR_MISMATCH,
    SECURE_REASON_IDENTITY_CHANGED,
    SECURE_REASON_INVALID_ARGUMENT,
    SECURE_REASON_INVALID_FLAGS,
    SECURE_REASON_INVALID_PATH,
    SECURE_REASON_MODE_DENIED,
    SECURE_REASON_NO_FOLLOW_REQUIRED,
    SECURE_REASON_NODE_MISSING,
    SECURE_REASON_OWNER_MISMATCH,
    SECURE_REASON_PATH_TRAVERSAL,
    SECURE_REASON_PERMISSION,
    SECURE_REASON_RACE,
    SECURE_REASON_RESOURCE_LIMIT,
    SECURE_REASON_SYMLINK,
    SECURE_REASON_UNEXPECTED_NODE,
    SECURE_STATUS_CANCELLED,
    SECURE_STATUS_CONTAINMENT_FAILURE,
    SECURE_STATUS_DESCRIPTOR_CLOSED,
    SECURE_STATUS_DESCRIPTOR_IDENTITY_MISMATCH,
    SECURE_STATUS_INVALID_ARGUMENT,
    SECURE_STATUS_OK,
    SECURE_STATUS_PATH_TRAVERSAL_REJECTED,
    SECURE_STATUS_PERMISSION_DENIED,
    SECURE_STATUS_RACE_DETECTED,
    SECURE_STATUS_RESOURCE_LIMIT,
    SECURE_STATUS_STALE_DESCRIPTOR,
    SECURE_STATUS_SYMLINK_REJECTED,
    SECURE_STATUS_UNEXPECTED_NODE,
    SUPPORTED_OPEN_FLAGS,
    SecureAcquisitionLimits,
    SecureAcquisitionPolicy,
    SecureDescriptor,
    SecureOperationResult,
)
from batteryos.acquisition_simulator.virtual_fs import (
    VirtualFilesystem,
    VirtualNode,
)
from batteryos.telemetry.linux_validation.model import TelemetryIssue

_SEGMENT_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$")


def _issue(code: str, path: str, message: str) -> TelemetryIssue:
    return TelemetryIssue(code, "error", path, message)


def _result(
    status: str,
    reasons: tuple[str, ...] = (),
    *,
    issues: tuple[TelemetryIssue, ...] = (),
    descriptor: SecureDescriptor | None = None,
    content: bytes = b"",
    metadata: dict[str, Any] | None = None,
) -> SecureOperationResult:
    base_metadata = {
        "simulated": True,
        "scope": SECURE_ACQUISITION_SCOPE,
        "limitation": SECURE_LIMITATION_NOTE,
    }
    if metadata:
        base_metadata.update(metadata)
    return SecureOperationResult(
        status=status,
        success=status == SECURE_STATUS_OK,
        reason_codes=tuple(dict.fromkeys(reasons)),
        issues=issues,
        descriptor=descriptor,
        content=content,
        content_bytes=len(content),
        metadata=base_metadata,
    )


def _identity(node: VirtualNode) -> FileIdentity:
    return FileIdentity(
        device_id=node.device_id,
        inode=node.inode,
        generation=node.generation,
        kind=node.kind,
        owner_uid=node.owner_uid,
        owner_gid=node.owner_gid,
        mode=node.mode,
        size=len(node.content) if node.kind == "file" else 0,
    )


def _content_digest(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


class SecureDescriptorResolver:
    """Deterministic simulated descriptor-relative resolver (no real I/O)."""

    def __init__(
        self,
        filesystem: VirtualFilesystem,
        *,
        limits: SecureAcquisitionLimits | None = None,
        policy: SecureAcquisitionPolicy | None = None,
    ) -> None:
        if not isinstance(filesystem, VirtualFilesystem):
            raise TypeError("filesystem must be a VirtualFilesystem")
        self.filesystem = filesystem
        self.limits = limits or SecureAcquisitionLimits()
        self.policy = policy or SecureAcquisitionPolicy()
        self._validate_configuration()
        self._next_descriptor = 1
        self._open_descriptors: dict[str, SecureDescriptor] = {}
        self._closed_descriptors: set[str] = set()
        self._descriptor_opens = 0
        self._total_bytes_read = 0

    def _validate_configuration(self) -> None:
        for name, value in self.limits.to_dict().items():
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"{name} must be a positive integer")
        if not isinstance(self.policy, SecureAcquisitionPolicy):
            raise TypeError("policy must be a SecureAcquisitionPolicy")
        if self.policy.require_owner and (
            isinstance(self.policy.expected_uid, bool)
            or not isinstance(self.policy.expected_uid, int)
            or isinstance(self.policy.expected_gid, bool)
            or not isinstance(self.policy.expected_gid, int)
        ):
            raise ValueError(
                "expected_uid and expected_gid must be integers when require_owner is true"
            )

    def _next_descriptor_id(self) -> str:
        descriptor_id = f"secure-descriptor-{self._next_descriptor}"
        self._next_descriptor += 1
        return descriptor_id

    def _permission_failure(
        self, node: VirtualNode, path: str
    ) -> tuple[str, str, TelemetryIssue] | None:
        if node.permissions == "denied":
            return (
                SECURE_STATUS_PERMISSION_DENIED,
                SECURE_REASON_PERMISSION,
                _issue(SECURE_REASON_PERMISSION, path, "simulated permission denied"),
            )
        if node.mode & 0o444 == 0:
            return (
                SECURE_STATUS_PERMISSION_DENIED,
                SECURE_REASON_MODE_DENIED,
                _issue(
                    SECURE_REASON_MODE_DENIED,
                    path,
                    "simulated ownership mode grants no read permission",
                ),
            )
        if self.policy.require_owner and (
            node.owner_uid != self.policy.expected_uid
            or node.owner_gid != self.policy.expected_gid
        ):
            return (
                SECURE_STATUS_PERMISSION_DENIED,
                SECURE_REASON_OWNER_MISMATCH,
                _issue(
                    SECURE_REASON_OWNER_MISMATCH,
                    path,
                    "simulated ownership does not match configured owner",
                ),
            )
        return None

    def _validate_relative_path(
        self, relative_path: Any
    ) -> tuple[list[str] | None, str, tuple[str, ...], tuple[TelemetryIssue, ...]]:
        if not isinstance(relative_path, str) or not relative_path.strip():
            return (
                None,
                SECURE_STATUS_INVALID_ARGUMENT,
                (SECURE_REASON_INVALID_PATH,),
                (
                    _issue(
                        SECURE_REASON_INVALID_PATH,
                        "relative_path",
                        "relative path must be a non-empty string",
                    ),
                ),
            )
        if "\\" in relative_path or "\x00" in relative_path or relative_path.startswith("/"):
            return (
                None,
                SECURE_STATUS_PATH_TRAVERSAL_REJECTED,
                (SECURE_REASON_INVALID_PATH,),
                (
                    _issue(
                        SECURE_REASON_INVALID_PATH,
                        "relative_path",
                        "relative path must be descriptor-relative POSIX text",
                    ),
                ),
            )
        segments = relative_path.split("/")
        if any(segment in {"", ".", "..", "~"} for segment in segments):
            return (
                None,
                SECURE_STATUS_PATH_TRAVERSAL_REJECTED,
                (SECURE_REASON_PATH_TRAVERSAL,),
                (
                    _issue(
                        SECURE_REASON_PATH_TRAVERSAL,
                        "relative_path",
                        "empty, current-directory, parent or home traversal segments are rejected",
                    ),
                ),
            )
        if len(segments) > self.limits.max_components:
            return (
                None,
                SECURE_STATUS_RESOURCE_LIMIT,
                (SECURE_REASON_RESOURCE_LIMIT,),
                (
                    _issue(
                        SECURE_REASON_RESOURCE_LIMIT,
                        "relative_path",
                        "relative path exceeds maximum component count",
                    ),
                ),
            )
        for segment in segments:
            if len(segment) > self.limits.max_component_length:
                return (
                    None,
                    SECURE_STATUS_RESOURCE_LIMIT,
                    (SECURE_REASON_RESOURCE_LIMIT,),
                    (
                        _issue(
                            SECURE_REASON_RESOURCE_LIMIT,
                            "relative_path",
                            "relative path component exceeds maximum length",
                        ),
                    ),
                )
            if _SEGMENT_PATTERN.match(segment) is None:
                return (
                    None,
                    SECURE_STATUS_INVALID_ARGUMENT,
                    (SECURE_REASON_INVALID_PATH,),
                    (
                        _issue(
                            SECURE_REASON_INVALID_PATH,
                            "relative_path",
                            "relative path contains a disallowed component",
                        ),
                    ),
                )
        return list(segments), SECURE_STATUS_OK, (), ()

    def _validate_flags(
        self, flags: Any
    ) -> tuple[tuple[str, ...] | None, str, tuple[str, ...], tuple[TelemetryIssue, ...]]:
        if not isinstance(flags, (list, tuple)) or any(
            not isinstance(flag, str) for flag in flags
        ):
            return (
                None,
                SECURE_STATUS_INVALID_ARGUMENT,
                (SECURE_REASON_INVALID_FLAGS,),
                (
                    _issue(
                        SECURE_REASON_INVALID_FLAGS,
                        "flags",
                        "open flags must be a list or tuple of strings",
                    ),
                ),
            )
        unknown = tuple(sorted(set(flags) - SUPPORTED_OPEN_FLAGS))
        if unknown:
            return (
                None,
                SECURE_STATUS_INVALID_ARGUMENT,
                (SECURE_REASON_INVALID_FLAGS,),
                (
                    _issue(
                        SECURE_REASON_INVALID_FLAGS,
                        "flags",
                        f"unsupported simulated flags: {unknown!r}",
                    ),
                ),
            )
        if self.policy.no_follow_required and "no_follow" not in flags:
            return (
                None,
                SECURE_STATUS_INVALID_ARGUMENT,
                (SECURE_REASON_NO_FOLLOW_REQUIRED,),
                (
                    _issue(
                        SECURE_REASON_NO_FOLLOW_REQUIRED,
                        "flags",
                        "no_follow must be explicit for secure descriptor opens",
                    ),
                ),
            )
        return tuple(flags), SECURE_STATUS_OK, (), ()

    def _descriptor_failure(
        self, descriptor: Any
    ) -> tuple[SecureOperationResult | None, VirtualNode | None]:
        if not isinstance(descriptor, SecureDescriptor):
            return (
                _result(
                    SECURE_STATUS_DESCRIPTOR_IDENTITY_MISMATCH,
                    (SECURE_REASON_DESCRIPTOR_MISMATCH,),
                    issues=(
                        _issue(
                            SECURE_REASON_DESCRIPTOR_MISMATCH,
                            "descriptor",
                            "descriptor must be a SecureDescriptor contract",
                        ),
                    ),
                ),
                None,
            )
        registered = self._open_descriptors.get(descriptor.descriptor_id)
        if registered is None or registered != descriptor:
            return (
                _result(
                    SECURE_STATUS_DESCRIPTOR_IDENTITY_MISMATCH,
                    (SECURE_REASON_DESCRIPTOR_MISMATCH,),
                    descriptor=descriptor,
                    issues=(
                        _issue(
                            SECURE_REASON_DESCRIPTOR_MISMATCH,
                            "descriptor",
                            "descriptor identity does not match the registered open descriptor",
                        ),
                    ),
                ),
                None,
            )
        if descriptor.descriptor_id in self._closed_descriptors:
            return (
                _result(
                    SECURE_STATUS_DESCRIPTOR_CLOSED,
                    (SECURE_REASON_DESCRIPTOR_CLOSED,),
                    descriptor=descriptor,
                    issues=(
                        _issue(
                            SECURE_REASON_DESCRIPTOR_CLOSED,
                            "descriptor",
                            "descriptor is closed",
                        ),
                    ),
                ),
                None,
            )
        fs = self.filesystem
        root = fs.get_node(descriptor.root_node_id)
        if root is None:
            return (
                _result(
                    SECURE_STATUS_STALE_DESCRIPTOR,
                    (SECURE_REASON_NODE_MISSING,),
                    descriptor=descriptor,
                ),
                None,
            )
        if _identity(root) != descriptor.root_identity:
            return (
                _result(
                    SECURE_STATUS_RACE_DETECTED,
                    (SECURE_REASON_IDENTITY_CHANGED, SECURE_REASON_RACE),
                    descriptor=descriptor,
                ),
                None,
            )
        if root.kind != "directory":
            return (
                _result(
                    SECURE_STATUS_UNEXPECTED_NODE,
                    (SECURE_REASON_UNEXPECTED_NODE,),
                    descriptor=descriptor,
                ),
                None,
            )
        permission = self._permission_failure(root, "descriptor.root")
        if permission is not None:
            return (
                _result(
                    permission[0],
                    (permission[1],),
                    descriptor=descriptor,
                    issues=(permission[2],),
                ),
                None,
            )
        if len(descriptor.path_node_ids) != len(descriptor.path_identities):
            return (
                _result(
                    SECURE_STATUS_DESCRIPTOR_IDENTITY_MISMATCH,
                    (SECURE_REASON_DESCRIPTOR_MISMATCH,),
                    descriptor=descriptor,
                ),
                None,
            )
        for node_id, expected_identity in zip(
            descriptor.path_node_ids, descriptor.path_identities
        ):
            node = fs.get_node(node_id)
            if node is None:
                return (
                    _result(
                        SECURE_STATUS_STALE_DESCRIPTOR,
                        (SECURE_REASON_NODE_MISSING,),
                        descriptor=descriptor,
                    ),
                    None,
                )
            if _identity(node) != expected_identity:
                return (
                    _result(
                        SECURE_STATUS_RACE_DETECTED,
                        (SECURE_REASON_IDENTITY_CHANGED, SECURE_REASON_RACE),
                        descriptor=descriptor,
                    ),
                    None,
                )
            if node.kind == "symlink":
                return (
                    _result(
                        SECURE_STATUS_SYMLINK_REJECTED,
                        (SECURE_REASON_SYMLINK,),
                        descriptor=descriptor,
                    ),
                    None,
                )
            permission = self._permission_failure(node, f"descriptor.{node.name}")
            if permission is not None:
                return (
                    _result(
                        permission[0],
                        (permission[1],),
                        descriptor=descriptor,
                        issues=(permission[2],),
                    ),
                    None,
                )
        target = fs.get_node(descriptor.target_node_id)
        if target is None:
            return (
                _result(
                    SECURE_STATUS_STALE_DESCRIPTOR,
                    (SECURE_REASON_NODE_MISSING,),
                    descriptor=descriptor,
                ),
                None,
            )
        if _identity(target) != descriptor.target_identity:
            return (
                _result(
                    SECURE_STATUS_RACE_DETECTED,
                    (SECURE_REASON_IDENTITY_CHANGED, SECURE_REASON_RACE),
                    descriptor=descriptor,
                ),
                None,
            )
        if not fs.is_within(descriptor.target_node_id, descriptor.root_node_id):
            return (
                _result(
                    SECURE_STATUS_CONTAINMENT_FAILURE,
                    (SECURE_REASON_CONTAINMENT,),
                    descriptor=descriptor,
                ),
                None,
            )
        return None, target

    def open_root(self, *, cancellation_requested: bool = False) -> SecureOperationResult:
        if cancellation_requested is True:
            return _result(SECURE_STATUS_CANCELLED, (SECURE_REASON_CANCELLED,))
        if self._descriptor_opens >= self.limits.max_descriptor_opens:
            return _result(
                SECURE_STATUS_RESOURCE_LIMIT,
                (SECURE_REASON_RESOURCE_LIMIT,),
            )
        root = self.filesystem.get_node(self.filesystem.root_id)
        if root is None:
            return _result(
                SECURE_STATUS_STALE_DESCRIPTOR,
                (SECURE_REASON_NODE_MISSING,),
            )
        permission = self._permission_failure(root, "root")
        if permission is not None:
            return _result(
                permission[0], (permission[1],), issues=(permission[2],)
            )
        self._descriptor_opens += 1
        root_identity = _identity(root)
        descriptor = SecureDescriptor(
            descriptor_id=self._next_descriptor_id(),
            root_node_id=root.node_id,
            root_identity=root_identity,
            target_node_id=root.node_id,
            target_identity=root_identity,
            path_node_ids=(root.node_id,),
            path_identities=(root_identity,),
            relative_components=(),
            flags=("no_follow", "cloexec"),
            content_digest=None,
            content_bytes=0,
            open_generation=self.filesystem.generation,
        )
        self._open_descriptors[descriptor.descriptor_id] = descriptor
        return _result(
            SECURE_STATUS_OK,
            descriptor=descriptor,
            metadata={"target_kind": "directory", "virtual_path": "/virtual"},
        )

    def open_directory(
        self,
        parent_descriptor: Any,
        relative_path: Any,
        *,
        flags: tuple[str, ...] = ("no_follow", "cloexec"),
        cancellation_requested: bool = False,
    ) -> SecureOperationResult:
        return self._open_relative(
            parent_descriptor,
            relative_path,
            expected_kind="directory",
            flags=flags,
            cancellation_requested=cancellation_requested,
        )

    def open_file(
        self,
        parent_descriptor: Any,
        relative_path: Any,
        *,
        flags: tuple[str, ...] = ("no_follow", "cloexec"),
        cancellation_requested: bool = False,
    ) -> SecureOperationResult:
        return self._open_relative(
            parent_descriptor,
            relative_path,
            expected_kind="file",
            flags=flags,
            cancellation_requested=cancellation_requested,
        )

    def _open_relative(
        self,
        parent_descriptor: Any,
        relative_path: Any,
        *,
        expected_kind: str,
        flags: Any,
        cancellation_requested: bool,
    ) -> SecureOperationResult:
        if cancellation_requested is True:
            return _result(SECURE_STATUS_CANCELLED, (SECURE_REASON_CANCELLED,))
        checked_flags, flag_status, flag_reasons, flag_issues = self._validate_flags(flags)
        if checked_flags is None:
            return _result(flag_status, flag_reasons, issues=flag_issues)
        segments, path_status, path_reasons, path_issues = self._validate_relative_path(
            relative_path
        )
        if segments is None:
            return _result(path_status, path_reasons, issues=path_issues)
        failure, parent_node = self._descriptor_failure(parent_descriptor)
        if failure is not None or parent_node is None:
            return failure or _result(
                SECURE_STATUS_STALE_DESCRIPTOR, (SECURE_REASON_NODE_MISSING,)
            )
        if parent_node.kind != "directory":
            return _result(
                SECURE_STATUS_UNEXPECTED_NODE,
                (SECURE_REASON_UNEXPECTED_NODE,),
            )
        if self._descriptor_opens >= self.limits.max_descriptor_opens:
            return _result(
                SECURE_STATUS_RESOURCE_LIMIT,
                (SECURE_REASON_RESOURCE_LIMIT,),
            )
        fs = self.filesystem
        current_node_id = parent_node.node_id
        path_node_ids = list(parent_descriptor.path_node_ids)
        path_identities = list(parent_descriptor.path_identities)
        for segment in segments:
            directory = fs.get_node(current_node_id)
            if directory is None or directory.removed or directory.kind != "directory":
                return _result(
                    SECURE_STATUS_STALE_DESCRIPTOR,
                    (SECURE_REASON_NODE_MISSING,),
                )
            child_id = directory.children.get(segment)
            if child_id is None:
                return _result(
                    SECURE_STATUS_INVALID_ARGUMENT,
                    (SECURE_REASON_NODE_MISSING,),
                    metadata={"segment": segment},
                )
            child = fs.get_node(child_id)
            if child is None:
                return _result(
                    SECURE_STATUS_STALE_DESCRIPTOR,
                    (SECURE_REASON_NODE_MISSING,),
                )
            if child.kind == "symlink":
                return _result(
                    SECURE_STATUS_SYMLINK_REJECTED,
                    (SECURE_REASON_SYMLINK,),
                    metadata={"segment": segment},
                )
            if child.kind not in {"directory", "file"}:
                return _result(
                    SECURE_STATUS_UNEXPECTED_NODE,
                    (SECURE_REASON_UNEXPECTED_NODE,),
                )
            if not fs.is_within(child_id, parent_descriptor.root_node_id):
                return _result(
                    SECURE_STATUS_CONTAINMENT_FAILURE,
                    (SECURE_REASON_CONTAINMENT,),
                )
            permission = self._permission_failure(child, segment)
            if permission is not None:
                return _result(
                    permission[0],
                    (permission[1],),
                    issues=(permission[2],),
                )
            path_node_ids.append(child_id)
            path_identities.append(_identity(child))
            current_node_id = child_id
        target = fs.get_node(current_node_id)
        if target is None:
            return _result(
                SECURE_STATUS_STALE_DESCRIPTOR,
                (SECURE_REASON_NODE_MISSING,),
            )
        if target.kind != expected_kind:
            return _result(
                SECURE_STATUS_UNEXPECTED_NODE,
                (SECURE_REASON_UNEXPECTED_NODE,),
            )
        content = bytes(target.content) if expected_kind == "file" else b""
        if expected_kind == "file":
            if len(content) > self.limits.max_file_bytes:
                return _result(
                    SECURE_STATUS_RESOURCE_LIMIT,
                    (SECURE_REASON_RESOURCE_LIMIT,),
                )
            digest = _content_digest(content)
        else:
            digest = None
        self._descriptor_opens += 1
        descriptor = SecureDescriptor(
            descriptor_id=self._next_descriptor_id(),
            root_node_id=parent_descriptor.root_node_id,
            root_identity=parent_descriptor.root_identity,
            target_node_id=target.node_id,
            target_identity=_identity(target),
            path_node_ids=tuple(path_node_ids),
            path_identities=tuple(path_identities),
            relative_components=(
                tuple(parent_descriptor.relative_components) + tuple(segments)
            ),
            flags=checked_flags,
            content_digest=digest,
            content_bytes=len(content),
            open_generation=fs.generation,
        )
        self._open_descriptors[descriptor.descriptor_id] = descriptor
        return _result(
            SECURE_STATUS_OK,
            descriptor=descriptor,
            metadata={
                "target_kind": expected_kind,
                "virtual_path": "/virtual/" + "/".join(descriptor.relative_components),
            },
        )

    def verify_descriptor(self, descriptor: Any) -> SecureOperationResult:
        failure, target = self._descriptor_failure(descriptor)
        if failure is not None:
            return failure
        return _result(
            SECURE_STATUS_OK,
            descriptor=descriptor,
            metadata={
                "target_kind": getattr(target, "kind", None),
                "virtual_path": "/virtual/" + "/".join(descriptor.relative_components),
            },
        )

    def read_descriptor(
        self,
        descriptor: Any,
        *,
        max_bytes: int | None = None,
        cancellation_requested: bool = False,
        race_hook: Callable[[VirtualFilesystem], Any] | None = None,
    ) -> SecureOperationResult:
        if cancellation_requested is True:
            return _result(SECURE_STATUS_CANCELLED, (SECURE_REASON_CANCELLED,))
        if max_bytes is None:
            effective_max_bytes = self.limits.max_file_bytes
        elif isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
            return _result(
                SECURE_STATUS_INVALID_ARGUMENT,
                (SECURE_REASON_INVALID_ARGUMENT,),
                issues=(
                    _issue(
                        SECURE_REASON_INVALID_ARGUMENT,
                        "max_bytes",
                        "max_bytes must be a positive integer",
                    ),
                ),
            )
        else:
            effective_max_bytes = max_bytes
        failure, target = self._descriptor_failure(descriptor)
        if failure is not None or target is None:
            return failure or _result(
                SECURE_STATUS_STALE_DESCRIPTOR, (SECURE_REASON_NODE_MISSING,)
            )
        if target.kind != "file":
            return _result(
                SECURE_STATUS_UNEXPECTED_NODE,
                (SECURE_REASON_UNEXPECTED_NODE,),
                descriptor=descriptor,
            )
        initial_content = bytes(target.content)
        if len(initial_content) > self.limits.max_file_bytes:
            return _result(
                SECURE_STATUS_RESOURCE_LIMIT,
                (SECURE_REASON_RESOURCE_LIMIT,),
                descriptor=descriptor,
            )
        if len(initial_content) > effective_max_bytes:
            return _result(
                SECURE_STATUS_RESOURCE_LIMIT,
                (SECURE_REASON_RESOURCE_LIMIT,),
                descriptor=descriptor,
            )
        if self._total_bytes_read + len(initial_content) > self.limits.max_total_bytes:
            return _result(
                SECURE_STATUS_RESOURCE_LIMIT,
                (SECURE_REASON_RESOURCE_LIMIT,),
                descriptor=descriptor,
            )
        if race_hook is not None:
            try:
                race_hook(self.filesystem)
            except Exception:
                return _result(
                    SECURE_STATUS_RACE_DETECTED,
                    (SECURE_REASON_RACE,),
                    descriptor=descriptor,
                    issues=(
                        _issue(
                            SECURE_REASON_RACE,
                            "race_hook",
                            "simulated race hook failed during descriptor read",
                        ),
                    ),
                )
            failure_after, target_after = self._descriptor_failure(descriptor)
            if failure_after is not None or target_after is None:
                reasons = (SECURE_REASON_RACE,)
                if failure_after is not None:
                    reasons = reasons + failure_after.reason_codes
                return _result(
                    SECURE_STATUS_RACE_DETECTED,
                    reasons,
                    descriptor=descriptor,
                    issues=failure_after.issues if failure_after else (),
                )
            target = target_after
        content = bytes(target.content)
        digest = _content_digest(content)
        if digest != descriptor.content_digest:
            return _result(
                SECURE_STATUS_RACE_DETECTED,
                (SECURE_REASON_CONTENT_CHANGED, SECURE_REASON_RACE),
                descriptor=descriptor,
            )
        if len(content) > self.limits.max_file_bytes or len(content) > effective_max_bytes:
            return _result(
                SECURE_STATUS_RESOURCE_LIMIT,
                (SECURE_REASON_RESOURCE_LIMIT,),
                descriptor=descriptor,
            )
        self._total_bytes_read += len(content)
        return _result(
            SECURE_STATUS_OK,
            descriptor=descriptor,
            content=content,
            metadata={
                "target_kind": "file",
                "virtual_path": "/virtual/" + "/".join(descriptor.relative_components),
                "content_digest": digest,
            },
        )

    def close_descriptor(self, descriptor: Any) -> SecureOperationResult:
        failure, _ = self._descriptor_failure(descriptor)
        if failure is not None and failure.status != SECURE_STATUS_DESCRIPTOR_CLOSED:
            return failure
        if failure is not None:
            return _result(
                SECURE_STATUS_OK,
                descriptor=descriptor,
                metadata={"already_closed": True},
            )
        self._closed_descriptors.add(descriptor.descriptor_id)
        return _result(
            SECURE_STATUS_OK,
            descriptor=descriptor,
            metadata={"closed": True},
        )
