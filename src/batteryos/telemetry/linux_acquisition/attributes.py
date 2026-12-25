"""Read-only Linux attribute access with strict path validation (Phase 4).

Everything here is read-only: files are opened with ``"rb"`` only, only regular
files are read, size is bounded, and every target must resolve inside the
approved source root. No directory is created, no permission changed, and no
write, configuration, or shell operation exists in this module.
"""

from dataclasses import dataclass
import os
import re
import stat
from typing import Any

from batteryos.telemetry.linux_validation.model import (
    INVALID,
    UNAVAILABLE,
    VALID,
    TelemetryIssue,
)
from batteryos.telemetry.linux_acquisition.config import (
    AcquisitionPolicy,
    is_host_system_path,
)

MAX_ATTRIBUTE_BYTES = 4096
MAX_RELATIVE_SEGMENTS = 4
_SEGMENT_PATTERN = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$")


@dataclass(frozen=True)
class AttributeReadResult:
    """Result of one read-only attribute access attempt."""

    logical_name: str
    relative_path: Any
    state: str
    text: str | None = None
    issue: TelemetryIssue | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "logical_name": self.logical_name,
            "relative_path": self.relative_path,
            "state": self.state,
            "text": self.text,
            "issue": self.issue.to_dict() if self.issue else None,
        }


def validate_relative_path(relative_path: Any) -> tuple[bool, str]:
    """Validate a relative attribute path under an approved source root."""
    if not isinstance(relative_path, str) or not relative_path:
        return False, "attribute path must be a non-empty string"
    if "\\" in relative_path:
        return False, "attribute path must use forward slashes"
    if "\x00" in relative_path:
        return False, "attribute path contains a null byte"
    if relative_path.startswith("/") or (
        len(relative_path) > 1 and relative_path[1] == ":"
    ):
        return False, "attribute path must be relative to the approved source root"
    segments = relative_path.split("/")
    if len(segments) > MAX_RELATIVE_SEGMENTS:
        return False, "attribute path is too deep"
    for segment in segments:
        if segment in ("", ".", ".."):
            return False, "attribute path must not contain empty or traversal segments"
        if _SEGMENT_PATTERN.match(segment) is None:
            return False, f"attribute path segment {segment!r} is not an allowed name"
    return True, "path accepted"


def is_within_root(root_real: str, candidate_real: str) -> bool:
    """Return True when a resolved candidate path stays inside the root."""
    try:
        common = os.path.commonpath([root_real, candidate_real])
    except ValueError:
        return False
    return os.path.normcase(common) == os.path.normcase(root_real) and os.path.normcase(
        candidate_real
    ) != os.path.normcase(root_real)


def resolve_source_root(
    source_root: Any, policy: AcquisitionPolicy
) -> tuple[str | None, list[TelemetryIssue]]:
    """Validate an explicitly configured approved source root."""
    if not isinstance(source_root, str) or not source_root.strip():
        return None, [
            TelemetryIssue(
                "acquisition.source_root_invalid",
                "error",
                "source_root",
                "source_root must be an explicit non-empty path",
            )
        ]
    approved = policy.host_access_approved()
    if is_host_system_path(source_root):
        if not approved:
            return None, [
                TelemetryIssue(
                    "acquisition.host_access_blocked",
                    "error",
                    "source_root",
                    "live host device access is disabled by default; "
                    "an approved session policy is required for protected host paths",
                )
            ]
    if not os.path.isabs(source_root):
        return None, [
            TelemetryIssue(
                "acquisition.source_root_invalid",
                "error",
                "source_root",
                "source_root must be an absolute path",
            )
        ]
    real_root = os.path.realpath(source_root)
    if is_host_system_path(real_root):
        if not approved:
            return None, [
                TelemetryIssue(
                    "acquisition.host_access_blocked",
                    "error",
                    "source_root",
                    "live host device access is disabled by default; "
                    "an approved session policy is required for protected host paths",
                )
            ]
    if not os.path.exists(real_root) or not os.path.isdir(real_root):
        return None, [
            TelemetryIssue(
                "acquisition.source_root_invalid",
                "error",
                "source_root",
                "source_root must reference an existing directory",
            )
        ]
    return real_root, []


class ReadOnlyAttributeReader:
    """Read-only attribute reader bounded to one approved source root."""

    def __init__(self, root_real: str, *, max_bytes: int = MAX_ATTRIBUTE_BYTES) -> None:
        self._root_real = root_real
        self._max_bytes = max_bytes

    @property
    def root_real(self) -> str:
        return self._root_real

    def _result(
        self,
        logical_name: str,
        relative_path: Any,
        state: str,
        *,
        text: str | None = None,
        code: str | None = None,
        severity: str = "error",
        message: str | None = None,
    ) -> AttributeReadResult:
        issue = (
            TelemetryIssue(code, severity, f"attributes.{logical_name}", message or "")
            if code
            else None
        )
        return AttributeReadResult(
            logical_name=logical_name,
            relative_path=relative_path if isinstance(relative_path, str) else None,
            state=state,
            text=text,
            issue=issue,
        )

    def read(self, logical_name: str, relative_path: Any) -> AttributeReadResult:
        """Read one attribute without ever following a path outside the root."""
        accepted, reason = validate_relative_path(relative_path)
        if not accepted:
            return self._result(
                logical_name,
                relative_path,
                INVALID,
                code="attribute.path_rejected",
                message=reason,
            )
        candidate = os.path.join(self._root_real, *relative_path.split("/"))
        candidate_real = os.path.realpath(candidate)
        if not is_within_root(self._root_real, candidate_real):
            return self._result(
                logical_name,
                relative_path,
                INVALID,
                code="attribute.path_rejected",
                message="attribute path escapes the approved source root",
            )
        try:
            info = os.stat(candidate_real, follow_symlinks=True)
        except FileNotFoundError:
            return self._result(
                logical_name,
                relative_path,
                UNAVAILABLE,
                code="attribute.missing",
                severity="warning",
                message="attribute file does not exist",
            )
        except PermissionError:
            return self._result(
                logical_name,
                relative_path,
                UNAVAILABLE,
                code="attribute.unreadable",
                message="permission denied while inspecting attribute",
            )
        except OSError as error:
            return self._result(
                logical_name,
                relative_path,
                UNAVAILABLE,
                code="attribute.unreadable",
                message=f"cannot inspect attribute: {type(error).__name__}",
            )
        if not stat.S_ISREG(info.st_mode):
            return self._result(
                logical_name,
                relative_path,
                INVALID,
                code="attribute.path_rejected",
                message="attribute path is not a regular file",
            )
        if info.st_size > self._max_bytes:
            return self._result(
                logical_name,
                relative_path,
                INVALID,
                code="attribute.oversized",
                message=f"attribute exceeds the {self._max_bytes} byte read limit",
            )
        try:
            with open(candidate_real, "rb") as handle:
                data = handle.read(self._max_bytes + 1)
        except FileNotFoundError:
            return self._result(
                logical_name,
                relative_path,
                UNAVAILABLE,
                code="attribute.missing",
                severity="warning",
                message="attribute file does not exist",
            )
        except PermissionError:
            return self._result(
                logical_name,
                relative_path,
                UNAVAILABLE,
                code="attribute.unreadable",
                message="permission denied while reading attribute",
            )
        except OSError as error:
            return self._result(
                logical_name,
                relative_path,
                UNAVAILABLE,
                code="attribute.unreadable",
                message=f"cannot read attribute: {type(error).__name__}",
            )
        if len(data) > self._max_bytes:
            return self._result(
                logical_name,
                relative_path,
                INVALID,
                code="attribute.oversized",
                message=f"attribute exceeds the {self._max_bytes} byte read limit",
            )
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            return self._result(
                logical_name,
                relative_path,
                INVALID,
                code="attribute.invalid_encoding",
                message="attribute content is not valid UTF-8",
            )
        if not text.strip():
            return self._result(
                logical_name,
                relative_path,
                UNAVAILABLE,
                code="attribute.empty",
                severity="warning",
                message="attribute file is empty",
            )
        return AttributeReadResult(
            logical_name=logical_name,
            relative_path=relative_path,
            state=VALID,
            text=text,
            issue=None,
        )
