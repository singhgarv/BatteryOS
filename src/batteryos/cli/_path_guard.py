"""Lexical fixture-input path guard shared by the fixture-only CLIs.

This module performs no filesystem access. It only normalizes caller-provided
path text and identifies live host interface roots that must never be opened by
fixture-only input commands.
"""

import posixpath

PROTECTED_HOST_PREFIXES = ("/sys", "/proc", "/dev", "/run", "/var/run")


def normalized_path_for_guard(path_text: str) -> str:
    normalized = path_text.strip().replace("\\", "/")
    if not normalized:
        return ""
    normalized = posixpath.normpath(normalized)
    while normalized.startswith("//"):
        normalized = normalized[1:]
    return normalized


def is_protected_host_path(path_text: object) -> bool:
    if not isinstance(path_text, str):
        return False
    normalized = normalized_path_for_guard(path_text)
    if not normalized:
        return False
    segments = normalized.split("/")
    if ".." in segments:
        return True
    for prefix in PROTECTED_HOST_PREFIXES:
        if normalized == prefix or normalized.startswith(prefix + "/"):
            return True
    return False
