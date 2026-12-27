"""Small defensive read-only container helpers for analysis result models.

The helpers preserve normal JSON/dict/list compatibility while rejecting common
in-place mutation attempts on nested structures retained by frozen result models.
They provide ordinary in-process immutability, not cryptographic protection.
"""

from collections.abc import Mapping
import copy
from typing import Any


class ImmutableDict(dict):
    """A dict subclass that rejects in-place mutation after construction."""

    def _immutable(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("mapping is immutable")

    __setitem__ = _immutable
    __delitem__ = _immutable
    clear = _immutable
    pop = _immutable
    popitem = _immutable
    setdefault = _immutable
    update = _immutable

    def __ior__(self, other: Any) -> "ImmutableDict":
        self._immutable()
        return self

    def __copy__(self) -> dict[Any, Any]:
        return thaw_value(self)

    def __deepcopy__(self, memo: dict[int, Any]) -> dict[Any, Any]:
        return thaw_value(self)


class ImmutableList(list):
    """A list subclass that rejects in-place mutation after construction."""

    def _immutable(self, *args: Any, **kwargs: Any) -> None:
        raise TypeError("sequence is immutable")

    __setitem__ = _immutable
    __delitem__ = _immutable
    append = _immutable
    extend = _immutable
    insert = _immutable
    pop = _immutable
    remove = _immutable
    clear = _immutable
    sort = _immutable
    reverse = _immutable

    def __iadd__(self, other: Any) -> "ImmutableList":
        self._immutable()
        return self

    def __imul__(self, other: Any) -> "ImmutableList":
        self._immutable()
        return self

    def __copy__(self) -> list[Any]:
        return thaw_value(self)

    def __deepcopy__(self, memo: dict[int, Any]) -> list[Any]:
        return thaw_value(self)


def freeze_value(value: Any) -> Any:
    """Recursively copy JSON-like values into read-only containers."""

    if isinstance(value, Mapping):
        return ImmutableDict((key, freeze_value(item)) for key, item in value.items())
    if isinstance(value, list):
        return ImmutableList(freeze_value(item) for item in value)
    if isinstance(value, tuple):
        return tuple(freeze_value(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(freeze_value(item) for item in value)
    try:
        return copy.deepcopy(value)
    except Exception:
        return value


def thaw_value(value: Any) -> Any:
    """Return a plain mutable copy of a frozen value for serialization/export."""

    if isinstance(value, Mapping):
        return {key: thaw_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [thaw_value(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return [thaw_value(item) for item in value]
    try:
        return copy.deepcopy(value)
    except Exception:
        return value
