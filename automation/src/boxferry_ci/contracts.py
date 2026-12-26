"""Strict JSON contracts used at the untrusted workflow boundary."""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from pathlib import PurePosixPath

type Json = bool | int | float | str | list[Json] | dict[str, Json] | None

# Keep the historical CPython default recursion ceiling when its JSON
# scanner no longer applies that ceiling to both objects and arrays.
MAX_JSON_DEPTH = 1000
_JSON_TOKENS = re.compile(r'["{}\[\]\\]')


class BoundedJSONDecoder(json.JSONDecoder):
    """Bound nesting before parsing and keep the standard JSON rules and hooks."""

    max_depth = MAX_JSON_DEPTH

    def raw_decode(self, s: str, idx: int = 0) -> tuple[object, int]:
        if s[idx : idx + 1] not in ("{", "["):
            return super().raw_decode(s, idx)
        depth = 0
        in_string = False
        escaped = -1
        for match in _JSON_TOKENS.finditer(s, idx):
            if match.start() == escaped:
                continue
            token = match[0]
            if token == '"':
                in_string = not in_string
            elif in_string:
                if token == "\\":
                    escaped = match.start() + 1
            elif token in "{[":
                depth += 1
                if depth > self.max_depth:
                    raise RecursionError("JSON exceeds supported nesting depth")
            else:
                depth -= 1
                if depth == 0:
                    break
        return super().raw_decode(s, idx)


class ContractError(ValueError):
    """An input cannot safely satisfy the validation contract."""


def object_value(value: object, label: str) -> dict[str, object]:
    if not isinstance(value, Mapping) or any(not isinstance(key, str) for key in value):
        raise ContractError(f"{label} must be an object with string keys")
    return dict(value)


def strings(value: object, label: str, *, nonempty: bool = True) -> tuple[str, ...]:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        raise ContractError(f"{label} must be an array of nonempty strings")
    if nonempty and not value:
        raise ContractError(f"{label} may not be empty")
    if len(set(value)) != len(value):
        raise ContractError(f"{label} may not contain duplicates")
    return tuple(value)


def exact_sha(value: object, label: str) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{40}", value) is None:
        raise ContractError(f"{label} must be an exact lowercase 40-character Git SHA")
    return value


def relative_path(value: object, label: str, *, pattern: bool = False) -> str:
    if not isinstance(value, str) or not value or "\x00" in value or "\\" in value:
        raise ContractError(f"{label} must be a repository-relative POSIX path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or "." == value:
        raise ContractError(f"{label} escapes the repository")
    if not pattern and any(c in value for c in "*?["):
        raise ContractError(f"{label} is a path, not a pattern")
    return value
