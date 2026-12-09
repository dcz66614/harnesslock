"""Canonical forms for content hashing."""

import hashlib
import json
import tomllib
from datetime import date, datetime, time
from typing import Any

from .errors import ParseError


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _toml_json_value(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _toml_json_value(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_toml_json_value(item) for item in value]
    # Escape the marker in ordinary strings so temporal values keep their type.
    if isinstance(value, str) and value.startswith("\0"):
        return "\0" + value
    if isinstance(value, (datetime, date, time)):
        return "\0" + value.isoformat()
    return value


def canonical_toml(text: str) -> bytes:
    try:
        parsed = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise ParseError("Invalid TOML") from None
    return canonical_json(_toml_json_value(parsed))


def canonical_markdown(text: str) -> bytes:
    lines = text.replace("\r\n", "\n").split("\n")
    normalized = "\n".join(line.rstrip() for line in lines)
    return (normalized.rstrip("\n") + "\n").encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
