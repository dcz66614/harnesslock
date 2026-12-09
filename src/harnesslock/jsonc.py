"""Decode JSON with comments and trailing commas."""

import json
from typing import Any

from .errors import ParseError

_JSON_WHITESPACE = " \t\r\n"


def _string_end(text: str, start: int) -> int:
    index = start + 1
    while index < len(text):
        if text[index] == '"':
            return index + 1
        index += 2 if text[index] == "\\" else 1
    return len(text)


def _block_comment_end(text: str, start: int) -> int:
    index = start + 2
    depth = 1
    while index < len(text):
        if text.startswith("/*", index):
            depth += 1
            index += 2
        elif text.startswith("*/", index):
            depth -= 1
            index += 2
            if depth == 0:
                return index
        else:
            index += 1
    raise ParseError("Unterminated JSONC block comment")


def strip_jsonc(text: str) -> str:
    """Replace comments with whitespace and remove trailing commas."""
    parts: list[str] = []
    index = 0
    previous = ""
    trailing_comma = None
    while index < len(text):
        char = text[index]
        end = index + 1
        if text.startswith("//", index):
            end = index + 2
            while end < len(text) and text[end] not in "\r\n":
                end += 1
            parts.append(" ")
        elif text.startswith("/*", index):
            end = _block_comment_end(text, index)
            parts.append(" ")
        elif char in _JSON_WHITESPACE:
            parts.append(char)
        else:
            if char in "]}" and trailing_comma is not None:
                parts[trailing_comma] = ""
            # An empty container or missing value cannot have a trailing comma.
            trailing_comma = (
                len(parts) if char == "," and previous not in "[{,:" else None
            )
            if char == '"':
                end = _string_end(text, index)
            parts.append(text[index:end])
            previous = char
        index = end
    return "".join(parts)


def loads(text: str) -> Any:
    """Parse JSONC with the standard-library JSON decoder."""
    try:
        return json.loads(strip_jsonc(text))
    except json.JSONDecodeError as exc:
        raise ParseError(f"Invalid JSONC at character {exc.pos + 1} after stripping") from None
