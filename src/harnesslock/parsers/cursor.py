"""Extract Cursor MCP, permission, and rule slices."""

import json
import re
from pathlib import Path

from ..canonical import canonical_markdown
from ..errors import ParseError
from ._common import (
    McpRedactor, Object, ParsedSlices, encode_slices, portable_mcp_slices, read_object, read_text,
)

_PERMISSION_KEYS = ("mcpAllowlist", "terminalAllowlist", "autoRun")
_RULE_KEYS = ("description", "globs", "alwaysApply")
_DOUBLE_QUOTED = r'"(?:[^"\\]|\\.)*"'
_SINGLE_QUOTED = r"'(?:[^']|'')*'"
_QUOTED = rf"(?:{_DOUBLE_QUOTED}|{_SINGLE_QUOTED})"
_FLOW_ITEM = re.compile(rf"\s*({_QUOTED}|[^,\[\]{{}}'\"\s][^,\[\]{{}}]*?)\s*(,|$)")


def _without_comment(value: str) -> str:
    # A hash inside a quoted scalar or a glob is literal.
    quoted = re.match(_QUOTED, value)
    start = quoted.end() if quoted else 0
    comment = re.search(r"(^|\s)#", value[start:])
    return value[:start + comment.start()].rstrip() if comment else value.rstrip()


def _string_value(value: str) -> str:
    value = _without_comment(value)
    if re.fullmatch(_DOUBLE_QUOTED, value):
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            raise ParseError("Invalid Cursor rule string") from None
    if re.fullmatch(_SINGLE_QUOTED, value):
        return value[1:-1].replace("''", "'")
    if value and value[0] in "\"'|>&*![]{}":
        # A leading asterisk is common in plain Cursor glob values.
        if not value.startswith(("*/", "**", "*.")):
            raise ParseError("Unsupported Cursor rule frontmatter value")
    return value


def _glob_list(value: str) -> list[str]:
    closing = re.fullmatch(r"\[(.*)\](?:\s+#.*)?", value)
    if closing is None:
        raise ParseError("Invalid Cursor rule glob list")
    pending = closing[1].strip()
    globs = []
    while pending:
        match = _FLOW_ITEM.match(pending)
        if match is None:
            raise ParseError("Invalid Cursor rule glob list")
        globs.append(_string_value(match[1]))
        pending = pending[match.end():].lstrip()
    return globs


def _frontmatter(header: list[str]) -> Object:
    """Read the supported top-level rule fields from a flat YAML header."""
    result: Object = {}
    active_key = ""
    for line in header:
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("- ") and active_key == "globs":
            if result["globs"] == "":
                result["globs"] = []
            if not isinstance(result["globs"], list):
                raise ParseError("Invalid Cursor rule glob list")
            result["globs"].append(_string_value(stripped[2:].lstrip()))
            continue
        if line[0].isspace():
            if active_key in _RULE_KEYS:
                raise ParseError("Unsupported multiline Cursor rule frontmatter value")
            continue
        key, separator, value = line.partition(":")
        if not separator:
            raise ParseError("Invalid Cursor rule frontmatter field")
        active_key = _string_value(key.strip())
        if active_key == "<<":
            raise ParseError("Unsupported Cursor rule frontmatter merge")
        if active_key not in _RULE_KEYS:
            continue
        if active_key in result:
            raise ParseError("Duplicate Cursor rule frontmatter field")
        value = value.lstrip()
        if active_key == "alwaysApply":
            boolean = _without_comment(value).lower()
            if boolean not in ("true", "false"):
                raise ParseError("Cursor rule alwaysApply must be a boolean")
            result[active_key] = boolean == "true"
        elif active_key == "globs" and value.startswith("["):
            result[active_key] = _glob_list(value)
        else:
            result[active_key] = _string_value(value)
    return result


def _rule_slices(text: str) -> ParsedSlices:
    lines = text.split("\n")
    frontmatter = {}
    if lines[0].rstrip() == "---":
        for index, line in enumerate(lines[1:], start=1):
            if line.rstrip() == "---":
                frontmatter = _frontmatter(lines[1:index])
                text = "\n".join(lines[index + 1:])
                break
        else:
            raise ParseError("Unterminated Cursor rule frontmatter")
    slices = encode_slices({"frontmatter": frontmatter})
    slices["body"] = canonical_markdown(text)
    return slices


def parse(path: Path, *, text: str | None = None) -> ParsedSlices:
    """Parse a Cursor MCP file, JSONC permissions/settings, or instruction file."""
    if path.suffix == ".mdc":
        return _rule_slices(read_text(path) if text is None else text)
    if path.name == "AGENTS.md":
        return ParsedSlices({"AGENTS.md": canonical_markdown(read_text(path) if text is None else text)})
    if path.name == "mcp.json":
        redactor = McpRedactor()
        slices = portable_mcp_slices(read_object(path, text=text), redactor)
        return encode_slices(slices, redacted=redactor.redacted)
    if path.name in ("permissions.json", "settings.json"):
        data = read_object(path, comments=True, text=text)
        return encode_slices({key: data[key] for key in _PERMISSION_KEYS if key in data})
    raise ParseError("Unsupported Cursor configuration file")
