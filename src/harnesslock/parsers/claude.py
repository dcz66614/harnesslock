"""Extract Claude Code settings, MCP servers, workspace trust, and instructions."""

import json
from pathlib import Path

from ..canonical import canonical_markdown
from ..errors import ParseError
from ._common import (
    McpRedactor, Object, ParsedSlices, encode_slices, members, portable_mcp_slices, read_object, read_text,
)

_SETTINGS_KEYS = (
    "enabledPlugins",
    "extraKnownMarketplaces",
    "allowedMcpServers",
    "deniedMcpServers",
    "enabledMcpjsonServers",
    "disabledMcpjsonServers",
)
_PERMISSION_KEYS = ("allow", "ask", "deny", "defaultMode")
_TRUST_KEY = "hasTrustDialogAccepted"


def _user_slices(data: Object, redactor: McpRedactor) -> Object:
    slices = portable_mcp_slices(data, redactor)
    if _TRUST_KEY in data:
        slices[_TRUST_KEY] = data[_TRUST_KEY]
    project_trust = {}
    projects = members(data, "projects")
    for path in projects:
        project = members(projects, path)
        if _TRUST_KEY in project:
            project_trust[path] = {_TRUST_KEY: project[_TRUST_KEY]}
        prefix = f"projects.{json.dumps(path, ensure_ascii=False)}."
        slices.update(portable_mcp_slices(project, redactor, prefix))
    if project_trust:
        slices["projects"] = project_trust
    return slices


def _settings_slices(data: Object) -> Object:
    slices = {key: data[key] for key in _SETTINGS_KEYS if key in data}
    permissions = members(data, "permissions")
    slices.update({f"permissions.{key}": permissions[key]
                   for key in _PERMISSION_KEYS if key in permissions})
    for event, entries in members(data, "hooks").items():
        if event == "state":
            continue
        if not isinstance(entries, list):
            raise ParseError("Claude Code hook event must be an array")
        slices[f"hooks.{event}"] = entries
    slices.update({f"sandbox.{key}": value for key, value in members(data, "sandbox").items()})
    return slices


def parse(path: Path, *, text: str | None = None) -> ParsedSlices:
    """Parse a Claude Code configuration or CLAUDE.md."""
    if path.name == "CLAUDE.md":
        return ParsedSlices({"CLAUDE.md": canonical_markdown(read_text(path) if text is None else text)})
    if path.name in ("settings.json", "settings.local.json"):
        return encode_slices(_settings_slices(read_object(path, text=text)))
    redactor = McpRedactor()
    if path.name == ".mcp.json":
        slices = portable_mcp_slices(read_object(path, text=text), redactor)
    elif path.name == ".claude.json":
        slices = _user_slices(read_object(path, text=text), redactor)
    else:
        raise ParseError("Unsupported Claude Code configuration file")
    return encode_slices(slices, redacted=redactor.redacted)
