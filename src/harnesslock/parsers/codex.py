"""Extract MCP, security policy, marketplace, feature, and hook slices."""

import json
from pathlib import Path
import warnings

from ..canonical import canonical_toml
from ..errors import ParseError
from ._common import McpRedactor, Object, ParsedSlices, encode_slices, members, read_object, read_text

_APPROVAL_POLICIES = ("on-request", "on-failure", "never")
_CONFIG_KEYS = (
    "approval_policy",
    "sandbox_mode",
    "sandbox_workspace_write",
    "marketplaces",
    "plugins",
    "features",
)


def _hook_slices(data: Object) -> Object:
    slices = {}
    for event, value in members(data, "hooks").items():
        expected_type = dict if event == "state" else list
        if not isinstance(value, expected_type):
            raise ParseError("Invalid Codex hook event or state")
        slices[f"hooks.{event}"] = value
    return slices


def parse(path: Path, *, text: str | None = None) -> ParsedSlices:
    """Parse a Codex config.toml or hooks.json."""
    if path.name == "hooks.json":
        return encode_slices(_hook_slices(read_object(path, text=text)))
    if path.name != "config.toml":
        raise ParseError("Unsupported Codex configuration file")

    # Decode the canonical TOML representation to preserve its temporal types
    # when emitting individual slices.
    try:
        data = json.loads(canonical_toml(read_text(path) if text is None else text))
    except (ValueError, RecursionError):
        raise ParseError("Invalid Codex TOML") from None
    slices = {key: data[key] for key in _CONFIG_KEYS if key in data}

    if "approval_policy" in data and data["approval_policy"] not in _APPROVAL_POLICIES:
        message = "Unknown Codex approval_policy"
        if data["approval_policy"] == "untrusted":
            message = 'Codex approval_policy "untrusted" is retired'
        warnings.warn(message, stacklevel=2)

    marketplaces = members(data, "marketplaces")
    if "allowed_sources" in marketplaces:
        slices["marketplaces.allowed_sources"] = marketplaces["allowed_sources"]

    servers = members(data, "mcp_servers")
    redactor = McpRedactor()
    for name in servers:
        server = members(servers, name)
        # Quote dotted names so a server cannot shadow another server's tool.
        segment = json.dumps(name, ensure_ascii=False) if "." in name or '"' in name else name
        prefix = f"mcp_servers.{segment}"
        sanitized = redactor.server({key: value for key, value in server.items() if key != "tools"})
        slices[prefix] = sanitized
        tools = members(server, "tools")
        if "tools" in server:
            sanitized["tools"] = {}
        for tool, config in tools.items():
            config = redactor.value(config)
            sanitized["tools"][tool] = config
            slices[f"{prefix}.tools.{tool}"] = config

    permissions = members(data, "permissions")
    for name, profile in permissions.items():
        slices[f"permissions.{name}"] = profile
    slices.update(_hook_slices(data))
    return encode_slices(slices, redacted=redactor.redacted)
