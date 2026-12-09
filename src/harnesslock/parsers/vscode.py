"""Extract VS Code MCP, task, extension, and security settings slices."""

from pathlib import Path

from ..errors import ParseError
from ._common import McpRedactor, ParsedSlices, encode_slices, members, portable_mcp_slices, read_object

_SANDBOX_MCP = "chat.agent.sandbox.mcpServers"
_SETTINGS_KEYS = ("task.allowAutomaticTasks", "extensions.allowed", _SANDBOX_MCP)
_EXTENSION_KEYS = ("recommendations", "unwantedRecommendations")
_CONFIG_FILES = ("settings.json", "tasks.json", "extensions.json", "mcp.json", ".mcp.json", "mcp-config.json")


def parse(path: Path, *, text: str | None = None) -> ParsedSlices:
    """Parse one supported VS Code JSONC file."""
    if path.name not in _CONFIG_FILES:
        raise ParseError("Unsupported VS Code configuration file")

    data = read_object(path, comments=True, text=text)
    redactor = McpRedactor()
    if path.name == "settings.json":
        slices = {key: value for key, value in data.items()
                  if key.startswith("chat.mcp.") or key in _SETTINGS_KEYS}
        if _SANDBOX_MCP in slices:
            slices[_SANDBOX_MCP] = redactor.value(slices[_SANDBOX_MCP])
    elif path.name == "extensions.json":
        slices = {key: data[key] for key in _EXTENSION_KEYS if key in data}
    elif path.name == "tasks.json":
        slices = {}
        if "tasks" in data:
            tasks = data["tasks"]
            if not isinstance(tasks, list) or any(not isinstance(task, dict) for task in tasks):
                raise ParseError("VS Code tasks must be an array of objects")
            slices["tasks"] = tasks
    else:
        slices = portable_mcp_slices(data, redactor)
        if path.name != "mcp-config.json" and "servers" in data:
            servers = members(data, "servers")
            slices["servers"] = {name: redactor.value(value) for name, value in servers.items()}
    return encode_slices(slices, redacted=redactor.redacted)
