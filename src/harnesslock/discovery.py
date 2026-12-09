"""Enumerate the supported control-plane files under explicit roots."""

import os
import stat
import sys
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path

from .errors import LockError

_VSCODE_FILES = ("settings.json", "tasks.json", "extensions.json", "mcp.json", ".mcp.json")
_COPILOT_MCP = ".copilot/mcp-config.json"
_CURSOR_RULES = ".cursor/rules"
_HOME_FILES = {
    "claude": (".claude/settings.json", ".claude.json", ".claude/CLAUDE.md"),
    "codex": (".codex/config.toml", ".codex/hooks.json"),
    "cursor": (".cursor/mcp.json", ".cursor/permissions.json"),
}
_PROJECT_FILES = {
    "claude": (".claude/settings.json", ".claude/settings.local.json", ".mcp.json", "CLAUDE.md"),
    "codex": (".codex/config.toml",),
    "cursor": (".cursor/mcp.json", ".cursor/permissions.json", "AGENTS.md"),
    "vscode": (".mcp.json", *(f".vscode/{name}" for name in _VSCODE_FILES)),
}


@dataclass(frozen=True)
class ControlFile:
    tool: str
    path: Path
    relative_path: str
    scope: str = "project"

    def entry_id(self, slice_name: str) -> str:
        return f"{self.tool}:{self.relative_path}:{slice_name}"


def vscode_user_root(home: Path, *, platform: str, env: Mapping[str, str]) -> Path:
    if platform == "win32":
        appdata = env.get("APPDATA")
        return (Path(appdata) if appdata else home / "AppData/Roaming") / "Code/User"
    if platform == "darwin":
        return home / "Library/Application Support/Code/User"
    return home / ".config/Code/User"


def _candidates(home: Path, project: Path) -> Iterator[ControlFile]:
    for tool, paths in _PROJECT_FILES.items():
        for relative in paths:
            yield ControlFile(tool, project / relative, relative)
        for relative in _HOME_FILES.get(tool, ()):
            if home == project and relative in paths:
                continue
            yield ControlFile(tool, home / relative, relative, "home")

    vscode_root = Path(os.path.abspath(vscode_user_root(home, platform=sys.platform, env=os.environ)))
    vscode_relative = (vscode_root.relative_to(home).as_posix()
                       if vscode_root.is_relative_to(home) else "Code/User")
    for name in _VSCODE_FILES:
        yield ControlFile("vscode", vscode_root / name, f"{vscode_relative}/{name}", "home")

    copilot_home = os.environ.get("COPILOT_HOME")
    copilot_mcp = (Path(os.path.abspath(copilot_home)) / "mcp-config.json"
                   if copilot_home else home / _COPILOT_MCP)
    yield ControlFile("vscode", copilot_mcp, _COPILOT_MCP, "home")


def _cursor_rule_roots(home: Path, project: Path) -> Iterator[tuple[Path, str]]:
    yield project, "project"
    if home != project:
        yield home, "home"


def is_control_file(path: Path) -> bool:
    try:
        mode = path.stat().st_mode
        # An in-scope filename can redirect to an unrelated or credential file.
        if path.resolve() != path:
            raise LockError(f"Configuration file is reached through a symbolic link: {path}")
    except FileNotFoundError:
        return False
    except (OSError, RuntimeError):
        raise LockError(f"Cannot inspect configuration file {path}") from None
    if not stat.S_ISREG(mode):
        raise LockError(f"Configuration path is not a regular file: {path}")
    return True


def discover(home: Path, project: Path, *, include_user: bool = True) -> Iterator[ControlFile]:
    home, project = home.resolve(), project.resolve()
    for source in _candidates(home, project):
        if (include_user or source.scope == "project") and is_control_file(source.path):
            yield source

    for root, scope in _cursor_rule_roots(home, project):
        if include_user or scope == "project":
            yield from _discover_cursor_rules(root, scope)


def _discover_cursor_rules(root: Path, scope: str) -> Iterator[ControlFile]:
    rules = root / _CURSOR_RULES
    try:
        if rules.resolve() != rules:
            raise LockError(f"Cursor rule directory is reached through a symbolic link: {rules}")
        paths = sorted(rules.iterdir())
    except FileNotFoundError:
        return
    except (OSError, RuntimeError):
        raise LockError(f"Cannot inspect Cursor rule directory {rules}") from None
    for path in paths:
        if path.name.endswith(".mdc") and is_control_file(path):
            yield ControlFile("cursor", path, f"{_CURSOR_RULES}/{path.name}", scope)


def selected_scope(home: Path, project: Path, tool: str, relative: str, path: Path) -> str | None:
    home, project = home.resolve(), project.resolve()
    for source in _candidates(home, project):
        if source.tool == tool and source.path == path and relative in (
            source.relative_path, f"{source.scope}/{source.relative_path}",
        ):
            return source.scope
    if tool == "cursor":
        rule_dir, _, name = relative.rpartition("/")
        if name.endswith(".mdc"):
            return next(
                (scope for root, scope in _cursor_rule_roots(home, project)
                 if rule_dir in (_CURSOR_RULES, f"{scope}/{_CURSOR_RULES}")
                 and path.parent == root / _CURSOR_RULES and path.name == name),
                None,
            )
    return None


def is_selected(home: Path, project: Path, tool: str, relative: str, path: Path) -> bool:
    return selected_scope(home, project, tool, relative, path) is not None
