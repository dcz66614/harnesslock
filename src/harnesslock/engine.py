"""Seal, verify, and approve canonical control-plane slices."""

import json
import os
import stat
from collections.abc import Iterator
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from typing import TypedDict

from . import lockfile
from .canonical import canonical_json, sha256_hex
from .discovery import ControlFile, discover, is_control_file, is_selected, selected_scope
from .errors import LockError, ParseError
from .lockfile import Entry
from .parsers import claude, codex, cursor, vscode
from .parsers._common import ParsedSlices
from .store import (
    FILE_SNAPSHOTS, SNAPSHOTS, prepare_store, prune_snapshots, read_snapshot,
    utc_timestamp, write_snapshot, writer_lock,
)

_PARSERS = {"claude": claude.parse, "codex": codex.parse, "cursor": cursor.parse, "vscode": vscode.parse}
# Track files whose parsers return no sensitive slices.
_EMPTY_FILE = "_file"
_SANDBOX_LEVELS = {"read-only": 0, "workspace-write": 1, "danger-full-access": 2}
_ALLOWLISTS = {
    "claude": {"permissions.allow", "allowedMcpServers", "enabledMcpjsonServers"},
    "codex": {"marketplaces.allowed_sources"},
    "cursor": {"mcpAllowlist", "terminalAllowlist"},
    "vscode": {"extensions.allowed"},
}


class Finding(TypedDict):
    entry_id: str
    risk_class: str
    severity: str
    file: str
    slice: str
    expected_sha256: str | None
    actual_sha256: str | None
    detail: str


def _parse(tool: str, path: Path, data: bytes | None = None) -> ParsedSlices:
    try:
        text = None
        if data is not None:
            text = data.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
        slices = _PARSERS[tool](path, text=text)
        if not slices:
            slices[_EMPTY_FILE] = b"null"
        return slices
    except UnicodeError:
        raise ParseError(f"{path}: Cannot read configuration as UTF-8") from None
    except ParseError as error:
        raise ParseError(f"{path}: {error}") from None


def _relative_id(entry: Entry) -> str:
    return entry["id"][len(entry["tool"]) + 1:-len(entry["slice"]) - 1]


def _current(home: Path, project: Path,
             entries: list[Entry], *,
             target_file: Path | None = None,
             include_user: bool = True) -> Iterator[ControlFile]:
    # Keep each recorded path's ID while checking. For an overlapping home and
    # project filename, qualify the later path with its scope.
    known = {(entry["tool"], entry["file"]): _relative_id(entry) for entry in entries}
    owners = {(tool, relative): file for (tool, file), relative in known.items()}
    for source in discover(home, project, include_user=include_user):
        file = source.path.as_posix()
        relative = known.get((source.tool, file), source.relative_path)
        if owners.get((source.tool, relative), file) != file:
            relative = f"{source.scope}/{source.relative_path}"
        owners[source.tool, relative] = file
        if target_file is not None and source.path != target_file:
            continue
        yield replace(source, relative_path=relative)


def _snapshot(store_dir: Path, data: bytes) -> tuple[str, str]:
    digest = sha256_hex(data)
    path = write_snapshot(store_dir, digest, data)
    return digest, path.relative_to(store_dir).as_posix()


def _file_snapshot(store_dir: Path, data: bytes) -> str:
    digest = sha256_hex(data)
    write_snapshot(store_dir, digest, data, directory=FILE_SNAPSHOTS)
    return digest


def file_state_sha256(entries: list[Entry]) -> str:
    """Identify the exact set of approved slices a byte snapshot represents."""
    return sha256_hex(canonical_json(sorted(
        (entry["tool"], entry["slice"], entry["sha256"]) for entry in entries
    )))


def matching_file_snapshot(entries: list[Entry]) -> Entry | None:
    state = file_state_sha256(entries)
    matching = (entry for entry in entries
                if "file_sha256" in entry and entry.get("file_state_sha256") == state)
    return max(matching, key=lambda entry: datetime.fromisoformat(entry["sealed_at"]), default=None)


def seal(home: Path, project: Path, store_dir: Path, lock_path: Path, *,
         overwrite: bool = True, include_user: bool = True,
         preserve_scope: bool = False) -> bool:
    """Seal the selected scope and return whether the lock was created."""
    with writer_lock(lock_path):
        exists = os.path.lexists(lock_path)
        if not overwrite and exists:
            raise LockError(f"Lock file already exists: {lock_path} (use --force to replace it)")
        if preserve_scope and exists:
            previous, recorded = lockfile.load_with_scope(lock_path)
            if recorded is None:
                recorded = any(
                    selected_scope(home, project, entry["tool"], _relative_id(entry),
                                   Path(entry["file"])) == "home"
                    for entry in previous
                )
            include_user = recorded
        prepare_store(store_dir)
        raw = {}
        current = []
        redacted = set()
        for source in _current(home, project, [], include_user=include_user):
            if source.path not in raw:
                raw[source.path] = source.path.read_bytes()
            slices = _parse(source.tool, source.path, raw[source.path])
            if slices.redacted:
                redacted.add(source.path)
            current.append((source, slices))
        timestamp = utc_timestamp()
        by_file = {}
        for source, slices in current:
            entries = by_file.setdefault(source.path, [])
            for name, data in slices.items():
                digest, snapshot = _snapshot(store_dir, data)
                entries.append(Entry(
                    id=source.entry_id(name), tool=source.tool, file=source.path.as_posix(),
                    slice=name, sha256=digest, snapshot=snapshot, sealed_at=timestamp,
                ))
        for path, entries in by_file.items():
            mode = stat.S_IMODE(path.stat().st_mode)
            file_sha256 = None
            # Detection-only Claude user state can hold credentials outside its protected slices.
            if path not in redacted and path.name != ".claude.json":
                file_sha256 = _file_snapshot(store_dir, raw[path])
                state = file_state_sha256(entries)
            for entry in entries:
                entry["mode"] = mode
                if path in redacted:
                    entry["redacted"] = True
                elif file_sha256 is not None:
                    entry.update(file_sha256=file_sha256, file_state_sha256=state)
        entries = [entry for group in by_file.values() for entry in group]
        lockfile.save(lock_path, sorted(entries, key=lambda entry: entry["id"]),
                      include_user=include_user)
        prune_snapshots(store_dir, {entry["sha256"] for entry in entries},
                        {entry["file_sha256"] for entry in entries if "file_sha256" in entry})
        return not exists


def _approved_bytes(store_dir: Path, entry: Entry) -> bytes:
    path = store_dir / SNAPSHOTS / entry["sha256"]
    if store_dir / entry["snapshot"] != path:
        raise LockError(f"Invalid snapshot path for {entry['id']}")
    return read_snapshot(store_dir.resolve() / SNAPSHOTS / entry["sha256"], entry["sha256"])


def _object(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _added_items(before: object, after: list) -> Iterator:
    # Canonical keys distinguish values such as true and 1, even in objects.
    approved = {canonical_json(item) for item in before} if isinstance(before, list) else set()
    return (item for item in after if canonical_json(item) not in approved)


def _allowlist_grew(before: object, after: object) -> bool:
    if isinstance(after, list):
        return any(True for _ in _added_items(before, after))
    previous = _object(before)
    return any(value is not False and (key not in previous or previous[key] is False)
               for key, value in _object(after).items())


def _mapping_has_additions_or_edits(before: object, after: object) -> bool:
    previous = _object(before)
    return any(key not in previous or canonical_json(previous[key]) != canonical_json(value)
               for key, value in _object(after).items())


def _hook_trust_added(before: object, after: object) -> bool:
    previous = _object(before)
    for key, value in _object(after).items():
        if key == "trusted_hash" and isinstance(value, str) and value and previous.get(key) != value:
            return True
        if key == "approved" and value is True and previous.get(key) is not True:
            return True
        if isinstance(value, dict) and _hook_trust_added(previous.get(key), value):
            return True
    return False


def _sandbox_downgraded(tool: str, name: str, before: object, after: object) -> bool:
    if tool == "claude" and name == "sandbox.enabled":
        return before is True and after is False
    if tool != "codex":
        return False
    if name == "approval_policy":
        return after == "never" and before != "never"
    if name == "sandbox_mode" and isinstance(after, str):
        old_level = _SANDBOX_LEVELS.get(before, -1) if isinstance(before, str) else -1
        return (after == "danger-full-access" and old_level == -1
                or 0 <= old_level < _SANDBOX_LEVELS.get(after, -1))
    return False


def _risk(source: ControlFile, name: str, before_bytes: bytes | None,
          after_bytes: bytes) -> tuple[str, str, str]:
    tool = source.tool
    added = before_bytes is None
    if name == _EMPTY_FILE:
        return "UNAPPROVED_CONFIG_FILE", "HIGH", "Configuration file is absent from the lock"
    if name in ("CLAUDE.md", "AGENTS.md") or source.path.name.endswith(".mdc"):
        return "INSTRUCTION_FILE_MUTATED", "HIGH", "Instruction content is unapproved"
    if (name.startswith(("mcpServers.", "mcp_servers."))
            or tool == "claude" and name.startswith("projects.") and ".mcpServers." in name):
        return "UNAPPROVED_MCP_SERVER", "HIGH", "MCP server configuration is unapproved"

    before = json.loads(before_bytes) if before_bytes is not None else None
    after = json.loads(after_bytes)
    if name == "servers" and _mapping_has_additions_or_edits(before, after):
        return "UNAPPROVED_MCP_SERVER", "HIGH", "MCP server configuration is unapproved"
    if _sandbox_downgraded(tool, name, before, after):
        return "SANDBOX_DOWNGRADED", "HIGH", "Sandbox mode or approval policy was weakened"
    if tool == "codex" and name == "hooks.state" and _hook_trust_added(before, after):
        return "HOOK_TRUST_HASH_ADDED", "HIGH", "A hook trust hash or approval was added"
    if name in ("marketplaces", "plugins", "enabledPlugins", "extraKnownMarketplaces"):
        if _mapping_has_additions_or_edits(before, after):
            return "PLUGIN_INJECTED", "HIGH", "Plugin or marketplace configuration is unapproved"
    if tool == "vscode" and name == "tasks":
        added_tasks = list(_added_items(before, after))
        if any(_object(task.get("runOptions")).get("runOn") == "folderOpen" for task in added_tasks):
            return "TASK_JSON_INJECTED", "HIGH", "An unapproved task runs on folderOpen"
        if added_tasks:
            return "TASK_JSON_INJECTED", "HIGH", "A task was added or edited"
    if not added and name in _ALLOWLISTS[tool] and _allowlist_grew(before, after):
        return "PERMISSION_WIDENED", "MEDIUM", "The permission allowlist gained entries"
    if added:
        return "UNAPPROVED_CONFIG_SLICE", "HIGH", "Configuration slice is absent from the lock"
    return "UNAPPROVED_CONFIG_CHANGE", "HIGH", "Configuration differs from the approved slice"


def check(home: Path, project: Path, store_dir: Path, lock_path: Path, *,
          target_file: Path | None = None, classify: bool = True,
          report_reformat: bool = False) -> list[Finding]:
    entries, include_user = lockfile.load_with_scope(lock_path)
    sealed = {entry["id"]: entry for entry in entries
              if target_file is None or Path(entry["file"]) == target_file}
    raw = {}
    current = []
    for source in _current(home, project, entries, target_file=target_file,
                           include_user=include_user is not False):
        if report_reformat and source.path not in raw:
            raw[source.path] = source.path.read_bytes()
        current.append((source, _parse(source.tool, source.path, raw.get(source.path))))
    sealed_files = {(entry["tool"], entry["file"]) for entry in sealed.values()}
    current_files = {(source.tool, source.path.as_posix()) for source, _ in current}
    findings = []
    for source, slices in current:
        file = source.path.as_posix()
        empty_entry = sealed.get(source.entry_id(_EMPTY_FILE))
        if empty_entry is not None and empty_entry["file"] == file and _EMPTY_FILE not in slices:
            del sealed[empty_entry["id"]]
        for name, data in slices.items():
            entry_id = source.entry_id(name)
            entry = sealed.get(entry_id)
            if entry is not None and entry["file"] == file:
                del sealed[entry_id]
            else:
                entry = None
            if name == _EMPTY_FILE and entry is None and (source.tool, file) in sealed_files:
                continue
            actual = sha256_hex(data)
            expected = entry["sha256"] if entry is not None else None
            if expected == actual:
                continue
            if classify:
                before = _approved_bytes(store_dir, entry) if entry is not None else None
                risk, severity, detail = _risk(source, name, before, data)
            else:
                risk = "UNAPPROVED_CONFIG_CHANGE"
                severity = "HIGH"
                detail = "Configuration differs from the lock"
            findings.append(Finding(
                entry_id=entry_id, risk_class=risk, severity=severity, file=file, slice=name,
                expected_sha256=expected, actual_sha256=actual, detail=detail,
            ))

    for entry in sealed.values():
        file_exists = (entry["tool"], entry["file"]) in current_files
        findings.append(Finding(
            entry_id=entry["id"], risk_class="DELETED_ENTRY", severity="HIGH", file=entry["file"],
            slice=entry["slice"], expected_sha256=entry["sha256"], actual_sha256=None,
            detail="Approved slice is missing" if file_exists else "Approved file is missing",
        ))
    if report_reformat:
        drifted_files = {finding["file"] for finding in findings}
        by_file = {}
        for entry in entries:
            if entry["file"] not in drifted_files:
                by_file.setdefault(Path(entry["file"]), []).append(entry)
        for path in raw.keys() & by_file.keys():
            approved = matching_file_snapshot(by_file[path])
            if approved is None:
                continue
            actual = sha256_hex(raw[path])
            if actual != approved["file_sha256"]:
                findings.append(Finding(
                    entry_id=approved["id"], risk_class="CONFIG_REFORMAT", severity="INFO",
                    file=approved["file"], slice=approved["slice"],
                    expected_sha256=approved["file_sha256"], actual_sha256=actual,
                    detail="File bytes changed while approved canonical slices still match",
                ))
    return sorted(findings, key=lambda finding: (finding["entry_id"], finding["file"]))


def approve_entry(store_dir: Path, lock_path: Path, entry_id: str, *,
                  roots: tuple[Path, Path] | None = None) -> None:
    with writer_lock(lock_path):
        entries, include_user = lockfile.load_with_scope(lock_path)
        entry = next((entry for entry in entries if entry["id"] == entry_id), None)
        sources = []
        parsed = {}
        if entry is None:
            home, project = roots if roots is not None else (Path.home(), Path.cwd())
            sources = list(_current(home, project, entries, include_user=include_user is not False))
            for source in sources:
                prefix = source.entry_id("")
                if not entry_id.startswith(prefix):
                    continue
                name = entry_id[len(prefix):]
                path = source.path
                tool = source.tool
                raw = path.read_bytes()
                slices = _parse(tool, path, raw)
                if name not in slices or (name == _EMPTY_FILE and any(
                    item["tool"] == tool and item["file"] == path.as_posix()
                    for item in entries
                )):
                    continue
                parsed[tool] = slices
                break
            else:
                raise LockError("Unknown entry ID")
            previous_digest = "missing"
        else:
            path = Path(entry["file"])
            tool, name = entry["tool"], entry["slice"]
            if roots is not None and not is_selected(*roots, tool, _relative_id(entry), path):
                raise LockError("Entry file is outside the selected configuration roots")
            if not path.is_absolute() or not is_control_file(path):
                raise ParseError(f"Approved configuration file cannot be read: {path}")
            raw = path.read_bytes()
            previous_digest = entry["sha256"]
        file_entries = [item for item in entries if item["file"] == path.as_posix()]
        tools = {item["tool"] for item in file_entries}
        tools.update(source.tool for source in sources if source.path == path)
        for parser in tools - parsed.keys():
            parsed[parser] = _parse(parser, path, raw)
        data = parsed[tool].get(name)
        if data is None:
            raise LockError("Cannot approve a missing slice")
        digest, snapshot = _snapshot(store_dir, data)

        timestamp = utc_timestamp()
        # Keep one physical log line even for names containing newline characters.
        audit_id = entry_id.replace("\\", "\\\\").replace("\r", "\\r").replace("\n", "\\n")
        line = f"{timestamp} APPROVE {audit_id} {previous_digest} -> {digest}\n".encode("utf-8")
        if entry is None:
            entry = Entry(id=entry_id, tool=tool, file=path.as_posix(), slice=name,
                          sha256=digest, snapshot=snapshot, sealed_at=timestamp)
            obsolete = next((item for item in file_entries
                             if item["tool"] == tool and item["slice"] == _EMPTY_FILE), None)
            if obsolete is not None:
                if obsolete.get("redacted"):
                    entry["redacted"] = True
                entries.remove(obsolete)
                file_entries.remove(obsolete)
            entries.append(entry)
            file_entries.append(entry)
        else:
            entry.update(sha256=digest, snapshot=snapshot, sealed_at=timestamp)
        if any(value.redacted for value in parsed.values()) or any(
            item.get("redacted") for item in file_entries
        ):
            for item in file_entries:
                item["redacted"] = True
                item.pop("file_sha256", None)
                item.pop("file_state_sha256", None)
        elif path.name != ".claude.json":
            expected = {(item["tool"], item["slice"]): item["sha256"] for item in file_entries}
            actual = {(tool, key): sha256_hex(value) for tool, values in parsed.items()
                      for key, value in values.items()}
            if actual == expected:
                entry.update(mode=stat.S_IMODE(path.stat().st_mode),
                             file_sha256=_file_snapshot(store_dir, raw),
                             file_state_sha256=file_state_sha256(file_entries))
            else:
                entry.pop("file_sha256", None)
                entry.pop("file_state_sha256", None)
        audit = store_dir / "audit.log"
        prepare_store(store_dir)
        fd = os.open(audit, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        with os.fdopen(fd, "ab", buffering=0) as stream:
            offset = stream.seek(0, os.SEEK_END)
            try:
                if stream.write(line) != len(line):
                    raise LockError("Cannot append a complete approval audit line")
                os.fsync(stream.fileno())
                lockfile.save(lock_path, entries, include_user=include_user)
            except BaseException:
                stream.truncate(offset)
                raise
