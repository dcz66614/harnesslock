"""Read and validate the v1 harnesslock manifest."""

import json
import re
from collections.abc import Iterable
from datetime import datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import NotRequired, TypedDict

from .errors import LockError
from .store import atomic_write, private_directory


class Entry(TypedDict):
    id: str
    tool: str
    file: str
    slice: str
    sha256: str
    snapshot: str
    sealed_at: str
    mode: NotRequired[int]
    file_sha256: NotRequired[str]
    file_state_sha256: NotRequired[str]
    redacted: NotRequired[bool]


_TEXT_FIELDS = Entry.__required_keys__


def _validate_entries(entries: object) -> None:
    if not isinstance(entries, list):
        raise LockError("Lock entries must be an array")
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or any(
            not isinstance(entry.get(key), str) or not entry[key] for key in _TEXT_FIELDS
        ):
            raise LockError("Invalid lock entry fields")
        if entry["tool"] not in ("claude", "codex", "cursor", "vscode"):
            raise LockError("Invalid tool in lock entry")
        if not re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]):
            raise LockError("Invalid SHA-256 in lock entry")
        for key in ("file_sha256", "file_state_sha256"):
            if key in entry and (not isinstance(entry[key], str)
                                 or not re.fullmatch(r"[0-9a-f]{64}", entry[key])):
                raise LockError(f"Invalid {key} in lock entry")
        if "redacted" in entry and (entry["redacted"] is not True
                                    or "file_sha256" in entry or "file_state_sha256" in entry):
            raise LockError("Invalid redacted entry: expected true and no whole-file snapshot")
        if "mode" in entry and (type(entry["mode"]) is not int or not 0 <= entry["mode"] <= 0o7777):
            raise LockError("Invalid mode in lock entry")
        prefix, suffix = f'{entry["tool"]}:', f':{entry["slice"]}'
        relative = entry["id"][len(prefix):-len(suffix)]
        if (not entry["id"].startswith(prefix) or not entry["id"].endswith(suffix)
                or not relative or PurePosixPath(relative).is_absolute()
                or ".." in relative.split("/") or entry["id"] in seen):
            raise LockError("Invalid or duplicate lock entry ID")
        try:
            timestamp = datetime.fromisoformat(entry["sealed_at"])
        except ValueError:
            raise LockError("Invalid sealed_at timestamp") from None
        if timestamp.utcoffset() != timedelta(0):
            raise LockError("sealed_at must be a UTC timestamp")
        if any("\0" in entry[key] for key in _TEXT_FIELDS):
            raise LockError("Invalid NUL in lock entry")
        seen.add(entry["id"])


def load_with_scope(path: Path) -> tuple[list[Entry], bool | None]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise LockError(f"Lock file not found: {path}") from None
    except (OSError, ValueError, RecursionError):
        raise LockError(f"Cannot read lock file: {path}") from None
    if (not isinstance(document, dict) or type(document.get("version")) is not int
            or document["version"] != 1):
        raise LockError("Unsupported or missing lock file version (expected 1)")
    entries = document.get("entries")
    _validate_entries(entries)
    include_user = document.get("include_user")
    if "include_user" in document and type(include_user) is not bool:
        raise LockError("Invalid include_user scope in lock file")
    return entries, include_user


def load(path: Path) -> list[Entry]:
    return load_with_scope(path)[0]


def save(path: Path, entries: Iterable[Entry], *, include_user: bool | None = None) -> None:
    entries = list(entries)
    _validate_entries(entries)
    document = {"version": 1, "entries": entries}
    if include_user is not None:
        document["include_user"] = include_user
    try:
        data = (json.dumps(document, indent=2) + "\n").encode("utf-8")
        private_directory(path.parent)
        atomic_write(path, data, 0o600)
    except OSError:
        raise LockError(f"Cannot write lock file: {path}") from None
