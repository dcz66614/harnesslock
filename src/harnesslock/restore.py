"""Restore eligible configuration to its sealed state and quarantine redacted drift."""

import os
from pathlib import Path
from typing import TypedDict

from . import engine, lockfile, store
from .canonical import sha256_hex
from .discovery import is_control_file, is_selected
from .errors import HarnessError, LockError
from .lockfile import Entry
from .parsers._common import redact_bytes

def _detection_only(reason: str) -> LockError:
    return LockError(
        f"detection-only: {reason} — manual remediation: run harnesslock check --json "
        "and use the file and slice fields to locate the drift. Hand-edit the file to "
        "restore the approved settings or delete the injected entry, re-enter any needed "
        "secrets locally, then run harnesslock seal to re-seal and approve the corrected state."
    )


class RestoreFailure(TypedDict):
    entry_id: str
    file: Path
    reason: str


class RestoreResult(TypedDict):
    restored: list[str]
    restored_files: set[Path]
    deleted: set[str]
    failed: list[RestoreFailure]
    nothing_to_restore: bool
    quarantine: dict[str, Path]


def _restore_file(store_dir: Path, path: Path, entries: list[Entry]) -> None:
    approved = engine.matching_file_snapshot(entries)
    if approved is None:
        raise LockError("No consistent whole-file snapshot; seal an approved version first")
    digest = approved["file_sha256"]
    mode = approved.get("mode", 0o644)
    for entry in entries:
        engine._approved_bytes(store_dir, entry)
    data = store.read_snapshot(store_dir / store.FILE_SNAPSHOTS / digest, digest)
    # Older locks may still reference whole-file snapshots containing credentials.
    tools = {entry["tool"] for entry in entries}
    if any(engine._parse(tool, path, data).redacted for tool in tools):
        raise _detection_only("credentials present")

    path.parent.mkdir(parents=True, exist_ok=True)
    store.atomic_write(path, data, mode)

    expected = {(entry["tool"], entry["slice"]): entry["sha256"] for entry in entries}
    try:
        actual = {(tool, name): sha256_hex(value) for tool in tools
                  for name, value in engine._parse(tool, path).items()}
    except HarnessError:
        raise LockError("Post-restore verification could not parse the restored file") from None
    if actual != expected:
        raise LockError("Post-restore verification failed: canonical hashes differ from the lock")


def _delete_unapproved_file(path: Path, original: bytes, quarantined: bytes) -> None:
    if not is_control_file(path):
        raise LockError("Unapproved file changed before deletion")
    live = path.read_bytes()
    # A change confined to a redacted value can produce the same quarantine bytes.
    if redact_bytes(live) != quarantined or live != original:
        raise LockError("Unapproved file changed before deletion")
    path.unlink()
    try:
        path.lstat()
    except FileNotFoundError:
        return
    raise LockError("Post-restore verification failed: unapproved file still exists")


def restore_entries(
    store_dir: Path, lock_path: Path, home: Path, project: Path,
    target_file: Path | str | None = None, restore_all: bool = False,
) -> RestoreResult:
    """Attempt restoration of all drifted files by default, or just the selected file."""
    if target_file is not None and restore_all:
        raise LockError("Choose either a restore file or all files")

    target = Path(target_file).resolve() if target_file is not None else None
    store_dir = store_dir.resolve()
    result = RestoreResult(restored=[], restored_files=set(), deleted=set(), failed=[],
                           nothing_to_restore=False, quarantine={})
    with store.writer_lock(lock_path):
        sealed = {}
        for entry in lockfile.load(lock_path):
            path = Path(entry["file"])
            sealed.setdefault(path, []).append(entry)
        if (target_file is not None and target not in sealed
                and target != Path(os.path.abspath(target_file))):
            raise LockError(f"Restore target is reached through a symbolic link: {target_file}")
        # Classifying drift reads old slice snapshots. Find drift without them
        # so that a missing snapshot cannot prevent preservation of current bytes.
        findings = engine.check(home, project, store_dir, lock_path,
                                target_file=target, classify=False)
        drifted = {}
        for finding in findings:
            drifted.setdefault(Path(finding["file"]), []).append(finding)
        if target is not None and target not in sealed and target not in drifted:
            raise LockError(f"Unknown restore file: {target}")
        result["nothing_to_restore"] = not drifted

        for path, file_findings in drifted.items():
            ids = [finding["entry_id"] for finding in file_findings]
            copy = None
            entries = sealed.get(path, [])
            selectors = [(entry["tool"], engine._relative_id(entry)) for entry in entries]
            if not entries:
                for finding in file_findings:
                    tool, _, relative = finding["entry_id"].removesuffix(
                        f':{finding["slice"]}').partition(":")
                    selectors.append((tool, relative))
            try:
                if path.name == ".claude.json":
                    raise _detection_only("Claude user state (.claude.json)")
                if any(entry.get("redacted") for entry in entries):
                    raise _detection_only("credentials present")
                if path.resolve() != path or any(
                    not is_selected(home, project, tool, relative, path) for tool, relative in selectors
                ):
                    raise LockError("Restore file is outside the selected configuration paths")
                if is_control_file(path):
                    data = path.read_bytes()
                    tools = {entry["tool"] for entry in entries}
                    tools.update(entry_id.split(":", 1)[0] for entry_id in ids)
                    if any(engine._parse(tool, path, data).redacted for tool in tools):
                        raise _detection_only("credentials present")
                    quarantined = redact_bytes(data)
                    copy = store.quarantine(store_dir, ids[0], quarantined)
                    result["quarantine"].update(dict.fromkeys(ids, copy))
                    if not entries:
                        _delete_unapproved_file(path, data, quarantined)
                        result["deleted"].update(ids)
                elif not entries:
                    raise LockError("Unapproved file disappeared before quarantine")
                if entries:
                    _restore_file(store_dir, path, entries)
            except (HarnessError, OSError, RuntimeError) as error:
                reason = str(error)
                if copy is not None:
                    reason += f" (quarantine {copy})"
                result["failed"].extend(RestoreFailure(entry_id=entry_id, file=path, reason=reason)
                                        for entry_id in ids)
            else:
                result["restored"].extend(ids)
                result["restored_files"].add(path)
    return result
