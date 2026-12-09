"""Command-line interface for harnesslock."""

import argparse
import json
import os
import stat
import sys
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from . import engine, lockfile
from .errors import HarnessError
from .restore import restore_entries
from .sarif import dumps_sarif
from .wrap import run_wrapped


def _status(store_dir: Path, lock_path: Path) -> None:
    entries = lockfile.load(lock_path)
    timestamps = sorted(datetime.fromisoformat(entry["sealed_at"]) for entry in entries)
    count = size = 0
    snapshots = store_dir / "snapshots"
    try:
        paths = list(snapshots.iterdir())
    except FileNotFoundError:
        paths = []
    for path in paths:
        metadata = path.lstat()
        if stat.S_ISREG(metadata.st_mode):
            count += 1
            size += metadata.st_size
    print(f"Entries: {len(entries)}")
    sealed = f"{timestamps[0].isoformat()} to {timestamps[-1].isoformat()}" if timestamps else "none"
    print(f"sealed_at: {sealed}")
    print(f"Snapshots: {count} files, {size} bytes")


def main(argv: Sequence[str] | None = None) -> int:
    roots = argparse.ArgumentParser(add_help=False, argument_default=argparse.SUPPRESS)
    roots.add_argument("--home", metavar="DIR", help="override the home directory")
    roots.add_argument("--project", metavar="DIR", help="override the project directory")
    parser = argparse.ArgumentParser(
        prog="harnesslock", description="Verify AI coding agent configuration integrity.", parents=[roots]
    )
    commands = parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser("init", help="discover and seal project configuration", parents=[roots])
    init.add_argument("--user", action="store_true", help="also seal user configuration")
    init.add_argument("--force", action="store_true", help="replace an existing lock")
    commands.add_parser(
        "seal", help="re-seal the current configuration in the existing scope", parents=[roots],
        epilog=("Includes newly discovered files in the existing scope. "
                "With no lock, seals both project and user configuration."),
    )

    check = commands.add_parser(
        "check",
        help="check for configuration drift",
        parents=[roots],
        epilog=("Exit codes: 0 match or INFO-only drift in default mode, "
                "1 unapproved drift (including INFO with --strict), 2 parse or environment error."),
    )
    output = check.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="output JSON findings")
    output.add_argument("--sarif", action="store_true", help="output SARIF findings")
    check.add_argument("--strict", action="store_true",
                       help="exit 1 on any drift, including INFO-only changes to snapshotted file bytes")

    restore = commands.add_parser(
        "restore",
        help="restore eligible drifted files to their sealed state",
        parents=[roots],
        epilog=("Restore operates per file and deletes new unapproved files after quarantining them. "
                "Claude user state (.claude.json) and files with redacted credentials are "
                "detection-only. Use check --json to review drift, correct the file by hand, then re-seal. "
                "Exit codes: 0 restored, 1 nothing to restore, 2 restore or verification error."),
    )
    targets = restore.add_mutually_exclusive_group()
    targets.add_argument("--file", metavar="PATH", help="restore a specific file")
    targets.add_argument("--all", action="store_true", help="attempt restore for all drifted files")

    approve = commands.add_parser("approve", help="approve a drifted entry", parents=[roots])
    approve.add_argument("entry_id", metavar="ENTRY-ID")
    wrap = commands.add_parser(
        "wrap", help="check before launching a command", parents=[roots],
        usage="%(prog)s [--home DIR] [--project DIR] -- COMMAND [ARG ...]",
        epilog="Commands terminated by a signal exit with 128 plus the signal number.",
    )
    wrap.add_argument("args", nargs=argparse.REMAINDER, metavar="COMMAND")
    commands.add_parser("status", help="summarize the lock state", parents=[roots])

    args = parser.parse_args(argv)
    if args.command == "wrap":
        if len(args.args) < 2 or args.args[0] != "--":
            wrap.print_usage(sys.stderr)
            return 2

    try:
        home_override = getattr(args, "home", None) or os.environ.get("HARNESSLOCK_HOME")
        project_override = getattr(args, "project", None) or os.environ.get("HARNESSLOCK_PROJECT")
        home = Path(home_override) if home_override else Path.home()
        project = Path(project_override) if project_override else Path.cwd()
        store_dir = home / ".harnesslock"
        lock_path = store_dir / "harness.lock.json"

        if args.command in ("init", "seal"):
            reseal = args.command == "seal"
            created = engine.seal(home, project, store_dir, lock_path,
                                  overwrite=reseal or args.force, include_user=reseal or args.user,
                                  preserve_scope=reseal)
            if reseal and created:
                print("No existing lock. Sealed project and user configuration (like init --user).")
            print(f"Sealed configuration in {lock_path}")
        elif args.command == "check":
            findings = engine.check(home, project, store_dir, lock_path, report_reformat=args.strict)
            if args.json:
                print(json.dumps(findings, indent=2))
            elif args.sarif:
                print(dumps_sarif(findings, project=project, home=home))
            elif findings:
                print(f"Configuration drift in {len(findings)} entries")
                for finding in findings:
                    print(f"  {finding['severity']} {finding['risk_class']} "
                          f"{finding['entry_id']} — {finding['detail']}")
            else:
                print("Configuration matches the lock")
            return int(any(args.strict or finding["severity"] != "INFO" for finding in findings))
        elif args.command == "wrap":
            status = run_wrapped(home, project, store_dir, lock_path, args.args[1:])
            return 128 - status if status < 0 else status
        elif args.command == "restore":
            result = restore_entries(
                store_dir, lock_path, home, project,
                target_file=Path(args.file) if args.file is not None else None,
                restore_all=args.all,
            )
            for entry_id in result["restored"]:
                copy = result["quarantine"].get(entry_id)
                note = f"quarantine {copy}" if copy is not None else "file was missing"
                action = "Deleted unapproved file for" if entry_id in result["deleted"] else "Restored"
                print(f"{action} {entry_id} ({note})")
            failed_files = {failure["file"]: failure["reason"] for failure in result["failed"]}
            for path, reason in failed_files.items():
                # File identifiers are POSIX everywhere else (lockfile, JSON
                # findings); rendering the native Path here printed backslashes
                # on Windows, so ".codex/config.toml" never matched.
                print(f"harnesslock restore: {path.as_posix()}: {reason}", file=sys.stderr)
            if result["nothing_to_restore"]:
                print("Nothing to restore")
            summary_stream = sys.stderr if failed_files and not result["restored"] else sys.stdout
            print(f"restored {len(result['restored'])} entries across {len(result['restored_files'])} files, "
                  f"failed {len(result['failed'])} entries across {len(failed_files)} files",
                  file=summary_stream)
            if failed_files:
                return 2
            if result["nothing_to_restore"]:
                return 1
        elif args.command == "approve":
            engine.approve_entry(store_dir, lock_path, args.entry_id, roots=(home, project))
            print(f"Approved {args.entry_id}")
        elif args.command == "status":
            _status(store_dir, lock_path)
    except (HarnessError, OSError, RuntimeError) as error:
        print(f"harnesslock {args.command}: {error}", file=sys.stderr)
        return 2
    return 0
