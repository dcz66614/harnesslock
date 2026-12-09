"""Check configuration integrity before running a command."""

import subprocess
import sys
from collections.abc import Sequence
from pathlib import Path

from . import engine
from .errors import HarnessError


def run_wrapped(home: Path, project: Path, store_dir: Path, lock_path: Path,
                command_argv: Sequence[str]) -> int:
    """Run a command if the check allows it and return its subprocess status.

    Signal termination returns the negative signal number on POSIX.
    """
    try:
        findings = engine.check(home, project, store_dir, lock_path)
        blocked = False
        for finding in findings:
            if finding["severity"] == "HIGH":
                line = f"{finding['risk_class']} {finding['file']} {finding['slice']}"
                print(line.replace("\r", "\\r").replace("\n", "\\n"), file=sys.stderr)
                blocked = True
        if blocked:
            return 1
        return subprocess.run(command_argv).returncode
    except (HarnessError, OSError, RuntimeError) as error:
        print(f"harnesslock wrap: {error}", file=sys.stderr)
        return 2
