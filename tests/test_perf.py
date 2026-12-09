"""Measure clean checks and the in-process wrap guard on a 20-file fixture."""

import math
import os
import statistics
import subprocess
import sys
from time import perf_counter
from unittest.mock import patch

from harnesslock import engine, lockfile
from harnesslock.discovery import vscode_user_root
from harnesslock.wrap import run_wrapped


def test_check_performance(tmp_path):
    home = tmp_path / "home"
    project = tmp_path / "project"
    claude_settings = '{"permissions":{"allow":["Read"]}}'
    codex_config = 'sandbox_mode = "workspace-write"\n'
    mcp = '{"mcpServers":{"demo":{"command":"demo"}}}'
    cursor_permissions = '{"autoRun":false}'
    vscode_settings = '{"task.allowAutomaticTasks":"off"}'
    vscode_tasks = '{"tasks":[{"label":"demo","type":"process","command":"demo"}]}'
    vscode_extensions = '{"recommendations":["example.demo"]}'
    # VS Code user files live at a platform-specific root; the fixture used to
    # hardcode the Linux layout, so on macOS/Windows seal only found 16 of the
    # 20 files. On Windows the runner's real %APPDATA% also points outside the
    # fixture home, so redirect it under home for the duration of this test.
    with patch.dict(os.environ, {"APPDATA": str(home / "AppData" / "Roaming")}):
        vscode_rel = vscode_user_root(
            home, platform=sys.platform, env=os.environ).relative_to(home).as_posix()
        _check_performance_fixture(tmp_path, home, project, claude_settings,
                                   codex_config, mcp, cursor_permissions,
                                   vscode_settings, vscode_tasks, vscode_extensions,
                                   vscode_rel)


def _check_performance_fixture(tmp_path, home, project, claude_settings,
                               codex_config, mcp, cursor_permissions,
                               vscode_settings, vscode_tasks, vscode_extensions,
                               vscode_rel):
    files = {
        home: {
            ".claude/settings.json": claude_settings,
            ".claude.json": '{"hasTrustDialogAccepted":false}',
            ".claude/CLAUDE.md": "# Home instructions\n",
            ".codex/config.toml": codex_config,
            ".codex/hooks.json": '{"hooks":{"SessionStart":[]}}',
            ".cursor/mcp.json": mcp,
            ".cursor/permissions.json": cursor_permissions,
            f"{vscode_rel}/settings.json": vscode_settings,
            f"{vscode_rel}/tasks.json": vscode_tasks,
            f"{vscode_rel}/extensions.json": vscode_extensions,
            f"{vscode_rel}/mcp.json": mcp,
        },
        project: {
            ".claude/settings.json": claude_settings,
            ".mcp.json": mcp,
            "CLAUDE.md": "# Project instructions\n",
            ".codex/config.toml": codex_config,
            ".cursor/mcp.json": mcp,
            ".cursor/rules/demo.mdc": "---\nalwaysApply: false\n---\n# Project rule\n",
            "AGENTS.md": "# Agent instructions\n",
            ".vscode/settings.json": vscode_settings,
            ".vscode/tasks.json": vscode_tasks,
        },
    }
    for root, config_files in files.items():
        for name, contents in config_files.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(contents, encoding="utf-8")

    store = home / ".harnesslock"
    lock = store / "harness.lock.json"
    roots = home, project, store, lock
    engine.seal(*roots)
    entries = lockfile.load(lock)
    assert len({entry["file"] for entry in entries}) == 20
    assert {entry["tool"] for entry in entries} == {"claude", "codex", "cursor", "vscode"}

    durations = []
    # Include the first check after sealing. The OS manages its own file cache.
    for _ in range(100):
        started = perf_counter()
        findings = engine.check(*roots)
        durations.append(perf_counter() - started)
        assert findings == []

    # Stop at the launch boundary so command startup stays outside the guard budget.
    wrap_durations = []
    with patch("harnesslock.wrap.subprocess.run",
               return_value=subprocess.CompletedProcess(["demo"], 0)) as launch:
        for _ in range(100):
            started = perf_counter()
            status = run_wrapped(*roots, ["demo"])
            wrap_durations.append(perf_counter() - started)
            assert status == 0
        assert launch.call_count == 100

    for name, samples in (("Engine check", durations), ("Wrap pre-launch", wrap_durations)):
        p50 = statistics.median(samples) * 1000
        p99 = sorted(samples)[math.ceil(0.99 * len(samples)) - 1] * 1000
        summary = f"{name} (20 files, 100 runs): P50={p50:.3f} ms, P99={p99:.3f} ms"
        print(summary)
        assert p99 < 50, summary
