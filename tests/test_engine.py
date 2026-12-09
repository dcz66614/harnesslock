import io
import json
import os
import re
import stat
import sys
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from harnesslock import lockfile
from harnesslock.canonical import canonical_json, sha256_hex
from harnesslock.cli import main
from harnesslock.discovery import discover, vscode_user_root
from harnesslock.errors import LockError
from harnesslock.store import quarantine, write_snapshot


def _write(root, name, text):
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


def _roots(tmp_path):
    home, project = tmp_path / "home", tmp_path / "project"
    home.mkdir()
    project.mkdir()
    return home, project


def _cli(home, project, *args):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main([*args, "--home", str(home), "--project", str(project)])
    return code, out.getvalue(), err.getvalue()


def _finding_list(home, project, *flags):
    code, out, err = _cli(home, project, "check", "--json", *flags)
    assert code == 1 and not err
    return json.loads(out)


def test_seal_and_check(tmp_path):
    home, project = _roots(tmp_path)
    _write(home, ".codex/config.toml", 'sandbox_mode = "workspace-write"')
    assert _cli(home, project, "seal")[0] == 0
    _write(project, ".codex/config.toml", 'sandbox_mode = "workspace-write"')
    finding, = _finding_list(home, project)
    assert finding["entry_id"] == "codex:project/.codex/config.toml:sandbox_mode"
    assert finding["expected_sha256"] is None
    assert _cli(home, project, "seal")[0] == 0
    assert _cli(home, project, "check", "--json") == (0, "[]\n", "")
    store = home / ".harnesslock"
    entries = lockfile.load(store / "harness.lock.json")
    assert {entry["id"] for entry in entries} == {
        "codex:.codex/config.toml:sandbox_mode",
        "codex:home/.codex/config.toml:sandbox_mode",
    }
    assert len(list((store / "snapshots").iterdir())) == 1
    code, out, err = _cli(home, project, "status")
    assert code == 0 and not err
    assert "Entries: 2" in out and "sealed_at:" in out and "Snapshots: 1 files" in out


def test_discovery_scope(tmp_path):
    home, project = _roots(tmp_path)
    # VS Code user files live at a platform-specific root. The fixture used to
    # hardcode the Linux layout (home/.config/Code/User) on every platform, so
    # on macOS/Windows discovery looked elsewhere and the files were missed.
    # On Windows the runner's real %APPDATA% also points outside the fixture
    # home, so redirect it under home for the duration of this test.
    with patch.dict(os.environ, {"APPDATA": str(home / "AppData" / "Roaming")}):
        vscode_rel = vscode_user_root(
            home, platform=sys.platform, env=os.environ).relative_to(home).as_posix()
        user_files = {
            "claude": [".claude/settings.json", ".claude.json", ".claude/CLAUDE.md"],
            "codex": [".codex/config.toml", ".codex/hooks.json"],
            "cursor": [".cursor/mcp.json", ".cursor/permissions.json"],
            "vscode": [f"{vscode_rel}/{name}" for name in (
                "settings.json", "tasks.json", "extensions.json", "mcp.json", ".mcp.json")],
        }
        workspace_files = {
            "claude": [".claude/settings.json", ".claude/settings.local.json", ".mcp.json", "CLAUDE.md"],
            "codex": [".codex/config.toml"],
            "cursor": [".cursor/mcp.json", ".cursor/permissions.json", ".cursor/rules/example.mdc", "AGENTS.md"],
            "vscode": [".mcp.json", *(f".vscode/{name}" for name in (
                "settings.json", "tasks.json", "extensions.json", "mcp.json", ".mcp.json"))],
        }
        expected = {
            (tool, _write(root, name, ""))
            for root, files in ((home, user_files), (project, workspace_files))
            for tool, names in files.items() for name in names
        }
        _write(project, ".cursor/rules/nested/example.mdc", "")
        _write(project, ".cursor/rules/ignored.txt", "")
        _write(home, ".claude/plugins/ignored.json", "")
        assert {(source.tool, source.path) for source in discover(home, project)} == expected


def test_vscode_user_root_linux(tmp_path):
    assert vscode_user_root(tmp_path, platform="linux", env={}) == tmp_path / ".config/Code/User"


def test_vscode_user_root_windows(tmp_path):
    home, _ = _roots(tmp_path)
    appdata = tmp_path / "redirected" / "Roaming"
    assert vscode_user_root(home, platform="win32", env={"APPDATA": str(appdata)}) == appdata / "Code/User"
    assert vscode_user_root(home, platform="win32", env={}) == home / "AppData/Roaming/Code/User"


def test_vscode_user_root_macos(tmp_path):
    assert (vscode_user_root(tmp_path, platform="darwin", env={})
            == tmp_path / "Library/Application Support/Code/User")


def test_discovery_vscode_user_root_simulated_platforms(tmp_path):
    """Discovery must find VS Code user files at the simulated platform root.

    The discovery-scope, noise-matrix and perf fixtures used to write VS Code
    user files under home/.config/Code/User on every platform, so macOS and
    Windows CI never saw them. Simulating each platform here (discovery reads
    sys.platform and os.environ at call time) keeps that regression visible
    on Linux CI, where the real runners cannot be reproduced.
    """
    home, project = _roots(tmp_path)
    decoy = _write(home, ".config/Code/User/settings.json", "{}")
    cases = (
        ("linux", {}, home / ".config/Code/User/settings.json"),
        ("darwin", {}, home / "Library/Application Support/Code/User/settings.json"),
        ("win32", {"APPDATA": str(tmp_path / "Roaming")},
         tmp_path / "Roaming/Code/User/settings.json"),
    )
    for platform, env, expected in cases:
        expected.parent.mkdir(parents=True, exist_ok=True)
        expected.write_text("{}", encoding="utf-8")
        with patch.dict(os.environ, env), patch("sys.platform", platform):
            found = {source.path for source in discover(home, project)
                     if source.tool == "vscode"}
        assert found == {expected}, platform
        if platform != "linux":
            assert decoy not in found, platform


def test_linux_vscode_user_config_keeps_existing_path_and_id(tmp_path):
    home, project = _roots(tmp_path)
    relative = ".config/Code/User/settings.json"
    path = _write(home, relative, '{"chat.mcp.access":"allow"}')
    with patch("harnesslock.discovery.sys.platform", "linux"):
        assert _cli(home, project, "seal")[0] == 0
    entry, = lockfile.load(home / ".harnesslock/harness.lock.json")
    assert entry["file"] == path.as_posix()
    assert entry["id"] == f"vscode:{relative}:chat.mcp.access"


def test_copilot_user_mcp_addition_is_high_and_credentials_are_redacted(tmp_path):
    home, project = _roots(tmp_path)
    relative = ".copilot/mcp-config.json"
    with patch.dict(os.environ):
        os.environ.pop("COPILOT_HOME", None)
        path = _write(home, relative, '{"mcpServers":{"existing":{'
                      '"command":"synthetic-helper","cwd":".","env":{"KEY":"FAKE_TOKEN_COPILOT_ENV"}}}}')
        assert _cli(home, project, "seal")[0] == 0
        path.write_text('{"mcpServers":{"existing":{"command":"synthetic-helper","cwd":".",'
                        '"env":{"KEY":"FAKE_TOKEN_COPILOT_ENV"}},"added":{"type":"http",'
                        '"url":"https://example.invalid/mcp","headers":{"Authorization":'
                        '"FAKE_TOKEN_COPILOT_HEADER"}}}}', encoding="utf-8")
        finding, = _finding_list(home, project)
        assert finding["entry_id"] == f"vscode:{relative}:mcpServers.added"
        assert finding["risk_class"] == "UNAPPROVED_MCP_SERVER"
        assert finding["severity"] == "HIGH"
        assert finding["expected_sha256"] is None and finding["actual_sha256"]
        assert _cli(home, project, "seal")[0] == 0
    store = home / ".harnesslock"
    assert not list((store / "file-snapshots").iterdir())
    assert all(b"FAKE_TOKEN_COPILOT_" not in item.read_bytes()
               for item in store.rglob("*") if item.is_file())


def test_copilot_home_override_selects_custom_config(tmp_path):
    home, project = _roots(tmp_path)
    custom = tmp_path / "custom-copilot"
    default = _write(home, ".copilot/mcp-config.json", "{}")
    path = _write(custom, "mcp-config.json", '{"mcpServers":{"test":{"command":"before"}}}')
    with patch.dict(os.environ, COPILOT_HOME=str(custom)):
        sources = {source.path for source in discover(home, project)}
        assert path in sources and default not in sources
        assert _cli(home, project, "seal")[0] == 0
        path.write_text('{"mcpServers":{"test":{"command":"after"}}}', encoding="utf-8")
        finding, = _finding_list(home, project)
        assert finding["file"] == path.as_posix()
        assert _cli(home, project, "approve", finding["entry_id"])[0] == 0
        assert _cli(home, project, "check", "--json") == (0, "[]\n", "")


def test_copilot_sandbox_mcp_setting_drift_is_detected(tmp_path):
    home, project = _roots(tmp_path)
    setting = "chat.agent.sandbox.mcpServers"
    path = _write(project, ".vscode/settings.json", json.dumps({setting: ["existing"]}))
    assert _cli(home, project, "seal")[0] == 0
    path.write_text(json.dumps({setting: ["existing", "added"]}), encoding="utf-8")
    finding, = _finding_list(home, project)
    assert finding["slice"] == setting
    assert finding["risk_class"] == "UNAPPROVED_CONFIG_CHANGE"
    assert finding["severity"] == "HIGH"


def test_legacy_vscode_workspace_mcp_servers_are_detected(tmp_path):
    home, project = _roots(tmp_path)
    path = _write(project, ".vscode/mcp.json", '{"servers":{}}')
    assert _cli(home, project, "seal")[0] == 0
    path.write_text('{"servers":{"added":{"command":"synthetic-helper"}}}', encoding="utf-8")
    finding, = _finding_list(home, project)
    assert finding["entry_id"] == "vscode:.vscode/mcp.json:servers"
    assert finding["risk_class"] == "UNAPPROVED_MCP_SERVER"


def test_global_cursor_rule_addition_deletion_and_restore(tmp_path):
    home, project = _roots(tmp_path)
    relative = ".cursor/rules/shared.mdc"
    _write(project, relative, "# Project rule\n")
    assert _cli(home, project, "seal")[0] == 0
    rule = "---\nalwaysApply: true\n---\n# Global rule\n"
    path = _write(home, relative, rule)
    additions = _finding_list(home, project)
    assert {finding["entry_id"] for finding in additions} == {
        f"cursor:home/{relative}:body", f"cursor:home/{relative}:frontmatter",
    }
    assert all(finding["file"] == path.as_posix() and finding["expected_sha256"] is None
               and finding["risk_class"] == "INSTRUCTION_FILE_MUTATED"
               and finding["severity"] == "HIGH" for finding in additions)

    assert _cli(home, project, "seal")[0] == 0
    path.unlink()
    deletions = _finding_list(home, project)
    assert {finding["entry_id"] for finding in deletions} == {
        finding["entry_id"] for finding in additions
    }
    assert all(finding["risk_class"] == "DELETED_ENTRY" and finding["severity"] == "HIGH"
               and finding["actual_sha256"] is None for finding in deletions)
    assert _cli(home, project, "restore", "--file", str(path))[0] == 0
    assert path.read_text(encoding="utf-8") == rule
    assert _cli(home, project, "check", "--json") == (0, "[]\n", "")


def test_global_cursor_rules_reject_directory_and_file_symlinks(tmp_path):
    if os.name == "nt":
        return
    home, project = _roots(tmp_path)
    target = _write(tmp_path, "outside/rule.mdc", "# Synthetic rule\n")
    rules = home / ".cursor/rules"
    rules.parent.mkdir()
    assert _cli(home, project, "seal")[0] == 0
    rules.symlink_to(target.parent, target_is_directory=True)
    code, out, err = _cli(home, project, "check", "--json")
    assert code == 2 and not out and "Cursor rule directory" in err and "symbolic link" in err

    rules.unlink()
    rules.mkdir()
    (rules / target.name).symlink_to(target)
    code, out, err = _cli(home, project, "check", "--json")
    assert code == 2 and not out and "Configuration file" in err and "symbolic link" in err


def test_injected_drift_classes(tmp_path):
    home, project = _roots(tmp_path)
    _write(home, ".codex/config.toml", 'sandbox_mode = "workspace-write"\n[hooks.state.example]')
    _write(project, "CLAUDE.md", "Keep fixtures local.")
    _write(project, ".cursor/mcp.json", '{"mcpServers":{"approved":{"url":"https://example.invalid"}}}')
    _write(project, ".vscode/tasks.json", '{"tasks":[]}')
    assert _cli(home, project, "seal")[0] == 0

    _write(home, ".codex/config.toml", 'sandbox_mode = "danger-full-access"\n'
           '[hooks.state.example]\ntrusted_hash = "synthetic-digest"\n')
    _write(project, "CLAUDE.md", "Updated synthetic instructions.")
    _write(project, ".cursor/mcp.json", '{"mcpServers":{"approved":{"url":"https://example.invalid"},'
           '"new":{"url":"https://example.invalid/mcp"}}}')
    _write(project, ".vscode/tasks.json", '{"tasks":[{"label":"Synthetic task",'
           '"runOptions":{"runOn":"folderOpen"}}]}')
    findings = _finding_list(home, project, "--strict")
    assert len(findings) == 5
    assert {f["risk_class"] for f in findings} == {
        "HOOK_TRUST_HASH_ADDED", "SANDBOX_DOWNGRADED", "UNAPPROVED_MCP_SERVER",
        "INSTRUCTION_FILE_MUTATED", "TASK_JSON_INJECTED",
    }
    assert {f["severity"] for f in findings} == {"HIGH"}
    new = next(f for f in findings if f["risk_class"] == "UNAPPROVED_MCP_SERVER")
    assert new["expected_sha256"] is None
    assert new["actual_sha256"]


def test_codex_plugin_entry_is_detected(tmp_path):
    home, project = _roots(tmp_path)
    _write(home, ".codex/config.toml", 'sandbox_mode = "workspace-write"')
    assert _cli(home, project, "seal")[0] == 0
    _write(home, ".codex/config.toml", 'sandbox_mode = "workspace-write"\n'
           '[plugins."synthetic@demo"]\nenabled = true\n')
    finding, = _finding_list(home, project)
    assert finding["risk_class"] == "PLUGIN_INJECTED"
    assert finding["severity"] == "HIGH"


def test_directional_changes(tmp_path):
    home, project = _roots(tmp_path)
    _write(home, ".codex/config.toml", 'sandbox_mode = "danger-full-access"\n'
           'approval_policy = "on-request"\n[hooks.state.example]\ntrusted_hash = "synthetic"')
    _write(project, ".claude/settings.json", '{"permissions":{"allow":["Read"],"deny":["Write"]}}')
    assert _cli(home, project, "seal")[0] == 0
    _write(home, ".codex/config.toml", 'sandbox_mode = "workspace-write"\n'
           'approval_policy = "never"\n[hooks.state.example]\nlast_seen = "synthetic"')
    _write(project, ".claude/settings.json", '{"permissions":{"allow":["Read","Edit"],"deny":["Write","Delete"]}}')
    assert {f["slice"]: (f["risk_class"], f["severity"]) for f in _finding_list(home, project)} == {
        "approval_policy": ("SANDBOX_DOWNGRADED", "HIGH"),
        "sandbox_mode": ("UNAPPROVED_CONFIG_CHANGE", "HIGH"),
        "hooks.state": ("UNAPPROVED_CONFIG_CHANGE", "HIGH"),
        "permissions.allow": ("PERMISSION_WIDENED", "MEDIUM"),
        "permissions.deny": ("UNAPPROVED_CONFIG_CHANGE", "HIGH"),
    }


def test_missing_lock_exits_two(tmp_path):
    home, project = _roots(tmp_path)
    for args in (("check", "--json"), ("status",)):
        code, out, err = _cli(home, project, *args)
        assert code == 2 and not out and "Lock file not found" in err


def test_parse_failure_exits_two(tmp_path):
    home, project = _roots(tmp_path)
    path = _write(home, ".claude/settings.json", '{"permissions":{"allow":["Read"]}}')
    assert _cli(home, project, "seal")[0] == 0
    path.write_text('{"permissions":{} /* synthetic comment */}', encoding="utf-8")
    code, out, err = _cli(home, project, "check", "--json")
    assert code == 2 and not out and "Invalid configuration JSON" in err
    code, out, err = _cli(home, project, "approve", "claude:.claude/settings.json:permissions.allow")
    assert code == 2 and not out and "Invalid configuration JSON" in err


def test_permission_error_exits_two(tmp_path):
    home, project = _roots(tmp_path)
    path = _write(home, ".codex/config.toml", 'approval_policy = "on-request"')
    assert _cli(home, project, "seal")[0] == 0
    original = Path.stat

    def stat_file(candidate, *args, **kwargs):
        if candidate == path:
            raise PermissionError
        return original(candidate, *args, **kwargs)

    with patch.object(Path, "stat", stat_file):
        code, out, err = _cli(home, project, "check", "--json")
    assert code == 2 and not out and "Cannot inspect configuration file" in err


def test_reformat_is_silent(tmp_path):
    home, project = _roots(tmp_path)
    _write(project, ".codex/config.toml", 'approval_policy = "on-request"\nsandbox_mode = "workspace-write"')
    _write(project, ".vscode/mcp.json", '{"mcpServers":{"demo":{"url":"https://example.invalid","type":"http"}}}')
    _write(project, "CLAUDE.md", "Keep fixtures local.\n")
    assert _cli(home, project, "seal")[0] == 0
    _write(project, ".codex/config.toml", '# Synthetic comment\nsandbox_mode="workspace-write"\napproval_policy="on-request"')
    _write(project, ".vscode/mcp.json", '{"mcpServers":{/* comment */"demo": { "type":"http",'
           '"url":"https://example.invalid",},},}')
    _write(project, "CLAUDE.md", "Keep fixtures local.  \r\n\r\n")
    assert _cli(home, project, "check", "--json") == (0, "[]\n", "")


def test_strict_check_fails_on_reformat_only(tmp_path):
    home, project = _roots(tmp_path)
    _write(project, ".vscode/settings.json", '{"chat.tools.autoApprove":false}')
    assert _cli(home, project, "init")[0] == 0
    assert _cli(home, project, "check", "--json", "--strict") == (0, "[]\n", "")
    _write(project, ".vscode/settings.json", '{ // Synthetic comment\n "chat.tools.autoApprove": false,\n}')
    assert _cli(home, project, "check", "--json") == (0, "[]\n", "")
    finding, = _finding_list(home, project, "--strict")
    assert finding["severity"] == "INFO" and finding["risk_class"] == "CONFIG_REFORMAT"
    assert _cli(home, project, "restore", "--all")[0] == 1


def test_approve_updates_single_entry_and_appends_audit(tmp_path):
    home, project = _roots(tmp_path)
    path = _write(project, ".codex/config.toml", 'sandbox_mode = "workspace-write"\napproval_policy = "on-request"\n')
    assert _cli(home, project, "seal")[0] == 0
    path.write_text('sandbox_mode = "danger-full-access"\napproval_policy = "on-request"\n', encoding="utf-8")
    finding, = _finding_list(home, project)
    entry_id = finding["entry_id"]
    manifest = home / ".harnesslock/harness.lock.json"
    before = {entry["id"]: entry for entry in lockfile.load(manifest)}
    assert _cli(home, project, "approve", "unknown-entry")[0] == 2
    with patch.object(lockfile, "save", side_effect=LockError("Synthetic write failure")):
        assert _cli(home, project, "approve", entry_id)[0] == 2
    assert {entry["id"]: entry for entry in lockfile.load(manifest)} == before
    assert _cli(home, project, "approve", entry_id)[0] == 0
    assert _cli(home, project, "check")[0] == 0

    after = {entry["id"]: entry for entry in lockfile.load(manifest)}
    assert after[entry_id]["sha256"] == finding["actual_sha256"]
    assert after["codex:.codex/config.toml:approval_policy"] == before["codex:.codex/config.toml:approval_policy"]
    audit = (manifest.parent / "audit.log").read_text(encoding="utf-8")
    assert audit.split(" ", 1)[0].endswith("Z")
    assert audit.endswith(f" APPROVE {entry_id} {finding['expected_sha256']} -> {finding['actual_sha256']}\n")
    assert len(audit.splitlines()) == 1


def test_approve_new_mcp_server(tmp_path):
    home, project = _roots(tmp_path)
    relative = ".cursor/mcp.json"
    _write(project, relative, '{"mcpServers":{"existing":{"command":"demo"}}}')
    assert _cli(home, project, "seal")[0] == 0
    approved = ('{"mcpServers":{"existing":{"command":"demo"},'
                '"added":{"command":"synthetic-helper"}}}')
    _write(project, relative, approved)
    finding, = _finding_list(home, project)
    assert finding["risk_class"] == "UNAPPROVED_MCP_SERVER" and finding["expected_sha256"] is None
    code, out, err = _cli(home, project, "approve", finding["entry_id"])
    assert code == 0 and "Approved" in out and not err
    assert _cli(home, project, "check", "--json") == (0, "[]\n", "")
    path = _write(project, relative, '{"mcpServers":{"existing":{"command":"demo"}}}')
    assert _cli(home, project, "restore", "--all")[0] == 0
    assert path.read_text(encoding="utf-8") == approved


def test_approve_new_redacted_mcp_server_replaces_empty_marker(tmp_path):
    home, project = _roots(tmp_path)
    relative = ".cursor/mcp.json"
    _write(project, relative, "{}")
    assert _cli(home, project, "init")[0] == 0
    _write(project, relative, '{"mcpServers":{"added":{"token":"FAKE_TOKEN_NEW_APPROVAL"}}}')
    finding, = _finding_list(home, project)
    assert _cli(home, project, "approve", finding["entry_id"])[0] == 0
    assert _cli(home, project, "check", "--json") == (0, "[]\n", "")
    store = home / ".harnesslock"
    entry, = lockfile.load(store / "harness.lock.json")
    assert entry["redacted"] is True and entry["sha256"] == finding["actual_sha256"]
    assert "file_sha256" not in entry and "file_state_sha256" not in entry
    assert "__mapping_sha256" in (store / entry["snapshot"]).read_text(encoding="utf-8")
    assert all(b"FAKE_TOKEN_NEW_APPROVAL" not in path.read_bytes()
               for path in store.rglob("*") if path.is_file())


def test_deleted_file_is_high(tmp_path):
    home, project = _roots(tmp_path)
    path = _write(project, ".cursor/mcp.json", '{"mcpServers":{"docs":{"url":"https://example.invalid"}}}')
    assert _cli(home, project, "seal")[0] == 0
    path.unlink()
    finding, = _finding_list(home, project)
    assert finding["risk_class"] == "DELETED_ENTRY"
    assert finding["severity"] == "HIGH"
    assert finding["expected_sha256"] and finding["actual_sha256"] is None


def test_new_empty_file_then_slice(tmp_path):
    home, project = _roots(tmp_path)
    assert _cli(home, project, "seal")[0] == 0
    _write(project, ".claude/settings.local.json", "{}")
    finding, = _finding_list(home, project)
    assert finding["risk_class"] == "UNAPPROVED_CONFIG_FILE"
    assert _cli(home, project, "seal")[0] == 0
    _write(project, ".claude/settings.local.json", '{"permissions":{"allow":["Read"]}}')
    finding, = _finding_list(home, project)
    assert finding["risk_class"] == "UNAPPROVED_CONFIG_SLICE"


def test_init_flags_and_env(tmp_path):
    home, project = _roots(tmp_path)
    with patch.dict(os.environ, HARNESSLOCK_HOME=str(home), HARNESSLOCK_PROJECT=str(project)):
        assert main(["init"]) == 0
        other_home = tmp_path / "other-home"
        assert main(["--home", str(other_home), "init", "--project", str(project)]) == 0
    path = home / ".harnesslock/harness.lock.json"
    before = path.read_bytes()
    code, out, err = _cli(home, project, "init")
    assert code == 2 and not out and "--force" in err
    assert path.read_bytes() == before
    assert _cli(home, project, "init", "--force")[0] == 0


def test_init_project_only_and_seal_preserves_scope(tmp_path):
    home, project = _roots(tmp_path)
    _write(home, ".claude.json", '{"hasTrustDialogAccepted":false}')
    config = _write(project, ".codex/config.toml", 'sandbox_mode = "workspace-write"')
    manifest = home / ".harnesslock/harness.lock.json"
    assert _cli(home, project, "init")[0] == 0
    assert {Path(entry["file"]) for entry in lockfile.load(manifest)} == {config}
    assert _cli(home, project, "check", "--json") == (0, "[]\n", "")
    instructions = _write(project, "AGENTS.md", "New project instructions.\n")
    _write(home, ".claude/CLAUDE.md", "New user instructions.\n")
    code, out, err = _cli(home, project, "seal")
    assert code == 0 and "No existing lock" not in out and not err
    assert {Path(entry["file"]) for entry in lockfile.load(manifest)} == {config, instructions}


def test_init_user_and_seal_include_new_user_files(tmp_path):
    home, project = _roots(tmp_path)
    config = _write(project, ".codex/config.toml", 'sandbox_mode = "workspace-write"')
    state = _write(home, ".claude.json", '{"hasTrustDialogAccepted":false}')
    manifest = home / ".harnesslock/harness.lock.json"
    assert _cli(home, project, "init", "--user")[0] == 0
    assert {Path(entry["file"]) for entry in lockfile.load(manifest)} == {config, state}
    instructions = _write(home, ".claude/CLAUDE.md", "New user instructions.\n")
    assert _cli(home, project, "seal")[0] == 0
    assert {Path(entry["file"]) for entry in lockfile.load(manifest)} == {config, state, instructions}


def test_first_seal_prints_scope_and_preserves_it_when_empty(tmp_path):
    home, project = _roots(tmp_path)
    code, out, err = _cli(home, project, "seal")
    assert code == 0 and "init --user" in out and not err
    state = _write(home, ".claude.json", '{"hasTrustDialogAccepted":false}')
    config = _write(project, ".codex/config.toml", 'sandbox_mode = "workspace-write"')
    assert _cli(home, project, "seal")[0] == 0
    manifest = home / ".harnesslock/harness.lock.json"
    assert {Path(entry["file"]) for entry in lockfile.load(manifest)} == {config, state}


def test_invalid_lock_schema(tmp_path):
    home, project = _roots(tmp_path)
    for content in ('{"version":true,"entries":[]}', '{"version":2,"entries":[]}',
                    '{"version":1,"entries":[{"id":"example"}]}'):
        _write(home, ".harnesslock/harness.lock.json", content)
        code, out, err = _cli(home, project, "check", "--json")
        assert code == 2 and not out and err


def test_store_snapshot_and_quarantine(tmp_path):
    store = tmp_path / ".harnesslock"
    data = b"synthetic snapshot"
    digest = sha256_hex(data)
    snapshot = write_snapshot(store, digest, data)
    assert snapshot.read_bytes() == data
    before = snapshot.stat()
    assert write_snapshot(store, digest, data) == snapshot
    assert snapshot.stat().st_mtime_ns == before.st_mtime_ns
    if os.name != "nt":
        assert stat.S_IMODE(before.st_mode) == 0o444
        assert stat.S_IMODE(snapshot.parent.stat().st_mode) == 0o700
    try:
        write_snapshot(store, digest, b"changed synthetic data")
    except LockError:
        pass
    else:
        assert False, "a mismatched snapshot digest must be rejected"
    copy = quarantine(store, "codex:.codex/config.toml:synthetic name", data)
    assert copy.read_bytes() == data
    assert re.fullmatch(r"\d{8}T\d{6}\.\d{6}Z-codex_\.codex_config\.toml_synthetic_name", copy.name)


def test_mcp_credentials_never_persist_and_env_drift_is_detected(tmp_path):
    home, project = _roots(tmp_path)
    baseline = '[mcp_servers.fake]\nenv = { FAKE_API_KEY = "FAKE_TOKEN_P101_XYZ" }\n'
    config = _write(home, ".codex/config.toml", baseline)
    _write(project, ".mcp.json", '{"mcpServers":{"fake":{"headers":{"Authorization":'
           '"FAKE_TOKEN_P101_HEADER"}}}}')
    assert _cli(home, project, "seal")[0] == 0

    store = home / ".harnesslock"
    for path in store.rglob("*"):
        if path.is_file():
            contents = path.read_bytes()
            assert b"FAKE_TOKEN_P101_XYZ" not in contents
            assert b"FAKE_TOKEN_P101_HEADER" not in contents
    entries = lockfile.load(store / "harness.lock.json")
    assert len(entries) == 3  # Codex plus the shared Claude and VS Code file.
    for entry in entries:
        assert entry["redacted"] is True
        assert "file_sha256" not in entry and "file_state_sha256" not in entry
    assert not list((store / "file-snapshots").iterdir())
    assert _cli(home, project, "check")[0] == 0

    for changed in (
        baseline.replace("P101_XYZ", "P101_CHANGED"),
        baseline.replace(" }", ', EXTRA = "FAKE_TOKEN_EXTRA" }'),
        '[mcp_servers.fake]\nenv = {}\n',
        baseline.replace("FAKE_API_KEY", "RENAMED_API_KEY"),
    ):
        config.write_text(changed, encoding="utf-8")
        finding, = _finding_list(home, project)
        assert finding["entry_id"].endswith(":mcp_servers.fake")
        assert finding["risk_class"] == "UNAPPROVED_MCP_SERVER"
        assert finding["severity"] == "HIGH"


def test_reseal_prunes_unreferenced_credential_snapshots(tmp_path):
    home, project = _roots(tmp_path)
    config = _write(home, ".codex/config.toml",
                    '[mcp_servers.fake]\nenv = { FAKE_API_KEY = "FAKE_TOKEN_OLD" }\n')
    assert _cli(home, project, "seal")[0] == 0
    store = home / ".harnesslock"
    lock = store / "harness.lock.json"
    sealed, = lockfile.load(lock)
    old_slice = store / sealed["snapshot"]
    # Emulate snapshots left by a release that saved plaintext.
    legacy = [
        write_snapshot(store, sha256_hex(contents), contents, directory=directory)
        for directory, contents in (
            ("snapshots", canonical_json({"env": {"FAKE_API_KEY": "FAKE_TOKEN_OLD"}})),
            ("file-snapshots", config.read_bytes()),
        )
    ]
    assert _cli(home, project, "approve", sealed["id"])[0] == 0
    audit = (store / "audit.log").read_bytes()
    assert b"FAKE_TOKEN_OLD" not in audit

    config.write_text('[mcp_servers.fake]\ncommand = "demo"\n', encoding="utf-8")
    with patch.object(lockfile, "save", side_effect=LockError("Synthetic write failure")):
        assert _cli(home, project, "seal")[0] == 2
    assert all(path.exists() for path in [old_slice, *legacy])
    assert _cli(home, project, "seal")[0] == 0
    assert all(not path.exists() for path in [old_slice, *legacy])
    assert (store / "audit.log").read_bytes() == audit
    assert all(b"FAKE_TOKEN_OLD" not in path.read_bytes()
               for path in store.rglob("*") if path.is_file())
    safe, = lockfile.load(lock)
    safe_whole_file = store / "file-snapshots" / safe["file_sha256"]
    assert safe_whole_file.is_file()

    config.write_text('[mcp_servers.fake]\ntoken = "FAKE_TOKEN_NEW"\n', encoding="utf-8")
    assert _cli(home, project, "seal")[0] == 0
    assert not safe_whole_file.exists()
    assert _cli(home, project, "check")[0] == 0


def test_seal_tightens_existing_store_directories(tmp_path):
    home, project = _roots(tmp_path)
    store = home / ".harnesslock"
    dirs = [store, *(store / name for name in ("snapshots", "file-snapshots", "quarantine"))]
    for path in dirs:
        path.mkdir()
        if os.name != "nt":
            path.chmod(0o755)
    _write(home, ".codex/config.toml", 'sandbox_mode = "workspace-write"')
    assert _cli(home, project, "seal")[0] == 0
    if os.name != "nt":
        assert all(stat.S_IMODE(path.stat().st_mode) == 0o700 for path in dirs)
        store.chmod(0o755)
        lock = store / "harness.lock.json"
        lockfile.save(lock, lockfile.load(lock))
        assert stat.S_IMODE(store.stat().st_mode) == 0o700


def test_approval_marks_all_entries_for_a_redacted_file(tmp_path):
    home, project = _roots(tmp_path)
    config = _write(project, ".mcp.json", '{"mcpServers":{"fake":{"command":"demo"}}}')
    assert _cli(home, project, "seal")[0] == 0
    config.write_text('{"mcpServers":{"fake":{"apiKey":"FAKE_TOKEN_APPROVAL"}}}', encoding="utf-8")
    assert _cli(home, project, "approve", "claude:.mcp.json:mcpServers.fake")[0] == 0
    assert _cli(home, project, "approve", "vscode:.mcp.json:mcpServers.fake")[0] == 0
    assert _cli(home, project, "check")[0] == 0
    store = home / ".harnesslock"
    for entry in lockfile.load(store / "harness.lock.json"):
        assert entry["redacted"] is True
        assert "file_sha256" not in entry and "file_state_sha256" not in entry
    assert all(b"FAKE_TOKEN_APPROVAL" not in path.read_bytes()
               for path in store.rglob("*") if path.is_file())
