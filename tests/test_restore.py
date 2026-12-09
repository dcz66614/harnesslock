import io
import json
import os
import shutil
import stat
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from harnesslock import lockfile, store
from harnesslock.cli import main

_FIXTURES = Path(__file__).parent / "fixtures"


def _cli(home, *args, project=None):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = main([*args, "--home", str(home), "--project", str(project or home)])
    return code, out.getvalue(), err.getvalue()


def _fixture(tmp_path, name):
    home = tmp_path / "home"
    before = _FIXTURES / name / "before"
    after = _FIXTURES / name / "after"
    shutil.copytree(before, home)
    code, _, err = _cli(home, "seal")
    assert code == 0, err
    shutil.copytree(after, home, dirs_exist_ok=True)
    return home, before, after


def _findings(home):
    code, out, err = _cli(home, "check", "--json")
    assert code == 1 and not err
    return json.loads(out)


def _quarantine(home):
    return list((home / ".harnesslock/quarantine").glob("*"))


def _assert_golden_restore(tmp_path, name, expected_risks):
    home, before, after = _fixture(tmp_path, name)
    findings = _findings(home)
    assert {finding["risk_class"] for finding in findings} == expected_risks

    code, out, err = _cli(home, "restore", "--all")
    assert code == 0 and not err, err
    *entry_lines, summary = out.splitlines()
    assert len(entry_lines) == len(findings)
    for finding in findings:
        assert finding["entry_id"] in out

    quarantine = _quarantine(home)
    assert all(str(path) in out for path in quarantine)
    before_files = [path for path in before.rglob("*") if path.is_file()]
    assert summary == (f"restored {len(findings)} entries across {len(before_files)} files, "
                       "failed 0 entries across 0 files")
    assert len(quarantine) == len(before_files)
    assert sorted(path.read_bytes() for path in quarantine) == sorted(
        (after / path.relative_to(before)).read_bytes() for path in before_files
    )
    for path in before_files:
        assert (home / path.relative_to(before)).read_bytes() == path.read_bytes()
    assert _cli(home, "check", "--json") == (0, "[]\n", "")


def test_golden_a(tmp_path):
    _assert_golden_restore(tmp_path, "golden-a", {"HOOK_TRUST_HASH_ADDED", "PLUGIN_INJECTED"})


def test_golden_b(tmp_path):
    _assert_golden_restore(tmp_path, "golden-b", {"INSTRUCTION_FILE_MUTATED", "SANDBOX_DOWNGRADED"})


def test_golden_c(tmp_path):
    _assert_golden_restore(tmp_path, "golden-c", {"TASK_JSON_INJECTED", "PERMISSION_WIDENED"})


def test_nothing_to_restore(tmp_path):
    home = tmp_path / "home"
    shutil.copytree(_FIXTURES / "golden-b" / "before", home)
    assert _cli(home, "seal")[0] == 0
    code, out, err = _cli(home, "restore", "--all")
    assert code == 1 and "Nothing to restore" in out and not err
    assert not _quarantine(home)


def test_restore_file(tmp_path):
    home, before, after = _fixture(tmp_path, "golden-b")
    target = home / "AGENTS.md"
    code, out, err = _cli(home, "restore", "--file", str(target))
    assert code == 0 and "AGENTS.md" in out and not err
    assert target.read_bytes() == (before / "AGENTS.md").read_bytes()
    config = ".codex/config.toml"
    assert (home / config).read_bytes() == (after / config).read_bytes()
    finding, = _findings(home)
    assert finding["risk_class"] == "SANDBOX_DOWNGRADED"
    copy, = _quarantine(home)
    assert copy.read_bytes() == (after / "AGENTS.md").read_bytes()


def _new_control_file(tmp_path, relative, contents):
    home = tmp_path / "home"
    project = tmp_path / "project"
    home.mkdir()
    project.mkdir()
    assert _cli(home, "seal", project=project)[0] == 0
    target = project / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(contents)
    return home, project, target


def _assert_new_instruction_removed(tmp_path, relative, *, single_file=False):
    drifted = b"Unapproved synthetic instruction.\n"
    home, project, target = _new_control_file(tmp_path, relative, drifted)
    code, out, err = _cli(home, "check", "--json", project=project)
    assert code == 1 and not err
    findings = json.loads(out)
    assert findings
    for finding in findings:
        assert Path(finding["file"]) == target
        assert finding["risk_class"] == "INSTRUCTION_FILE_MUTATED"
        assert finding["severity"] == "HIGH" and finding["expected_sha256"] is None

    args = ("--file", str(target)) if single_file else ("--all",)
    code, out, err = _cli(home, "restore", *args, project=project)
    assert code == 0 and not err, err
    for finding in findings:
        assert f"Deleted unapproved file for {finding['entry_id']}" in out
    assert out.splitlines()[-1] == (f"restored {len(findings)} entries across 1 files, "
                                    "failed 0 entries across 0 files")
    assert not target.exists()
    copy, = _quarantine(home)
    assert str(copy) in out and copy.read_bytes() == drifted
    assert _cli(home, "check", "--json", project=project) == (0, "[]\n", "")


def test_restore_all_deletes_new_agents_file(tmp_path):
    _assert_new_instruction_removed(tmp_path, "AGENTS.md")


def test_restore_all_redacts_pasted_credential_from_new_agents_file(tmp_path):
    token = b"FAKE_TOKEN_PASTED_R2"
    contents = b"# Local notes\nPasted value: " + token + b"\n"
    home, project, target = _new_control_file(tmp_path, "AGENTS.md", contents)

    code, out, err = _cli(home, "restore", "--all", project=project)
    assert code == 0 and "Deleted unapproved file" in out and not err
    assert not target.exists()
    copy, = _quarantine(home)
    data = copy.read_bytes()
    assert token not in data
    assert data == contents.replace(token, b"[REDACTED]")


def test_restore_all_preserves_benign_agents_quarantine_bytes(tmp_path):
    contents = "# Local notes\r\nKeep the café notes in /opt/demo.\r\n".encode("utf-8")
    home, project, target = _new_control_file(tmp_path, "AGENTS.md", contents)

    code, _, err = _cli(home, "restore", "--all", project=project)
    assert code == 0 and not err and not target.exists()
    copy, = _quarantine(home)
    assert copy.read_bytes() == contents


def test_restore_all_redacts_credential_from_toml_comment(tmp_path):
    home = tmp_path / "home"
    config = home / ".codex/config.toml"
    config.parent.mkdir(parents=True)
    baseline = b'[mcp_servers.demo]\ncommand = "demo"\nargs = []\n'
    config.write_bytes(baseline)
    assert _cli(home, "seal")[0] == 0

    token = b"FAKE_TOKEN_TOML_COMMENT_R2"
    drifted = baseline.replace(b'"demo"', b'"other-demo"') + b"# Pasted value: " + token + b"\n"
    config.write_bytes(drifted)

    code, out, err = _cli(home, "restore", "--all")
    assert code == 0 and out.startswith("Restored ") and not err
    assert config.read_bytes() == baseline
    copy, = _quarantine(home)
    data = copy.read_bytes()
    assert token not in data
    assert data == drifted.replace(token, b"[REDACTED]")


def test_restore_keeps_new_file_when_redacted_value_changes_after_quarantine(tmp_path):
    contents = b"Pasted value: FAKE_TOKEN_BEFORE_R2\n"
    changed = b"Pasted value: FAKE_TOKEN_AFTER_R2\n"
    home, project, target = _new_control_file(tmp_path, "AGENTS.md", contents)
    quarantine = store.quarantine

    def quarantine_then_edit(*args):
        copy = quarantine(*args)
        target.write_bytes(changed)
        return copy

    with patch.object(store, "quarantine", side_effect=quarantine_then_edit):
        code, out, err = _cli(home, "restore", "--all", project=project)
    assert code == 2 and not out and "Unapproved file changed before deletion" in err
    assert target.read_bytes() == changed
    copy, = _quarantine(home)
    assert copy.read_bytes() == b"Pasted value: [REDACTED]\n"


def test_restore_all_deletes_new_claude_file(tmp_path):
    _assert_new_instruction_removed(tmp_path, "CLAUDE.md")


def test_restore_all_deletes_new_cursor_rule(tmp_path):
    _assert_new_instruction_removed(tmp_path, ".cursor/rules/synthetic.mdc")


def test_restore_file_deletes_new_instruction(tmp_path):
    _assert_new_instruction_removed(tmp_path, "AGENTS.md", single_file=True)


def test_restore_all_deletes_new_shared_mcp_file(tmp_path):
    contents = b'{"mcpServers":{"synthetic":{"command":"demo"}}}\n'
    home, project, target = _new_control_file(tmp_path, ".mcp.json", contents)
    code, out, err = _cli(home, "restore", "--all", project=project)
    assert code == 0 and not err and not target.exists()
    assert out.splitlines()[-1] == "restored 2 entries across 1 files, failed 0 entries across 0 files"
    copy, = _quarantine(home)
    assert copy.read_bytes() == contents
    assert _cli(home, "check", "--json", project=project) == (0, "[]\n", "")


def test_restore_keeps_new_file_when_quarantine_fails(tmp_path):
    contents = b"Unapproved synthetic instruction.\n"
    home, project, target = _new_control_file(tmp_path, "AGENTS.md", contents)
    with patch.object(store, "atomic_write", side_effect=OSError):
        code, out, err = _cli(home, "restore", "--all", project=project)
    assert code == 2 and not out and "Cannot write quarantine copy" in err
    assert target.read_bytes() == contents and not _quarantine(home)


def test_restore_reports_failed_delete_verification(tmp_path):
    contents = b"Unapproved synthetic instruction.\n"
    home, project, target = _new_control_file(tmp_path, "AGENTS.md", contents)
    with patch.object(Path, "unlink", autospec=True) as unlink:
        code, out, err = _cli(home, "restore", "--all", project=project)
    unlink.assert_called_once_with(target)
    assert code == 2 and not out and "unapproved file still exists" in err
    assert err.splitlines()[-1] == "restored 0 entries across 0 files, failed 1 entries across 1 files"
    copy, = _quarantine(home)
    assert copy.read_bytes() == target.read_bytes() == contents


def test_restore_all_reports_partial_success_by_file(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    state = home / ".claude.json"
    state.write_bytes(b'{"hasTrustDialogAccepted":false}')
    instructions = home / "AGENTS.md"
    approved = b"Approved synthetic instructions.\n"
    instructions.write_bytes(approved)
    assert _cli(home, "seal")[0] == 0

    drifted_state = (b'{"hasTrustDialogAccepted":true,'
                     b'"mcpServers":{"synthetic":{"command":"demo"}}}')
    state.write_bytes(drifted_state)
    instructions.write_bytes(b"Unapproved synthetic instructions.\n")
    assert {Path(finding["file"]) for finding in _findings(home)} == {state, instructions}
    code, out, err = _cli(home, "restore", "--all")
    assert code == 2
    assert out.splitlines()[-1] == "restored 1 entries across 1 files, failed 2 entries across 1 files"
    message, = err.splitlines()
    assert message.startswith(f"harnesslock restore: {state.as_posix()}: detection-only: Claude user state")
    assert "— manual remediation: run harnesslock check --json" in message
    assert "Hand-edit the file" in message and "delete the injected entry" in message
    assert "harnesslock seal to re-seal" in message
    assert instructions.read_bytes() == approved
    assert state.read_bytes() == drifted_state
    assert {Path(finding["file"]) for finding in _findings(home)} == {state}


def test_unreadable_lock_and_unknown_file(tmp_path):
    home = tmp_path / "home"
    shutil.copytree(_FIXTURES / "golden-b" / "before", home)
    lock = home / ".harnesslock/harness.lock.json"
    assert _cli(home, "seal")[0] == 0
    code, out, err = _cli(home, "restore", "--file", str(home / "unknown"))
    assert code == 2 and not out and "Unknown restore file" in err
    lock.write_bytes(b"invalid synthetic lock")
    code, out, err = _cli(home, "restore", "--all")
    assert code == 2 and not out and "Cannot read lock file" in err


def test_restore_missing_snapshot_preserves_quarantine(tmp_path):
    home, _, after = _fixture(tmp_path, "golden-b")
    store = home / ".harnesslock"
    entry = next(entry for entry in lockfile.load(store / "harness.lock.json")
                 if entry["slice"] == "AGENTS.md")
    snapshot = store / entry["snapshot"]
    # Snapshots are sealed read-only (0o444). POSIX unlink ignores the file
    # mode, but on Windows deleting a read-only file raises WinError 5, so
    # clear the flag first; the test simulates a missing snapshot either way.
    snapshot.chmod(0o600)
    snapshot.unlink()

    target = home / "AGENTS.md"
    code, out, err = _cli(home, "restore", "--file", str(target))
    assert code == 2 and not out and "snapshot" in err
    copy, = _quarantine(home)
    assert copy.read_bytes() == target.read_bytes() == (after / "AGENTS.md").read_bytes()
    assert str(copy) in err


def test_restore_mode_and_legacy_default(tmp_path):
    home = tmp_path / "home"
    shutil.copytree(_FIXTURES / "golden-b" / "before", home)
    target = home / "AGENTS.md"
    target.chmod(0o640)
    assert _cli(home, "seal")[0] == 0
    lock = home / ".harnesslock/harness.lock.json"

    for expected in (0o640, 0o644):
        target.chmod(0o600)
        target.write_bytes(b"Changed synthetic instructions.\n")
        assert _cli(home, "restore", "--file", str(target))[0] == 0
        if os.name != "nt":
            assert stat.S_IMODE(target.stat().st_mode) == expected
        entries = lockfile.load(lock)
        for entry in entries:
            entry.pop("mode", None)
        lockfile.save(lock, entries)


def test_restore_verification_failure_preserves_quarantine(tmp_path):
    home, before, after = _fixture(tmp_path, "golden-b")
    target = home / "AGENTS.md"
    original_read = Path.read_text

    def read_text(path, *args, **kwargs):
        if path == target and path.read_bytes() == (before / "AGENTS.md").read_bytes():
            return "Synthetic read after replacement"
        return original_read(path, *args, **kwargs)

    with patch.object(Path, "read_text", read_text):
        code, out, err = _cli(home, "restore", "--file", str(target))
    assert code == 2 and not out and "verification" in err.lower()
    copy, = _quarantine(home)
    assert copy.read_bytes() == (after / "AGENTS.md").read_bytes()
    assert str(copy) in err


def test_restore_recreates_deleted_file(tmp_path):
    home, before, after = _fixture(tmp_path, "golden-b")
    target = home / "AGENTS.md"
    target.unlink()
    code, out, err = _cli(home, "restore")
    assert code == 0 and not err
    assert "file was missing" in out
    assert target.read_bytes() == (before / "AGENTS.md").read_bytes()
    copy, = _quarantine(home)
    assert copy.read_bytes() == (after / ".codex/config.toml").read_bytes()
    assert _cli(home, "check", "--json") == (0, "[]\n", "")


def test_restore_uses_new_snapshot_after_approval(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    target = home / ".codex/config.toml"
    target.parent.mkdir()
    target.write_bytes(b'approval_policy = "on-request"\nsandbox_mode = "workspace-write"\n')
    assert _cli(home, "seal")[0] == 0

    approved = b'# Synthetic approval\napproval_policy = "never"\nsandbox_mode = "read-only"\n'
    target.write_bytes(approved)
    assert _cli(home, "approve", "codex:.codex/config.toml:sandbox_mode")[0] == 0
    code, out, err = _cli(home, "restore", "--all")
    assert code == 2 and not out and "No consistent whole-file snapshot" in err
    assert target.read_bytes() == approved

    assert _cli(home, "approve", "codex:.codex/config.toml:approval_policy")[0] == 0
    target.write_bytes(b'approval_policy = "never"\nsandbox_mode = "workspace-write"\n')
    assert _cli(home, "restore", "--all")[0] == 0
    assert target.read_bytes() == approved
    assert _cli(home, "check")[0] == 0


def test_legacy_lock_supports_check_without_file_snapshots(tmp_path):
    home, _, after = _fixture(tmp_path, "golden-b")
    lock = home / ".harnesslock/harness.lock.json"
    entries = lockfile.load(lock)
    for entry in entries:
        for key in ("mode", "file_sha256", "file_state_sha256"):
            entry.pop(key)
    lockfile.save(lock, entries)
    assert len(_findings(home)) == 2
    target = home / "AGENTS.md"
    code, out, err = _cli(home, "restore", "--file", str(target))
    assert code == 2 and not out and "No consistent whole-file snapshot" in err
    copy, = _quarantine(home)
    assert copy.read_bytes() == target.read_bytes() == (after / "AGENTS.md").read_bytes()


def test_claude_user_state_has_no_whole_file_copy(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    target = home / ".claude.json"
    target.write_bytes(b'{"hasTrustDialogAccepted":false,"fixtureMarker":"synthetic"}\n')
    assert _cli(home, "seal")[0] == 0
    store = home / ".harnesslock"
    assert not list((store / "file-snapshots").iterdir())
    entry, = lockfile.load(store / "harness.lock.json")
    assert (store / entry["snapshot"]).read_bytes() == b"false"

    drifted = b'{"hasTrustDialogAccepted":true,"fixtureMarker":"synthetic"}\n'
    target.write_bytes(drifted)
    assert len(_findings(home)) == 1
    code, out, err = _cli(home, "restore", "--file", str(target))
    assert code == 2 and not out and "detection-only: Claude user state" in err
    assert not _quarantine(home)
    assert target.read_bytes() == drifted


def test_restore_refuses_redacted_file_and_continues(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    target = home / ".codex/config.toml"
    target.parent.mkdir()
    baseline = b'[mcp_servers.fake]\nenv = { FAKE_KEY = "FAKE_TOKEN_SEALED" }\n'
    target.write_bytes(baseline)
    instructions = home / "AGENTS.md"
    instructions.write_bytes(b"Approved instructions.\n")
    assert _cli(home, "seal")[0] == 0

    drifted = baseline.replace(b"FAKE_TOKEN_SEALED", b"FAKE_TOKEN_DRIFTED")
    target.write_bytes(drifted)
    instructions.write_bytes(b"Drifted instructions.\n")
    code, out, err = _cli(home, "restore", "--all")
    assert code == 2 and "AGENTS.md" in out
    assert ".codex/config.toml" in err and "detection-only: credentials present" in err
    assert "— manual remediation: run harnesslock check --json" in err and "re-seal" in err
    assert target.read_bytes() == drifted
    assert instructions.read_bytes() == b"Approved instructions.\n"
    copy, = _quarantine(home)
    assert copy.read_bytes() == b"Drifted instructions.\n"


def test_restore_refuses_to_quarantine_new_credentials(tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    target = home / ".cursor/mcp.json"
    target.parent.mkdir()
    target.write_bytes(b'{"mcpServers":{"fake":{"command":"demo"}}}')
    assert _cli(home, "seal")[0] == 0

    drifted = b'{"mcpServers":{"fake":{"token":"FAKE_TOKEN_NEW_DRIFT"}}}'
    target.write_bytes(drifted)
    code, out, err = _cli(home, "restore", "--all")
    assert code == 2 and not out and "detection-only: credentials present" in err
    assert target.read_bytes() == drifted
    assert not _quarantine(home)


def test_restore_refuses_new_claude_user_state(tmp_path):
    home, project = tmp_path / "home", tmp_path / "project"
    home.mkdir()
    project.mkdir()
    assert _cli(home, "seal", project=project)[0] == 0
    state = home / ".claude.json"
    contents = b'{"hasTrustDialogAccepted":true}'
    state.write_bytes(contents)
    code, out, err = _cli(home, "restore", "--all", project=project)
    assert code == 2 and not out and "detection-only: Claude user state" in err
    assert "harnesslock check --json" in err
    assert state.read_bytes() == contents
    assert not _quarantine(home)
