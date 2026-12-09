import io
import json
from contextlib import redirect_stderr, redirect_stdout

from harnesslock import lockfile
from harnesslock.cli import main
from harnesslock.parsers._common import redact_bytes, redact_text


def test_seal_does_not_store_arg_credentials_and_check_detects_drift(tmp_path):
    home, project = tmp_path / "home", tmp_path / "project"
    project.mkdir()
    config = home / ".codex" / "config.toml"
    config.parent.mkdir(parents=True)
    baseline = b'[mcp_servers.demo]\ncommand="demo"\nargs=["--api-key", "FAKE_TOKEN_ARGS_R2"]\n'
    config.write_bytes(baseline)

    def cli(*args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([*args, "--home", str(home), "--project", str(project)])
        return code, out.getvalue(), err.getvalue()

    assert cli("seal")[0] == 0
    assert cli("check", "--json") == (0, "[]\n", "")
    store = home / ".harnesslock"
    entry, = lockfile.load(store / "harness.lock.json")
    assert entry["file"] == config.as_posix()
    assert entry["redacted"] is True
    assert "file_sha256" not in entry and "file_state_sha256" not in entry
    assert not list((store / "file-snapshots").iterdir())

    for drifted in (
        baseline.replace(b"FAKE_TOKEN_ARGS_R2", b"FAKE_TOKEN_ARGS_CHANGED"),
        baseline.replace(b'"]\n', b'", "--verbose"]\n'),
    ):
        config.write_bytes(drifted)
        code, out, err = cli("check", "--json")
        assert code == 1 and not err
        finding, = json.loads(out)
        assert finding["entry_id"] == entry["id"]

    code, _, err = cli("restore", "--file", str(config))
    assert code == 2 and "detection-only: credentials present" in err
    assert config.read_bytes() == drifted
    assert not list((store / "quarantine").iterdir())
    for path in store.rglob("*"):
        if path.is_file():
            contents = path.read_bytes()
            assert b"FAKE_TOKEN_ARGS_R2" not in contents, path
            assert b"FAKE_TOKEN_ARGS_CHANGED" not in contents, path


_ARGS_DRIFT_TOKEN = b"FAKE_TOKEN_ARGS_DRIFT_R2"
_CLEAN_CONFIG = b'[mcp_servers.demo]\ncommand="demo"\nargs=[]\n'


def _seal_clean_codex(tmp_path, baseline=_CLEAN_CONFIG):
    home, project = tmp_path / "home", tmp_path / "project"
    project.mkdir()
    config = home / ".codex" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_bytes(baseline)

    def cli(*args):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([*args, "--home", str(home), "--project", str(project)])
        return code, out.getvalue(), err.getvalue()

    assert cli("seal")[0] == 0
    assert cli("check", "--json") == (0, "[]\n", "")
    return config, home / ".harnesslock", cli


def test_seal_stores_whole_file_for_benign_keyboard_command(tmp_path):
    baseline = b'[mcp_servers.demo]\ncommand="keyboard"\n'
    config, store, _ = _seal_clean_codex(tmp_path, baseline)

    entry, = lockfile.load(store / "harness.lock.json")
    assert entry["file"] == config.as_posix()
    assert entry.get("redacted", False) is False
    snapshot = store / "file-snapshots" / entry["file_sha256"]
    assert snapshot.read_bytes() == baseline


def _assert_no_drift_token(store):
    for path in store.rglob("*"):
        if path.is_file():
            assert _ARGS_DRIFT_TOKEN not in path.read_bytes(), path


def test_check_detects_injected_arg_credential_without_storing_it(tmp_path):
    config, store, cli = _seal_clean_codex(tmp_path)
    config.write_bytes(_CLEAN_CONFIG.replace(b'args=[]', b'args=["--api-key", "' + _ARGS_DRIFT_TOKEN + b'"]'))

    code, out, err = cli("check", "--json")
    assert code == 1 and not err
    finding, = json.loads(out)
    # Finding file identifiers are defined as POSIX paths (lockfile entries
    # and findings both use as_posix()); str(Path) is native, so on Windows
    # it renders backslashes and can never equal the finding.
    assert finding["file"] == config.as_posix() and finding["severity"] == "HIGH"
    _assert_no_drift_token(store)


def test_restore_refuses_injected_arg_credential_then_restores_after_removal(tmp_path):
    config, store, cli = _seal_clean_codex(tmp_path)
    # Leave a benign command change for restore to fix after the credential is removed.
    clean_drift = _CLEAN_CONFIG.replace(b'command="demo"', b'command="other-demo"')
    drifted = clean_drift.replace(b'args=[]', b'args=["--api-key", "' + _ARGS_DRIFT_TOKEN + b'"]')
    config.write_bytes(drifted)

    code, out, err = cli("restore", "--all")
    assert code == 2 and not out
    assert "detection-only: credentials present" in err and "manual remediation" in err
    assert config.read_bytes() == drifted
    assert not list((store / "quarantine").iterdir())
    _assert_no_drift_token(store)

    config.write_bytes(clean_drift)
    code, out, err = cli("restore", "--all")
    assert code == 0 and out.startswith("Restored ") and not err
    assert config.read_bytes() == _CLEAN_CONFIG
    assert cli("check", "--json") == (0, "[]\n", "")
    _assert_no_drift_token(store)


def test_redact_text_credential_flag_forms():
    text = '''demo --API_Key demo --bearer="two words" --pwd 'local demo' --verbose'''
    expected = '''demo --API_Key [REDACTED] --bearer="[REDACTED]" --pwd '[REDACTED]' --verbose'''
    assert redact_text(text) == expected
    assert redact_bytes(text.encode("utf-8")) == expected.encode("utf-8")


def test_redact_text_token_shapes():
    values = [
        "FAKE_TOKEN_PASTED", "sk-fake", "sk-proj-fake", "ghp_fake", "gho_fake",
        "ghu_fake", "ghs_fake", "ghr_fake", "github_pat_fake", "AKIAfake", "ASIAfake",
        "xoxb-fake", "xoxa-fake", "xoxp-fake", "xoxr-fake", "xoxs-fake",
        "xapp-fake", "hf_fake", "dapifake", "dsk-fake", "SG.fake", "r8_fake",
        "aB3dE6gH9jK2mN5pQ8sT",
    ]
    for value in values:
        text = f"Use ({value}), then continue.\r\n"
        expected = "Use ([REDACTED]), then continue.\r\n"
        assert redact_text(text) == expected, value
        assert redact_bytes(text.encode("utf-8")) == expected.encode("utf-8"), value


def test_redact_preserves_benign_utf8():
    text = (
        '[mcp_servers.demo]\r\ncommand="/opt/demo/bin/launch"\r\n'
        'args = ["--verbose"]\r\n'
        'url = "https://example.invalid/v1/demo"\r\n'
        'checksum = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"\r\n'
        '# Keep the café notes in C:\\Users\\demo\\notes.txt.\r\n'
    )
    assert redact_text(text) == text
    data = text.encode("utf-8")
    assert redact_bytes(data) == data


def test_redact_bytes_preserves_invalid_utf8():
    data = b"FAKE_TOKEN_INVALID_UTF8\xff"
    assert redact_bytes(data) == data
