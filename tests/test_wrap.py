import io
import os
import signal
import subprocess
import sys
from contextlib import redirect_stderr
from pathlib import Path

from harnesslock import engine
from harnesslock.cli import main
from harnesslock.wrap import run_wrapped


def _store(root):
    store = root / ".harnesslock"
    return store, store / "harness.lock.json"


def _seal(root):
    engine.seal(root, root, *_store(root))


def _cli(root, *args):
    env = {
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
        "HOME": str(root),
        "USERPROFILE": str(root),
        "HARNESSLOCK_HOME": str(root),
        "HARNESSLOCK_PROJECT": str(root),
    }
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    return subprocess.run(
        [sys.executable, "-B", "-m", "harnesslock", *args],
        cwd=root, env=env, capture_output=True, text=True,
    )


def _marker_command(marker):
    return [sys.executable, "-c", "from pathlib import Path; import sys; "
            "Path(sys.argv[1]).write_text('x', encoding='utf-8')", str(marker)]


def test_wrap_blocks_high_drift(tmp_path):
    home = tmp_path / "alternate home"
    home.mkdir()
    source = tmp_path / "AGENTS.md"
    source.write_text("Approved instructions.\n", encoding="utf-8")
    engine.seal(home, tmp_path, *_store(home))
    source.write_text("Changed instructions.\n", encoding="utf-8")
    marker = tmp_path / "marker"
    result = _cli(tmp_path, "wrap", "--home", str(home), "--", *_marker_command(marker))
    assert result.returncode == 1
    assert result.stdout == ""
    assert result.stderr == f"INSTRUCTION_FILE_MUTATED {source.resolve().as_posix()} AGENTS.md\n"
    assert not marker.exists()


def test_wrap_passes_through_exit_codes_and_streams(tmp_path):
    _seal(tmp_path)
    for code in (0, 3):
        result = _cli(tmp_path, "wrap", "--", sys.executable, "-c",
                      "import sys; print(sys.argv[2:]); print('child stderr', file=sys.stderr); "
                      "sys.exit(int(sys.argv[1]))", str(code), "--home", "--")
        assert result.returncode == code
        assert result.stdout == "['--home', '--']\n"
        assert result.stderr == "child stderr\n"


def test_wrap_allows_medium_drift(tmp_path):
    source = tmp_path / ".claude/settings.json"
    source.parent.mkdir()
    source.write_text('{"permissions":{"allow":["Read"]}}', encoding="utf-8")
    _seal(tmp_path)
    source.write_text('{"permissions":{"allow":["Read","Edit"]}}', encoding="utf-8")
    marker = tmp_path / "marker"
    result = _cli(tmp_path, "wrap", "--", *_marker_command(marker))
    assert result.returncode == 0 and result.stderr == ""
    assert marker.read_text(encoding="utf-8") == "x"


def test_wrap_missing_lock_never_runs_command(tmp_path):
    marker = tmp_path / "marker"
    err = io.StringIO()
    with redirect_stderr(err):
        assert run_wrapped(tmp_path, tmp_path, *_store(tmp_path), _marker_command(marker)) == 2
    assert "Lock file not found" in err.getvalue()
    assert not marker.exists()


def test_wrap_parse_error_never_runs_command(tmp_path):
    source = tmp_path / ".claude/settings.json"
    source.parent.mkdir()
    source.write_text('{}', encoding="utf-8")
    _seal(tmp_path)
    source.write_text('{', encoding="utf-8")
    marker = tmp_path / "marker"
    result = _cli(tmp_path, "wrap", "--", *_marker_command(marker))
    assert result.returncode == 2 and result.stdout == ""
    assert "Invalid configuration JSON" in result.stderr
    assert not marker.exists()


def test_wrap_missing_command_prints_usage(tmp_path):
    for tail in ([], ["--"]):
        err = io.StringIO()
        with redirect_stderr(err):
            assert main(["wrap", "--home", str(tmp_path), "--project", str(tmp_path), *tail]) == 2
        assert err.getvalue().startswith("usage: harnesslock wrap ")


def test_wrap_signal_exit_status_on_posix(tmp_path):
    if os.name != "posix":
        return
    _seal(tmp_path)
    result = _cli(tmp_path, "wrap", "--", sys.executable, "-c",
                  "import os, signal; os.kill(os.getpid(), signal.SIGTERM)")
    assert result.returncode == 128 + signal.SIGTERM
