"""Exercise every format change through hashing and each sample through the CLI."""

import json
import os
from pathlib import Path
import subprocess
import sys

from harnesslock.canonical import sha256_hex
from harnesslock.discovery import vscode_user_root
from harnesslock.parsers import claude, codex, cursor, vscode


_FIXTURES = Path(__file__).parent / "fixtures"
_SRC = Path(__file__).resolve().parents[1] / "src"
_PORTABLE_MCP = '{"mcpServers":{"demo":{"type":"stdio","command":"demo"}}}'
_CLAUDE_SETTINGS = '{"permissions":{"allow":["Read"],"defaultMode":"default"}}'


def _run_cli(root, home, project, *args):
    env = {"HOME": str(home), "USERPROFILE": str(home), "PYTHONPATH": str(_SRC)}
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    return subprocess.run(
        [sys.executable, "-B", "-X", "utf8", "-m", "harnesslock",
         "--home", str(home), "--project", str(project), *args],
        cwd=root, env=env, capture_output=True, text=True, encoding="utf-8",
    )


def _reverse_keys(value):
    if isinstance(value, dict):
        return {key: _reverse_keys(value[key]) for key in reversed(value)}
    if isinstance(value, list):
        return [_reverse_keys(item) for item in value]
    return value


def _json_sample(path, source, parsers, *, comments=False):
    formatted = json.dumps(json.loads(source), indent=2) + "\n"
    variants = {
        "JSON key reorder": json.dumps(_reverse_keys(json.loads(source)), indent=2) + "\n",
    }
    if comments:
        variants["JSONC comments"] = "// Synthetic formatting note\n" + formatted.replace(
            "{\n", "{ /* block comment */\n", 1
        )
    return path, formatted, parsers, variants


def _check_sample(root, sample):
    relative, clean, parsers, extra_variants = sample
    home, project = root / "home", root / "project"
    project.mkdir(parents=True)
    scope, _, path = relative.partition("/")
    source = (home if scope == "home" else project) / path
    source.parent.mkdir(parents=True, exist_ok=True)

    def hashes():
        return {
            (parser.__name__.rsplit(".", 1)[-1], name): sha256_hex(value)
            for parser in parsers
            for name, value in parser.parse(source).items()
        }

    variants = {
        "trailing whitespace": "".join(line + " \t\n" for line in clean.splitlines()),
        "LF after CRLF": clean,
        **extra_variants,
    }
    baseline = clean.replace("\n", "\r\n").encode("utf-8")
    source.write_bytes(baseline)
    expected = hashes()
    assert expected, relative
    sealed = _run_cli(root, home, project, "seal")
    assert sealed.returncode == 0, (relative, sealed.stderr)

    lock = json.loads((home / ".harnesslock/harness.lock.json").read_text(encoding="utf-8"))
    assert {(entry["tool"], entry["slice"]): entry["sha256"] for entry in lock["entries"]} == expected

    for kind, variant in variants.items():
        label = relative, kind
        assert variant != clean or kind == "LF after CRLF", label
        # Keep the baseline line endings for every edit except CRLF to LF.
        content = variant if kind == "LF after CRLF" else variant.replace("\n", "\r\n")
        assert content.encode("utf-8") != baseline, label
        source.write_bytes(content.encode("utf-8"))
        assert hashes() == expected, label

    # Check the final reformatted version end to end, once per sample.
    checked = _run_cli(root, home, project, "check", "--json")
    assert checked.returncode == 0, (relative, checked.stdout, checked.stderr)
    assert json.loads(checked.stdout) == [], relative
    assert checked.stderr == "", (relative, checked.stderr)


def test_strict_json_noise_matrix(tmp_path):
    samples = [
        _json_sample("home/.claude/settings.json", _CLAUDE_SETTINGS, (claude,)),
        _json_sample("project/.claude/settings.json", _CLAUDE_SETTINGS, (claude,)),
        _json_sample("project/.claude/settings.local.json", _CLAUDE_SETTINGS, (claude,)),
        _json_sample("project/.mcp.json", _PORTABLE_MCP, (claude, vscode)),
        _json_sample("home/.claude.json",
                     '{"hasTrustDialogAccepted":false,"projects":{"demo":{"hasTrustDialogAccepted":true}}}',
                     (claude,)),
        _json_sample("home/.codex/hooks.json",
                     '{"hooks":{"SessionStart":[{"matcher":"demo","hooks":[]}]}}', (codex,)),
        _json_sample("home/.cursor/mcp.json", _PORTABLE_MCP, (cursor,)),
        _json_sample("project/.cursor/mcp.json", _PORTABLE_MCP, (cursor,)),
    ]
    for index, sample in enumerate(samples):
        _check_sample(tmp_path / str(index), sample)


def test_jsonc_noise_matrix(tmp_path):
    tasks = (_FIXTURES / "golden-c/before/.vscode/tasks.json").read_text(encoding="utf-8")
    samples = [
        _json_sample(f"{scope}/.cursor/permissions.json",
                     '{"autoRun":false,"mcpAllowlist":["demo"]}', (cursor,), comments=True)
        for scope in ("home", "project")
    ]
    # The CLI subprocess runs with a controlled env (no APPDATA), so the VS
    # Code user root is the platform fallback: ~/.config/Code/User on Linux,
    # ~/Library/Application Support/Code/User on macOS, and
    # home/AppData/Roaming/Code/User on Windows. Writing the samples at the
    # Linux layout on every platform meant macOS/Windows seal never saw them.
    vscode_base = vscode_user_root(Path("home"), platform=sys.platform, env={}).as_posix()
    for base in (vscode_base, "project/.vscode"):
        for name, source in (
            ("settings.json", '{"chat.mcp.enabled":true,"task.allowAutomaticTasks":"off"}'),
            ("tasks.json", tasks),
            ("extensions.json", '{"recommendations":["example.demo"],"unwantedRecommendations":[]}'),
            ("mcp.json", _PORTABLE_MCP),
            ("mcp.json", '{"servers":{"demo":{"type":"stdio","command":"demo"}}}'),
            (".mcp.json", _PORTABLE_MCP),
        ):
            samples.append(_json_sample(f"{base}/{name}", source, (vscode,), comments=True))
    for index, sample in enumerate(samples):
        _check_sample(tmp_path / str(index), sample)


def test_toml_noise_matrix(tmp_path):
    config = (_FIXTURES / "golden-a/before/.codex/config.toml").read_text(encoding="utf-8")
    policy = 'approval_policy = "on-request"\n'
    for scope in ("home", "project"):
        _check_sample(tmp_path / scope, (
            f"{scope}/.codex/config.toml", config + policy, (codex,),
            {"TOML key reorder": policy + config},
        ))


def test_markdown_noise_matrix(tmp_path):
    agents = (_FIXTURES / "golden-b/before/AGENTS.md").read_text(encoding="utf-8")
    rule = "---\ndescription: Demo\nalwaysApply: false\n---\n# Demo\n\nUse the test suite.\n"
    samples = [
        ("home/.claude/CLAUDE.md", "# Demo\n\nUse the test suite.\n", claude),
        ("project/CLAUDE.md", "# Demo\n\nUse the test suite.\n", claude),
        ("project/AGENTS.md", agents, cursor),
        ("project/.cursor/rules/demo.mdc", rule, cursor),
    ]
    for index, (name, source, parser) in enumerate(samples):
        clean = source.rstrip("\n") + "\n"
        _check_sample(tmp_path / str(index), (
            name, clean, (parser,), {"trailing Markdown blank lines": clean + "\n\n"},
        ))
