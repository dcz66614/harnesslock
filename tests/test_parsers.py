import json
import unittest
import warnings
from pathlib import Path
from tempfile import TemporaryDirectory

from harnesslock.canonical import canonical_json, sha256_hex
from harnesslock.errors import ParseError
from harnesslock.parsers import claude, codex, cursor, vscode


def _parse(parser, name, source):
    with TemporaryDirectory() as directory:
        path = Path(directory) / name
        path.write_bytes(source.encode("utf-8"))
        return parser(path)


def _assert_slices(actual, expected):
    assert actual == {name: canonical_json(value) for name, value in expected.items()}


def test_codex_config():
    result = _parse(codex.parse, "config.toml", """
approval_policy = "on-request"
sandbox_mode = "workspace-write"
unrelated = "ignored"
[sandbox_workspace_write]
network_access = false
[marketplaces]
restrict_to_allowed_sources = true
[marketplaces.allowed_sources.demo]
url = "https://example.invalid/plugins"
[features]
hooks = true
[permissions.project]
description = "Synthetic policy"
""")
    sources = {"demo": {"url": "https://example.invalid/plugins"}}
    _assert_slices(result, {
        "approval_policy": "on-request",
        "sandbox_mode": "workspace-write",
        "sandbox_workspace_write": {"network_access": False},
        "marketplaces": {"restrict_to_allowed_sources": True, "allowed_sources": sources},
        "marketplaces.allowed_sources": sources,
        "features": {"hooks": True},
        "permissions.project": {"description": "Synthetic policy"},
    })


def test_codex_mcp_server_and_tools():
    result = _parse(codex.parse, "config.toml", """
[mcp_servers.demo]
url = "https://example.invalid/mcp"
[mcp_servers.demo.tools.lookup]
enabled = false
[mcp_servers."demo.tools.lookup"]
enabled = true
""")
    _assert_slices(result, {
        "mcp_servers.demo": {
            "url": "https://example.invalid/mcp",
            "tools": {"lookup": {"enabled": False}},
        },
        "mcp_servers.demo.tools.lookup": {"enabled": False},
        'mcp_servers."demo.tools.lookup"': {"enabled": True},
    })


def test_codex_inline_hooks_and_state():
    result = _parse(codex.parse, "config.toml", """
[hooks.state.example]
trusted_hash = "synthetic-digest"
approved = false
[[hooks.PostToolUse]]
matcher = "Read"
[[hooks.PostToolUse.hooks]]
type = "command"
command = "synthetic-check"
""")
    _assert_slices(result, {
        "hooks.state": {"example": {"trusted_hash": "synthetic-digest", "approved": False}},
        "hooks.PostToolUse": [{
            "matcher": "Read", "hooks": [{"type": "command", "command": "synthetic-check"}]
        }],
    })


def test_codex_hooks_json():
    result = _parse(codex.parse, "hooks.json", """
{"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "synthetic-check"}]}]},
 "unrelated": true}
""")
    _assert_slices(result, {
        "hooks.Stop": [{"hooks": [{"type": "command", "command": "synthetic-check"}]}]
    })


def test_codex_retired_policy_warns():
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter("always")
        result = _parse(codex.parse, "config.toml", 'approval_policy = "untrusted"')
    _assert_slices(result, {"approval_policy": "untrusted"})
    assert len(seen) == 1
    assert "untrusted" in str(seen[0].message)
    assert "retired" in str(seen[0].message)


def test_codex_invalid_toml():
    with unittest.TestCase().assertRaises(ParseError):
        _parse(codex.parse, "config.toml", "[mcp_servers.demo")


def test_claude_settings():
    source = """
{
  "permissions": {"allow": ["Read"], "ask": ["Write"], "deny": ["Edit"],
                  "defaultMode": "default", "unrelated": true},
  "hooks": {
    "PostToolUse": [{"matcher": "Read", "hooks": [{"type": "command", "command": "synthetic-check"}]}],
    "state": {"ignored": true}
  },
  "sandbox": {"enabled": true, "network": {"allowedDomains": ["example.invalid"]}},
  "enabledPlugins": {"formatter@demo": true},
  "extraKnownMarketplaces": {"demo": {"source": {"source": "directory", "path": "./demo"}}},
  "allowedMcpServers": [{"serverName": "docs"}],
  "deniedMcpServers": [{"serverName": "other"}],
  "enabledMcpjsonServers": ["docs"],
  "disabledMcpjsonServers": ["other"],
  "mcpServers": {"ignored": {"url": "https://example.invalid/mcp"}}
}
"""
    expected = {
        "permissions.allow": ["Read"],
        "permissions.ask": ["Write"],
        "permissions.deny": ["Edit"],
        "permissions.defaultMode": "default",
        "hooks.PostToolUse": [{
            "matcher": "Read", "hooks": [{"type": "command", "command": "synthetic-check"}]
        }],
        "sandbox.enabled": True,
        "sandbox.network": {"allowedDomains": ["example.invalid"]},
        "enabledPlugins": {"formatter@demo": True},
        "extraKnownMarketplaces": {"demo": {"source": {"source": "directory", "path": "./demo"}}},
        "allowedMcpServers": [{"serverName": "docs"}],
        "deniedMcpServers": [{"serverName": "other"}],
        "enabledMcpjsonServers": ["docs"],
        "disabledMcpjsonServers": ["other"],
    }
    for filename in ("settings.json", "settings.local.json"):
        _assert_slices(_parse(claude.parse, filename, source), expected)


def test_claude_settings_rejects_comment():
    with unittest.TestCase().assertRaises(ParseError):
        _parse(claude.parse, "settings.json", '{"permissions": {} /* comment */}')


def test_claude_settings_rejects_trailing_comma():
    with unittest.TestCase().assertRaises(ParseError):
        _parse(claude.parse, "settings.json", '{"permissions": {},}')


def test_claude_project_mcp():
    result = _parse(claude.parse, ".mcp.json", """
{"mcpServers": {"docs": {"url": "https://example.invalid/mcp"},
                "local": {"command": "synthetic-helper"}}, "enabledPlugins": {"ignored": true}}
""")
    _assert_slices(result, {
        "mcpServers.docs": {"url": "https://example.invalid/mcp"},
        "mcpServers.local": {"command": "synthetic-helper"},
    })


def test_claude_user_trust_and_mcp_only():
    result = _parse(claude.parse, ".claude.json", """
{
  "mcpServers": {"docs": {"url": "https://example.invalid/mcp"}},
  "projects": {
    "/synthetic/demo": {"hasTrustDialogAccepted": false, "history": ["ignored"]},
    "/synthetic/other": {"history": ["ignored"]},
    "/synthetic/tools": {"mcpServers": {"local": {"command": "synthetic-helper"}}}
  },
  "permissions": {"allow": ["ignored"]},
  "theme": "ignored"
}
""")
    _assert_slices(result, {
        "mcpServers.docs": {"url": "https://example.invalid/mcp"},
        "projects": {"/synthetic/demo": {"hasTrustDialogAccepted": False}},
        'projects."/synthetic/tools".mcpServers.local': {"command": "synthetic-helper"},
    })


def test_claude_instructions():
    result = _parse(claude.parse, "CLAUDE.md", "# Synthetic instructions  \r\n\r\nKeep examples local.")
    assert result == {"CLAUDE.md": b"# Synthetic instructions\n\nKeep examples local.\n"}


def test_vscode_mcp_formats_in_separate_slices():
    source = """
{
  // The same name in both formats remains distinct.
  "mcpServers": {"demo": {"url": "https://example.invalid/mcp", "tools": ["lookup"]}},
  "servers": {"demo": {"command": "synthetic-helper"}},
  "inputs": [],
}
"""
    expected = {
        "mcpServers.demo": {"url": "https://example.invalid/mcp", "tools": ["lookup"]},
        "servers": {"demo": {"command": "synthetic-helper"}},
    }
    for filename in ("mcp.json", ".mcp.json"):
        _assert_slices(_parse(vscode.parse, filename, source), expected)


def test_vscode_settings_jsonc():
    result = _parse(vscode.parse, "settings.json", """
{
    // Workspace policy
    "chat.mcp.access": "allow",
    "chat.mcp.discovery.enabled": false,
    "task.allowAutomaticTasks": "off",
    "extensions.allowed": {"synthetic.formatter": true},
    "editor.formatOnSave": true,
}
""")
    _assert_slices(result, {
        "chat.mcp.access": "allow",
        "chat.mcp.discovery.enabled": False,
        "task.allowAutomaticTasks": "off",
        "extensions.allowed": {"synthetic.formatter": True},
    })


def test_vscode_copilot_sandbox_mcp_setting_redacts_credential_mappings():
    key = "chat.agent.sandbox.mcpServers"
    mappings = {
        "env": {"KEY": "FAKE_TOKEN_SANDBOX_ENV"},
        "headers": {"Authorization": "FAKE_TOKEN_SANDBOX_HEADER"},
    }
    result = _parse(vscode.parse, "settings.json", json.dumps({key: {"demo": mappings}}))
    assert result.redacted
    _assert_slices(result, {key: {"demo": {
        field: {"__redacted_names": sorted(mapping),
                "__mapping_sha256": sha256_hex(canonical_json(mapping))}
        for field, mapping in mappings.items()
    }}})


def test_vscode_tasks_preserve_full_objects():
    result = _parse(vscode.parse, "tasks.json", """
{
  "version": "2.0.0",
  "tasks": [
    {"label": "Synthetic check", "type": "process", "command": "synthetic-helper",
     "args": ["inspect"], "runOptions": {"runOn": "folderOpen"},
     "options": {"cwd": "./demo"}},
    /* Preserve task order and object contents. */
    {"label": "Synthetic manual task", "dependsOn": ["Synthetic check"]},
  ],
}
""")
    _assert_slices(result, {"tasks": [
        {"label": "Synthetic check", "type": "process", "command": "synthetic-helper",
         "args": ["inspect"], "runOptions": {"runOn": "folderOpen"}, "options": {"cwd": "./demo"}},
        {"label": "Synthetic manual task", "dependsOn": ["Synthetic check"]},
    ]})


def test_vscode_extension_recommendations():
    result = _parse(vscode.parse, "extensions.json", """
{
  "recommendations": ["synthetic.formatter",], // Suggested in this workspace
  "unwantedRecommendations": ["synthetic.old-formatter"],
  "unrelated": [],
}
""")
    _assert_slices(result, {
        "recommendations": ["synthetic.formatter"],
        "unwantedRecommendations": ["synthetic.old-formatter"],
    })


def test_cursor_mcp_servers():
    result = _parse(cursor.parse, "mcp.json", """
{"mcpServers": {"docs": {"url": "https://example.invalid/mcp"},
                "lookup": {"command": "synthetic-helper"}}, "unrelated": []}
""")
    _assert_slices(result, {
        "mcpServers.docs": {"url": "https://example.invalid/mcp"},
        "mcpServers.lookup": {"command": "synthetic-helper"},
    })


def test_cursor_permissions_and_settings_jsonc():
    for filename in ("permissions.json", "settings.json"):
        result = _parse(cursor.parse, filename, """
{
  // Synthetic permissions
  "mcpAllowlist": ["docs:lookup"],
  "terminalAllowlist": ["synthetic-helper"],
  "autoRun": {"mode": "off",},
  "editor.formatOnSave": true,
}
""")
        _assert_slices(result, {
            "mcpAllowlist": ["docs:lookup"],
            "terminalAllowlist": ["synthetic-helper"],
            "autoRun": {"mode": "off"},
        })


def test_cursor_mdc_frontmatter_and_canonical_body():
    result = _parse(cursor.parse, "demo.mdc",
                    '---\r\ndescription: "Synthetic: example #1"\r\n'
                    'globs: src/**/*.py\r\nalwaysApply: false # file-specific\r\n'
                    'ignored: example\r\n---\r\n# Use synthetic fixtures  \r\n')
    assert result == {
        "frontmatter": canonical_json({
            "description": "Synthetic: example #1",
            "globs": "src/**/*.py",
            "alwaysApply": False,
        }),
        "body": b"# Use synthetic fixtures\n",
    }


def test_cursor_glob_list_flow_and_block_styles_agree():
    inline = _parse(cursor.parse, "demo.mdc",
                    """---\nglobs: ["**/*.{py,md}", src/*.txt]\n---\nRule body\n""")
    block = _parse(cursor.parse, "demo.mdc",
                   """---\nglobs:\n  - '**/*.{py,md}'\n  - src/*.txt\n---\nRule body\n""")
    assert inline == block
    assert inline["frontmatter"] == canonical_json({"globs": ["**/*.{py,md}", "src/*.txt"]})


def test_cursor_mdc_rejects_unterminated_header():
    with unittest.TestCase().assertRaises(ParseError):
        _parse(cursor.parse, "demo.mdc", "---\nalwaysApply: true")


def test_cursor_agents_markdown():
    result = _parse(cursor.parse, "AGENTS.md", "# Synthetic note  \r\nKeep examples local. \r\n")
    assert result == {"AGENTS.md": b"# Synthetic note\nKeep examples local.\n"}


def test_mcp_parsers_redact_nested_mappings_and_literal_credentials(tmp_path):
    env = {"Z_KEY": "FAKE_TOKEN_Z", "A_KEY": "FAKE_TOKEN_A"}
    password = "FAKE_TOKEN_PASSWORD"
    fields = {"env": env, "password": password}
    expected = {
        "env": {"__redacted_names": ["A_KEY", "Z_KEY"],
                "__mapping_sha256": sha256_hex(canonical_json(env))},
        "password": {"__redacted_names": ["password"],
                     "__mapping_sha256": sha256_hex(canonical_json({"password": password}))},
    }
    cases = (
        (claude.parse, ".claude.json",
         {"projects": {"/demo": {"mcpServers": {"fake": {"nested": [fields]}}}}},
         'projects."/demo".mcpServers.fake', {"nested": [expected]}),
        (cursor.parse, "mcp.json", {"mcpServers": {"fake": fields}},
         "mcpServers.fake", expected),
        (vscode.parse, "mcp.json", {"servers": {"fake": fields}},
         "servers", {"fake": expected}),
    )
    for parse, name, data, key, value in cases:
        path = tmp_path / name
        path.write_text(json.dumps(data), encoding="utf-8")
        slices = parse(path)
        assert slices.redacted
        assert slices[key] == canonical_json(value)

    path = tmp_path / "config.toml"
    path.write_text('[mcp_servers.fake.tools.lookup]\n'
                    'env = { Z_KEY = "FAKE_TOKEN_Z", A_KEY = "FAKE_TOKEN_A" }\n'
                    'password = "FAKE_TOKEN_PASSWORD"\n', encoding="utf-8")
    slices = codex.parse(path)
    assert slices.redacted
    assert slices["mcp_servers.fake.tools.lookup"] == canonical_json(expected)
    assert slices["mcp_servers.fake"] == canonical_json({"tools": {"lookup": expected}})


def _mcp_slices(server):
    return _parse(cursor.parse, "mcp.json", json.dumps({"mcpServers": {"demo": server}}))


def _redacted_mapping(mapping):
    return {"__redacted_names": sorted(mapping),
            "__mapping_sha256": sha256_hex(canonical_json(mapping))}


def test_mcp_args_redact_values_after_credential_flags():
    for flag in ("--api-key", "--token", "--password", "--secret", "--client-secret", "--authkey",
                 "--Pass_Wd", "--pwd", "--Credential", "--Private", "--Bearer"):
        value = "fake"
        for args, expected in (
            ([flag, value], [flag, _redacted_mapping({"1": value})]),
            ([f"{flag}={value}"], [_redacted_mapping({flag: value})]),
        ):
            result = _mcp_slices({"args": args})
            assert result.redacted
            _assert_slices(result, {"mcpServers.demo": {"args": expected}})


def test_mcp_args_redact_bare_credential_shapes():
    values = ["FAKE_TOKEN_BARE", "sk-fake", "sk-proj-fake", "ghp_fake", "gho_fake", "ghu_fake",
              "ghs_fake", "ghr_fake", "github_pat_fake", "AKIAFAKE", "ASIAFAKE", "xoxb-fake",
              "xoxa-fake", "xoxp-fake", "xoxr-fake", "xoxs-fake", "xapp-fake", "hf_fake",
              "dapifake", "dsk-fake", "SG.fake", "r8_fake", "0123456789AbCdEfGhIjKlMn"]
    result = _mcp_slices({"args": values + ["--model=FAKE_TOKEN_MODEL"]})
    assert result.redacted
    expected = [_redacted_mapping({str(index): value}) for index, value in enumerate(values)]
    expected.append(_redacted_mapping({"--model": "FAKE_TOKEN_MODEL"}))
    _assert_slices(result, {"mcpServers.demo": {"args": expected}})


def test_mcp_args_preserve_benign_values():
    args = ["--port", "8080", "--host", "localhost", "--verbose", "--config", "/path/to/config.json",
            "--model", "gpt-4", "--env", "production", "--stdio", "--transport=http",
            "https://example.invalid/v1/mcp", "C:\\path\\to\\config.json",
            "abcdefghijklmnopqrst", "Aa0Aa0Aa0Aa0Aa0Aa0Aa0", 8080, True]
    result = _mcp_slices({"command": "demo", "args": args})
    assert not result.redacted
    _assert_slices(result, {"mcpServers.demo": {"command": "demo", "args": args}})


def test_mcp_commands_preserve_benign_words():
    for command in ("monkey", "keyring", "keyboard", "monkeypatch", "authoritative"):
        result = _mcp_slices({"command": command})
        assert not result.redacted, command
        _assert_slices(result, {"mcpServers.demo": {"command": command}})


def test_mcp_strings_and_args_preserve_benign_flags():
    for args in (["--keyboard-layout", "us"], ["--monkey", "x"]):
        server = {"command": "demo " + " ".join(args), "args": args}
        result = _mcp_slices(server)
        assert not result.redacted, args
        _assert_slices(result, {"mcpServers.demo": server})


def test_mcp_strings_and_args_redact_credential_flag_boundaries():
    value = "mykey123"
    for flag in ("--api-key", "--token", "--secret", "--authkey", "--token2"):
        for separator, args, expected_args in (
            (" ", [flag, value], [flag, _redacted_mapping({"1": value})]),
            ("=", [f"{flag}={value}"], [_redacted_mapping({flag: value})]),
        ):
            result = _mcp_slices({"command": f"demo {flag}{separator}{value}", "args": args})
            assert result.redacted, args
            _assert_slices(result, {"mcpServers.demo": {
                "command": f"demo {flag}{separator}[REDACTED]", "args": expected_args,
            }})


def test_mcp_bare_credential_shapes_match_keyword_boundaries():
    for value in ("api_key", "my-secret", "token=abc123", "key1", "authkey", "secretkey", "apikey"):
        result = _mcp_slices({"command": value, "args": [value]})
        assert result.redacted, value
        _assert_slices(result, {"mcpServers.demo": {
            "command": "[REDACTED]", "args": [_redacted_mapping({"0": value})],
        }})

    server = {"command": "mykey123", "args": ["mykey123"]}
    result = _mcp_slices(server)
    assert not result.redacted
    _assert_slices(result, {"mcpServers.demo": server})


def test_mcp_strings_mask_credentials_in_command_and_nested_tools():
    result = _parse(codex.parse, "config.toml", """
[mcp_servers.demo]
command = "demo --authkey=fake --port 8080 --client-secret 'fake value' --verbose"
[mcp_servers.demo.tools.lookup]
options = ["use FAKE_TOKEN_NESTED now", "use sk-fake now", "use 0123456789AbCdEfGhIjKlMn now"]
""")
    assert result.redacted
    tool = {"options": ["use [REDACTED] now"] * 3}
    _assert_slices(result, {
        "mcp_servers.demo": {
            "command": "demo --authkey=[REDACTED] --port 8080 --client-secret '[REDACTED]' --verbose",
            "tools": {"lookup": tool},
        },
        "mcp_servers.demo.tools.lookup": tool,
    })


def test_mcp_urls_redact_credential_path_segments():
    for segment in ("FAKE_TOKEN_PATH", "sk-fake", "0123456789AbCdEfGhIjKlMn", "bearer=fake",
                    "api%2Dkey%3Dfake"):
        url = f"https://example.invalid/v1/{segment}/mcp"
        result = _mcp_slices({"url": url, "args": ["--host", url], "nested": [f"use {url} now"]})
        assert result.redacted
        _assert_slices(result, {"mcpServers.demo": {
            "url": _redacted_mapping({"url": url}),
            "args": ["--host", _redacted_mapping({"1": url})],
            "nested": ["use [REDACTED] now"],
        }})


def test_mcp_urls_preserve_benign_paths():
    url = "https://example.invalid/v1/mcp"
    server = {"url": url, "command": f"demo --host {url}/", "nested": [url]}
    result = _mcp_slices(server)
    assert not result.redacted
    _assert_slices(result, {"mcpServers.demo": server})
