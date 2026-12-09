import io
import json
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import SkipTest

from harnesslock import engine
from harnesslock.cli import main
from harnesslock.sarif import dumps_sarif, emit_sarif


def _finding(risk, severity, **overrides):
    return engine.Finding(
        entry_id="codex:.codex/config.toml:example",
        risk_class=risk,
        severity=severity,
        file=".codex/config.toml",
        slice="example",
        expected_sha256="a" * 64,
        actual_sha256="b" * 64,
        detail="Synthetic finding",
    ) | overrides


def test_sarif_rules_levels_and_locations():
    findings = [
        _finding("SANDBOX_DOWNGRADED", "HIGH", slice="sandbox_mode"),
        _finding("PERMISSION_WIDENED", "MEDIUM"),
        _finding("INFORMATIONAL_DRIFT", "INFO", expected_sha256=None),
        _finding("SANDBOX_DOWNGRADED", "HIGH", slice="approval_policy"),
    ]
    log = emit_sarif(findings, tool_version="1.2.3")
    run, = log["runs"]
    driver = run["tool"]["driver"]
    assert driver["version"] == "1.2.3"
    assert len(driver["rules"]) == 3
    rules = {rule["id"]: rule for rule in driver["rules"]}
    levels = {"HIGH": "error", "MEDIUM": "warning", "INFO": "note"}
    for finding, result in zip(findings, run["results"], strict=True):
        assert result["ruleId"] == finding["risk_class"]
        rule = rules[result["ruleId"]]
        assert rule["name"] == rule["id"]
        description = rule["shortDescription"]["text"]
        assert len(description.splitlines()) == 1
        level = levels[finding["severity"]]
        assert result["level"] == rule["defaultConfiguration"]["level"] == level
        message = result["message"]["text"]
        assert finding["file"] in message and finding["slice"] in message
        expected = "a" * 12 if finding["expected_sha256"] else "missing"
        assert f"Expected {expected}, actual {'b' * 12}." in message
        assert result["locations"] == [{
            "physicalLocation": {"artifactLocation": {"uri": finding["file"]}},
        }]


def test_empty_sarif():
    assert json.loads(dumps_sarif([])) == {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "harnesslock",
                "version": "0.1.0",
                "informationUri": "https://github.com/dcz66614/harnesslock",
                "rules": [],
            }},
            "results": [],
        }],
    }


def test_sarif_validates_against_vendored_schema():
    try:
        from jsonschema import validate
    except ModuleNotFoundError as error:
        if error.name != "jsonschema":
            raise
        raise SkipTest("jsonschema is required for SARIF schema validation") from None

    # Source: https://json.schemastore.org/sarif-2.1.0.json (fetched 2026-12-08)
    # SHA-256: c96eb2d311c37b0a38cbd18c52d79a68f778bbd2d831abed7412d9850740f785
    schema_path = Path(__file__).parent / "fixtures" / "sarif-2.1.0.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    finding = _finding("SANDBOX_DOWNGRADED", "HIGH", slice="sandbox_mode")
    validate(instance=emit_sarif([finding]), schema=schema)
    validate(instance=emit_sarif([]), schema=schema)


def test_sarif_omits_info_without_drift():
    findings = [
        _finding("CONFIG_REFORMAT", "INFO", actual_sha256="a" * 64),
        _finding("INFORMATIONAL_STATUS", "INFO", actual_sha256="a" * 64),
    ]
    assert emit_sarif(findings) == emit_sarif([])


def test_cli_sarif_reports_drift_without_config_contents(tmp_path):
    source = tmp_path / "AGENTS.md"
    approved = "Synthetic approved instructions for this test."
    changed = "Synthetic updated instructions for this test."
    source.write_text(approved, encoding="utf-8")
    flags = ["--home", str(tmp_path), "--project", str(tmp_path)]
    with redirect_stdout(io.StringIO()):
        assert main(["seal", *flags]) == 0
    source.write_text(changed, encoding="utf-8")
    store = tmp_path / ".harnesslock"
    finding, = engine.check(tmp_path, tmp_path, store, store / "harness.lock.json")
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        assert main(["check", "--sarif", *flags]) == 1
    output = out.getvalue()
    assert not err.getvalue()
    assert json.loads(output) == emit_sarif([finding], project=tmp_path, home=tmp_path)
    for value in (approved, changed, finding["expected_sha256"], finding["actual_sha256"]):
        assert value not in output


def test_engine_reformat_is_reported_only_in_strict_sarif(tmp_path):
    directory = tmp_path / ".vscode"
    directory.mkdir()
    source = directory / "settings.json"
    source.write_text('{"chat.tools.autoApprove":false}', encoding="utf-8")
    store = tmp_path / ".harnesslock"
    lock = store / "harness.lock.json"
    engine.seal(tmp_path, tmp_path, store, lock)
    source.write_text('{ // Synthetic comment\n "chat.tools.autoApprove": false,\n}', encoding="utf-8")
    assert engine.check(tmp_path, tmp_path, store, lock) == []
    out = io.StringIO()
    with redirect_stdout(out):
        assert main(["check", "--sarif", "--home", str(tmp_path),
                     "--project", str(tmp_path)]) == 0
    assert json.loads(out.getvalue()) == emit_sarif([])
    out = io.StringIO()
    with redirect_stdout(out):
        assert main(["check", "--sarif", "--strict", "--home", str(tmp_path),
                     "--project", str(tmp_path)]) == 1
    result, = json.loads(out.getvalue())["runs"][0]["results"]
    assert result["ruleId"] == "CONFIG_REFORMAT" and result["level"] == "note"


def test_sarif_uri_prefers_project_then_home_then_absolute(tmp_path):
    home = tmp_path / "home"
    project = home / "project"
    outside = tmp_path / "outside" / "AGENTS.md"
    findings = [
        _finding("INSTRUCTION_FILE_MUTATED", "HIGH", file=str(project / "AGENTS.md")),
        _finding("INSTRUCTION_FILE_MUTATED", "HIGH", file=str(home / ".claude" / "CLAUDE.md")),
        _finding("INSTRUCTION_FILE_MUTATED", "HIGH", file=str(outside)),
    ]
    results = emit_sarif(findings, project=project, home=home)["runs"][0]["results"]
    assert [result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for result in results] == ["AGENTS.md", ".claude/CLAUDE.md", outside.as_posix()]
