"""Serialize harnesslock drift findings as SARIF 2.1.0."""

import json
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .engine import Finding

_LEVELS = {"HIGH": "error", "MEDIUM": "warning", "INFO": "note"}


def _short_hash(digest: str | None) -> str:
    return digest[:12] if digest is not None else "missing"


def emit_sarif(findings: Iterable[Finding], tool_version: str = __version__, *,
               project: Path | None = None, home: Path | None = None) -> dict:
    """Build a SARIF log with a rule for each reported risk class."""
    rules = {}
    results = []
    roots = [root.resolve() for root in (project, home) if root is not None]
    for finding in findings:
        risk = finding["risk_class"]
        severity = finding["severity"]
        expected = finding["expected_sha256"]
        actual = finding["actual_sha256"]
        if severity == "INFO" and expected == actual:
            continue

        level = _LEVELS[severity]
        description = risk.replace("_", " ").capitalize()
        if risk not in rules:
            rules[risk] = {
                "id": risk,
                "name": risk,
                "shortDescription": {"text": description},
                "defaultConfiguration": {"level": level},
            }
        file = finding["file"]
        path = Path(file)
        relative = next((path.relative_to(root) for root in roots if path.is_relative_to(root)), path)
        uri = quote(relative.as_posix(), safe="/:" if relative.is_absolute() else "/")
        slice_name = finding["slice"]
        results.append({
            "ruleId": risk,
            "level": level,
            "message": {"text": f"{description} in {file} ({slice_name}). "
                                f"Expected {_short_hash(expected)}, actual {_short_hash(actual)}."},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
        })

    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {
                "name": "harnesslock",
                "version": tool_version,
                "informationUri": "https://github.com/dcz66614/harnesslock",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


def dumps_sarif(findings: Iterable[Finding], tool_version: str = __version__, *,
                project: Path | None = None, home: Path | None = None) -> str:
    """Return the SARIF log as JSON text."""
    return json.dumps(emit_sarif(findings, tool_version, project=project, home=home), indent=2)
