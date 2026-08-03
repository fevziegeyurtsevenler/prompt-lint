"""SARIF 2.1.0 serialization for prompt-lint findings.

SARIF (Static Analysis Results Interchange Format) is the format GitHub's
code-scanning tab ingests. Emitting SARIF lets prompt-lint findings show up as
annotations on a pull request when uploaded with
``github/codeql-action/upload-sarif``.

The output validates against the OASIS SARIF 2.1.0 schema. Only the subset of
fields needed for a linter (driver, rules, results with physical locations) is
populated.
"""

from __future__ import annotations

from typing import Dict, Iterable, List

from . import __version__
from .rules import RULES, Finding

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
INFO_URI = "https://github.com/fevziegeyurtsevenler/prompt-lint"


def _rules_table() -> List[Dict[str, object]]:
    table: List[Dict[str, object]] = []
    for rule in RULES.values():
        table.append(
            {
                "id": rule.id,
                "name": rule.name,
                "shortDescription": {"text": rule.short},
                "helpUri": rule.help_uri,
                "defaultConfiguration": {"level": rule.default_level},
            }
        )
    return table


def _result(finding: Finding) -> Dict[str, object]:
    return {
        "ruleId": finding.rule_id,
        "level": finding.level,
        "message": {"text": finding.message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.path},
                    "region": {
                        "startLine": finding.line,
                        "startColumn": finding.column,
                        "byteOffset": finding.byte_offset,
                        "byteLength": finding.byte_length,
                    },
                }
            }
        ],
        "properties": {
            "codepoint": finding.codepoint,
        },
    }


def build_sarif(findings: Iterable[Finding]) -> Dict[str, object]:
    """Build a SARIF 2.1.0 document (as a plain dict) from findings."""
    results = [_result(f) for f in findings]
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "prompt-lint",
                        "informationUri": INFO_URI,
                        "version": __version__,
                        "rules": _rules_table(),
                    }
                },
                "results": results,
            }
        ],
    }
