"""Baysöz Labs <baysozlabs@proton.me> — SARIF 2.1.0 report emission."""

from __future__ import annotations

from .model import RULE_CATEGORY, RULE_HELP, Finding, Report, Severity

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVELS = {
    Severity.ERROR: "error",
    Severity.WARNING: "warning",
    Severity.NOTE: "note",
}


def _rule_entry(rule_id: str) -> dict[str, object]:
    help_text = RULE_HELP.get(rule_id, "See baysoz-groklattice documentation.")
    category = RULE_CATEGORY.get(rule_id, "general")
    return {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": help_text[:120]},
        "fullDescription": {"text": help_text},
        "help": {"text": f"{help_text} Category: {category}."},
        "properties": {"category": category, "owner": "Baysöz Labs <baysozlabs@proton.me>"},
    }


def _result_entry(finding: Finding, source_uri: str) -> dict[str, object]:
    text = finding.message
    if finding.dialect:
        text = f"{text} (dialect: {finding.dialect})"
    return {
        "ruleId": finding.rule_id,
        "level": LEVELS[finding.severity],
        "message": {"text": text},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": source_uri},
                    "region": {"startLine": 1, "startColumn": 1},
                }
            }
        ],
        "properties": {
            "owner": "Baysöz Labs <baysozlabs@proton.me>",
            "category": RULE_CATEGORY.get(finding.rule_id, "general"),
            "configLocation": finding.location,
            "dialect": finding.dialect,
            "evidence": finding.evidence,
        },
    }


def to_sarif(report: Report, source_uri: str = "grok-config.json") -> dict[str, object]:
    findings = report.sorted_findings()
    rule_ids = sorted({item.rule_id for item in findings})
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-groklattice",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/yazilimbaysoz-svg",
                        "organization": "Baysöz Labs <baysozlabs@proton.me>",
                        "rules": [_rule_entry(rule_id) for rule_id in rule_ids],
                    }
                },
                "results": [_result_entry(item, source_uri) for item in findings],
                "properties": {
                    "owner": "Baysöz Labs <baysozlabs@proton.me>",
                    "stats": dict(sorted(report.stats.items())),
                    "verdict": "pass" if report.max_rank() == 0 else "fail",
                },
            }
        ],
    }
