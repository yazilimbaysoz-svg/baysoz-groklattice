"""Baysöz Labs <baysozlabs@proton.me> — SARIF structure tests."""

from __future__ import annotations

from baysoz_groklattice.model import Report, Severity
from baysoz_groklattice.sarif import to_sarif

from ._helpers import check


def test_empty_report_produces_valid_sarif_shell() -> None:
    sarif = to_sarif(Report(), "config.json")
    check(sarif["version"] == "2.1.0", "SARIF version is wrong")
    run = sarif["runs"][0]
    check(run["results"] == [], "empty report should have no results")
    check(run["properties"]["verdict"] == "pass", "empty verdict should pass")
    check(
        run["tool"]["driver"]["organization"] == "Baysöz Labs <baysozlabs@proton.me>",
        "SARIF driver lacks attribution",
    )


def test_finding_becomes_a_structured_sarif_result() -> None:
    report = Report()
    report.add(
        "GROK_UNDEFINED_REFERENCE",
        Severity.ERROR,
        "Reference is missing.",
        "parsers[0].pattern",
        dialect="vector",
        evidence="%{MISSING}",
    )
    sarif = to_sarif(report, "grok.json")
    run = sarif["runs"][0]
    check(len(run["tool"]["driver"]["rules"]) == 1, "rule catalog is wrong")
    result = run["results"][0]
    check(result["level"] == "error", "severity mapping is wrong")
    check(result["ruleId"] == "GROK_UNDEFINED_REFERENCE", "rule id is wrong")
    check("dialect: vector" in result["message"]["text"], "dialect missing from message")
    location = result["locations"][0]["physicalLocation"]
    check(location["artifactLocation"]["uri"] == "grok.json", "source uri is wrong")
    check(result["properties"]["evidence"] == "%{MISSING}", "evidence not preserved")
    check(run["properties"]["verdict"] == "fail", "failed verdict missing")
