"""Baysöz Labs <baysozlabs@proton.me> — deterministic finding and report model."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    ERROR = "error"
    WARNING = "warning"
    NOTE = "note"


SEVERITY_RANK = {Severity.NOTE: 1, Severity.WARNING: 2, Severity.ERROR: 3}

RULE_HELP = {
    "CONFIG_INVALID": "Provide a JSON object with string patterns and parsers.",
    "CONFIG_INVALID_DIALECT": "Use logstash, vector, fluentbit, opensearch, or graylog.",
    "CONFIG_DUPLICATE_PARSER": "Every parser must have a unique name.",
    "GROK_UNDEFINED_REFERENCE": "Declare every %{NAME} token in patterns.",
    "GROK_RECURSION": "Remove cyclic references between Grok pattern definitions.",
    "GROK_DEPTH_LIMIT": "Flatten deeply nested pattern references.",
    "GROK_MALFORMED_REFERENCE": "Use %{NAME}, %{NAME:field}, or %{NAME:field:type}.",
    "GROK_UNKNOWN_TYPE": "Use int, long, float, double, bool, boolean, ip, or string.",
    "GROK_INVALID_REGEX": "Correct the expanded regular expression syntax.",
    "PORTABILITY_UNSUPPORTED_CONSTRUCT": "Use syntax supported by every target dialect.",
    "PORTABILITY_DUPLICATE_CAPTURE": "Rename duplicate capture fields.",
    "GROK_UNANCHORED_PATTERN": "Anchor with ^ and $ to avoid partial matches.",
    "REDOS_NESTED_QUANTIFIER": "Bound nested repetition such as (a+)+.",
    "REDOS_AMBIGUOUS_ALTERNATION": "Disambiguate alternatives such as (a|aa)+.",
    "REDOS_ADJACENT_UNBOUNDED": "Avoid overlapping wildcard repetitions such as .*.*.",
    "REDOS_HIGH_REPEAT_PRODUCT": "Reduce large bounded repetition products.",
    "FIXTURE_COVERAGE": "Attach a representative log line fixture to every parser.",
    "FIXTURE_INVALID": "Each fixture needs a string line and a fields object.",
    "FIXTURE_TOO_LONG": "Keep fixture lines within the configured bounded length.",
    "FIXTURE_NO_MATCH": "The expanded pattern did not match the fixture line.",
    "FIXTURE_MISSING_FIELD": "The fixture expects a field the parser cannot capture.",
    "FIXTURE_UNEXPECTED_FIELD": "The parser captured a field the fixture omits.",
    "FIXTURE_VALUE_MISMATCH": "The coerced replay value differs from the expectation.",
    "OVERBROAD_EMPTY_MATCH": "Tighten the pattern so it rejects an empty line.",
}

RULE_CATEGORY = {
    "CONFIG_INVALID": "configuration",
    "CONFIG_INVALID_DIALECT": "configuration",
    "CONFIG_DUPLICATE_PARSER": "configuration",
    "GROK_UNDEFINED_REFERENCE": "grok-expansion",
    "GROK_RECURSION": "grok-expansion",
    "GROK_DEPTH_LIMIT": "grok-expansion",
    "GROK_MALFORMED_REFERENCE": "grok-expansion",
    "GROK_UNKNOWN_TYPE": "grok-expansion",
    "GROK_INVALID_REGEX": "grok-expansion",
    "PORTABILITY_UNSUPPORTED_CONSTRUCT": "dialect-portability",
    "PORTABILITY_DUPLICATE_CAPTURE": "dialect-portability",
    "GROK_UNANCHORED_PATTERN": "semantics",
    "REDOS_NESTED_QUANTIFIER": "redos",
    "REDOS_AMBIGUOUS_ALTERNATION": "redos",
    "REDOS_ADJACENT_UNBOUNDED": "redos",
    "REDOS_HIGH_REPEAT_PRODUCT": "redos",
    "FIXTURE_COVERAGE": "fixture",
    "FIXTURE_INVALID": "fixture",
    "FIXTURE_TOO_LONG": "fixture",
    "FIXTURE_NO_MATCH": "fixture",
    "FIXTURE_MISSING_FIELD": "fixture",
    "FIXTURE_UNEXPECTED_FIELD": "fixture",
    "FIXTURE_VALUE_MISMATCH": "fixture",
    "OVERBROAD_EMPTY_MATCH": "semantics",
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    location: str
    dialect: str = ""
    evidence: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "location": self.location,
            "dialect": self.dialect,
            "evidence": self.evidence,
            "category": RULE_CATEGORY.get(self.rule_id, "general"),
        }


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    stats: dict[str, int] = field(default_factory=dict)

    def add(
        self,
        rule_id: str,
        severity: Severity,
        message: str,
        location: str,
        dialect: str = "",
        evidence: str = "",
    ) -> None:
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                message=message,
                location=location,
                dialect=dialect,
                evidence=evidence,
            )
        )

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings,
            key=lambda item: (
                item.location,
                item.rule_id,
                item.dialect,
                item.message,
                item.evidence,
            ),
        )

    def counts(self) -> dict[str, int]:
        return {
            "error": sum(1 for item in self.findings if item.severity is Severity.ERROR),
            "warning": sum(1 for item in self.findings if item.severity is Severity.WARNING),
            "note": sum(1 for item in self.findings if item.severity is Severity.NOTE),
        }

    def max_rank(self) -> int:
        if not self.findings:
            return 0
        return max(SEVERITY_RANK[item.severity] for item in self.findings)

    def to_dict(self) -> dict[str, object]:
        return {
            "tool": "baysoz-groklattice",
            "attribution": "Baysöz Labs <baysozlabs@proton.me>",
            "version": "1.0.0",
            "stats": dict(sorted(self.stats.items())),
            "counts": self.counts(),
            "findings": [item.to_dict() for item in self.sorted_findings()],
        }
