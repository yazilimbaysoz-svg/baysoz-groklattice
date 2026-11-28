"""Baysöz Labs <baysozlabs@proton.me> — deterministic Grok conformance analysis."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .dialects import CONSTRUCT_DESCRIPTION, DIALECTS, detect_constructs, unsupported_for
from .grok import expand
from .model import Report, Severity
from .redos import assess

NUMERIC_KINDS = frozenset({"int", "integer", "long", "float", "double"})
BOOL_KINDS = frozenset({"bool", "boolean"})
TRUE_VALUES = frozenset({"true", "1", "yes", "on"})
FALSE_VALUES = frozenset({"false", "0", "no", "off"})


def coerce(value: str, kind: str) -> object:
    if kind in NUMERIC_KINDS:
        if kind in {"float", "double"}:
            return float(value)
        return int(value)
    if kind in BOOL_KINDS:
        lowered = value.strip().lower()
        if lowered in TRUE_VALUES:
            return True
        if lowered in FALSE_VALUES:
            return False
        raise ValueError(f"not a boolean: {value}")
    if kind == "ip":
        return str(ipaddress.ip_address(value.strip()))
    return value


def _values_equal(expected: object, actual: object, kind: str) -> bool:
    if isinstance(expected, bool) != isinstance(actual, bool):
        return False
    if kind in {"float", "double"} and isinstance(expected, (int, float)) and isinstance(
        actual, (int, float)
    ):
        return abs(float(expected) - float(actual)) <= 1e-9
    return expected == actual


def _is_anchored(expression: str) -> bool:
    starts = expression.startswith("^") or expression.startswith(r"\A")
    ends = expression.endswith("$") or expression.endswith(r"\Z")
    return starts and ends


def analyze_document(
    document: object,
    *,
    min_fixtures: int = 1,
    max_line_length: int = 4096,
) -> Report:
    report = Report()
    if not isinstance(document, dict):
        report.add(
            "CONFIG_INVALID",
            Severity.ERROR,
            "Configuration root must be a JSON object.",
            "$",
        )
        return report

    raw_patterns = document.get("patterns")
    raw_parsers = document.get("parsers")
    if not isinstance(raw_patterns, dict) or not all(
        isinstance(key, str) and isinstance(value, str)
        for key, value in raw_patterns.items()
    ):
        report.add(
            "CONFIG_INVALID",
            Severity.ERROR,
            "'patterns' must be an object of string pattern definitions.",
            "$.patterns",
        )
        return report
    if not isinstance(raw_parsers, list) or not raw_parsers:
        report.add(
            "CONFIG_INVALID",
            Severity.ERROR,
            "'parsers' must be a non-empty array.",
            "$.parsers",
        )
        return report

    patterns: dict[str, str] = raw_patterns
    report.stats["patterns"] = len(patterns)
    report.stats["parsers"] = len(raw_parsers)
    seen_names: set[str] = set()

    for index, raw_parser in enumerate(raw_parsers):
        location = f"parsers[{index}]"
        if not isinstance(raw_parser, dict):
            report.add(
                "CONFIG_INVALID",
                Severity.ERROR,
                "Parser entry must be an object.",
                location,
            )
            continue

        name = raw_parser.get("name")
        pattern = raw_parser.get("pattern")
        if not isinstance(name, str) or not name:
            report.add(
                "CONFIG_INVALID",
                Severity.ERROR,
                "Parser 'name' must be a non-empty string.",
                f"{location}.name",
            )
            continue
        if name in seen_names:
            report.add(
                "CONFIG_DUPLICATE_PARSER",
                Severity.ERROR,
                f"Parser name '{name}' is duplicated.",
                f"{location}.name",
            )
            continue
        seen_names.add(name)
        if not isinstance(pattern, str) or not pattern:
            report.add(
                "CONFIG_INVALID",
                Severity.ERROR,
                "Parser 'pattern' must be a non-empty string.",
                f"{location}.pattern",
            )
            continue

        targets = raw_parser.get("targets", list(DIALECTS))
        if (
            not isinstance(targets, list)
            or not targets
            or any(not isinstance(item, str) or item not in DIALECTS for item in targets)
        ):
            report.add(
                "CONFIG_INVALID_DIALECT",
                Severity.ERROR,
                "Parser 'targets' must contain at least one supported dialect name.",
                f"{location}.targets",
            )
            continue

        fixtures = raw_parser.get("fixtures", [])
        if not isinstance(fixtures, list):
            report.add(
                "CONFIG_INVALID",
                Severity.ERROR,
                "Parser 'fixtures' must be an array.",
                f"{location}.fixtures",
            )
            continue
        report.stats["fixtures"] = report.stats.get("fixtures", 0) + len(fixtures)

        before = len(report.findings)
        pattern_location = f"{location}.pattern"
        expansion_result = expand(pattern, patterns, location=pattern_location)
        expansion = expansion_result.expansion
        for issue in expansion_result.issues:
            severity = (
                Severity.WARNING
                if issue.rule_id == "GROK_UNKNOWN_TYPE"
                else Severity.ERROR
            )
            report.add(
                issue.rule_id,
                severity,
                issue.message,
                pattern_location,
                evidence=issue.evidence,
            )

        constructs = detect_constructs(pattern, expansion.regex)
        for dialect in sorted(set(targets)):
            for construct in sorted(unsupported_for(dialect, constructs)):
                description = CONSTRUCT_DESCRIPTION.get(construct, construct)
                report.add(
                    "PORTABILITY_UNSUPPORTED_CONSTRUCT",
                    Severity.ERROR,
                    f"'{description}' is not supported by the {dialect} target.",
                    pattern_location,
                    dialect=dialect,
                    evidence=construct,
                )

        if not _is_anchored(expansion.regex):
            report.add(
                "GROK_UNANCHORED_PATTERN",
                Severity.WARNING,
                f"Parser '{name}' is not fully anchored; partial matches can hide drift.",
                pattern_location,
                evidence=expansion.regex[:120],
            )

        assessment = assess(expansion.regex)
        for risk in assessment.risks:
            severity = (
                Severity.ERROR
                if risk.rule_id == "GROK_INVALID_REGEX"
                or (risk.rule_id.startswith("REDOS_") and assessment.unsafe)
                else Severity.WARNING
            )
            report.add(
                risk.rule_id,
                severity,
                f"{risk.detail}; parser '{name}'.",
                pattern_location,
                evidence=risk.evidence,
            )

        if len(fixtures) < min_fixtures:
            report.add(
                "FIXTURE_COVERAGE",
                Severity.ERROR,
                f"Parser '{name}' has {len(fixtures)} fixture(s); "
                f"at least {min_fixtures} required.",
                f"{location}.fixtures",
            )

        if any(item.severity is Severity.ERROR for item in report.findings[before:]):
            report.stats["skipped_replays"] = report.stats.get("skipped_replays", 0) + 1
            continue

        compiled = re.compile(expansion.regex)
        report.stats["replays"] = report.stats.get("replays", 0) + 1
        if compiled.match("") is not None:
            report.add(
                "OVERBROAD_EMPTY_MATCH",
                Severity.ERROR,
                f"Parser '{name}' accepts an empty log line.",
                pattern_location,
                evidence="",
            )

        for fixture_index, fixture in enumerate(fixtures):
            fixture_location = f"{location}.fixtures[{fixture_index}]"
            if not isinstance(fixture, dict):
                report.add(
                    "FIXTURE_INVALID",
                    Severity.ERROR,
                    "Fixture must be an object with 'line' and 'fields'.",
                    fixture_location,
                )
                continue
            line = fixture.get("line")
            expected = fixture.get("fields")
            if not isinstance(line, str) or not isinstance(expected, dict) or not all(
                isinstance(key, str) for key in expected
            ):
                report.add(
                    "FIXTURE_INVALID",
                    Severity.ERROR,
                    "Fixture requires a string 'line' and an object 'fields' with string keys.",
                    fixture_location,
                )
                continue
            if len(line) > max_line_length:
                report.add(
                    "FIXTURE_TOO_LONG",
                    Severity.ERROR,
                    f"Fixture line length {len(line)} exceeds bound {max_line_length}.",
                    fixture_location,
                )
                continue

            match = compiled.match(line)
            if match is None:
                report.add(
                    "FIXTURE_NO_MATCH",
                    Severity.ERROR,
                    f"Parser '{name}' did not match fixture line.",
                    fixture_location,
                    evidence=line[:120],
                )
                continue

            actual: dict[str, object] = {}
            for internal_name, logical_name in expansion.group_map.items():
                raw_value = match.group(internal_name)
                if raw_value is None:
                    continue
                kind = expansion.fields.get(logical_name, "string")
                try:
                    actual[logical_name] = coerce(raw_value, kind)
                except (TypeError, ValueError) as error:
                    report.add(
                        "FIXTURE_VALUE_MISMATCH",
                        Severity.ERROR,
                        f"Coercion to '{kind}' failed for field '{logical_name}': {error}",
                        fixture_location,
                        evidence=raw_value[:120],
                    )

            expected_keys = set(expected)
            actual_keys = set(actual)
            for field in sorted(expected_keys - actual_keys):
                report.add(
                    "FIXTURE_MISSING_FIELD",
                    Severity.ERROR,
                    f"Fixture expects field '{field}' that the parser did not capture.",
                    fixture_location,
                    evidence=field,
                )
            for field in sorted(actual_keys - expected_keys):
                report.add(
                    "FIXTURE_UNEXPECTED_FIELD",
                    Severity.ERROR,
                    f"Parser captured unexpected field '{field}'.",
                    fixture_location,
                    evidence=field,
                )
            for field in sorted(expected_keys & actual_keys):
                kind = expansion.fields.get(field, "string")
                wanted: Any = expected[field]
                if isinstance(wanted, str) and kind != "string":
                    try:
                        wanted = coerce(wanted, kind)
                    except (TypeError, ValueError):
                        pass
                if not _values_equal(wanted, actual[field], kind):
                    report.add(
                        "FIXTURE_VALUE_MISMATCH",
                        Severity.ERROR,
                        f"Field '{field}' expected {wanted!r} but replay produced "
                        f"{actual[field]!r}.",
                        fixture_location,
                        evidence=field,
                    )

    report.stats["findings"] = len(report.findings)
    return report
