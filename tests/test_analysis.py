"""Baysöz Labs <baysozlabs@proton.me> — analysis engine tests."""

from __future__ import annotations

from baysoz_groklattice.analysis import analyze_document, coerce
from baysoz_groklattice.cli import ADVERSARIAL_CONFIG, CLEAN_CONFIG
from baysoz_groklattice.model import Severity

from ._helpers import check, check_rules


def _clean_config() -> dict[str, object]:
    return {
        "patterns": dict(CLEAN_CONFIG["patterns"]),
        "parsers": [dict(CLEAN_CONFIG["parsers"][0])],
    }


def test_clean_corpus_passes_with_replay() -> None:
    report = analyze_document(CLEAN_CONFIG)
    check(report.max_rank() == 0, "clean corpus failed")
    check(report.stats.get("replays") == 1, "expected one fixture replay")
    check(report.stats.get("patterns") == 3, "pattern statistic is wrong")


def test_fixture_value_mismatch_is_detected() -> None:
    document = _clean_config()
    parser = document["parsers"][0]
    parser["fixtures"] = [
        {
            "line": "203.0.113.9 GET 200",
            "fields": {
                "client": "203.0.113.9",
                "method": "GET",
                "status": 201,
            },
        }
    ]
    report = analyze_document(document)
    check_rules(report, {"FIXTURE_VALUE_MISMATCH"})


def test_missing_fixture_blocks_replay() -> None:
    document = _clean_config()
    document["parsers"][0]["fixtures"] = []
    report = analyze_document(document)
    check_rules(report, {"FIXTURE_COVERAGE"})
    check(report.stats.get("skipped_replays") == 1, "replay was not skipped")


def test_unanchored_pattern_is_a_warning() -> None:
    document = {
        "patterns": dict(CLEAN_CONFIG["patterns"]),
        "parsers": [
            {
                "name": "unanchored",
                "pattern": r"%{IP:client} %{WORD:method}",
                "targets": ["vector"],
                "fixtures": [
                    {
                        "line": "203.0.113.9 GET",
                        "fields": {"client": "203.0.113.9", "method": "GET"},
                    }
                ],
            }
        ],
    }
    report = analyze_document(document)
    check_rules(report, {"GROK_UNANCHORED_PATTERN"})
    check(
        all(item.severity is Severity.WARNING for item in report.findings),
        "unanchored pattern should be warning level",
    )


def test_duplicate_parser_names_are_rejected() -> None:
    document = _clean_config()
    document["parsers"].append(dict(CLEAN_CONFIG["parsers"][0]))
    report = analyze_document(document)
    check_rules(report, {"CONFIG_DUPLICATE_PARSER"})


def test_invalid_roots_and_dialects_are_rejected() -> None:
    check_rules(analyze_document([]), {"CONFIG_INVALID"})
    document = _clean_config()
    document["parsers"][0]["targets"] = ["unknown-engine"]
    check_rules(analyze_document(document), {"CONFIG_INVALID_DIALECT"})


def test_oversized_fixture_line_is_rejected() -> None:
    document = _clean_config()
    document["parsers"][0]["fixtures"] = [
        {"line": "a" * 5000, "fields": {"client": "x", "method": "x", "status": 1}}
    ]
    report = analyze_document(document, max_line_length=100)
    check_rules(report, {"FIXTURE_TOO_LONG"})


def test_adversarial_corpus_triggers_five_rule_families() -> None:
    report = analyze_document(ADVERSARIAL_CONFIG)
    check_rules(
        report,
        {
            "GROK_RECURSION",
            "REDOS_NESTED_QUANTIFIER",
            "PORTABILITY_UNSUPPORTED_CONSTRUCT",
            "PORTABILITY_DUPLICATE_CAPTURE",
            "GROK_UNDEFINED_REFERENCE",
        },
    )


def test_coercion_helpers_are_bounded() -> None:
    check(coerce("42", "int") == 42, "integer coercion failed")
    check(coerce("1.5", "double") == 1.5, "float coercion failed")
    check(coerce("TRUE", "boolean") is True, "boolean coercion failed")
    check(coerce("203.0.113.9", "ip") == "203.0.113.9", "ip coercion failed")
