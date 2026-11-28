"""Baysöz Labs <baysozlabs@proton.me> — static ReDoS tests."""

from __future__ import annotations

from baysoz_groklattice.redos import assess

from ._helpers import check


def test_nested_quantifier_is_unsafe() -> None:
    result = assess(r"(a+)+")
    check(result.unsafe, "nested quantifier was not blocked")
    check(
        any(item.rule_id == "REDOS_NESTED_QUANTIFIER" for item in result.risks),
        "nested quantifier rule missing",
    )


def test_ambiguous_alternation_is_unsafe() -> None:
    result = assess(r"(a|aa)+")
    check(result.unsafe, "ambiguous alternation was not blocked")
    check(
        any(item.rule_id == "REDOS_AMBIGUOUS_ALTERNATION" for item in result.risks),
        "ambiguous alternation rule missing",
    )


def test_adjacent_wildcards_are_reported_but_not_auto_blocked() -> None:
    result = assess(r".*.*")
    check(not result.unsafe, "single adjacent-wildcard warning should not block")
    check(
        any(item.rule_id == "REDOS_ADJACENT_UNBOUNDED" for item in result.risks),
        "adjacent wildcard rule missing",
    )


def test_adjacent_wildcards_are_detected_through_grok_wrappers() -> None:
    result = assess(r"(?P<__bg0>.*)(?P<__bg1>.*)")
    check(
        any(item.rule_id == "REDOS_ADJACENT_UNBOUNDED" for item in result.risks),
        "wrapped adjacent wildcard repeats were missed",
    )
    check(not result.unsafe, "adjacent wildcard warning should not block")


def test_bounded_ip_octet_pattern_is_clean() -> None:
    result = assess(r"(?:\d{1,3}\.){3}\d{1,3}")
    check(not result.risks, "bounded IP pattern produced false positives")
    check(not result.unsafe, "bounded IP pattern was blocked")


def test_invalid_regex_is_blocked() -> None:
    result = assess(r"(?P<broken>")
    check(result.unsafe, "invalid regex was not blocked")
    check(
        any(item.rule_id == "GROK_INVALID_REGEX" for item in result.risks),
        "invalid regex rule missing",
    )


def test_high_repeat_product_is_reported() -> None:
    result = assess(r"(?:a{100}){100}")
    check(
        any(item.rule_id == "REDOS_HIGH_REPEAT_PRODUCT" for item in result.risks),
        "high repeat product rule missing",
    )
