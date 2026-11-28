"""Baysöz Labs <baysozlabs@proton.me> — Grok expansion tests."""

from __future__ import annotations

from baysoz_groklattice.grok import expand

from ._helpers import check


def test_nested_expansion_captures_all_fields() -> None:
    patterns = {
        "WORD": r"[A-Za-z]+",
        "PAIR": r"%{WORD:left}-%{WORD:right}",
    }
    result = expand("%{PAIR:pair}", patterns, location="parsers[0].pattern")
    check(set(result.expansion.fields) == {"pair", "left", "right"}, "nested fields missing")
    check(not result.issues, "clean expansion produced issues")
    check("__bg" in result.expansion.regex, "internal capture mapping not generated")
    check(len(result.expansion.group_map) == 3, "group map incomplete")


def test_undefined_reference_is_reported() -> None:
    result = expand("^%{MISSING:value}$", {}, location="pattern")
    check(
        any(item.rule_id == "GROK_UNDEFINED_REFERENCE" for item in result.issues),
        "undefined reference not reported",
    )


def test_cyclic_reference_is_bounded() -> None:
    patterns = {"A": "%{B}", "B": "%{A}"}
    result = expand("%{A:value}", patterns, location="pattern")
    check(
        any(item.rule_id == "GROK_RECURSION" for item in result.issues),
        "recursion not reported",
    )
    check(len(result.expansion.regex) < 200, "recursive expansion was not bounded")


def test_duplicate_capture_is_reported() -> None:
    patterns = {"WORD": r"[A-Za-z]+"}
    result = expand("%{WORD:user}-%{WORD:user}", patterns, location="pattern")
    check(
        any(item.rule_id == "PORTABILITY_DUPLICATE_CAPTURE" for item in result.issues),
        "duplicate capture not reported",
    )
    check(len(set(result.expansion.group_map.values())) == 1, "logical field collapse failed")


def test_malformed_and_unknown_type_are_reported() -> None:
    patterns = {"WORD": r"[A-Za-z]+"}
    malformed = expand("%{WORD:user:int:extra}", patterns, location="pattern")
    unknown = expand("%{WORD:user:uuid}", patterns, location="pattern")
    check(
        any(item.rule_id == "GROK_MALFORMED_REFERENCE" for item in malformed.issues),
        "malformed reference not reported",
    )
    check(
        any(item.rule_id == "GROK_UNKNOWN_TYPE" for item in unknown.issues),
        "unknown type not reported",
    )


def test_depth_limit_is_enforced() -> None:
    patterns = {f"L{index}": f"%{{L{index + 1}}}" for index in range(20)}
    patterns["L20"] = r"\d+"
    result = expand("%{L0:value}", patterns, location="pattern", max_depth=4)
    check(
        any(item.rule_id == "GROK_DEPTH_LIMIT" for item in result.issues),
        "depth limit not reported",
    )
