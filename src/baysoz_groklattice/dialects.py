"""Baysöz Labs <baysozlabs@proton.me> — dialect syntax portability matrix."""

from __future__ import annotations

import re

DIALECTS = ("logstash", "vector", "fluentbit", "opensearch", "graylog")

DIALECT_DESCRIPTION = {
    "logstash": "Logstash Grok filter (Oniguruma / JRuby).",
    "vector": "Vector remap language Grok parser (Rust regex).",
    "fluentbit": "Fluent Bit Grok parser (Onigmo).",
    "opensearch": "OpenSearch ingest Grok processor (Java regex).",
    "graylog": "Graylog Grok extractor (Java regex).",
}

CONSTRUCT_DESCRIPTION = {
    "backreference": "numeric or named backreference",
    "lookaround": "lookahead or lookbehind assertion",
    "atomic_group": "atomic group",
    "named_alt_group": "(?'name'...) named group",
    "conditional": "conditional group",
    "possessive_quantifier": "possessive quantifier",
}

DETECTORS: dict[str, re.Pattern[str]] = {
    "backreference": re.compile(r"\\(?:[1-9]|k<[^>]+>|P=[A-Za-z_]\w*)"),
    "lookaround": re.compile(r"\(\?(?:=|!|<=|<!)"),
    "atomic_group": re.compile(r"\(\?>"),
    "named_alt_group": re.compile(r"\(\?'"),
    "conditional": re.compile(r"\(\?\("),
    "possessive_quantifier": re.compile(r"(?:[*+?]|\{\d+(?:,\d*)?\})\+"),
}

UNSUPPORTED: dict[str, frozenset[str]] = {
    "logstash": frozenset(),
    "vector": frozenset(
        {
            "backreference",
            "lookaround",
            "atomic_group",
            "named_alt_group",
            "conditional",
            "possessive_quantifier",
        }
    ),
    "fluentbit": frozenset(),
    "opensearch": frozenset(
        {"named_alt_group", "conditional", "possessive_quantifier"}
    ),
    "graylog": frozenset(
        {"named_alt_group", "conditional", "possessive_quantifier"}
    ),
}


def detect_constructs(raw_pattern: str, expanded_pattern: str) -> set[str]:
    source = f"{raw_pattern}\n{expanded_pattern}"
    return {name for name, detector in DETECTORS.items() if detector.search(source)}


def unsupported_for(dialect: str, constructs: set[str]) -> set[str]:
    return constructs & UNSUPPORTED.get(dialect, frozenset())
