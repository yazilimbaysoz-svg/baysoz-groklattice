"""Baysöz Labs <baysozlabs@proton.me> — shared test assertions."""

from __future__ import annotations


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def check_rules(report: object, expected: set[str]) -> None:
    observed = {item.rule_id for item in report.findings}
    missing = expected - observed
    if missing:
        raise AssertionError(f"missing expected rules: {sorted(missing)}")
