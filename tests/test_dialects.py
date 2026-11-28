"""Baysöz Labs <baysozlabs@proton.me> — dialect portability tests."""

from __future__ import annotations

from baysoz_groklattice.dialects import (
    DIALECTS,
    detect_constructs,
    unsupported_for,
)

from ._helpers import check


def test_lookaround_and_backreference_are_detected() -> None:
    constructs = detect_constructs(r"^(?<=x)\1$", r"^(?<=x)\1$")
    check("lookaround" in constructs, "lookaround not detected")
    check("backreference" in constructs, "backreference not detected")


def test_vector_rejects_backtracking_syntax() -> None:
    constructs = {"lookaround", "backreference"}
    unsupported = unsupported_for("vector", constructs)
    check(unsupported == constructs, "vector should reject lookaround and backreference")
    check(not unsupported_for("logstash", constructs), "logstash should accept both")


def test_opensearch_rejects_named_alternative_group() -> None:
    constructs = detect_constructs(r"(?'token'\w+)", r"(?'token'\w+)")
    check("named_alt_group" in constructs, "named alternative group not detected")
    check(
        "named_alt_group" in unsupported_for("opensearch", constructs),
        "opensearch should reject named alternative group",
    )


def test_all_dialects_have_a_matrix_entry() -> None:
    for dialect in DIALECTS:
        check(bool(dialect), "dialect name is empty")
        check(isinstance(unsupported_for(dialect, set()), set), "matrix entry is invalid")
