"""Baysöz Labs <baysozlabs@proton.me> — static ReDoS assessment for Grok regexes."""

from __future__ import annotations

import re
import re._parser as regex_parser
from dataclasses import dataclass
from re import _constants as regex_constants

UNBOUNDED = regex_constants.MAXREPEAT
REPEAT_OPS = frozenset({regex_constants.MAX_REPEAT, regex_constants.MIN_REPEAT})
WEIGHTS = {
    "REDOS_NESTED_QUANTIFIER": 6,
    "REDOS_AMBIGUOUS_ALTERNATION": 5,
    "REDOS_ADJACENT_UNBOUNDED": 4,
    "REDOS_HIGH_REPEAT_PRODUCT": 3,
}
MAX_REPEAT_PRODUCT = 4096
FAIL_SCORE = 5
EVIDENCE = {
    "REDOS_NESTED_QUANTIFIER": "a" * 32 + "!",
    "REDOS_AMBIGUOUS_ALTERNATION": "a" * 32 + "b",
    "REDOS_ADJACENT_UNBOUNDED": "a" * 32 + "b" * 32 + "!",
    "REDOS_HIGH_REPEAT_PRODUCT": "a" * 128,
}


@dataclass(frozen=True)
class RedosRisk:
    rule_id: str
    detail: str
    evidence: str


@dataclass(frozen=True)
class RedosAssessment:
    risks: tuple[RedosRisk, ...]
    unsafe: bool


def _expand_wrappers(tokens: list[tuple[object, object]]) -> list[tuple[object, object]]:
    expanded: list[tuple[object, object]] = []
    for op, value in tokens:
        if op == regex_constants.SUBPATTERN and len(value[3]) == 1:
            expanded.extend(_expand_wrappers(value[3]))
        else:
            expanded.append((op, value))
    return expanded


def _collect_repeats(tokens: list[tuple[object, object]]) -> list[tuple[int, int, object]]:
    found: list[tuple[int, int, object]] = []
    for op, value in tokens:
        if op in REPEAT_OPS:
            minimum, maximum, subpattern = value
            found.append((minimum, maximum, subpattern))
            found.extend(_collect_repeats(subpattern))
        elif op == regex_constants.SUBPATTERN:
            found.extend(_collect_repeats(value[3]))
        elif op in (regex_constants.ASSERT, regex_constants.ASSERT_NOT):
            found.extend(_collect_repeats(value[1]))
        elif op == regex_constants.BRANCH:
            for alternative in value[1]:
                found.extend(_collect_repeats(alternative))
    return found


def _collect_branches(tokens: list[tuple[object, object]]) -> list[tuple[object, object]]:
    found: list[tuple[object, object]] = []
    for op, value in tokens:
        if op == regex_constants.BRANCH:
            found.append((op, value))
        elif op in REPEAT_OPS:
            found.extend(_collect_branches(value[2]))
        elif op == regex_constants.SUBPATTERN:
            found.extend(_collect_branches(value[3]))
        elif op in (regex_constants.ASSERT, regex_constants.ASSERT_NOT):
            found.extend(_collect_branches(value[1]))
    return found


def _first_set(tokens: list[tuple[object, object]]) -> set[str] | None:
    result: set[str] = set()
    for op, value in tokens:
        if op == regex_constants.ANY:
            return None
        if op == regex_constants.LITERAL:
            result.add(chr(value))
            return result
        if op == regex_constants.NOT_LITERAL:
            return None
        if op == regex_constants.IN:
            negated = False
            chars: set[str] = set()
            for inner_op, inner_value in value:
                if inner_op == regex_constants.NEGATE:
                    negated = True
                elif inner_op == regex_constants.LITERAL:
                    chars.add(chr(inner_value))
                elif inner_op == regex_constants.RANGE:
                    low, high = inner_value
                    if high - low > 64:
                        return None
                    chars.update(chr(codepoint) for codepoint in range(low, high + 1))
                else:
                    return None
            if negated:
                return None
            return chars or None
        if op == regex_constants.SUBPATTERN:
            subset = _first_set(value[3])
            if subset is None:
                return None
            result.update(subset)
            if subset:
                return result
            continue
        if op == regex_constants.BRANCH:
            for alternative in value[1]:
                subset = _first_set(alternative)
                if subset is None:
                    return None
                result.update(subset)
            return result or None
        if op in REPEAT_OPS:
            minimum, _, subpattern = value
            subset = _first_set(subpattern)
            if subset is None:
                return None
            result.update(subset)
            if minimum > 0:
                return result
            continue
        if op == regex_constants.AT:
            continue
        return None
    return result or None


def _contains_any(tokens: list[tuple[object, object]], depth: int = 0) -> bool:
    if depth > 12:
        return False
    for op, value in tokens:
        if op == regex_constants.ANY:
            return True
        if op in REPEAT_OPS:
            if _contains_any(value[2], depth + 1):
                return True
        elif op == regex_constants.SUBPATTERN:
            if _contains_any(value[3], depth + 1):
                return True
        elif op in (regex_constants.ASSERT, regex_constants.ASSERT_NOT):
            if _contains_any(value[1], depth + 1):
                return True
        elif op == regex_constants.BRANCH:
            if any(_contains_any(alternative, depth + 1) for alternative in value[1]):
                return True
    return False


def _overlapping_alternatives(branch: tuple[object, object]) -> bool:
    alternatives = branch[1][1]
    first_sets = [_first_set(alternative) for alternative in alternatives]
    if any(item is None for item in first_sets):
        return True
    concrete = [item for item in first_sets if item is not None]
    for index, left in enumerate(concrete):
        for right in concrete[index + 1 :]:
            if left & right:
                return True
    return False


def assess(regex: str) -> RedosAssessment:
    try:
        parsed = regex_parser.parse(regex)
    except (re.error, OverflowError) as error:
        invalid = RedosRisk("GROK_INVALID_REGEX", str(error), regex[:120])
        return RedosAssessment(risks=(invalid,), unsafe=True)

    collected: list[RedosRisk] = []
    seen: set[tuple[str, str]] = set()

    def record(rule_id: str, detail: str) -> None:
        key = (rule_id, detail)
        if key in seen:
            return
        seen.add(key)
        collected.append(RedosRisk(rule_id, detail, EVIDENCE.get(rule_id, "")))

    def walk(tokens: list[tuple[object, object]], depth: int = 0) -> None:
        if depth > 12:
            return
        sibling_wildcards = [
            item
            for op, item in _expand_wrappers(tokens)
            if op in REPEAT_OPS
            and item[1] == UNBOUNDED
            and _contains_any(item[2])
        ]
        if len(sibling_wildcards) >= 2:
            record(
                "REDOS_ADJACENT_UNBOUNDED",
                "multiple unbounded wildcard repeats at the same level",
            )
        for op, value in tokens:
            if op in REPEAT_OPS:
                minimum, maximum, subpattern = value
                nested = [
                    item
                    for item in _collect_repeats(subpattern)
                    if item[1] == UNBOUNDED or item[0] >= 2
                ]
                if maximum == UNBOUNDED and nested:
                    record(
                        "REDOS_NESTED_QUANTIFIER",
                        f"unbounded repeat contains {len(nested)} inner repeat(s)",
                    )
                for branch in _collect_branches(subpattern):
                    if _overlapping_alternatives(branch):
                        record(
                            "REDOS_AMBIGUOUS_ALTERNATION",
                            "overlapping alternatives inside a repeated group",
                        )
                wildcard_repeats = [
                    item
                    for item in _collect_repeats(subpattern)
                    if item[1] == UNBOUNDED and _contains_any(item[2])
                ]
                if len(wildcard_repeats) >= 2:
                    record(
                        "REDOS_ADJACENT_UNBOUNDED",
                        "multiple unbounded wildcard repeats in one group",
                    )
                if (
                    maximum != UNBOUNDED
                    and minimum >= 1
                    and minimum * maximum > MAX_REPEAT_PRODUCT
                ):
                    record(
                        "REDOS_HIGH_REPEAT_PRODUCT",
                        f"bounded repeat product {minimum * maximum} exceeds {MAX_REPEAT_PRODUCT}",
                    )
                walk(subpattern, depth + 1)
            elif op == regex_constants.SUBPATTERN:
                walk(value[3], depth + 1)
            elif op in (regex_constants.ASSERT, regex_constants.ASSERT_NOT):
                walk(value[1], depth + 1)
            elif op == regex_constants.BRANCH:
                for alternative in value[1]:
                    walk(alternative, depth + 1)

    walk(parsed)
    score = sum(WEIGHTS.get(item.rule_id, 0) for item in collected)
    return RedosAssessment(risks=tuple(collected), unsafe=score >= FAIL_SCORE)
