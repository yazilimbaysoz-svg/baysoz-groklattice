"""Baysöz Labs <baysozlabs@proton.me> — bounded Grok reference expansion."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

TOKEN_RE = re.compile(r"%\{([^{}]*)\}")
CONTENT_RE = re.compile(
    r"^\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"(?::\s*(?P<field>[A-Za-z_][A-Za-z0-9_]*)\s*"
    r"(?::\s*(?P<kind>[A-Za-z_][A-Za-z0-9_]*)\s*)?)?$"
)
COERCIONS = frozenset(
    {"int", "integer", "long", "float", "double", "bool", "boolean", "ip", "string", "str"}
)
MAX_DEPTH = 12


@dataclass(frozen=True)
class ExpansionIssue:
    rule_id: str
    message: str
    evidence: str


@dataclass
class Expansion:
    regex: str
    fields: dict[str, str] = field(default_factory=dict)
    group_map: dict[str, str] = field(default_factory=dict)
    references: list[str] = field(default_factory=list)


@dataclass
class ExpansionResult:
    expansion: Expansion
    issues: list[ExpansionIssue] = field(default_factory=list)


def expand(
    pattern: str,
    patterns: dict[str, str],
    *,
    location: str = "pattern",
    max_depth: int = MAX_DEPTH,
) -> ExpansionResult:
    fields: dict[str, str] = {}
    group_map: dict[str, str] = {}
    references: list[str] = []
    issues: list[ExpansionIssue] = []
    group_counter = [0]

    def walk(expression: str, stack: tuple[str, ...], depth: int, trail: str) -> str:
        parts: list[str] = []
        position = 0
        for match in TOKEN_RE.finditer(expression):
            parts.append(expression[position : match.start()])
            position = match.end()
            content = match.group(1)
            parsed = CONTENT_RE.fullmatch(content)
            if parsed is None:
                issues.append(
                    ExpansionIssue(
                        "GROK_MALFORMED_REFERENCE",
                        f"Malformed Grok reference at {trail}.",
                        match.group(0),
                    )
                )
                parts.append(re.escape(match.group(0)))
                continue

            name = parsed.group("name")
            captured_field = parsed.group("field")
            kind = parsed.group("kind")
            references.append(name)

            if kind is not None and kind.lower() not in COERCIONS:
                issues.append(
                    ExpansionIssue(
                        "GROK_UNKNOWN_TYPE",
                        f"Unsupported coercion '{kind}' for reference '{name}' at {trail}.",
                        match.group(0),
                    )
                )
                kind = None

            definition = patterns.get(name)
            if definition is None:
                issues.append(
                    ExpansionIssue(
                        "GROK_UNDEFINED_REFERENCE",
                        f"Reference '{name}' is not declared in patterns at {trail}.",
                        match.group(0),
                    )
                )
                parts.append("(?:)")
                continue

            if name in stack:
                issues.append(
                    ExpansionIssue(
                        "GROK_RECURSION",
                        f"Reference '{name}' is cyclic at {trail}.",
                        " -> ".join((*stack, name)),
                    )
                )
                parts.append("(?:)")
                continue

            if depth >= max_depth:
                issues.append(
                    ExpansionIssue(
                        "GROK_DEPTH_LIMIT",
                        f"Reference depth exceeded {max_depth} at {trail}.",
                        name,
                    )
                )
                parts.append("(?:)")
                continue

            body = walk(definition, (*stack, name), depth + 1, f"{trail}.{name}")
            if captured_field is None:
                parts.append(f"(?:{body})")
                continue

            if captured_field in fields:
                issues.append(
                    ExpansionIssue(
                        "PORTABILITY_DUPLICATE_CAPTURE",
                        f"Capture field '{captured_field}' is declared more than once at {trail}.",
                        captured_field,
                    )
                )
            fields[captured_field] = (kind or "string").lower()
            internal_name = f"__bg{group_counter[0]}"
            group_counter[0] += 1
            group_map[internal_name] = captured_field
            parts.append(f"(?P<{internal_name}>{body})")

        parts.append(expression[position:])
        return "".join(parts)

    regex = walk(pattern, (), 0, location)
    return ExpansionResult(
        expansion=Expansion(
            regex=regex,
            fields=dict(sorted(fields.items())),
            group_map=dict(sorted(group_map.items())),
            references=references,
        ),
        issues=issues,
    )
