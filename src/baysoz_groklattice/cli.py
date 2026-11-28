"""Baysöz Labs <baysozlabs@proton.me> — command-line entry point."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import ATTRIBUTION, __version__
from .analysis import analyze_document
from .model import RULE_CATEGORY, RULE_HELP
from .report import render_text
from .sarif import to_sarif

THRESHOLDS = {"error": 3, "warning": 2, "note": 1, "never": 0}

CLEAN_CONFIG = {
    "patterns": {
        "IP": r"(?:\d{1,3}\.){3}\d{1,3}",
        "WORD": r"[A-Za-z0-9_]+",
        "INT": r"[+-]?\d+",
    },
    "parsers": [
        {
            "name": "nginx_access",
            "pattern": r"^%{IP:client} %{WORD:method} %{INT:status:int}$",
            "targets": ["logstash", "vector", "fluentbit", "opensearch", "graylog"],
            "fixtures": [
                {
                    "line": "203.0.113.9 GET 200",
                    "fields": {"client": "203.0.113.9", "method": "GET", "status": 200},
                },
                {
                    "line": "198.51.100.42 POST 503",
                    "fields": {
                        "client": "198.51.100.42",
                        "method": "POST",
                        "status": 503,
                    },
                },
            ],
        }
    ],
}

ADVERSARIAL_CONFIG = {
    "patterns": {
        **CLEAN_CONFIG["patterns"],
        "BADNEST": r"(a+)+",
        "LOOP_A": r"%{LOOP_B}",
        "LOOP_B": r"%{LOOP_A}",
    },
    "parsers": [
        {
            "name": "cyclic_reference",
            "pattern": r"^%{LOOP_A:loop}$",
            "targets": ["vector"],
            "fixtures": [{"line": "abc", "fields": {"loop": "abc"}}],
        },
        {
            "name": "nested_quantifier",
            "pattern": r"^%{BADNEST:blob}$",
            "targets": ["vector"],
            "fixtures": [{"line": "aaaa", "fields": {"blob": "aaaa"}}],
        },
        {
            "name": "unsupported_lookbehind",
            "pattern": r"^(?<=x)%{WORD:token}$",
            "targets": ["vector"],
            "fixtures": [{"line": "xabc", "fields": {"token": "abc"}}],
        },
        {
            "name": "duplicate_capture",
            "pattern": r"^%{WORD:user}-%{WORD:user}$",
            "targets": ["logstash"],
            "fixtures": [{"line": "alice-bob", "fields": {"user": "bob"}}],
        },
        {
            "name": "undefined_reference",
            "pattern": r"^%{NO_SUCH_PATTERN:value}$",
            "targets": ["logstash"],
            "fixtures": [{"line": "abc", "fields": {"value": "abc"}}],
        },
    ],
}

EXPECTED_RULES = frozenset(
    {
        "GROK_RECURSION",
        "REDOS_NESTED_QUANTIFIER",
        "PORTABILITY_UNSUPPORTED_CONSTRUCT",
        "PORTABILITY_DUPLICATE_CAPTURE",
        "GROK_UNDEFINED_REFERENCE",
    }
)


def _check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="baysoz-groklattice",
        description=(
            "Offline Grok parser dialect-portability and ReDoS conformance oracle "
            f"with SARIF CI gates — {ATTRIBUTION}"
        ),
        epilog=f"Built by {ATTRIBUTION}. Deterministic, offline, no services, no models.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version",
        action="store_true",
        help="print version and Baysöz Labs attribution",
    )
    commands = parser.add_subparsers(dest="command")

    analyze = commands.add_parser(
        "analyze",
        help="analyze a Grok configuration and emit findings",
        epilog=f"Built by {ATTRIBUTION}.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    analyze.add_argument("config", type=Path, help="path to a Grok configuration JSON file")
    analyze.add_argument("--sarif", type=Path, help="write a SARIF 2.1.0 report")
    analyze.add_argument("--json", dest="json_out", type=Path, help="write a JSON report")
    analyze.add_argument(
        "--fail-on",
        choices=sorted(THRESHOLDS, key=THRESHOLDS.get),
        default="error",
        help="minimum severity that fails the command",
    )
    analyze.add_argument(
        "--min-fixtures",
        type=int,
        default=1,
        help="minimum representative fixtures required per parser",
    )

    explain = commands.add_parser(
        "explain",
        help="explain a rule identifier",
        epilog=f"Built by {ATTRIBUTION}.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    explain.add_argument("rule_id", help="rule identifier to explain")

    commands.add_parser(
        "rules",
        help="list all rule identifiers",
        epilog=f"Built by {ATTRIBUTION}.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    commands.add_parser(
        "self-check",
        help="run clean and adversarial built-in corpora",
        epilog=f"Built by {ATTRIBUTION}.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    return parser


def _run_analyze(args: argparse.Namespace) -> int:
    try:
        raw = args.config.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as error:
        print(f"error: cannot read {args.config}: {error} — {ATTRIBUTION}")
        return 2
    try:
        document = json.loads(raw)
    except json.JSONDecodeError as error:
        print(f"error: invalid JSON in {args.config}: {error} — {ATTRIBUTION}")
        return 2

    report = analyze_document(document, min_fixtures=args.min_fixtures)
    source_uri = str(args.config)
    if args.sarif is not None:
        payload = json.dumps(to_sarif(report, source_uri), ensure_ascii=False, indent=2)
        try:
            args.sarif.write_text(payload + "\n", encoding="utf-8")
        except OSError as error:
            print(f"error: cannot write {args.sarif}: {error} — {ATTRIBUTION}")
            return 2
    if args.json_out is not None:
        payload = json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True)
        try:
            args.json_out.write_text(payload + "\n", encoding="utf-8")
        except OSError as error:
            print(f"error: cannot write {args.json_out}: {error} — {ATTRIBUTION}")
            return 2

    print(render_text(report, source_uri))
    threshold = THRESHOLDS[args.fail_on]
    if threshold and report.max_rank() >= threshold:
        return 1
    return 0


def _run_self_check() -> int:
    clean_report = analyze_document(CLEAN_CONFIG)
    adversarial_report = analyze_document(ADVERSARIAL_CONFIG)
    observed = {item.rule_id for item in adversarial_report.findings}
    sarif = to_sarif(adversarial_report, "self-check.json")
    results = sarif["runs"][0]["results"]
    checks = [
        (clean_report.max_rank() == 0, "clean corpus produced findings"),
        (
            EXPECTED_RULES <= observed,
            f"missing adversarial rules: {sorted(EXPECTED_RULES - observed)}",
        ),
        (len(results) == len(adversarial_report.findings), "SARIF result count mismatch"),
    ]
    for passed, message in checks:
        _check(passed, message)
    print(f"baysoz-groklattice {__version__} — {ATTRIBUTION}")
    print("self-check: clean corpus PASS")
    print(f"self-check: adversarial rules observed {len(observed)}/{len(EXPECTED_RULES)}")
    print(f"self-check: SARIF records {len(results)}")
    print("self-check: PASS")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.version:
        print(f"baysoz-groklattice {__version__} — {ATTRIBUTION}")
        return 0
    if args.command == "analyze":
        return _run_analyze(args)
    if args.command == "explain":
        help_text = RULE_HELP.get(args.rule_id)
        if help_text is None:
            print(f"error: unknown rule '{args.rule_id}' — {ATTRIBUTION}")
            return 2
        category = RULE_CATEGORY.get(args.rule_id, "general")
        print(f"{args.rule_id} [{category}] — {ATTRIBUTION}")
        print(help_text)
        return 0
    if args.command == "rules":
        print(f"baysoz-groklattice rules — {ATTRIBUTION}")
        for rule_id in sorted(RULE_HELP):
            category = RULE_CATEGORY.get(rule_id, "general")
            print(f"{rule_id}\t{category}")
        return 0
    if args.command == "self-check":
        return _run_self_check()
    parser.print_help()
    return 0


__all__ = ["build_parser", "main"]
