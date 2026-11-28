# Architecture — Baysöz Labs <baysozlabs@proton.me>

Project: **baysoz-groklattice**. This document and the system it describes are
maintained by Baysöz Labs <baysozlabs@proton.me>.

## 1. System context

`baysoz-groklattice` is a single-binary-equivalent Python 3.13 CLI/library that
validates Grok log-parser definitions before they are deployed to observability
ingest pipelines. It runs fully offline, reads one JSON configuration file, performs
bounded static analysis and bounded fixture replay, and emits deterministic text,
JSON and SARIF 2.1.0 output. It starts no services, installs no agents and calls no
models.

## 2. Module map

| Path | Responsibility |
| --- | --- |
| `src/baysoz_groklattice/cli.py` | Argument parsing, I/O, exit codes, built-in clean/adversarial corpora. |
| `src/baysoz_groklattice/analysis.py` | Orchestration: validation, rule dispatch, fixture replay. |
| `src/baysoz_groklattice/grok.py` | Bounded recursive expansion of `%{NAME:field:type}` tokens. |
| `src/baysoz_groklattice/redos.py` | Regex-AST static ReDoS scoring; never executes untrusted patterns. |
| `src/baysoz_groklattice/dialects.py` | Conservative syntax portability matrix for five engines. |
| `src/baysoz_groklattice/model.py` | Finding, severity, rule catalog, aggregate report. |
| `src/baysoz_groklattice/report.py` | Deterministic human-readable rendering. |
| `src/baysoz_groklattice/sarif.py` | SARIF 2.1.0 rule catalog and results. |

## 3. Data flow

```
config.json
    |
    v
[validate root, patterns, parsers, dialects, fixtures]
    |
    v
[bounded Grok expansion] --> issues: undefined / cyclic / depth / malformed / type
    |
    +--> expanded regex + logical field map + internal group map
    |
    v
[dialect construct detection] --> issues: unsupported syntax / duplicate capture
    |
    v
[regex AST ReDoS scoring] --> issues: nested / ambiguous / adjacent / high product
    |
    v
[blocking errors?] --yes--> skip replay, count skipped
    |
    no
    v
[bounded fixture replay] --> issues: no-match / missing / unexpected / mismatch
    |
    v
[deterministic sorted findings] --> text | JSON | SARIF | exit code
```

## 4. Core invariants

1. **Bounded expansion.** Depth is capped at 12. Cyclic references are cut and
   reported. No expansion can grow without bound.
2. **No dynamic code execution.** There is no `eval`, `exec`, shell invocation,
   plugin import or network call. Untrusted input is data only.
3. **Fail closed.** Any error-severity finding for a parser prevents fixture replay
   of that parser. A failed replay cannot be silently downgraded.
4. **Safe replay only.** Patterns with invalid syntax, unsafe ReDoS scores or
   duplicate captures are never handed to Python's backtracking matcher.
5. **Unique internal captures.** Expanded groups are renamed to `__bgN`; logical
   field names are preserved in a separate map. This prevents Python duplicate-name
   compile errors and keeps findings about duplicate fields semantic, not accidental.
6. **Determinism.** Findings are sorted by location, rule, dialect, message and
   evidence. Reports contain no timestamps, random identifiers or host paths beyond
   the caller-supplied config path.
7. **Offline SARIF.** The SARIF schema identifier is the only URL-like value; no
   remote lookup is performed.

## 5. Rule taxonomy

| Prefix | Meaning | Examples |
| --- | --- | --- |
| `CONFIG_*` | Malformed configuration shape. | `CONFIG_INVALID`, `CONFIG_DUPLICATE_PARSER` |
| `GROK_*` | Expansion, typing or regex validity. | `GROK_RECURSION`, `GROK_INVALID_REGEX` |
| `PORTABILITY_*` | Cross-engine disagreement. | `PORTABILITY_UNSUPPORTED_CONSTRUCT` |
| `REDOS_*` | Backtracking risk in the expanded regex. | `REDOS_NESTED_QUANTIFIER` |
| `FIXTURE_*` | Evidence quality and replay mismatch. | `FIXTURE_NO_MATCH`, `FIXTURE_VALUE_MISMATCH` |

Full rule descriptions are available from `baysoz-groklattice rules` and
`baysoz-groklattice explain <RULE_ID>`.

## 6. Dialect portability matrix

Targets: `logstash` (Oniguruma), `vector` (Rust regex), `fluentbit` (Onigmo),
`opensearch` (Java regex) and `graylog` (Java regex).

Conservative detectors cover numeric and named backreferences, lookaround,
atomic groups, `(?'name'...)` groups, conditional groups and possessive quantifiers.
A construct is reported when it is unsupported by any declared target. Duplicate
capture names are always reported because engines disagree on whether they are
allowed and on which value wins.

## 7. ReDoS scoring

The expanded regex is parsed with Python's regex AST. The analyzer looks for:

- unbounded repeats enclosing one or more inner repeats (`(a+)+`);
- overlapping alternatives inside a repeated group (`(a|aa)+`);
- multiple unbounded wildcard repeats in one group (`.*.*`);
- bounded repetition products above 4096.

Weights are 6, 5, 4 and 3 respectively. A total of 5 or more blocks replay and is
emitted at error severity. Below the threshold, findings are warnings. Invalid
regex syntax is always an error. No adversarial attack string is ever executed by
the analyzer; the strings in findings are static evidence.

## 8. Fixture replay semantics

Each parser must declare at least one fixture (configurable with `--min-fixtures`).
Fixture lines are length-bounded (default 4096). Replay uses `re.match`, which mirrors
Grok's prefix-match behavior; patterns should be anchored with `^` and `$` to avoid
partial-match drift. Captured values are coerced according to the Grok type suffix
(`int`, `long`, `float`, `double`, `bool`, `boolean`, `ip`), then compared exactly
against the fixture expectation, with a `1e-9` tolerance for floating point.

## 9. SARIF contract and exit codes

SARIF 2.1.0 output contains one run, a rule catalog derived from the observed
findings, one result per finding, deterministic locations and an owner property
attributing Baysöz Labs <baysozlabs@proton.me>.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | No finding at or above `--fail-on` threshold. |
| 1 | At least one finding at or above `--fail-on` threshold. |
| 2 | Configuration, I/O or CLI usage error. |

## 10. Extensibility

New dialects require one entry in `dialects.py` and an unsupported-construct set.
New rules require a catalog entry in `model.py` and emission in `analysis.py`.
No change to the CLI or SARIF writer is needed. Baysöz Labs
<baysozlabs@proton.me> owns all architectural decisions.
