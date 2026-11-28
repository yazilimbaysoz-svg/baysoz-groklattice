# baysoz-groklattice — Baysöz Labs <baysozlabs@proton.me>

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-groklattice/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-groklattice/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Maintained by Baysöz Labs](https://img.shields.io/badge/maintained%20by-Bays%C3%B6z%20Labs-7B3F00.svg)](mailto:baysozlabs@proton.me)

**Offline Grok parser dialect-portability and ReDoS conformance oracle with fixture
replay and SARIF CI gates.** Built and maintained by Baysöz Labs
<baysozlabs@proton.me>.

`baysoz-groklattice` preflights Grok patterns before they reach Logstash, Vector,
Fluent Bit, OpenSearch or Graylog. It detects undefined and cyclic references,
duplicate captures, engine-incompatible syntax and catastrophic-backtracking risk,
then replays bounded fixture lines with typed coercion. It emits deterministic text,
JSON and SARIF 2.1.0 for CI enforcement. No services, no local models, no network
calls at analysis time.

## Install

```bash
uv venv
uv pip install -e .
uv run baysoz-groklattice --version
```

Requires Python 3.13+. Runtime dependencies: none.

## Example configuration

```json
{
  "patterns": {
    "IP": "(?:\\d{1,3}\\.){3}\\d{1,3}",
    "WORD": "[A-Za-z0-9_]+",
    "INT": "[+-]?\\d+"
  },
  "parsers": [
    {
      "name": "nginx_access",
      "pattern": "^%{IP:client} %{WORD:method} %{INT:status:int}$",
      "targets": ["logstash", "vector", "fluentbit", "opensearch", "graylog"],
      "fixtures": [
        {
          "line": "203.0.113.9 GET 200",
          "fields": {"client": "203.0.113.9", "method": "GET", "status": 200}
        },
        {
          "line": "198.51.100.42 POST 503",
          "fields": {"client": "198.51.100.42", "method": "POST", "status": 503}
        }
      ]
    }
  ]
}
```

## Real CLI output

```text
$ uv run baysoz-groklattice analyze clean.json
baysoz-groklattice 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
source: clean.json
findings=0 fixtures=2 parsers=1 patterns=3 replays=1
findings: errors=0 warnings=0 notes=0
PASS
```

Adversarial run (excerpt):

```text
$ uv run baysoz-groklattice analyze adversarial.json --fail-on warning
baysoz-groklattice 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
source: adversarial.json
findings=5 fixtures=5 parsers=5 patterns=6 skipped_replays=5
findings: errors=5 warnings=0 notes=0
[error] GROK_RECURSION @ parsers[0].pattern
    Reference 'LOOP_A' is cyclic at parsers[0].pattern.LOOP_A.LOOP_B.
    evidence: LOOP_A -> LOOP_B -> LOOP_A
[error] REDOS_NESTED_QUANTIFIER @ parsers[1].pattern
    unbounded repeat contains 1 inner repeat(s); parser 'nested_quantifier'.
    evidence: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!
[error] PORTABILITY_UNSUPPORTED_CONSTRUCT @ parsers[2].pattern [vector]
    'lookahead or lookbehind assertion' is not supported by the vector target.
    evidence: lookaround
...
FAIL
```

## Commands

```bash
uv run baysoz-groklattice analyze config.json --sarif results.sarif
uv run baysoz-groklattice analyze config.json --json report.json --fail-on warning
uv run baysoz-groklattice explain GROK_RECURSION
uv run baysoz-groklattice rules
uv run baysoz-groklattice self-check
uv run baysoz-groklattice --version
uv run baysoz-groklattice --help
```

Exit codes: `0` pass, `1` finding at or above `--fail-on`, `2` configuration or I/O
error.

## Architecture

```
JSON config
  -> validate shape and dialects
  -> bounded Grok expansion (depth cap 12, cycle cut)
  -> dialect construct matrix (5 engines)
  -> static ReDoS AST scoring (fail closed)
  -> bounded fixture replay with typed coercion
  -> sorted findings -> text | JSON | SARIF 2.1.0
```

Details in `docs/ARCHITECTURE.md`; ecosystem justification in
`docs/MARKET_RESEARCH.md`; threat model in `SECURITY.md`; delivery plan in `PLAN.md`.

## Quality gates

```bash
uv run pytest -q
ruff check --select E,F,W,S,B .
semgrep --config p/default --error .
uv run baysoz-groklattice self-check
```

## License

MIT — Copyright (c) 2026 Baysöz Labs <baysozlabs@proton.me>. See `LICENSE`.

Baysöz Labs <baysozlabs@proton.me> — deterministic systems-observability gates.
