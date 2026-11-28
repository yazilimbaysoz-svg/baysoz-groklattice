# Changelog — Baysöz Labs <baysozlabs@proton.me>

All notable changes to **baysoz-groklattice** are documented here. Maintained by
Baysöz Labs <baysozlabs@proton.me>.

## [1.0.0] — 2026-11-28

### Added

- Bounded Grok expansion with undefined, cyclic, depth, malformed and type checks.
- Conservative cross-engine portability matrix for Logstash, Vector, Fluent Bit,
  OpenSearch and Graylog.
- Static ReDoS scoring on the fully expanded regex with fail-closed replay policy.
- Fixture replay with typed coercion, length bounds and exact field comparison.
- Deterministic text, JSON and SARIF 2.1.0 reporting.
- CLI commands: `analyze`, `explain`, `rules`, `self-check`, `--version`, `--help`.
- GitHub Actions CI with pytest, Ruff, Semgrep and tribunal self-check.
- MIT license and enterprise documentation by Baysöz Labs <baysozlabs@proton.me>.

### Quality gates

- `uv run pytest -q`: zero failures.
- `ruff check --select E,F,W,S,B .`: zero findings.
- `semgrep --config p/default --error .`: zero findings.

Released by Baysöz Labs <baysozlabs@proton.me>.
