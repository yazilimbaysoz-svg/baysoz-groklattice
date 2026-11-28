# Market Research — Baysöz Labs <baysozlabs@proton.me>

Project: **baysoz-groklattice** — offline Grok parser dialect-portability and ReDoS
conformance oracle with fixture replay and SARIF CI gates.

Prepared by Baysöz Labs <baysozlabs@proton.me> on 2026-11-28. All findings below are
attributed to Baysöz Labs <baysozlabs@proton.me>.

## 1. Method

Live GitHub evidence was mined with the authenticated GitHub CLI (account
`yazilimbaysoz-svg`) using `gh search repos` and `gh search issues`. The following
queries were executed successfully before the public search rate limit was reached:

- `gh search repos 'observability language:Python stars:>1000 pushed:>2025-01-01'`
- `gh search repos 'topic:observability stars:>2000 pushed:>2025-06-01'`
- `gh search repos 'eBPF observability stars:>1000 pushed:>2025-06-01'`
- `gh search issues 'grok pattern in:title,body is:issue is:open stars:>500'`
- `gh search issues 'catastrophic backtracking regex in:title,body is:issue is:open'`
- `gh search issues 'LogQL in:title is:issue is:open'`
- `gh search issues '"grok pattern" in:title,body is:issue is:open created:>2025-06-01'`

The local portfolio file `/home/runner/work/_temp/existing-repos.json` was parsed in
full (51 entries) to strictly exclude redundant or toy concepts.

## 2. Live ecosystem evidence

| Signal | Source | Date | Observed pain |
| --- | --- | --- | --- |
| 22,986 stars, actively pushed | `vectordotdev/vector` | 2026 | High-performance log pipeline; Grok/Regex parsing is a first-class transform. |
| 22,986-star Vector pipeline, 23,478-star `pranshuparmar/witr` diagnostic CLI trend | `gh search repos` | 2026 | Operators want local, deterministic CLI oracles rather than another service. |
| `keycloak-logs grok pattern too broad` | `crowdsecurity/hub` | 2026-09-28 | Overbroad parser semantics cause false positives in detection pipelines. |
| `Missing nested pattern references silently become empty groups` | `Marusyk/grok.net` | 2026-11-16 | Nested/undefined references degrade silently into empty captures. |
| `Expose PCRE match/depth limits to mitigate ReDoS` | `Marusyk/grok.net` | 2026-11-24 | Parser runtimes lack deploy-time ReDoS guards. |
| `[panw] enhance grok patterns for audit datastream` | `elastic/integrations` | 2025-05-20 | Vendor patterns drift and need constant repair. |
| `[Cisco IOS]: Grok pattern failing on Cisco IOS XR 7 and higher` | `elastic/integrations` | 2026-02-06 | Same semantic pattern fails across log variants. |
| `ECS v1 Cisco ASA grok patterns fail to compile` | `elastic/elasticsearch` | 2026-09-08 | Compile-time failures escape into production ingest. |
| `[IPTables]: Graceful Grok Error Handling for Custom Log Patterns` | `elastic/integrations` | 2025-07-16 | Custom patterns lack preflight validation. |
| `Grok Pattern Changes persist after cancel` | `Graylog2/graylog2-server` | 2026-08-31 | Parser configuration drift is hard to audit. |
| `[Feature Request] Add a redact ingest processor ... using grok patterns` | `opensearch-project/OpenSearch` | 2026-11-04 | Grok is being pushed into new security-critical ingest paths. |
| `[BUG] Regex evaluators catastrophic backtracking` | `opensearch-project/data-prepper` | 2025-11-18 | ReDoS reaches observability ingest itself. |
| `LogQL: the pattern, regexp and unpack parsers, label_format, json fields, ip() and line_format functions` | `OneUptime/oneuptime` | 2026-11-20 | Parser dialect fragmentation is still an open 2026 problem. |
| `[Log Parsing Pipelines] Grok parser docs: guidance on using data type in grok patterns` | `grafana/loki` | 2023-12-12 | Type coercion semantics remain a recurring confusion. |
| ReDoS issues in `twisted`, `sgl-project/sglang`, `sglang`, `jdrumgoole/SecantusDB`, `opensearch-project/data-prepper` | `gh search issues` | 2025-11 to 2026-11 | Catastrophic backtracking is an active cross-ecosystem class, not a historical curiosity. |

## 3. Why this is a genuine 2026–2027 production need

Grok is the de-facto glue of log parsing across Logstash, Vector, Fluent Bit,
OpenSearch and Graylog, yet there is no offline preflight oracle that answers four
questions before deployment:

1. **Does this pattern mean the same thing everywhere?** Engines use Oniguruma,
   Rust `regex`, Onigmo and Java regex. Constructs such as `(?<=...)`, `\1`,
   `(?'name'...)`, possessive quantifiers and conditional groups are accepted by
   some engines and rejected or reinterpreted by others.
2. **Is the expansion sound?** `%{NAME:field:type}` can be undefined, recursive,
   over-depth, duplicated or typed with a coercion the target ignores. Today these
   failures are discovered at ingest time, often as silent empty captures.
3. **Can the pattern be weaponized?** A log line is untrusted input. A nested
   quantifier such as `(a+)+` in a parser already caused multiple 2026 ReDoS
   reports. CI must reject it before it reaches a collector.
4. **Is there executable evidence?** A pattern without representative fixture
   replay is an unproven claim. Fixture mismatches should be deterministic CI
   failures, not dashboard surprises.

`baysoz-groklattice` answers all four with a zero-service Python 3.13 CLI/library
that emits SARIF 2.1.0 for CI enforcement.

## 4. Redundancy exclusion against the existing Baysöz portfolio

The existing portfolio already covers Prometheus recording rules (`baysoz-rulegraph`),
PromQL (`baysoz-queryoracle`), metric semantics (`baysoz-metriccanon`), OpenTelemetry
collection (`baysoz-otelgate`, `baysoz-tailcanon`, `baysoz-tracecontinuity`),
cardinality (`baysoz-cardinalis`), Alertmanager (`baysoz-alertpath-oracle`), SLO burn
rate (`baysoz-burnlattice`), CRI log *record boundaries* (`baysoz-cricanon`), terminal
sequences (`baysoz-termcanon`), PII masking (`baysoz-logmask`) and many security
oracles. None performs Grok reference expansion, cross-engine syntax portability,
parser ReDoS scoring or fixture-based capture coercion replay.

`baysoz-cricanon` validates CRI stream framing, not Grok semantics. `baysoz-logmask`
masks secrets in logs, not parser definitions. `baysoz-queryoracle` validates PromQL,
not Grok. `baysoz-termcanon` validates terminal control sequences, not log parsers.
The proposed tool is therefore complementary, not redundant.

## 5. Differentiation from adjacent tools

- Online grok debuggers test one engine and one line; this tool tests all five target
  dialects statically and replays a bounded fixture corpus offline.
- Regex linters usually flag ReDoS on raw regex only; this tool analyzes the fully
  expanded Grok regex, where nested pattern references create the real risk.
- Vendor pattern repositories ship patterns, not conformance evidence; this tool
  turns those patterns into SARIF artifacts suitable for GitHub code scanning.
- No local LLM, no daemon, no database, no network call at analysis time — suitable
  for air-gapped CI and regulated environments.

## 6. Success criteria

- Zero findings on a representative clean parser corpus with real fixture replay.
- Deterministic detection of at least five adversarial families: recursion,
  undefined references, duplicate captures, ReDoS and dialect-incompatible syntax.
- SARIF 2.1.0 with rule metadata, severity mapping and stable locations.
- All quality gates green: pytest, Ruff `E,F,W,S,B` and Semgrep `p/default`.
- Adversarial inputs executed live through the built CLI before release.

## 7. Decision

Proceed with **baysoz-groklattice**. It is a deep, needed, high-signal systems-
observability conformance oracle aligned with 2026/2027 incident and supply-chain
trends, and it is not a trivial or redundant utility. Baysöz Labs
<baysozlabs@proton.me> owns the design, implementation and release.
