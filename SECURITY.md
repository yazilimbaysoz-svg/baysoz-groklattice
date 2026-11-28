# Security Policy — Baysöz Labs <baysozlabs@proton.me>

Project: **baysoz-groklattice**. Security owner: Baysöz Labs <baysozlabs@proton.me>.

## Supported versions

| Version | Supported |
| --- | --- |
| 1.0.x | Yes |

## Threat model

The untrusted input is a Grok configuration JSON file supplied to CI. It may contain
malformed references, cyclic pattern definitions, hostile regular expressions and
large fixture lines. The analyzer must never execute attacker-controlled code, start
a service, contact the network or block indefinitely on a pathological match.

## Controls implemented by Baysöz Labs <baysozlabs@proton.me>

- No `eval`, `exec`, dynamic import, shell invocation or subprocess in the codebase.
- No third-party runtime dependencies; analysis uses the Python 3.13 standard library only.
- Grok expansion depth is capped at 12 and cycles are detected before recursion.
- ReDoS scoring is purely static on the regex AST. Patterns that score at or above
  the blocking threshold are never matched against fixture lines.
- Replay uses a length-bounded fixture line (default 4096 bytes).
- Encodings are fixed to UTF-8; malformed JSON and I/O errors exit with code 2.
- Reports contain no secrets and no environment-dependent data beyond the caller's config path.
- Static gates are enforced with Ruff `E,F,W,S,B` and Semgrep `p/default`.

## Out of scope

The tool does not parse arbitrary binary logs, does not run remote collectors, and
does not replace engine-specific runtime hardening. It is a preflight oracle, not an
execution sandbox.

## Reporting a vulnerability

Email **baysozlabs@proton.me** with the subject `baysoz-groklattice security report`.
Include a minimal JSON reproducer, observed behavior and expected behavior. Baysöz
Labs <baysozlabs@proton.me> will acknowledge within 72 hours and coordinate disclosure.
Please do not open a public issue for an unpatched vulnerability.

Signed off by Baysöz Labs <baysozlabs@proton.me>.
