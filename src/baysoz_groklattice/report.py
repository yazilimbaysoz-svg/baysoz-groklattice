"""Baysöz Labs <baysozlabs@proton.me> — deterministic human-readable reporting."""

from __future__ import annotations

from . import ATTRIBUTION, __version__
from .model import Report


def render_text(report: Report, source: str) -> str:
    counts = report.counts()
    stats = dict(sorted(report.stats.items()))
    lines = [
        f"baysoz-groklattice {__version__} — {ATTRIBUTION}",
        f"source: {source}",
        " ".join(f"{key}={value}" for key, value in stats.items()),
        (
            f"findings: errors={counts['error']} "
            f"warnings={counts['warning']} notes={counts['note']}"
        ),
    ]
    for finding in report.sorted_findings():
        location = finding.location
        if finding.dialect:
            location = f"{location} [{finding.dialect}]"
        lines.append(f"[{finding.severity.value}] {finding.rule_id} @ {location}")
        lines.append(f"    {finding.message}")
        if finding.evidence:
            lines.append(f"    evidence: {finding.evidence[:160]}")
    lines.append("PASS" if report.max_rank() == 0 else "FAIL")
    return "\n".join(lines)
