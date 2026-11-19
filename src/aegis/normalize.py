"""Finding normalisation: deduplication and deterministic ordering."""
from __future__ import annotations

from .models import Finding


def dedupe(findings: list[Finding]) -> list[Finding]:
    merged: dict[str, Finding] = {}
    for f in findings:
        merged[f.id] = merged[f.id].merged_with(f) if f.id in merged else f
    return sorted(merged.values(), key=lambda f: (-f.severity.rank, f.rule_id, f.component, f.url))
