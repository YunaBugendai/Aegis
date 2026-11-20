"""Qualitative assessment. Deliberately NOT a numeric score.

A single number (e.g. "87/100") implies a validated measurement that does not exist for an outside-in
scan. Instead the assessment is a small number of categories derived from explicit, documented rules
(see docs/METHODOLOGY.md), always accompanied by what was and was not covered.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .models import CheckRecord, CheckStatus, Finding, FindingType, ScanStatus, Severity, Verification

LEVELS = {
    "action_required": "Action required",
    "review_recommended": "Review recommended",
    "hardening_advised": "Hardening advised",
    "no_significant_findings": "No significant findings in the tested scope",
}


@dataclass(frozen=True)
class Assessment:
    level: str
    headline: str
    rationale: list[str]
    by_severity: dict[str, int]
    by_type: dict[str, int]
    complete: bool
    gaps: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"level": self.level, "headline": self.headline, "rationale": self.rationale,
                "findings_by_severity": self.by_severity, "findings_by_type": self.by_type,
                "complete": self.complete, "gaps": self.gaps}


def assess(findings: list[Finding], status: ScanStatus, checks: list[CheckRecord], budget_exhausted: bool = False) -> Assessment:
    by_sev = {s.value: 0 for s in Severity}
    by_type = {t.value: 0 for t in FindingType}
    for f in findings:
        by_sev[f.severity.value] += 1
        by_type[f.finding_type.value] += 1

    confirmed_high = [f for f in findings if f.severity.rank >= Severity.HIGH.rank and f.verification == Verification.CONFIRMED]
    unverified_high = [f for f in findings if f.severity.rank >= Severity.HIGH.rank and f.verification == Verification.MANUAL]
    mediums = [f for f in findings if f.severity == Severity.MEDIUM]
    lows = [f for f in findings if f.severity == Severity.LOW]

    rationale: list[str] = []
    if confirmed_high:
        level = "action_required"
        rationale.append(f"{len(confirmed_high)} confirmed finding(s) of High or Critical severity.")
    elif unverified_high or mediums:
        level = "review_recommended"
        if unverified_high:
            rationale.append(f"{len(unverified_high)} High/Critical finding(s) are potential issues that need manual verification.")
        if mediums:
            rationale.append(f"{len(mediums)} Medium severity finding(s).")
    elif lows:
        level = "hardening_advised"
        rationale.append(f"{len(lows)} Low severity hardening finding(s); none indicates a directly exploitable flaw by itself.")
    else:
        level = "no_significant_findings"
        rationale.append("No findings above informational level were observed by the checks that ran.")

    gaps: list[str] = []
    if status == ScanStatus.INCOMPLETE:
        gaps.append("One or more source files or checks could not be fully assessed; review the coverage details.")
    if status == ScanStatus.CANCELLED:
        gaps.append("The scan was cancelled or timed out before completion.")
    if status == ScanStatus.FAILED:
        gaps.append("The target could not be assessed.")
    if budget_exhausted:
        gaps.append("The request budget was exhausted; some checks were cut short.")
    gaps += [f"{c.name}: {c.detail}" for c in checks if c.status == CheckStatus.FAILED]
    complete = not gaps

    headline = LEVELS[level] + ("" if complete else " (assessment incomplete)")
    return Assessment(level, headline, rationale, by_sev, by_type, complete, gaps)
