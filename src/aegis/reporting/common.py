"""Report view-model shared by the JSON, HTML and PDF writers."""
from __future__ import annotations

from typing import Any

from .. import TOOL_NAME, __version__, owasp
from ..models import CheckStatus, Finding, ScanResult, ScanStatus, Severity, Verification
from ..scoring import Assessment, assess

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
SEVERITY_DEFINITIONS = {
    Severity.CRITICAL: "Direct exposure of secrets or data, or an issue enabling compromise with little or no further condition.",
    Severity.HIGH: "A serious weakness with significant impact; exploitation is plausible but may depend on application context.",
    Severity.MEDIUM: "A weakness that meaningfully reduces security and typically needs additional conditions to be exploited.",
    Severity.LOW: "A hardening gap or limited-impact issue that is not directly exploitable on its own.",
    Severity.INFO: "An observation with no direct security impact, provided for awareness.",
}
METHODOLOGY = [
    "Severity expresses potential impact and the conditions needed to exploit an issue. It is assigned per rule, adjusted where "
    "the evidence justifies it (for example a session-like cookie lacking HttpOnly is rated higher than a preference cookie), "
    "and never raised merely because a header is missing.",
    "Confidence expresses how sure Aegis is that its observation is accurate, not how severe the issue is. Heuristic rules "
    "(name-based session detection, pattern-based secret and DOM-sink detection) carry Low or Medium confidence.",
    "Finding type separates a confirmed vulnerability, a potential vulnerability (needs manual verification), a security "
    "misconfiguration and an informational observation. Aegis reports 'confirmed' only where the observation itself proves "
    "the issue (for example a served .git/HEAD file); it never exploits anything to confirm.",
    "The overall assessment is a qualitative category derived from explicit rules, not a numeric score: "
    "'Action required' = at least one confirmed High/Critical finding; 'Review recommended' = a High/Critical potential issue or any "
    "Medium finding; 'Hardening advised' = Low findings only; 'No significant findings' = nothing above informational. "
    "An incomplete scan is labelled as such. No category is a guarantee of security.",
    "Findings are deduplicated by rule, component and scope (for origin-wide issues such as a missing header, one finding lists the "
    "affected URLs). Finding IDs are stable hashes, so the same issue keeps the same ID across scans.",
]


def _status_label(s: ScanStatus) -> str:
    return {"completed": "Completed", "completed_with_gaps": "Completed with gaps", "cancelled": "Cancelled / timed out",
            "failed": "Failed"}[s.value]


def build_view(result: ScanResult) -> dict[str, Any]:
    a: Assessment = assess(result.findings, result.status, result.checks, bool(result.stats.get("budget_exhausted")))
    grouped = [(sev, [f for f in result.findings if f.severity == sev]) for sev in SEVERITY_ORDER]
    manual = [f for f in result.findings if f.verification == Verification.MANUAL]
    not_done = [c for c in result.checks
                if c.status in (CheckStatus.FAILED, CheckStatus.SKIPPED, CheckStatus.MANUAL_REQUIRED,
                                CheckStatus.NOT_APPLICABLE, CheckStatus.PARTIAL)]
    coverage = []
    for cat in owasp.ALL_CATEGORIES:
        level, note = owasp.COVERAGE_NOTES[cat]
        mapped = [f for f in result.findings if cat in f.owasp]
        coverage.append({
            "category": cat,
            "coverage": {"good": "Substantially covered (non-intrusive checks)", "partial": "Partially covered",
                         "not_testable": "Not testable without intrusive testing"}[level],
            "level": level, "note": note, "findings": len(mapped)})
    sev_counts = a.by_severity
    parts = [f"{sev_counts[s.value]} {s.value}" for s in SEVERITY_ORDER if sev_counts[s.value]]
    summary = (
        f"{TOOL_NAME} assessed {result.target} between {result.started_at:%Y-%m-%d %H:%M} and "
        f"{result.finished_at:%H:%M} UTC using non-destructive checks only. Aegis did not verify ownership or permission; "
        f"the operator is responsible for ensuring permission to scan {result.authorization['domain']}. "
        f"Scan status: {_status_label(result.status).lower()}. "
        + (f"{len(result.findings)} finding(s) were recorded ({', '.join(parts)}); " if result.findings
           else "No findings were recorded; ")
        + f"{len(manual)} of them require manual verification before they can be treated as confirmed. "
        f"{len([c for c in result.checks if c.status == CheckStatus.MANUAL_REQUIRED])} OWASP category(ies) cannot be assessed "
        "without authorized manual or intrusive testing. This report is a snapshot from the scanner's vantage point and is not proof "
        "that the target is secure."
    )
    return {
        "tool": {"name": TOOL_NAME, "version": __version__},
        "result": result, "assessment": a, "summary": summary, "grouped": grouped,
        "manual_count": len(manual), "not_done": not_done, "coverage": coverage,
        "severity_definitions": [(s, SEVERITY_DEFINITIONS[s]) for s in SEVERITY_ORDER],
        "methodology": METHODOLOGY, "owasp_edition": owasp.EDITION, "status_label": _status_label(result.status),
    }


def finding_dicts(findings: list[Finding]) -> list[dict[str, Any]]:
    return [f.to_dict() for f in findings]
