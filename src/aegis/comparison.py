"""Compare two Aegis JSON reports without contacting either target."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .errors import TargetError
from .target import parse_target

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "informational": 0}
_CHANGED_FIELDS = ("severity", "confidence", "verification")


class ComparisonError(ValueError):
    """The supplied reports are invalid or do not describe the same origin."""


def _load_report(path: Path) -> tuple[dict[str, Any], dict[str, dict[str, str]]]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ComparisonError(f"cannot read {path}: {exc}") from exc
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ComparisonError(f"{path} is not valid UTF-8 Aegis JSON: {exc}") from exc

    if not isinstance(document, dict) or document.get("schema_version") != "1.0":
        raise ComparisonError(f"{path} has an unsupported Aegis report schema")
    scan = document.get("scan")
    if not isinstance(scan, dict) or not isinstance(scan.get("target"), str):
        raise ComparisonError(f"{path} is missing scan.target")
    findings = document.get("findings")
    if not isinstance(findings, list):
        raise ComparisonError(f"{path} is missing the findings list")

    indexed: dict[str, dict[str, str]] = {}
    for number, finding in enumerate(findings, start=1):
        if not isinstance(finding, dict):
            raise ComparisonError(f"{path}: finding #{number} is not an object")
        finding_id, severity = finding.get("id"), finding.get("severity")
        if not isinstance(finding_id, str) or not finding_id:
            raise ComparisonError(f"{path}: finding #{number} has no valid id")
        if finding_id in indexed:
            raise ComparisonError(f"{path}: duplicate finding id {finding_id!r}")
        if not isinstance(severity, str) or severity not in _SEVERITY_RANK:
            raise ComparisonError(f"{path}: finding {finding_id} has an unknown severity")
        indexed[finding_id] = {
            "id": finding_id,
            "title": str(finding.get("title", finding_id)),
            "severity": severity,
            "confidence": str(finding.get("confidence", "unknown")),
            "verification": str(finding.get("verification", "unknown")),
            "url": str(finding.get("url", scan["target"])),
        }
    return scan, indexed


def _sort_findings(items: list[dict[str, str]]) -> list[dict[str, str]]:
    return sorted(items, key=lambda item: (-_SEVERITY_RANK[item["severity"]], item["id"]))


def compare_reports(baseline_path: Path, current_path: Path) -> dict[str, Any]:
    """Compare stable finding IDs from two reports of the same scheme, host and port."""
    baseline_scan, baseline = _load_report(Path(baseline_path))
    current_scan, current = _load_report(Path(current_path))
    try:
        baseline_origin = parse_target(baseline_scan["target"]).origin
        current_origin = parse_target(current_scan["target"]).origin
    except TargetError as exc:
        raise ComparisonError(f"invalid target in report: {exc}") from exc
    if baseline_origin != current_origin:
        raise ComparisonError(
            f"reports describe different origins ({baseline_origin} vs {current_origin}); "
            "compare scans of the same origin"
        )

    baseline_ids, current_ids = set(baseline), set(current)
    new_findings = _sort_findings([current[key] for key in current_ids - baseline_ids])
    resolved_findings = _sort_findings([baseline[key] for key in baseline_ids - current_ids])
    persistent_findings = _sort_findings([current[key] for key in baseline_ids & current_ids])

    changed_findings: list[dict[str, Any]] = []
    for finding_id in sorted(baseline_ids & current_ids):
        before, after = baseline[finding_id], current[finding_id]
        changes = {
            field: {"before": before[field], "after": after[field]}
            for field in _CHANGED_FIELDS if before[field] != after[field]
        }
        if changes:
            changed_findings.append({"id": finding_id, "title": after["title"], "changes": changes})

    return {
        "schema_version": "1.0",
        "target": baseline_origin,
        "baseline": {
            "scan_id": str(baseline_scan.get("id", "unknown")),
            "status": str(baseline_scan.get("status", "unknown")),
            "started_at": str(baseline_scan.get("started_at", "unknown")),
        },
        "current": {
            "scan_id": str(current_scan.get("id", "unknown")),
            "status": str(current_scan.get("status", "unknown")),
            "started_at": str(current_scan.get("started_at", "unknown")),
        },
        "summary": {
            "new": len(new_findings), "resolved": len(resolved_findings),
            "persistent": len(persistent_findings), "changed": len(changed_findings),
        },
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "persistent_findings": persistent_findings,
        "changed_findings": changed_findings,
        "note": "Resolved means absent from the current scan, not independently verified as fixed. "
                "A finding can disappear because scan coverage or application behaviour changed.",
    }


def render_comparison_text(comparison: dict[str, Any]) -> str:
    """Render a compact human-readable summary for terminals and CI logs."""
    summary = comparison["summary"]
    lines = [
        f"Target: {comparison['target']}",
        f"Baseline: {comparison['baseline']['scan_id']} ({comparison['baseline']['status']})",
        f"Current:  {comparison['current']['scan_id']} ({comparison['current']['status']})",
        "",
        f"Changes: {summary['new']} new, {summary['resolved']} absent, "
        f"{summary['persistent']} persistent, {summary['changed']} metadata-changed",
    ]
    for heading, key, empty in (
        ("New findings", "new_findings", "No new findings."),
        ("No longer observed", "resolved_findings", "No findings disappeared."),
        ("Still present", "persistent_findings", "No persistent findings."),
    ):
        lines.extend(("", f"{heading}:"))
        items = comparison[key]
        if not items:
            lines.append(f"  {empty}")
        else:
            for item in items:
                lines.append(
                    f"  [{item['severity'].upper()}] {item['title']} "
                    f"({item['id']}) — {item['verification']}"
                )
    if comparison["changed_findings"]:
        lines.extend(("", "Changed finding metadata:"))
        for item in comparison["changed_findings"]:
            detail = ", ".join(
                f"{field}: {change['before']} -> {change['after']}"
                for field, change in item["changes"].items()
            )
            lines.append(f"  {item['title']} ({item['id']}): {detail}")
    lines.extend(("", comparison["note"]))
    return "\n".join(lines)
