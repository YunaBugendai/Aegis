"""SARIF 2.1.0 export for CI systems and security dashboards."""
from __future__ import annotations

import json
from typing import Any

from .. import TOOL_NAME, __version__
from ..models import Finding, ScanResult

_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "informational": "note"}
_PRECISION = {"high": "high", "medium": "medium", "low": "low"}


def _rule(finding: Finding) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": finding.rule_id,
        "name": finding.rule_id,
        "shortDescription": {"text": finding.title},
        "fullDescription": {"text": finding.description},
        "help": {"text": finding.remediation},
        "defaultConfiguration": {"level": _LEVEL[finding.severity.value]},
        "properties": {
            "tags": ["security", *(f"OWASP:{category}" for category in finding.owasp)],
            "precision": _PRECISION[finding.confidence.value],
        },
    }
    for reference in finding.references:
        if reference.startswith("https://"):
            rule["helpUri"] = reference
            break
    return rule


def render_sarif(result: ScanResult) -> str:
    """Return SARIF 2.1.0; URL findings have no fabricated source-code line numbers."""
    rules: dict[str, Finding] = {}
    results: list[dict[str, Any]] = []
    for finding in sorted(result.findings, key=lambda item: (item.rule_id, item.id)):
        rules.setdefault(finding.rule_id, finding)
        results.append({
            "ruleId": finding.rule_id,
            "level": _LEVEL[finding.severity.value],
            "message": {"text": f"{finding.title}. {finding.description}"},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": finding.url}},
            }],
            "partialFingerprints": {"aegis/v1": finding.id},
            "properties": {
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
                "verification": finding.verification.value,
                "findingType": finding.finding_type.value,
                "category": finding.category,
                "component": finding.component,
                "impact": finding.impact,
                "remediation": finding.remediation,
                "affectedUrls": list(finding.affected_urls),
                "owasp": list(finding.owasp),
                "evidence": [{"label": item.label, "value": item.value} for item in finding.evidence],
                "references": list(finding.references),
            },
        })

    ordered_rule_ids = sorted(rules)
    rule_indexes = {rule_id: index for index, rule_id in enumerate(ordered_rule_ids)}
    for item in results:
        item["ruleIndex"] = rule_indexes[item["ruleId"]]

    document = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "semanticVersion": __version__,
                    "informationUri": "https://github.com/YunaBugendai/Aegis",
                    "rules": [_rule(rules[rule_id]) for rule_id in ordered_rule_ids],
                },
            },
            "results": results,
            "invocations": [{
                "executionSuccessful": result.status.value == "completed",
                "startTimeUtc": result.started_at.isoformat(),
                "endTimeUtc": result.finished_at.isoformat(),
                "properties": {"aegisStatus": result.status.value},
            }],
            "properties": {
                "aegisScanId": result.scan_id,
                "target": result.target,
                "status": result.status.value,
                "authorization": result.authorization,
                "statistics": result.stats,
                "limitations": result.limitations,
                "labMode": result.lab_mode,
            },
        }],
    }
    return json.dumps(document, indent=2, ensure_ascii=False)
