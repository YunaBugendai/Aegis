from __future__ import annotations

import json

from ..models import ScanResult
from .common import METHODOLOGY, build_view, finding_dicts

SCHEMA_VERSION = "1.0"


def render_json(result: ScanResult) -> str:
    v = build_view(result)
    doc = {
        "schema_version": SCHEMA_VERSION,
        "tool": v["tool"],
        "scan": {
            "id": result.scan_id, "target": result.target, "status": result.status.value, "error": result.error,
            "started_at": result.started_at.isoformat(), "finished_at": result.finished_at.isoformat(),
            "lab_mode": result.lab_mode, "authorization": result.authorization, "configuration": result.config,
            "statistics": result.stats,
        },
        "assessment": v["assessment"].to_dict(),
        "executive_summary": v["summary"],
        "findings": finding_dicts(result.findings),
        "checks": [c.to_dict() for c in result.checks],
        "owasp_coverage": {"edition": v["owasp_edition"], "categories": v["coverage"]},
        "coverage_limitations": result.limitations,
        "methodology": METHODOLOGY,
        "audit_log": result.audit,
    }
    return json.dumps(doc, indent=2, sort_keys=False, ensure_ascii=False)
