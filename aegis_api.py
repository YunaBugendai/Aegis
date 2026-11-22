"""Authenticated HTTP facade for the Aegis scanner, intended for Spes integration."""
from __future__ import annotations

import asyncio
import hmac
import logging
import os

from flask import Flask, jsonify, request

from aegis.config import ScanConfig
from aegis.engine import Scanner
from aegis.errors import TargetError
from aegis.scoring import assess
from aegis.target import normalise_host

log = logging.getLogger("aegis.api")


def create_app() -> Flask:
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 16 * 1024

    @app.get("/")
    def index():
        return jsonify({
            "service": "AEGIS API",
            "status": "ok",
            "health": "/healthz",
            "scan_endpoint": "/v1/scan",
            "authentication": "bearer token required",
        })

    @app.get("/healthz")
    def healthz():
        return jsonify({"status": "ok", "engine": "Aegis", "version": "0.2.0"})

    @app.post("/v1/scan")
    def scan():
        expected = os.environ.get("AEGIS_API_TOKEN", "")
        supplied = request.headers.get("Authorization", "")
        if not expected or not hmac.compare_digest(supplied, "Bearer " + expected):
            return jsonify({"error": "unauthorized"}), 401

        data = request.get_json(silent=True)
        if not isinstance(data, dict) or set(data) - {"domain", "note"}:
            return jsonify({"error": "invalid_request"}), 400
        raw_domain = data.get("domain")
        note = data.get("note", "")
        if not isinstance(raw_domain, str) or not isinstance(note, str) or len(note) > 500:
            return jsonify({"error": "invalid_request"}), 400
        try:
            host = normalise_host(raw_domain)
            if host != raw_domain.strip().rstrip(".").lower():
                return jsonify({"error": "invalid_domain"}), 400
            cfg = ScanConfig(
                requests_per_second=1.2, max_concurrency=2, max_requests=80,
                connect_timeout=4.0, read_timeout=8.0, total_timeout=18.0,
                scan_timeout=55.0, max_response_bytes=500_000, max_redirects=3,
                max_crawl_depth=1, max_urls=15, max_js_files=5,
                respect_robots_txt=True, probe_well_known_paths=True,
            )
            result = asyncio.run(Scanner(cfg).scan(f"https://{host}/"))
            assessment = assess(result.findings, result.status, result.checks,
                                result.stats.get("budget_exhausted", False))
            payload = {
                "engine": "AEGIS", "engine_version": "0.2.0", "target": result.target,
                "status": result.status.value, "started_at": result.started_at.isoformat(),
                "finished_at": result.finished_at.isoformat(), "operator_note": note,
                "assessment": assessment.to_dict(),
                "findings": [f.to_dict() for f in result.findings[:100]],
                "checks": [c.to_dict() for c in result.checks[:150]],
                "limitations": result.limitations[:30],
                "stats": {**result.stats, "findings_returned": min(len(result.findings), 100),
                          "checks_returned": min(len(result.checks), 150),
                          "audit_events": len(result.audit)},
                "error": result.error,
            }
            return jsonify(payload)
        except (TargetError, ValueError):
            return jsonify({"error": "invalid_domain"}), 400
        except Exception:
            log.exception("Aegis API scan failed")
            return jsonify({"error": "scan_failed"}), 502

    return app
