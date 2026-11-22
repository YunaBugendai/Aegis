from __future__ import annotations

import os
import unittest
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import patch

from aegis_api import create_app


class AegisApiTests(unittest.TestCase):
    def setUp(self):
        self.token = "test-only-token"
        self.env = patch.dict(os.environ, {"AEGIS_API_TOKEN": self.token})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.client = create_app().test_client()

    def test_root_is_public_and_reports_service_readiness(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["service"], "AEGIS API")
        self.assertEqual(response.get_json()["health"], "/healthz")

    def test_health_is_public_and_reports_version(self):
        response = self.client.get("/healthz")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["engine"], "Aegis")

    def test_scan_requires_bearer_token(self):
        response = self.client.post("/v1/scan", json={"domain": "example.com", "note": "check"})
        self.assertEqual(response.status_code, 401)

    def test_scan_rejects_non_host_targets(self):
        response = self.client.post("/v1/scan", headers={"Authorization": f"Bearer {self.token}"},
                                    json={"domain": "https://example.com/path", "note": "check"})
        self.assertEqual(response.status_code, 400)

    def test_scan_returns_bounded_result(self):
        now = datetime.now(UTC)
        fake_result = SimpleNamespace(
            target="https://example.com/", status=SimpleNamespace(value="completed"),
            started_at=now, finished_at=now, findings=[], checks=[], limitations=[],
            stats={"requests_sent": 1}, audit=[], error=None,
        )
        captured = {}
        class FakeScanner:
            def __init__(self, config):
                captured["config"] = config
            async def scan(self, target):
                self.target = target
                return fake_result
        assessment = SimpleNamespace(to_dict=lambda: {"headline": "No significant findings"})
        with patch("aegis_api.Scanner", FakeScanner), patch("aegis_api.assess", return_value=assessment):
            response = self.client.post("/v1/scan", headers={"Authorization": f"Bearer {self.token}"},
                                        json={"domain": "example.com", "note": "check"})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["status"], "completed")
        self.assertLessEqual(captured["config"].max_requests, 80)
        self.assertLessEqual(captured["config"].max_concurrency, 2)
        self.assertEqual(response.get_json()["assessment"]["headline"], "No significant findings")


if __name__ == "__main__":
    unittest.main()
