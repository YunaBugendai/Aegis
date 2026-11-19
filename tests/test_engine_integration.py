import json
import tempfile
import unittest
from pathlib import Path

from aegis.config import ScanConfig
from aegis.engine import Scanner
from aegis.errors import AuthorizationError, SSRFBlocked, TargetError
from aegis.auth import ChallengeStore
from aegis.models import CheckStatus, ScanStatus, Severity
from tests.support import apps
from tests.support.resolvers import StaticResolver
from tests.support.servers import SiteServer


def lab_config(**kw):
    kw.setdefault("requests_per_second", 20.0)
    return ScanConfig(lab_mode=True, **kw)


async def scan(app, *, cfg=None, **scanner_kw):
    with SiteServer(app) as srv, tempfile.TemporaryDirectory() as d:
        scanner = Scanner(cfg or lab_config(), lab_attested=True, store=ChallengeStore(d), **scanner_kw)
        result = await scanner.scan(srv.url("/"))
    return result, srv


class VulnerableApp(unittest.IsolatedAsyncioTestCase):
    @classmethod
    def setUpClass(cls):
        import asyncio
        cls.result, cls.server = asyncio.run(scan(apps.vulnerable_app))
        cls.rules = {f.rule_id for f in cls.result.findings}

    def test_scan_completed_and_authorised_by_lab_attestation(self):
        self.assertIn(self.result.status, (ScanStatus.COMPLETED, ScanStatus.INCOMPLETE), self.result.error)
        self.assertEqual(self.result.authorization["method"], "lab_attestation")
        self.assertTrue(self.result.lab_mode)

    def test_expected_vulnerabilities_are_detected(self):
        expected = {
            "AEG-HDR-001", "AEG-HDR-004", "AEG-HDR-005", "AEG-HDR-009",            # headers / banner
            "AEG-CKE-002", "AEG-CKE-003", "AEG-CKE-006", "AEG-CKE-007",           # cookies
            "AEG-COR-001", "AEG-COR-006",                                          # CORS reflected + credentials
            "AEG-EXP-001", "AEG-EXP-002", "AEG-EXP-003", "AEG-EXP-005", "AEG-EXP-004",
            "AEG-EXP-010", "AEG-EXP-011", "AEG-EXP-012",
            "AEG-FE-001", "AEG-FE-003", "AEG-FE-004", "AEG-FE-005", "AEG-FE-007", "AEG-FE-008",
        }
        self.assertFalse(expected - self.rules, f"missing: {sorted(expected - self.rules)}")

    def test_severity_calibration(self):
        by = {f.rule_id: f for f in self.result.findings}
        self.assertEqual(by["AEG-EXP-001"].severity, Severity.HIGH)
        env = next(f for f in self.result.findings if f.rule_id == "AEG-EXP-002")
        self.assertEqual(env.severity, Severity.CRITICAL)           # DB_PASSWORD present
        self.assertEqual(by["AEG-COR-001"].verification.value, "requires_manual_verification")
        self.assertEqual(by["AEG-HDR-001"].severity, Severity.LOW)    # a missing header is never High
        stripe = [f for f in self.result.findings if f.rule_id == "AEG-FE-003" and "Stripe" in f.title]
        self.assertTrue(stripe)
        self.assertEqual(stripe[0].verification.value, "requires_manual_verification")  # never claims the key is live

    def test_secrets_never_leave_the_process(self):
        blob = json.dumps([f.to_dict() for f in self.result.findings]) + json.dumps(self.result.audit)
        for secret in (apps.ENV_SECRET, "AKIAABCDEFGHIJKLMNOP", "sk_live_a1B2c3D4e5F6g7H8i9J0k1L2"):
            self.assertNotIn(secret, blob)
        self.assertNotIn("PHPSESSID=abc123", blob)         # cookie values are never recorded

    def test_only_safe_methods_and_no_state_changing_links(self):
        methods = {r.method for r in self.server.requests}
        self.assertLessEqual(methods, {"GET", "HEAD", "OPTIONS"})
        paths = self.server.paths()
        self.assertNotIn("/logout", paths)
        self.assertFalse([p for p in paths if p.startswith("/delete")])
        for r in self.server.requests:
            self.assertNotIn("cookie", r.headers)
            self.assertIn("Aegis-Scanner", r.headers["user-agent"])

    def test_third_party_hosts_never_contacted(self):
        self.assertTrue(all(r.host.startswith("127.0.0.1:") for r in self.server.requests))

    def test_audit_log_matches_what_the_server_saw(self):
        audited = [e for e in self.result.audit if e["event"] == "request" and "status" in e]
        self.assertEqual(len(audited), len(self.server.requests))
        self.assertEqual(self.result.stats["requests_sent"], len(self.server.requests))

    def test_limits_respected(self):
        self.assertLessEqual(self.result.stats["requests_sent"], ScanConfig().max_requests)

    def test_every_finding_is_complete_and_ids_unique(self):
        ids = [f.id for f in self.result.findings]
        self.assertEqual(len(ids), len(set(ids)))
        for f in self.result.findings:
            d = f.to_dict()
            for key in ("id", "category", "url", "severity", "confidence", "description", "impact", "remediation",
                        "verification", "finding_type", "references", "owasp", "title"):
                self.assertTrue(d[key], f"{f.rule_id}.{key}")
            self.assertTrue(f.evidence, f"{f.rule_id} has no evidence")

    def test_dedup_merges_origin_level_header_findings(self):
        csp = [f for f in self.result.findings if f.rule_id == "AEG-HDR-001"]
        self.assertEqual(len(csp), 1)

    def test_coverage_gaps_are_reported(self):
        self.assertTrue(any("not tested" in l for l in self.result.limitations))
        manual = [c for c in self.result.checks if c.status == CheckStatus.MANUAL_REQUIRED]
        self.assertGreaterEqual(len(manual), 5)         # injection, insecure design, logging ... need manual work
        na = {c.check_id for c in self.result.checks if c.status == CheckStatus.NOT_APPLICABLE}
        self.assertIn("transport.tls", na)             # custom plain-HTTP port: honest "not applicable"


class HardenedApp(unittest.IsolatedAsyncioTestCase):
    async def test_hardened_site_produces_no_findings(self):
        result, _ = await scan(apps.hardened_app)
        self.assertEqual([(f.rule_id, f.component, [e.value for e in f.evidence][:2]) for f in result.findings], [])
        self.assertEqual(result.status, ScanStatus.COMPLETED)

    async def test_spa_catch_all_does_not_trigger_exposure_false_positives(self):
        result, server = await scan(apps.spa_app)
        exposure = [f.rule_id for f in result.findings if f.rule_id.startswith("AEG-EXP") and f.rule_id != "AEG-EXP-012"]
        self.assertEqual(exposure, [])
        self.assertGreater(len(server.requests), 40)    # the probes did run
        self.assertTrue(any("200 for unknown paths" in c.detail for c in result.checks))


class Gatekeeping(unittest.IsolatedAsyncioTestCase):
    async def test_unauthorised_target_is_never_scanned(self):
        with SiteServer(apps.hardened_app) as srv, tempfile.TemporaryDirectory() as d:
            res = StaticResolver({"site.test": ["127.0.0.1"]})
            scanner = Scanner(lab_config(), resolver=res, store=ChallengeStore(d))      # no attestation, no token
            with self.assertRaises(AuthorizationError) as cm:
                await scanner.scan(f"http://site.test:{srv.port}/")
            self.assertIn("_aegis-challenge", str(cm.exception))
            paths = srv.paths()
        self.assertEqual(paths, ["/.well-known/aegis-verification.txt"])      # only the ownership probe happened

    async def test_private_target_refused_outside_lab_mode(self):
        with SiteServer(apps.hardened_app) as srv, tempfile.TemporaryDirectory() as d:
            scanner = Scanner(ScanConfig(), lab_attested=True, store=ChallengeStore(d))
            with self.assertRaises(SSRFBlocked):
                await scanner.scan(srv.url("/"))
            self.assertEqual(srv.requests, [])

    async def test_invalid_targets_rejected_before_any_network_activity(self):
        for raw in ("ftp://x.test", "http://user:pw@x.test", "", "http://2130706433/"):
            with self.subTest(raw=raw), self.assertRaises(TargetError):
                await Scanner(lab_config()).scan(raw)

    async def test_unreachable_target_yields_failed_result_not_crash(self):
        import socket
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        with tempfile.TemporaryDirectory() as d:
            result = await Scanner(lab_config(), lab_attested=True, store=ChallengeStore(d)).scan(f"http://127.0.0.1:{port}/")
        self.assertEqual(result.status, ScanStatus.FAILED)
        self.assertTrue(result.error)


if __name__ == "__main__":
    unittest.main()
