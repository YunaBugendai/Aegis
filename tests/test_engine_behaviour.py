import asyncio
import tempfile
import unittest

from aegis.auth import ChallengeStore
from aegis.config import ScanConfig
from aegis.engine import Scanner
from aegis.models import CheckStatus, Evidence, ScanStatus
from aegis.modules.base import DetectionModule, discover_modules, register, unregister
from tests.support import apps
from tests.support.servers import SiteServer


def cfg(**kw):
    kw.setdefault("requests_per_second", 20.0)
    kw.setdefault("probe_well_known_paths", False)
    return ScanConfig(lab_mode=True, **kw)


async def scan_with(modules, app=apps.hardened_app, config=None, hook=None):
    with SiteServer(app) as srv, tempfile.TemporaryDirectory() as d:
        scanner = Scanner(config or cfg(), lab_attested=True, store=ChallengeStore(d), modules=modules)
        if hook:
            hook(scanner)
        return await scanner.scan(srv.url("/")), srv


class Extensibility(unittest.IsolatedAsyncioTestCase):
    async def test_new_module_needs_no_engine_changes(self):
        @register
        class TitleModule(DetectionModule):
            id, name, description = "title_probe", "Title probe", "demo plugin"

            async def run(self, ctx):
                titles = [p.url for p in ctx.html_pages()]
                self.find(ctx, "AEG-HDR-006", ctx.target.url, evidence=[Evidence.of("pages", len(titles))], scope="plugin")
                self.check(ctx, "title.ok", "Title probe", CheckStatus.COMPLETED, "ran")

        try:
            self.assertIn("title_probe", discover_modules())
            result, _ = await scan_with(list(discover_modules().values()))
            self.assertTrue(any(f.module == "title_probe" for f in result.findings))
            self.assertTrue(any(c.check_id == "title.ok" for c in result.checks))
            off, _ = await scan_with(list(discover_modules().values()), config=cfg(disabled_modules=frozenset({"title_probe"})))
            self.assertFalse(any(f.module == "title_probe" for f in off.findings))
            self.assertTrue(any(c.check_id == "title_probe.disabled" and c.status == CheckStatus.SKIPPED for c in off.checks))
        finally:
            unregister("title_probe")

    def test_registration_rules(self):
        with self.assertRaises(TypeError):
            @register
            class Bad(DetectionModule):                 # missing id/name/description
                async def run(self, ctx):
                    pass

        @register
        class A(DetectionModule):
            id, name, description = "dup_a", "A", "A"

            async def run(self, ctx):
                pass

        try:
            with self.assertRaises(ValueError):
                @register
                class B(DetectionModule):
                    id, name, description = "dup_a", "B", "B"

                    async def run(self, ctx):
                        pass
        finally:
            unregister("dup_a")

    def test_builtin_modules_registered_in_a_stable_order(self):
        self.assertEqual(list(discover_modules()), ["transport", "http_headers", "cookies", "cors", "dns", "exposure", "frontend"])

    async def test_enabled_modules_filter(self):
        result, srv = await scan_with(None, config=cfg(enabled_modules=frozenset({"cookies"})))
        skipped = {c.check_id.split(".")[0] for c in result.checks if c.status == CheckStatus.SKIPPED and c.check_id.endswith(".disabled")}
        self.assertEqual(skipped, {"transport", "http_headers", "cors", "dns", "exposure", "frontend"})


class Resilience(unittest.IsolatedAsyncioTestCase):
    async def test_failing_module_is_reported_and_does_not_stop_others(self):
        class Boom(DetectionModule):
            id, name, description = "boom", "Boom", "always fails"

            async def run(self, ctx):
                raise RuntimeError("kaboom")

        class Fine(DetectionModule):
            id, name, description = "fine", "Fine", "works"

            async def run(self, ctx):
                self.find(ctx, "AEG-HDR-006", ctx.target.url, evidence=[Evidence.of("x", 1)])

        result, _ = await scan_with([Boom, Fine])
        failed = [c for c in result.checks if c.status == CheckStatus.FAILED]
        self.assertEqual([c.module for c in failed], ["boom"])
        self.assertIn("kaboom", failed[0].detail)                         # errors are never silent
        self.assertTrue(any(f.module == "fine" for f in result.findings))
        self.assertEqual(result.status, ScanStatus.INCOMPLETE)
        self.assertTrue(any(e["event"] == "module_failed" for e in result.audit))

    async def test_cancellation_returns_a_partial_result(self):
        class Canceller(DetectionModule):
            id, name, description = "canceller", "Canceller", "cancels mid-scan"

            async def run(self, ctx):
                self.find(ctx, "AEG-HDR-006", ctx.target.url, evidence=[Evidence.of("x", 1)])
                ctx.cancel.cancel()
                ctx.cancel.raise_if_cancelled()

        result, _ = await scan_with([Canceller], hook=None)
        self.assertEqual(result.status, ScanStatus.CANCELLED)
        self.assertEqual(result.error, "cancelled by operator")
        self.assertTrue(result.findings)                                   # what was found before cancelling is kept

    async def test_operator_cancel_before_start_of_modules(self):
        with SiteServer(apps.hardened_app) as srv, tempfile.TemporaryDirectory() as d:
            scanner = Scanner(cfg(), lab_attested=True, store=ChallengeStore(d))
            task = asyncio.create_task(scanner.scan(srv.url("/")))
            await asyncio.sleep(0)             # let it start
            scanner.cancel()
            result = await task
        self.assertEqual(result.status, ScanStatus.CANCELLED)

    async def test_request_budget_exhaustion_is_reported(self):
        result, srv = await scan_with(None, app=apps.vulnerable_app, config=cfg(max_requests=12, probe_well_known_paths=True))
        self.assertEqual(len(srv.requests), 12)
        self.assertEqual(result.status, ScanStatus.INCOMPLETE)
        self.assertTrue(result.stats["budget_exhausted"])
        self.assertTrue(any("budget" in l.lower() for l in result.limitations) or any("budget" in c.detail for c in result.checks))

    async def test_overall_time_limit(self):
        class Slow(DetectionModule):
            id, name, description = "slow", "Slow", "sleeps"

            async def run(self, ctx):
                await asyncio.sleep(30)

        result, _ = await scan_with([Slow], config=cfg(scan_timeout=1.0))
        self.assertEqual(result.status, ScanStatus.CANCELLED)
        self.assertIn("time limit", result.error)
        self.assertTrue(any("time limit" in l for l in result.limitations))

    async def test_unverifiable_tls_downgrades_trust_and_says_so(self):
        # exercised end-to-end in test_tls_pipeline; here we only check the static wording exists
        from aegis.engine import STATIC_LIMITATIONS
        self.assertTrue(any("not proof" in l for l in STATIC_LIMITATIONS))
        self.assertTrue(any("No attack payloads" in l for l in STATIC_LIMITATIONS))


class TlsPipeline(unittest.IsolatedAsyncioTestCase):
    async def test_self_signed_site_is_scanned_with_an_explicit_trust_caveat(self):
        from pathlib import Path
        from tests.support import pki
        from tests.support.resolvers import StaticResolver
        with tempfile.TemporaryDirectory() as d:
            ca = pki.make_ca()
            key, cert = pki.issue(ca, "site.test", ["site.test"], self_signed=True)
            pair = pki.write_pem(Path(d), "s", key, cert)
            with SiteServer(apps.hardened_app, tls=pair) as srv:
                res = StaticResolver({"site.test": ["127.0.0.1"]})
                scanner = Scanner(cfg(), lab_attested=True, store=ChallengeStore(d), resolver=res)
                result = await scanner.scan(f"https://site.test:{srv.port}/")
        rules = {f.rule_id for f in result.findings}
        self.assertIn("AEG-TLS-005", rules)
        self.assertTrue(any("not authenticated" in l for l in result.limitations))
        self.assertTrue(any(e["event"] == "tls_verification_disabled" for e in result.audit))
        self.assertGreater(result.stats["pages_fetched"], 0)


if __name__ == "__main__":
    unittest.main()
