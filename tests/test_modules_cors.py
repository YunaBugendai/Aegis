import tempfile
import unittest
from pathlib import Path

from aegis.models import Severity
from aegis.modules.cors import PROBE_ORIGIN, CorsModule
from tests.support import pki
from tests.support.helpers import fake_ctx, find, make_client, rules_of
from tests.support.resolvers import StaticResolver
from tests.support.servers import SiteServer

HOST = "site.test"


def cors_app(policy, *, path_prefix=""):
    """policy(origin, method, req) -> list of headers to add."""
    def app(req):
        hdrs = [("Content-Type", "text/html")] + policy(req.headers.get("origin"), req.method, req)
        return (204 if req.method == "OPTIONS" else 200), hdrs, "" if req.method == "OPTIONS" else "<html>ok</html>"
    return app


async def run(app, *, tls=None, ca_file=None, limit=4, extra_pages=()):
    with SiteServer(app, tls=tls) as srv:
        scheme = "https" if tls else "http"
        url = f"{scheme}://{HOST}:{srv.port}/"
        client, _, _ = make_client(url, resolver=StaticResolver({HOST: ["127.0.0.1"]}), ca_file=ca_file, cors_probe_limit=limit)
        ctx = fake_ctx(url, client=client)
        await CorsModule().run(ctx)
    return ctx, srv


class CorsDetection(unittest.IsolatedAsyncioTestCase):
    async def test_reflected_origin_with_credentials_is_high_but_needs_manual_verification(self):
        ctx, _ = await run(cors_app(lambda o, m, r: [("Access-Control-Allow-Origin", o), ("Access-Control-Allow-Credentials", "true")] if o else []))
        f = find(ctx, "AEG-COR-001")[0]
        self.assertEqual((f.severity, f.verification.value, f.finding_type.value), (Severity.HIGH, "requires_manual_verification", "potential_vulnerability"))
        self.assertIn("AEG-COR-002", rules_of(ctx))          # null origin reflected too
        self.assertIn("AEG-COR-006", rules_of(ctx))          # no Vary: Origin
        self.assertNotIn("AEG-COR-005", rules_of(ctx))       # prefix/suffix are subsumed by the arbitrary-origin finding

    async def test_reflection_without_credentials_is_low(self):
        ctx, _ = await run(cors_app(lambda o, m, r: [("Access-Control-Allow-Origin", o), ("Vary", "Origin")] if o else []))
        self.assertEqual(set(rules_of(ctx)), {"AEG-COR-003"})          # arbitrary + null origin, never credentialed
        self.assertEqual(find(ctx, "AEG-COR-003")[0].severity, Severity.LOW)
        self.assertNotIn("AEG-COR-001", rules_of(ctx))
        self.assertNotIn("AEG-COR-006", rules_of(ctx))       # Vary present

    async def test_wildcard_cases(self):
        ctx, _ = await run(cors_app(lambda o, m, r: [("Access-Control-Allow-Origin", "*"), ("Access-Control-Allow-Credentials", "true")]))
        self.assertEqual(rules_of(ctx), ["AEG-COR-004"])
        ctx, _ = await run(cors_app(lambda o, m, r: [("Access-Control-Allow-Origin", "*")]))
        self.assertEqual(rules_of(ctx), [])                  # public wildcard on an HTML page: not reported

    async def test_exact_allow_list_is_clean(self):
        ctx, _ = await run(cors_app(lambda o, m, r: [("Vary", "Origin")] + ([("Access-Control-Allow-Origin", o), ("Access-Control-Allow-Credentials", "true")] if o == "https://app.test" else [])))
        self.assertEqual(rules_of(ctx), [])

    async def test_prefix_and_suffix_matching_flaws(self):
        starts = cors_app(lambda o, m, r: [("Access-Control-Allow-Origin", o), ("Access-Control-Allow-Credentials", "true"), ("Vary", "Origin")]
                          if o and o.startswith(f"https://{HOST}") else [])
        ctx, _ = await run(starts)
        f = find(ctx, "AEG-COR-005")
        self.assertEqual(len(f), 1)
        self.assertEqual((f[0].severity, "prefix" in f[0].component), (Severity.HIGH, True))
        ends = cors_app(lambda o, m, r: [("Access-Control-Allow-Origin", o), ("Vary", "Origin")] if o and o.endswith(HOST) else [])
        ctx, _ = await run(ends)
        f = find(ctx, "AEG-COR-005")
        self.assertEqual((len(f), f[0].severity, "suffix" in f[0].component), (1, Severity.MEDIUM, True))

    async def test_api_like_wildcard_is_informational(self):
        def app(req):
            return 200, [("Content-Type", "application/json"), ("Access-Control-Allow-Origin", "*")], "{}"
        with SiteServer(app) as srv:
            url = f"http://{HOST}:{srv.port}/api/users"
            client, _, _ = make_client(url, resolver=StaticResolver({HOST: ["127.0.0.1"]}))
            ctx = fake_ctx(url, client=client)
            await CorsModule().run(ctx)
        self.assertEqual(rules_of(ctx), ["AEG-COR-008"])
        self.assertEqual(find(ctx, "AEG-COR-008")[0].severity, Severity.INFO)

    async def test_permissive_preflight(self):
        def policy(o, m, r):
            if m == "OPTIONS" and o:
                return [("Access-Control-Allow-Origin", o), ("Access-Control-Allow-Methods", "GET, PUT, DELETE"),
                        ("Access-Control-Allow-Headers", r.headers.get("access-control-request-headers", ""))]
            return []
        ctx, _ = await run(cors_app(policy))
        self.assertEqual(rules_of(ctx), ["AEG-COR-007"])
        def strict(o, m, r):
            return [("Access-Control-Allow-Origin", "https://app.test"), ("Access-Control-Allow-Methods", "GET")] if m == "OPTIONS" else []
        ctx, _ = await run(cors_app(strict))
        self.assertEqual(rules_of(ctx), [])

    async def test_https_site_trusting_its_own_http_origin(self):
        with tempfile.TemporaryDirectory() as d:
            ca = pki.make_ca()
            key, cert = pki.issue(ca, HOST, [HOST])
            pair = pki.write_pem(Path(d), "s", key, cert)
            ca_file = pki.write_ca(Path(d), ca)
            holder = {}

            def policy(o, m, r):
                return [("Access-Control-Allow-Origin", o), ("Vary", "Origin")] if o == holder["http_origin"] else []

            app = cors_app(policy)
            with SiteServer(app, tls=pair) as srv:
                holder["http_origin"] = f"http://{HOST}:{srv.port}"
                url = f"https://{HOST}:{srv.port}/"
                client, _, _ = make_client(url, resolver=StaticResolver({HOST: ["127.0.0.1"]}), ca_file=ca_file)
                ctx = fake_ctx(url, client=client)
                await CorsModule().run(ctx)
        self.assertEqual(rules_of(ctx), ["AEG-COR-009"])


class CorsSafety(unittest.IsolatedAsyncioTestCase):
    async def test_only_inert_origins_and_safe_methods_are_sent(self):
        ctx, srv = await run(cors_app(lambda o, m, r: []))
        allowed = {PROBE_ORIGIN, "null", f"https://{HOST}.aegis-cors-probe.invalid", f"https://aegis-cors-probe-{HOST}", None}
        for r in srv.requests:
            self.assertIn(r.headers.get("origin"), allowed)
            self.assertIn(r.method, ("GET", "OPTIONS"))
        origins = [r.headers.get("origin") for r in srv.requests if r.headers.get("origin")]
        self.assertTrue(all(o == "null" or ".invalid" in o or "aegis-cors-probe" in o for o in origins))
        pre = [r for r in srv.requests if r.method == "OPTIONS"]
        self.assertEqual(len(pre), 1)
        self.assertEqual(pre[0].headers["access-control-request-method"], "PUT")     # a *request*, PUT is never actually sent
        self.assertNotIn("PUT", {r.method for r in srv.requests})

    async def test_request_volume_is_bounded_by_probe_limit(self):
        ctx, srv = await run(cors_app(lambda o, m, r: []), limit=1)
        self.assertLessEqual(len(srv.requests), 6)

    async def test_disabled_by_configuration(self):
        ctx, srv = await run(cors_app(lambda o, m, r: []), limit=0)
        self.assertEqual(srv.requests, [])
        self.assertEqual(ctx.checks[0].status.value, "skipped")

    async def test_ip_literal_targets_skip_hostname_derived_origins(self):
        with SiteServer(cors_app(lambda o, m, r: [])) as srv:
            client, _, _ = make_client(srv.url("/"))
            ctx = fake_ctx(srv.url("/"), client=client)
            await CorsModule().run(ctx)
        self.assertFalse([r for r in srv.requests if "aegis-cors-probe-" in (r.headers.get("origin") or "")])


if __name__ == "__main__":
    unittest.main()
