import base64
import unittest

from aegis import advisories
from aegis.models import Severity
from aegis.modules.frontend import FrontendModule, scrub_snippet
from aegis.secrets_scan import find_secrets
from tests.support.helpers import fake_ctx, find, html_page, js_page, make_client, rules_of
from tests.support.servers import SiteServer


async def run(pages, url="https://example.com/"):
    ctx = fake_ctx(url, pages=pages)
    await FrontendModule().run(ctx)
    return ctx


class Advisories(unittest.TestCase):
    def test_version_boundaries(self):
        cases = [("jquery", "1.12.4", True), ("jquery", "3.4.0", True), ("jquery", "3.4.1", True), ("jquery", "3.5.0", False),
                 ("jquery", "3.7.1", False), ("jquery-ui", "1.12.1", True), ("jquery-ui", "1.13.0", False),
                 ("bootstrap", "3.3.7", True), ("bootstrap", "3.4.1", False), ("bootstrap", "4.0.0", True),
                 ("bootstrap", "4.3.0", True), ("bootstrap", "4.3.1", False), ("bootstrap", "5.3.0", False),
                 ("lodash", "4.17.15", True), ("lodash", "4.17.21", False), ("angular", "1.7.9", True), ("angular", "1.8.0", False),
                 ("moment", "2.29.1", True), ("moment", "2.29.4", False), ("moment", "2.10.0", False), ("vue", "2.6.14", False)]
        for lib, ver, vulnerable in cases:
            with self.subTest(lib=lib, ver=ver):
                self.assertEqual(bool(advisories.advisories_for(lib, ver)), vulnerable)

    def test_eol(self):
        self.assertIsNotNone(advisories.eol_for("angular", "1.8.3"))
        self.assertIsNotNone(advisories.eol_for("vue", "2.7.16"))
        self.assertIsNone(advisories.eol_for("vue", "3.4.0"))
        self.assertIsNone(advisories.eol_for("jquery", "1.0.0"))

    def test_detection_from_urls_and_banners(self):
        cases = {"/js/jquery-3.3.1.min.js": [("jquery", "3.3.1")], "/ajax/libs/jquery/3.3.1/jquery.min.js": [("jquery", "3.3.1")],
                 "/npm/bootstrap@4.1.3/dist/js/bootstrap.min.js": [("bootstrap", "4.1.3")],
                 "/libs/jquery-ui/1.12.1/jquery-ui.min.js": [("jquery-ui", "1.12.1")],
                 "/lodash.js/4.17.4/lodash.min.js": [("lodash", "4.17.4")], "/vue@2.6.14": [("vue", "2.6.14")],
                 "/js/jquery.min.js": [], "/js/vue-router-3.0.0.js": [], "/static/app.12.4.js": []}
        for path, expected in cases.items():
            with self.subTest(path=path):
                self.assertEqual(advisories.libs_from_url(path), expected)
        self.assertEqual(advisories.libs_from_banner("/*! jQuery v3.3.1 | (c) JS Foundation */"), [("jquery", "3.3.1")])
        self.assertEqual(advisories.libs_from_banner("/** AngularJS v1.5.8 */"), [("angular", "1.5.8")])


class SecretScanning(unittest.TestCase):
    def kinds(self, text):
        return {h.kind for h in find_secrets(text)}

    def test_true_positives(self):
        self.assertIn("AWS access key ID", self.kinds('k="AKIAIOSFODNN7EXAMPLE"'))
        self.assertIn("GitHub token", self.kinds("t='ghp_" + "a1B2c3D4" * 5 + "'"))
        self.assertIn("Stripe live secret key", self.kinds("sk_live_" + "a1B2c3D4e5F6g7H8i9J0k1L2"))
        self.assertIn("Slack token", self.kinds("xoxb-123456789012-abcdefghijkl"))
        self.assertIn("Private key", self.kinds("-----BEGIN RSA PRIVATE KEY-----\nMIIE..."))
        self.assertIn("JSON Web Token", self.kinds("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijklmnop"))
        self.assertTrue(any("apikey" in k.lower() or "api" in k.lower() for k in self.kinds('apiKey: "Zq8x1Lm0Pw4Rt7Vb3Nc9"')))

    def test_false_positive_controls(self):
        benign = [
            'pk_live_' + "a1B2c3D4e5F6g7H8i9J0k1L2",                                  # publishable key is meant to be public
            'password: "changeme"', 'apiKey: "your_api_key_here"', 'secret: "xxxxxxxxxxxxxxxx"',
            'password: process.env.PASSWORD', 'api_key: "${API_KEY}"', 'token: "{{ token }}"',
            'var passwordLabel = "Enter your password here, please"', 'secret = "aaaaaaaaaaaaaaaaaaaa"',
            'authToken: "https://example.com/some/long/path/value"', 'Authorization: "Bearer " + token',
            'className="password-field-container"', 'const apiKeyHeader = "X-Api-Key"',
        ]
        for text in benign:
            with self.subTest(text=text):
                self.assertEqual(find_secrets(text), [], text)

    def test_redaction_and_dedupe(self):
        text = 'a="AKIAIOSFODNN7EXAMPLE"; b="AKIAIOSFODNN7EXAMPLE"'
        hits = find_secrets(text)
        self.assertEqual(len(hits), 1)
        self.assertNotIn("IOSFODNN7EXAMPLE", hits[0].redacted)
        self.assertEqual(hits[0].line, 1)
        self.assertEqual(find_secrets("-----BEGIN PRIVATE KEY-----\nAAAA")[0].redacted, "[private key block]")

    def test_hit_cap(self):
        text = "\n".join(f'k{i}="AKIA{i:016d}"'.replace("0", "A") for i in range(100))
        self.assertLessEqual(len(find_secrets(text, max_hits=5)), 5)


class FrontendOffline(unittest.IsolatedAsyncioTestCase):
    async def test_sri_rules(self):
        body = ('<script src="https://cdn.other.test/a.js"></script>'
                '<script src="https://cdn.other.test/b.js" integrity="sha384-x" crossorigin></script>'
                '<script src="/local.js"></script><script src="https://example.com/also-local.js"></script>'
                '<link rel="stylesheet" href="https://fonts.googleapis.com/css?family=Roboto">'
                '<link rel="stylesheet" href="https://cdn.other.test/c.css">')
        ctx = await run([html_page("https://example.com/", body)])
        comps = sorted(f.component for f in find(ctx, "AEG-FE-005"))
        self.assertEqual(comps, ["https://cdn.other.test/a.js", "https://cdn.other.test/c.css"])

    async def test_mixed_content(self):
        body = ('<script src="http://x.test/a.js"></script><img src="http://x.test/i.png"><img src="//x.test/j.png">'
                '<iframe src="http://x.test/f"></iframe><a href="http://x.test/link">not mixed</a>')
        ctx = await run([html_page("https://example.com/", body)])
        sev = {f.component: f.severity for f in find(ctx, "AEG-FE-006")}
        self.assertEqual(sev, {"http://x.test/a.js": Severity.MEDIUM, "http://x.test/i.png": Severity.LOW,
                               "http://x.test/f": Severity.MEDIUM})
        ctx = await run([html_page("http://example.com/", body)], url="http://example.com/")
        self.assertEqual(find(ctx, "AEG-FE-006"), [])

    async def test_form_rules(self):
        pw = '<form action="/login" method="post"><input type="password" name="p"></form>'
        self.assertEqual(rules_of(await run([html_page("http://example.com/", pw)], "http://example.com/")), ["AEG-FE-007"])
        self.assertEqual(rules_of(await run([html_page("https://example.com/", pw)])), [])
        bad = '<form action="http://example.com/login" method="post"><input type="password" name="p"></form>'
        f = find(await run([html_page("https://example.com/", bad)]), "AEG-FE-007")
        self.assertEqual(f[0].severity, Severity.HIGH)
        get = '<form action="/login" method="get"><input type="password" name="p"></form>'
        self.assertEqual(rules_of(await run([html_page("https://example.com/", get)])), ["AEG-FE-007"])
        plain = '<form action="http://example.com/search"><input type="text" name="q"></form>'
        f = find(await run([html_page("https://example.com/", plain)]), "AEG-FE-007")
        self.assertEqual(f[0].severity, Severity.MEDIUM)
        self.assertEqual(rules_of(await run([html_page("https://example.com/", '<form action="/s"><input name="q"></form>')])), [])
        loose = '<input type="password" name="p">'
        self.assertEqual(rules_of(await run([html_page("http://example.com/", loose)], "http://example.com/")), ["AEG-FE-007"])

    async def test_vulnerable_library_findings(self):
        ctx = await run([html_page("https://example.com/", '<script src="/js/jquery-3.3.1.min.js"></script>'
                                   '<script src="/ajax/libs/angular.js/1.5.8/angular.min.js"></script>'),
                         js_page("https://example.com/js/lodash.min.js", "/** lodash 4.17.4 */ var x;")])
        by = {f.component: f for f in find(ctx, "AEG-FE-001")}
        self.assertEqual(set(by), {"jquery 3.3.1", "angular 1.5.8", "lodash 4.17.4"})
        self.assertEqual(by["lodash 4.17.4"].severity, Severity.HIGH)
        self.assertEqual(by["lodash 4.17.4"].confidence.value, "high")        # banner
        self.assertEqual(by["jquery 3.3.1"].confidence.value, "medium")      # URL only
        self.assertEqual(by["jquery 3.3.1"].finding_type.value, "potential_vulnerability")
        self.assertIn("CVE-2019-11358", " ".join(e.label for e in by["jquery 3.3.1"].evidence))
        self.assertEqual(len(find(ctx, "AEG-FE-002")), 1)                     # AngularJS EOL
        ctx = await run([html_page("https://example.com/", '<script src="/js/jquery-3.7.1.min.js"></script>')])
        self.assertEqual(rules_of(ctx), [])

    async def test_secrets_reported_redacted_and_never_confirmed_live(self):
        js = 'var s="sk_live_a1B2c3D4e5F6g7H8i9J0k1L2"; var k="-----BEGIN RSA PRIVATE KEY-----";'
        ctx = await run([html_page("https://example.com/", "<html></html>"), js_page("https://example.com/a.js", js)])
        by = {f.component: f for f in find(ctx, "AEG-FE-003")}
        self.assertEqual(by["Private key"].verification.value, "confirmed")
        self.assertEqual(by["Stripe live secret key"].verification.value, "requires_manual_verification")
        blob = " ".join(e.value for f in ctx.findings for e in f.evidence)
        self.assertNotIn("a1B2c3D4e5F6g7H8i9J0k1L2", blob)

    async def test_dom_sink_heuristic(self):
        risky = 'var h = location.hash.substring(1); document.getElementById("o").innerHTML = location.hash;'
        safe = 'el.innerHTML = "<b>static</b>"; var t = setTimeout(fn, 10);'
        far = "el.innerHTML = x;" + ("// padding\n" * 60) + "var q = location.search;"
        self.assertEqual(rules_of(await run([html_page("https://example.com/", "x"), js_page("https://example.com/app.js", risky)])), ["AEG-FE-008"])
        self.assertEqual(rules_of(await run([html_page("https://example.com/", "x"), js_page("https://example.com/app.js", safe)])), [])
        self.assertEqual(rules_of(await run([html_page("https://example.com/", "x"), js_page("https://example.com/app.js", far)])), [])
        self.assertEqual(rules_of(await run([html_page("https://example.com/", "x"), js_page("https://example.com/jquery.min.js", risky)])), [])
        inline = f"<script>{risky}</script>"
        self.assertEqual(rules_of(await run([html_page("https://example.com/", inline)])), ["AEG-FE-008"])

    async def test_dom_finding_is_low_confidence_manual(self):
        ctx = await run([html_page("https://example.com/", "x"), js_page("https://example.com/app.js", "d.write(location.hash)")])
        self.assertEqual(rules_of(ctx), [])           # `d.write` is not document.write: no false positive on look-alikes
        ctx = await run([html_page("https://example.com/", "x"), js_page("https://example.com/app.js", "document.write(location.hash)")])
        f = find(ctx, "AEG-FE-008")[0]
        self.assertEqual((f.confidence.value, f.verification.value, f.severity), ("low", "requires_manual_verification", Severity.LOW))

    def test_snippets_never_expose_literals(self):
        out = scrub_snippet('var k = "AKIAIOSFODNN7EXAMPLE"; x.innerHTML = location.hash; t=\'sk_live_abcdefghijklmnopqrstuvwx\'; z=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123')
        for leak in ("AKIAIOSFODNN7EXAMPLE", "sk_live_abc", "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123"):
            self.assertNotIn(leak, out)
        self.assertIn("innerHTML", out)


class SourceMaps(unittest.IsolatedAsyncioTestCase):
    async def run_maps(self, app, js_body, js_path="/static/app.js"):
        with SiteServer(app) as srv:
            client, _, _ = make_client(srv.url("/"))
            ctx = fake_ctx(srv.url("/"), client=client, pages=[html_page(srv.url("/"), "<html></html>"), js_page(srv.url(js_path), js_body)])
            await FrontendModule().run(ctx)
        return ctx, srv

    async def test_referenced_map_is_found_and_depth_classified(self):
        m = '{"version":3,"sources":["a.ts"],"sourcesContent":["code"],"mappings":""}'
        ctx, srv = await self.run_maps(lambda r: (200, [("Content-Type", "application/json")], m) if r.path.endswith(".map") else (404, [], ""),
                                       "var a=1;\n//# sourceMappingURL=app.js.map")
        f = find(ctx, "AEG-FE-004")
        self.assertEqual((len(f), f[0].severity), (1, Severity.MEDIUM))
        self.assertIn("/static/app.js.map", srv.paths())

    async def test_conventional_map_path_without_comment(self):
        m = '{"version":3,"sources":["a.ts"],"mappings":""}'
        ctx, _ = await self.run_maps(lambda r: (200, [], m) if r.path.endswith(".map") else (404, [], ""), "var a=1;")
        self.assertEqual(find(ctx, "AEG-FE-004")[0].severity, Severity.LOW)

    async def test_spa_returning_html_for_map_urls_is_not_a_hit(self):
        ctx, _ = await self.run_maps(lambda r: (200, [("Content-Type", "text/html")], "<html>app shell</html>"), "var a=1;\n//# sourceMappingURL=app.js.map")
        self.assertEqual(find(ctx, "AEG-FE-004"), [])

    async def test_out_of_scope_map_urls_are_not_requested(self):
        ctx, srv = await self.run_maps(lambda r: (404, [], ""), "var a=1;\n//# sourceMappingURL=https://evil.test/app.js.map")
        self.assertEqual(find(ctx, "AEG-FE-004"), [])
        self.assertNotIn("evil.test", " ".join(r.host for r in srv.requests))

    async def test_inline_data_uri_map(self):
        payload = base64.b64encode(b'{"version":3,"sources":["a"],"sourcesContent":["x"]}').decode()
        ctx, _ = await self.run_maps(lambda r: (404, [], ""), f"var a=1;\n//# sourceMappingURL=data:application/json;base64,{payload}")
        self.assertEqual(find(ctx, "AEG-FE-004")[0].severity, Severity.MEDIUM)

    async def test_map_request_is_size_capped(self):
        big = '{"version":3,"sources":["a"],"mappings":"' + "A" * 5_000_000 + '"}'
        ctx, srv = await self.run_maps(lambda r: (200, [], big) if r.path.endswith(".map") else (404, [], ""), "var a=1;")
        f = find(ctx, "AEG-FE-004")[0]
        self.assertLessEqual(int(next(e.value for e in f.evidence if e.label == "Bytes inspected")), 16_384)


if __name__ == "__main__":
    unittest.main()
