import unittest

from aegis.httpclient import RedirectHop
from aegis.models import Severity
from aegis.modules.cookies import CookieModule, parse_set_cookie
from aegis.modules.http_headers import HttpHeadersModule, csp_weaknesses, parse_csp
from tests.support.helpers import fake_ctx, fake_resp, find, html_page, rules_of

GOOD = [("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"), ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"), ("Permissions-Policy", "camera=()")]


async def headers_ctx(pages, responses=()):
    ctx = fake_ctx(pages=pages, responses=responses)
    await HttpHeadersModule().run(ctx)
    return ctx


class CspParsing(unittest.TestCase):
    def weak(self, policy):
        return csp_weaknesses(parse_csp(policy))

    def test_weak_policies(self):
        self.assertTrue(self.weak("script-src 'self' 'unsafe-inline'"))
        self.assertTrue(self.weak("default-src 'self' 'unsafe-eval'"))
        self.assertTrue(self.weak("script-src *"))
        self.assertTrue(self.weak("script-src https:"))
        self.assertTrue(self.weak("script-src 'self' data:"))
        self.assertTrue(self.weak("script-src http://cdn.example.com"))

    def test_strong_or_irrelevant_policies_are_not_flagged(self):
        self.assertEqual(self.weak("script-src 'self' 'nonce-abc' 'unsafe-inline'"), [])     # nonce neutralises unsafe-inline
        self.assertEqual(self.weak("script-src 'self' 'sha256-xyz' 'unsafe-inline'"), [])
        self.assertEqual(self.weak("script-src 'strict-dynamic' 'nonce-a' https: http:"), [])  # ignored under strict-dynamic
        self.assertEqual(self.weak("frame-ancestors 'none'"), [])                              # purpose-built CSP
        self.assertEqual(self.weak("default-src 'self'"), [])
        self.assertEqual(self.weak("style-src 'unsafe-inline'; script-src 'self'"), [])       # unsafe-inline only for styles

    def test_first_directive_wins_and_case_insensitive(self):
        d = parse_csp("Script-Src 'self'; script-src *")
        self.assertEqual(d["script-src"], ["'self'"])


class HeaderModule(unittest.IsolatedAsyncioTestCase):
    async def test_clean_site_has_no_findings(self):
        ctx = await headers_ctx([html_page("https://example.com/", headers=GOOD)])
        self.assertEqual(rules_of(ctx), [])

    async def test_missing_headers_reported_with_calibrated_severity(self):
        ctx = await headers_ctx([html_page("https://example.com/")])
        self.assertEqual(rules_of(ctx), ["AEG-HDR-001", "AEG-HDR-004", "AEG-HDR-005", "AEG-HDR-006", "AEG-HDR-007"])
        self.assertTrue(all(f.severity.rank <= Severity.LOW.rank for f in ctx.findings))   # never Medium+ for absence
        self.assertEqual(find(ctx, "AEG-HDR-004")[0].verification.value, "requires_manual_verification")

    async def test_csp_variants(self):
        base = [h for h in GOOD if h[0] != "Content-Security-Policy"] + [("X-Frame-Options", "DENY")]
        cases = {
            "weak": ([("Content-Security-Policy", "script-src 'unsafe-inline'")], ["AEG-HDR-002"]),
            "report-only": ([("Content-Security-Policy-Report-Only", "default-src 'self'")], ["AEG-HDR-003"]),
            "none": ([], ["AEG-HDR-001"]),
            "ok": ([("Content-Security-Policy", "default-src 'self'")], []),
        }
        for name, (extra, expected) in cases.items():
            with self.subTest(name):
                ctx = await headers_ctx([html_page("https://example.com/", headers=base + extra)])
                self.assertEqual(rules_of(ctx), expected)

    async def test_meta_csp_counts_as_a_policy(self):
        body = '<html><head><meta http-equiv="Content-Security-Policy" content="default-src \'self\'"></head></html>'
        ctx = await headers_ctx([html_page("https://example.com/", body, headers=[h for h in GOOD if h[0] != "Content-Security-Policy"] + [("X-Frame-Options", "DENY")])])
        self.assertNotIn("AEG-HDR-001", rules_of(ctx))

    async def test_framing_protection_variants(self):
        no_xfo = [h for h in GOOD if h[0] != "Content-Security-Policy"] + [("Content-Security-Policy", "default-src 'self'")]
        for xfo, expect in (("DENY", False), ("sameorigin", False), ("ALLOW-FROM https://x", True), ("", True)):
            with self.subTest(xfo=xfo):
                h = no_xfo + ([("X-Frame-Options", xfo)] if xfo else [])
                ctx = await headers_ctx([html_page("https://example.com/", headers=h)])
                self.assertEqual("AEG-HDR-004" in rules_of(ctx), expect)

    async def test_referrer_and_xss_protection_rules(self):
        h = [x for x in GOOD if x[0] != "Referrer-Policy"] + [("Referrer-Policy", "unsafe-url"), ("X-XSS-Protection", "1")]
        ctx = await headers_ctx([html_page("https://example.com/", headers=h)])
        self.assertEqual(find(ctx, "AEG-HDR-006")[0].severity, Severity.LOW)
        self.assertIn("AEG-HDR-011", rules_of(ctx))
        h2 = GOOD + [("X-XSS-Protection", "1; mode=block")]
        self.assertNotIn("AEG-HDR-011", rules_of(await headers_ctx([html_page("https://example.com/", headers=h2)])))

    async def test_non_html_and_error_responses_are_not_judged_as_documents(self):
        ctx = await headers_ctx([html_page("https://example.com/", headers=GOOD), html_page("https://example.com/missing", status=404)])
        self.assertEqual(rules_of(ctx), [])

    async def test_cache_control_heuristic(self):
        sess = [("Set-Cookie", "sessionid=abc; Secure; HttpOnly; SameSite=Lax")]
        ctx = await headers_ctx([html_page("https://example.com/", headers=GOOD + sess)])
        self.assertIn("AEG-HDR-008", rules_of(ctx))
        ctx = await headers_ctx([html_page("https://example.com/", headers=GOOD + sess + [("Cache-Control", "no-store")])])
        self.assertNotIn("AEG-HDR-008", rules_of(ctx))
        ctx = await headers_ctx([html_page("https://example.com/about", headers=GOOD)])           # plain public page
        self.assertNotIn("AEG-HDR-008", rules_of(ctx))
        ctx = await headers_ctx([html_page("https://example.com/account/settings", headers=GOOD)])
        self.assertEqual(find(ctx, "AEG-HDR-008")[0].confidence.value, "low")

    async def test_server_disclosure_noise_control(self):
        r = lambda *h: fake_resp("https://example.com/a", headers=list(h))
        ctx = await headers_ctx([html_page("https://example.com/", headers=GOOD)], [r(("Server", "nginx"))])
        self.assertEqual(rules_of(ctx), [])                                         # bare product name: not reported
        ctx = await headers_ctx([html_page("https://example.com/", headers=GOOD)], [r(("Server", "nginx/1.18.0")), r(("Server", "nginx/1.18.0"))])
        self.assertEqual(len(find(ctx, "AEG-HDR-009")), 1)                           # once per origin/header
        ctx = await headers_ctx([html_page("https://example.com/", headers=GOOD)], [r(("X-Powered-By", "Express"))])
        self.assertEqual(find(ctx, "AEG-HDR-009")[0].severity, Severity.INFO)

    async def test_blocked_redirects_are_reported(self):
        down = fake_resp("https://example.com/a", 302, blocked=RedirectHop("https://example.com/a", 302, "http://example.com/", False, "https to http downgrade is never followed"))
        out = fake_resp("https://example.com/b", 302, blocked=RedirectHop("https://example.com/b", 302, "https://other.com/", False, "host 'other.com' is outside the authorized scope"))
        ctx = await headers_ctx([html_page("https://example.com/", headers=GOOD)], [down, out])
        self.assertEqual(find(ctx, "AEG-HDR-010")[0].severity, Severity.MEDIUM)
        self.assertEqual(find(ctx, "AEG-HDR-012")[0].component, "other.com")


class CookieParsing(unittest.TestCase):
    def test_parse(self):
        c = parse_set_cookie("sid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=60")
        self.assertEqual((c.name, c.attrs["samesite"], c.attrs["secure"], c.attrs["max-age"]), ("sid", "Lax", True, "60"))

    def test_malformed_cookies_are_ignored(self):
        for raw in ("", "novalue", "=x", "bad name=1", "a b=c", ";;;"):
            self.assertIsNone(parse_set_cookie(raw), raw)

    def test_describe_never_contains_the_value(self):
        c = parse_set_cookie("token=SUPERSECRETVALUE; Secure")
        self.assertNotIn("SUPERSECRETVALUE", c.describe())


class CookieModuleTests(unittest.IsolatedAsyncioTestCase):
    async def run_cookies(self, *set_cookies, url="https://example.com/"):
        ctx = fake_ctx(pages=[html_page(url, headers=[("Set-Cookie", c) for c in set_cookies])])
        await CookieModule().run(ctx)
        return ctx

    async def test_session_cookie_without_flags(self):
        ctx = await self.run_cookies("sessionid=abc; Path=/")
        self.assertEqual(rules_of(ctx), ["AEG-CKE-001", "AEG-CKE-002", "AEG-CKE-003"])
        self.assertEqual(find(ctx, "AEG-CKE-001")[0].severity, Severity.MEDIUM)
        self.assertEqual(find(ctx, "AEG-CKE-002")[0].severity, Severity.MEDIUM)

    async def test_well_configured_cookie_is_clean(self):
        ctx = await self.run_cookies("__Host-sid=abc; Path=/; Secure; HttpOnly; SameSite=Strict")
        self.assertEqual(rules_of(ctx), [])

    async def test_false_positive_controls(self):
        ctx = await self.run_cookies("csrftoken=abc; Secure; SameSite=Lax", "theme=dark; Secure; SameSite=Lax")
        self.assertEqual(rules_of(ctx), [])                    # CSRF and preference cookies need not be HttpOnly
        ctx = await self.run_cookies("sessionid=abc", url="http://example.com/")
        self.assertNotIn("AEG-CKE-001", rules_of(ctx))         # Secure is meaningless on a plain-HTTP response

    async def test_samesite_none_requires_secure(self):
        ctx = await self.run_cookies("x=1; SameSite=None")
        self.assertIn("AEG-CKE-004", rules_of(ctx))
        ctx = await self.run_cookies("x=1; SameSite=None; Secure")
        self.assertNotIn("AEG-CKE-004", rules_of(ctx))

    async def test_prefix_rules(self):
        self.assertIn("AEG-CKE-005", rules_of(await self.run_cookies("__Host-a=1; Secure; Path=/app; SameSite=Lax")))
        self.assertIn("AEG-CKE-005", rules_of(await self.run_cookies("__Host-a=1; Secure; Path=/; Domain=example.com; SameSite=Lax")))
        self.assertIn("AEG-CKE-005", rules_of(await self.run_cookies("__Secure-a=1; Path=/; SameSite=Lax")))
        self.assertNotIn("AEG-CKE-005", rules_of(await self.run_cookies("__Secure-a=1; Secure; SameSite=Lax")))

    async def test_scope_and_lifetime(self):
        ctx = await self.run_cookies("sid=1; Secure; HttpOnly; SameSite=Lax; Domain=example.com; Max-Age=31536000")
        self.assertEqual(rules_of(ctx), ["AEG-CKE-006", "AEG-CKE-007"])
        ctx = await self.run_cookies("sid=1; Secure; HttpOnly; SameSite=Lax; Max-Age=3600")
        self.assertEqual(rules_of(ctx), [])
        ctx = await self.run_cookies("sid=1; Secure; HttpOnly; SameSite=Lax; Expires=Wed, 01 Jan 2031 00:00:00 GMT")
        self.assertEqual(rules_of(ctx), ["AEG-CKE-007"])

    async def test_cookie_values_never_reach_findings(self):
        ctx = await self.run_cookies("sessionid=TOPSECRETVALUE; Path=/")
        blob = " ".join(e.value for f in ctx.findings for e in f.evidence)
        self.assertNotIn("TOPSECRETVALUE", blob)

    async def test_duplicate_cookie_across_pages_is_deduplicated_later(self):
        from aegis.normalize import dedupe
        ctx = fake_ctx(pages=[html_page("https://example.com/", headers=[("Set-Cookie", "sessionid=a")]),
                              html_page("https://example.com/x", headers=[("Set-Cookie", "sessionid=b")])])
        await CookieModule().run(ctx)
        self.assertEqual(len(dedupe(ctx.findings)), 3)         # not 6


if __name__ == "__main__":
    unittest.main()
