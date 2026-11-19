import unittest
from datetime import UTC, datetime, timedelta

from aegis.errors import HttpError
from aegis.models import CheckStatus, Severity
from aegis.modules.transport import TransportModule, parse_hsts
from aegis.target import parse_target
from aegis.tls import CertInfo, TlsObservation
from tests.support.helpers import StubClient, fake_ctx, fake_resp, find, html_page, rules_of

NOW = datetime.now(UTC)


def cert(days=90, cn="example.com", sans=("example.com",), key=("RSA", 2048), sig="sha256", self_signed=False):
    return CertInfo(cn, "CN=Test CA", tuple(sans), (), NOW - timedelta(days=30), NOW + timedelta(days=days), sig,
                    key[0], key[1], self_signed)


def tls(**kw):
    base = dict(reachable=True, verified=True, protocol="TLSv1.3", cipher="TLS_AES_256_GCM_SHA384", cert=cert(),
                hostname_ok=True, legacy={"TLSv1.0": False, "TLSv1.1": False}, tls13=True)
    base.update(kw)
    return TlsObservation(**base)


HSTS_OK = [("Strict-Transport-Security", "max-age=31536000; includeSubDomains")]


async def run(obs, *, headers=HSTS_OK, redirect=None, url="https://example.com/"):
    target = parse_target(url)
    handler = (lambda m, u, k: redirect) if redirect is not None else (lambda m, u, k: HttpError("refused", "refused", u))
    stub = StubClient(target.scope(), handler)
    ctx = fake_ctx(url, pages=[html_page("https://example.com/", headers=headers)], tls=obs, client=stub)
    await TransportModule().run(ctx)
    return ctx


class HstsParsing(unittest.TestCase):
    def test_parse(self):
        self.assertEqual(parse_hsts("max-age=31536000; includeSubDomains; preload"),
                         {"max_age": 31536000, "include_subdomains": True, "preload": True, "valid": True})
        self.assertFalse(parse_hsts("includeSubDomains")["valid"])
        self.assertFalse(parse_hsts("max-age=abc")["valid"])
        self.assertEqual(parse_hsts('max-age="600"')["max_age"], 600)
        self.assertEqual(parse_hsts("MAX-AGE=10; INCLUDESUBDOMAINS")["include_subdomains"], True)


class TlsFindings(unittest.IsolatedAsyncioTestCase):
    async def test_healthy_configuration_has_no_findings(self):
        ctx = await run(tls())
        self.assertEqual(rules_of(ctx), [])

    async def test_https_unavailable(self):
        ctx = await run(TlsObservation(reachable=False, error="ConnectionRefusedError"))
        self.assertEqual(rules_of(ctx), ["AEG-TLS-001"])
        self.assertEqual(find(ctx, "AEG-TLS-001")[0].confidence.value, "medium")      # cannot tell outage from no-HTTPS
        ctx = await run(TlsObservation(reachable=True, error="WRONG_VERSION_NUMBER"))
        self.assertEqual(find(ctx, "AEG-TLS-001")[0].confidence.value, "high")

    async def test_expired_certificate_not_double_reported_as_untrusted(self):
        ctx = await run(tls(verified=False, verify_code=10, verify_error="certificate has expired", cert=cert(days=-5)))
        self.assertEqual(rules_of(ctx), ["AEG-TLS-002"])
        self.assertEqual(find(ctx, "AEG-TLS-002")[0].severity, Severity.HIGH)

    async def test_expiry_warning_thresholds(self):
        self.assertEqual(rules_of(await run(tls(cert=cert(days=45)))), [])
        self.assertEqual(find(await run(tls(cert=cert(days=20))), "AEG-TLS-003")[0].severity, Severity.LOW)
        self.assertEqual(find(await run(tls(cert=cert(days=3))), "AEG-TLS-003")[0].severity, Severity.MEDIUM)

    async def test_hostname_mismatch(self):
        ctx = await run(tls(verified=False, verify_code=62, hostname_ok=False, cert=cert(cn="other.com", sans=("other.com",))))
        self.assertEqual(rules_of(ctx), ["AEG-TLS-004"])

    async def test_untrusted_chain(self):
        ctx = await run(tls(verified=False, verify_code=18, verify_error="self-signed certificate", cert=cert(self_signed=True)))
        self.assertEqual(rules_of(ctx), ["AEG-TLS-005"])
        self.assertEqual(find(ctx, "AEG-TLS-005")[0].confidence.value, "medium")      # depends on scanner's trust store

    async def test_weak_key_signature_cipher_and_legacy_protocols(self):
        ctx = await run(tls(cert=cert(key=("RSA", 1024)), cipher="DES-CBC3-SHA", protocol="TLSv1.2", tls13=False,
                            legacy={"TLSv1.0": True, "TLSv1.1": False}))
        self.assertEqual(rules_of(ctx), ["AEG-TLS-006", "AEG-TLS-007", "AEG-TLS-008", "AEG-TLS-009"])
        self.assertIn("TLSv1.0", find(ctx, "AEG-TLS-006")[0].evidence[0].value)
        self.assertNotIn("TLSv1.1", find(ctx, "AEG-TLS-006")[0].evidence[0].value)
        self.assertEqual(rules_of(await run(tls(cert=cert(sig="sha1")))), ["AEG-TLS-008"])
        self.assertEqual(rules_of(await run(tls(cert=cert(key=("EC", 256))))), [])
        self.assertEqual(rules_of(await run(tls(cert=cert(key=("RSA", 2048))))), [])

    async def test_inconclusive_probes_are_reported_as_partial_not_as_secure(self):
        ctx = await run(tls(legacy={"TLSv1.0": None, "TLSv1.1": False}, tls13=None))
        self.assertEqual(rules_of(ctx), [])
        rec = next(c for c in ctx.checks if c.check_id == "transport.tls")
        self.assertEqual(rec.status, CheckStatus.PARTIAL)
        self.assertIn("inconclusive", rec.detail)

    async def test_plain_http_custom_port_is_not_applicable(self):
        ctx = fake_ctx("http://example.com:8080/")
        await TransportModule().run(ctx)
        self.assertEqual({c.status for c in ctx.checks}, {CheckStatus.NOT_APPLICABLE})
        self.assertEqual(ctx.findings, [])


class HstsFindings(unittest.IsolatedAsyncioTestCase):
    async def test_missing_short_and_preload(self):
        self.assertEqual(rules_of(await run(tls(), headers=[])), ["AEG-TLS-012"])
        self.assertEqual(find(await run(tls(), headers=[]), "AEG-TLS-012")[0].severity, Severity.LOW)
        self.assertEqual(rules_of(await run(tls(), headers=[("Strict-Transport-Security", "max-age=300")])), ["AEG-TLS-013"])
        self.assertEqual(rules_of(await run(tls(), headers=[("Strict-Transport-Security", "max-age=oops")])), ["AEG-TLS-013"])
        self.assertEqual(rules_of(await run(tls(), headers=[("Strict-Transport-Security", "max-age=31536000; preload")])), ["AEG-TLS-014"])
        self.assertEqual(rules_of(await run(tls(), headers=[("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")])), [])

    async def test_hsts_not_evaluated_when_https_is_down(self):
        ctx = await run(TlsObservation(reachable=False), headers=[])
        self.assertEqual(rules_of(ctx), ["AEG-TLS-001"])


class HttpRedirect(unittest.IsolatedAsyncioTestCase):
    async def test_redirect_outcomes(self):
        r = lambda status, loc=None, body="": fake_resp("http://example.com/", status, [("Location", loc)] if loc else [], body)
        cases = {
            "https redirect": (r(301, "https://example.com/"), False),
            "relative redirect stays on http": (r(301, "/home"), True),
            "redirect to http": (r(302, "http://example.com/x"), True),
            "served over http": (r(200, body="hello"), True),
            "404 on http": (r(404), False),
            "redirect to other https host": (r(301, "https://www.example.com/"), False),
        }
        for name, (resp, flagged) in cases.items():
            with self.subTest(name):
                ctx = await run(tls(), redirect=resp)
                self.assertEqual("AEG-TLS-010" in rules_of(ctx), flagged)

    async def test_closed_port_80_is_fine(self):
        ctx = await run(tls())          # stub raises "refused"
        self.assertNotIn("AEG-TLS-010", rules_of(ctx))
        self.assertEqual(next(c for c in ctx.checks if c.check_id == "transport.redirect").status, CheckStatus.COMPLETED)

    async def test_redirect_probe_never_follows_redirects_and_is_size_capped(self):
        ctx = await run(tls(), redirect=fake_resp("http://example.com/", 301, [("Location", "https://example.com/")]))
        method, url, kw = ctx.client.calls[0]
        self.assertEqual((method, url, kw["follow_redirects"]), ("GET", "http://example.com/", False))
        self.assertLessEqual(kw["max_bytes"], 20_000)

    async def test_no_redirect_expected_when_https_unavailable(self):
        ctx = await run(TlsObservation(reachable=False), redirect=fake_resp("http://example.com/", 200, [], "x"))
        self.assertNotIn("AEG-TLS-010", rules_of(ctx))


if __name__ == "__main__":
    unittest.main()
