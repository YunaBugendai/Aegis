import base64
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from aegis.models import CheckStatus, Severity
from aegis.modules.dns_security import DnsSecurityModule, dkim_key_info, parse_dmarc
from tests.support.dnsserver import FakeDns
from tests.support.helpers import fake_ctx, find, rules_of

D = "example.com"


def dkim_txt(bits):
    if bits < 1024:    # cryptography refuses to generate such keys; a parseable public key is all we need
        key = rsa.RSAPublicNumbers(65537, (1 << (bits - 1)) | (0x1234567 << 8) | 1).public_key()
    else:
        key = rsa.generate_private_key(65537, bits).public_key()
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "v=DKIM1; k=rsa; p=" + base64.b64encode(der).decode()


KEY2048, KEY1024, KEY512 = dkim_txt(2048), dkim_txt(1024), dkim_txt(512)


def good_zone(over=None):
    z = {
        (D, "MX"): ["10 mail.example.com"],
        (D, "TXT"): ["v=spf1 include:_spf.mail.test -all"],
        ("_spf.mail.test", "TXT"): ["v=spf1 ip4:192.0.2.0/24 -all"],
        (f"_dmarc.{D}", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@example.com"],
        (f"default._domainkey.{D}", "TXT"): [KEY2048],
        (D, "DS"): ["1 13 2 aa"], (D, "DNSKEY"): ["257 3 13 key"],
        (D, "CAA"): ["0 issue letsencrypt.org"],
    }
    z.update(over or {})
    return z


async def run(zone, domain=D, **kw):
    fake = FakeDns(zone, **kw)
    ctx = fake_ctx(f"https://{domain}/", dns=fake, dns_domain=domain)
    await DnsSecurityModule().run(ctx)
    return ctx, fake


class Helpers(unittest.TestCase):
    def test_dmarc_tags(self):
        self.assertEqual(parse_dmarc("v=DMARC1; p=none; pct=50 ; rua=mailto:a@b.c"),
                         {"v": "DMARC1", "p": "none", "pct": "50", "rua": "mailto:a@b.c"})

    def test_dkim_key_info(self):
        self.assertEqual(dkim_key_info(KEY2048), ("rsa", 2048))
        self.assertEqual(dkim_key_info(KEY1024), ("rsa", 1024))
        self.assertEqual(dkim_key_info("v=DKIM1; p="), ("revoked", None))
        self.assertEqual(dkim_key_info("v=DKIM1; p=%%%%"), ("invalid", None))
        self.assertEqual(dkim_key_info("v=DKIM1; k=rsa"), ("invalid", None))


class DnsModule(unittest.IsolatedAsyncioTestCase):
    async def test_well_configured_domain_has_no_findings(self):
        ctx, _ = await run(good_zone())
        self.assertEqual(rules_of(ctx), [])

    async def test_skipped_without_resolver_and_in_lab_mode(self):
        ctx = fake_ctx("https://example.com/")
        await DnsSecurityModule().run(ctx)
        self.assertEqual(ctx.findings, [])
        self.assertTrue(all(c.status == CheckStatus.SKIPPED for c in ctx.checks))
        self.assertTrue({"dns.spf", "dns.dmarc", "dns.dkim", "dns.dnssec", "dns.caa", "dns.ct", "dns.subdomains"}
                        <= {c.check_id for c in ctx.checks})

    async def test_everything_missing_on_a_mail_domain(self):
        ctx, _ = await run({(D, "MX"): ["10 mail.example.com"], (D, "A"): ["192.0.2.1"]})
        self.assertEqual(rules_of(ctx), ["AEG-DNS-001", "AEG-DNS-006", "AEG-DNS-011", "AEG-DNS-012", "AEG-DNS-014"])
        self.assertEqual(find(ctx, "AEG-DNS-001")[0].severity, Severity.MEDIUM)
        self.assertEqual(find(ctx, "AEG-DNS-006")[0].severity, Severity.MEDIUM)

    async def test_non_mail_domain_severity_is_informational(self):
        ctx, _ = await run({(D, "A"): ["192.0.2.1"]})
        self.assertEqual(find(ctx, "AEG-DNS-001")[0].severity, Severity.INFO)
        self.assertEqual(find(ctx, "AEG-DNS-006")[0].severity, Severity.INFO)
        ctx, _ = await run({(D, "MX"): ["0 "]})            # null MX = "does not receive mail"
        self.assertEqual(find(ctx, "AEG-DNS-001")[0].severity, Severity.INFO)

    async def test_spf_all_qualifiers(self):
        for spf, expected in (("v=spf1 ip4:1.2.3.4 +all", Severity.HIGH), ("v=spf1 ip4:1.2.3.4 all", Severity.HIGH),
                              ("v=spf1 ip4:1.2.3.4 ?all", Severity.MEDIUM), ("v=spf1 ip4:1.2.3.4", Severity.MEDIUM),
                              ("v=spf1 ip4:1.2.3.4 ~all", None), ("v=spf1 ip4:1.2.3.4 -all", None),
                              ("v=spf1 redirect=_spf.mail.test", None)):
            with self.subTest(spf=spf):
                ctx, _ = await run(good_zone({(D, "TXT"): [spf]}))
                f = find(ctx, "AEG-DNS-003")
                self.assertEqual(f[0].severity if f else None, expected)

    async def test_spf_multiple_records_stop_content_analysis(self):
        ctx, _ = await run(good_zone({(D, "TXT"): ["v=spf1 -all", "v=spf1 ptr +all"]}))
        self.assertEqual([r for r in rules_of(ctx) if r in ("AEG-DNS-002", "AEG-DNS-003", "AEG-DNS-005")], ["AEG-DNS-002"])

    async def test_spf_ptr_mechanism(self):
        ctx, _ = await run(good_zone({(D, "TXT"): ["v=spf1 ptr -all"]}))
        self.assertIn("AEG-DNS-005", rules_of(ctx))

    async def test_spf_lookup_limit_counts_nested_includes(self):
        inc = " ".join(f"include:i{n}.mail.test" for n in range(6))
        zone = good_zone({(D, "TXT"): [f"v=spf1 {inc} -all"]})
        for n in range(6):
            zone[(f"i{n}.mail.test", "TXT")] = ["v=spf1 a mx -all"]       # each include costs 1 + 2 nested terms
        ctx, _ = await run(zone)
        self.assertIn("AEG-DNS-004", rules_of(ctx))
        ok, _ = await run(good_zone({(D, "TXT"): ["v=spf1 include:a.test mx a -all"], ("a.test", "TXT"): ["v=spf1 ip4:1.1.1.1 -all"]}))
        self.assertNotIn("AEG-DNS-004", rules_of(ok))

    async def test_spf_recursion_is_bounded_and_survives_cycles(self):
        zone = good_zone({(D, "TXT"): ["v=spf1 include:a.test -all"], ("a.test", "TXT"): ["v=spf1 include:b.test -all"],
                            ("b.test", "TXT"): ["v=spf1 include:a.test -all"]})
        ctx, fake = await run(zone)
        self.assertLess(len(fake.queries), 40)

    async def test_dmarc_policy_checks(self):
        cases = {
            "p=none": ("v=DMARC1; p=none; rua=mailto:a@b.c", ["AEG-DNS-007"]),
            "partial pct": ("v=DMARC1; p=reject; pct=50; rua=mailto:a@b.c", ["AEG-DNS-008"]),
            "no rua": ("v=DMARC1; p=reject", ["AEG-DNS-008"]),
            "weak sp": ("v=DMARC1; p=reject; sp=none; rua=mailto:a@b.c", ["AEG-DNS-008"]),
            "strong": ("v=DMARC1; p=quarantine; rua=mailto:a@b.c", []),
        }
        for name, (rec, expected) in cases.items():
            with self.subTest(name):
                ctx, _ = await run(good_zone({(f"_dmarc.{D}", "TXT"): [rec]}))
                self.assertEqual([r for r in rules_of(ctx) if r.startswith("AEG-DNS-00") and r != "AEG-DNS-001"], expected)
        ctx, _ = await run(good_zone({(f"_dmarc.{D}", "TXT"): ["v=DMARC1; p=reject", "v=DMARC1; p=none"]}))
        self.assertIn("AEG-DNS-009", rules_of(ctx))

    async def test_dkim_key_strength(self):
        ctx, _ = await run(good_zone({(f"default._domainkey.{D}", "TXT"): [KEY1024]}))
        self.assertEqual(find(ctx, "AEG-DNS-010")[0].severity, Severity.LOW)
        ctx, _ = await run(good_zone({(f"default._domainkey.{D}", "TXT"): [KEY512]}))
        self.assertEqual(find(ctx, "AEG-DNS-010")[0].severity, Severity.MEDIUM)
        dkim = next(c for c in ctx.checks if c.check_id == "dns.dkim")
        self.assertEqual(dkim.status, CheckStatus.PARTIAL)            # never claims full DKIM coverage

    async def test_dnssec_consistency(self):
        ctx, _ = await run(good_zone({(D, "DNSKEY"): []}))
        self.assertEqual(find(ctx, "AEG-DNS-013")[0].verification.value, "requires_manual_verification")
        ctx, _ = await run(good_zone({(D, "DS"): []}))
        self.assertIn("AEG-DNS-013", rules_of(ctx))
        ctx, _ = await run(good_zone({(D, "DS"): [], (D, "DNSKEY"): []}))
        self.assertIn("AEG-DNS-012", rules_of(ctx))
        rec = next(c for c in ctx.checks if c.check_id == "dns.dnssec")
        self.assertIn("not validated", rec.detail)

    async def test_query_failures_are_recorded_not_fatal(self):
        fake = FakeDns(good_zone(), fail={(D, "TXT"), (D, "CAA")})
        ctx = fake_ctx("https://example.com/", dns=fake, dns_domain=D)
        await DnsSecurityModule().run(ctx)
        failed = {c.check_id for c in ctx.checks if c.status == CheckStatus.FAILED}
        self.assertEqual(failed, {"dns.spf", "dns.caa"})
        self.assertTrue(ctx.fetch_errors)

    async def test_ct_and_subdomain_checks_are_honestly_marked_skipped(self):
        ctx, _ = await run(good_zone())
        by = {c.check_id: c for c in ctx.checks}
        self.assertEqual(by["dns.ct"].status, CheckStatus.SKIPPED)
        self.assertIn("not implemented", by["dns.ct"].detail)
        self.assertEqual(by["dns.subdomains"].status, CheckStatus.SKIPPED)


if __name__ == "__main__":
    unittest.main()
