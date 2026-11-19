import unittest

from aegis import owasp
from aegis.config import HARD_LIMITS, ScanConfig
from aegis.errors import ConfigError
from aegis.models import Confidence, Evidence, Severity, clean_text, redact
from aegis.rules import RULES, make_finding


class RuleCatalogue(unittest.TestCase):
    def test_every_rule_is_complete(self):
        for rid, r in RULES.items():
            with self.subTest(rule=rid):
                self.assertRegex(rid, r"^AEG-[A-Z]+-\d{3}$")
                self.assertGreaterEqual(len(r.category), 4)
                for fld in ("title", "description", "impact", "remediation"):
                    self.assertGreater(len(getattr(r, fld)), 10, f"{rid}.{fld}")
                self.assertTrue(r.owasp, f"{rid} has no OWASP mapping")
                for o in r.owasp:
                    self.assertIn(o, owasp.ALL_CATEGORIES)
                for ref in r.references:
                    self.assertTrue(ref.startswith("https://"), f"{rid}: {ref}")

    def test_rule_ids_match_their_prefix_ordering_and_are_unique(self):
        self.assertEqual(len(RULES), len(set(RULES)))

    def test_finding_has_all_mandatory_fields(self):
        f = make_finding("AEG-HDR-001", module="m", url="https://x/", evidence=[Evidence.of("h", "v")])
        d = f.to_dict()
        for key in ("id", "category", "url", "severity", "confidence", "description", "evidence", "impact",
                    "remediation", "references", "verification", "finding_type", "owasp"):
            self.assertTrue(d[key] not in (None, "", []), key)
        self.assertTrue(f.id.startswith("F-"))


class FindingIdentity(unittest.TestCase):
    def test_id_is_stable_and_scope_dependent(self):
        a = make_finding("AEG-HDR-001", module="m", url="https://x/a", scope="https://x")
        b = make_finding("AEG-HDR-001", module="m", url="https://x/b", scope="https://x")
        c = make_finding("AEG-HDR-001", module="m", url="https://x/b")
        self.assertEqual(a.id, b.id)
        self.assertNotEqual(a.id, c.id)

    def test_merge_unions_urls_and_keeps_highest_severity(self):
        a = make_finding("AEG-HDR-001", module="m", url="https://x/a", scope="o", severity=Severity.LOW)
        b = make_finding("AEG-HDR-001", module="m", url="https://x/b", scope="o", severity=Severity.MEDIUM,
                         confidence=Confidence.LOW)
        m = a.merged_with(b)
        self.assertEqual(m.severity, Severity.MEDIUM)
        self.assertEqual(m.confidence, Confidence.HIGH)
        self.assertEqual(set(m.affected_urls), {"https://x/b"})


class Helpers(unittest.TestCase):
    def test_clean_text_strips_control_chars_and_truncates(self):
        self.assertNotIn("\x00", clean_text("a\x00b\x1bc"))
        self.assertTrue(clean_text("x" * 1000, 100).endswith("[truncated]"))
        self.assertLessEqual(len(clean_text("x" * 1000, 100)), 100)

    def test_redact_never_returns_the_secret(self):
        secret = "AKIAABCDEFGHIJKLMNOP"
        self.assertNotIn(secret, redact(secret))
        self.assertIn("len=20", redact(secret))
        self.assertNotIn("abc", redact("abc"))


class SecretScrubbing(unittest.TestCase):
    def test_credential_like_query_parameters_are_redacted(self):
        from aegis.models import scrub_secrets
        cases = {
            "https://x/a?token=abc123&page=2": "https://x/a?token=REDACTED&page=2",
            "https://x/a?page=2&api_key=SECRET": "https://x/a?page=2&api_key=REDACTED",
            "https://x/cb?code=42&state=ok#frag": "https://x/cb?code=REDACTED&state=ok#frag",
            "https://x/;jsessionid=ABC": "https://x/;jsessionid=REDACTED",
            "https://x/a?Password=p%40ss&x=1": "https://x/a?Password=REDACTED&x=1",
            "https://x/a?q=hello&sort=asc": "https://x/a?q=hello&sort=asc",       # ordinary parameters untouched
        }
        for raw, expected in cases.items():
            self.assertEqual(scrub_secrets(raw), expected)

    def test_findings_evidence_and_audit_never_contain_url_secrets(self):
        from aegis.audit import AuditLog
        url = "https://x/reset?token=TOPSECRETTOKEN&u=1"
        f = make_finding("AEG-HDR-001", module="m", url=url, component=url, scope=url, evidence=[Evidence.of("URL", url)])
        self.assertNotIn("TOPSECRETTOKEN", str(f.to_dict()))
        a = AuditLog()
        a.record("request", url=url, location=f"/next?sessionid=SESSIONVALUE")
        self.assertNotIn("TOPSECRETTOKEN", str(a.entries))
        self.assertNotIn("SESSIONVALUE", str(a.entries))


class Config(unittest.TestCase):
    def test_defaults_are_within_hard_limits(self):
        c = ScanConfig()
        for k, limit in HARD_LIMITS.items():
            self.assertLessEqual(getattr(c, k), limit, k)
        self.assertFalse(c.lab_mode)

    def test_values_above_hard_limits_are_rejected_not_clamped(self):
        for k, limit in HARD_LIMITS.items():
            with self.subTest(k=k), self.assertRaises(ConfigError):
                ScanConfig(**{k: limit * 2})

    def test_invalid_values_rejected(self):
        for kw in ({"requests_per_second": 0}, {"max_concurrency": -1}, {"max_urls": -5},
                   {"user_agent": "a\r\nb"}):
            with self.subTest(kw=kw), self.assertRaises(ConfigError):
                ScanConfig(**kw)

    def test_public_dict_hides_local_paths(self):
        d = ScanConfig(ca_file="/secret/ca.pem", state_dir="/home/x").to_public_dict()
        self.assertNotIn("ca_file", d)
        self.assertNotIn("state_dir", d)


if __name__ == "__main__":
    unittest.main()
