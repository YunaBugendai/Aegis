import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from html.parser import HTMLParser
from pathlib import Path

from aegis.models import CheckRecord, CheckStatus, Evidence, FindingType, ScanResult, ScanStatus, Severity, Verification
from aegis.reporting import render_html, render_json, render_pdf, render_sarif, write_reports
from aegis.rules import make_finding
from aegis.scoring import assess

try:
    import pypdf
except ImportError:                                   # text extraction is a test-only nicety
    pypdf = None

EVIL = [
    "<script>alert(1)</script>", '"><img src=x onerror=alert(1)>', "javascript:alert(1)", "</para><b>bold</b>",
    "&nbsp;&amp;&lt;", "日本語 テスト 🙂", "\x00\x1b[31mred\x1b[0m", "A" * 20_000, "<para>", "<font color='red'>x",
    "<svg onload=alert(1)>", "{{7*7}} ${7*7} {% raw %}",
]


def result(findings=(), status=ScanStatus.COMPLETED, checks=(), evil_target=False, **kw):
    now = datetime.now(UTC)
    return ScanResult(
        scan_id="abc123def456", target=EVIL[0] if evil_target else "https://example.com/", status=status,
        started_at=now - timedelta(seconds=30), finished_at=now,
        config={"requests_per_second": 4.0, "user_agent": EVIL[1], "max_urls": 40},
        authorization={"domain": "example.com", "method": "dns_txt", "verified_at": now.isoformat(), "detail": "ok"},
        findings=list(findings), checks=list(checks), limitations=["Limitation one.", EVIL[0]],
        stats={"requests_sent": 12, "pages_fetched": 3, "html_pages": 3, "scripts_fetched": 1, "fetch_errors": 0,
               "budget_exhausted": False, "audit_events": 10}, audit=[{"event": "x"}], **kw)


def hostile_finding(i, text):
    return make_finding("AEG-FE-003", module="frontend", url=f"https://example.com/{i}?q={text[:50]}", component=text[:80],
                        scope=f"s{i}", detail=text[:200], title_suffix="hostile",
                        evidence=[Evidence.of(text[:60], text, 25_000), Evidence.of("second", text)])


class Tags(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags, self.attrs = set(), set()

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        self.attrs.update(k for k, _ in attrs)


class HtmlReport(unittest.TestCase):
    def test_hostile_content_never_becomes_markup(self):
        r = result([hostile_finding(i, t) for i, t in enumerate(EVIL)],
                   checks=[CheckRecord("m", "c", EVIL[0], CheckStatus.FAILED, EVIL[2])], evil_target=True)
        html = render_html(r)
        p = Tags()
        p.feed(html)
        self.assertFalse(p.tags & {"script", "img", "iframe", "svg", "object", "embed", "font", "para", "link", "form", "input"}, p.tags)
        self.assertFalse({a for a in p.attrs if a.startswith("on")} | ({"src"} & p.attrs), p.attrs)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
        self.assertIn("&lt;/para&gt;&lt;b&gt;bold&lt;/b&gt;", html)          # hostile <b> is text, not an element
        self.assertNotIn("<script", html.lower())

    def test_report_is_self_contained_and_locked_down(self):
        html = render_html(result([hostile_finding(0, "x")]))
        self.assertIn("default-src 'none'", html)
        self.assertNotRegex(html, r"""(src|href)\s*=\s*["']https?://""")        # nothing is fetched when opened
        self.assertIn('name="referrer" content="no-referrer"', html)

    def test_required_sections_present(self):
        html = render_html(result([make_finding("AEG-HDR-001", module="m", url="https://example.com/", evidence=[Evidence.of("a", "b")])],
                                  checks=[CheckRecord("owasp", "o", "A05:2025 Injection", CheckStatus.MANUAL_REQUIRED, "manual")]))
        for needle in ("Executive summary", "Overall security assessment", "Findings", "Checks not completed", "OWASP Top 10 coverage",
                       "Coverage limitations", "Scoring methodology", "Scan configuration", "Scan details", "Evidence",
                       "Remediation", "Potential impact", "Finding ID", "confidence:", "A05:2025 Injection"):
            self.assertIn(needle, html)

    def test_empty_report_renders(self):
        html = render_html(result())
        self.assertIn("No findings were recorded", html)
        self.assertIn("No significant findings", html)


class JsonReport(unittest.TestCase):
    def test_structure_and_no_numeric_score(self):
        f = make_finding("AEG-HDR-001", module="m", url="https://example.com/", evidence=[Evidence.of("a", "b")])
        doc = json.loads(render_json(result([f], checks=[CheckRecord("m", "c", "n", CheckStatus.COMPLETED, "d")])))
        for key in ("schema_version", "tool", "scan", "assessment", "executive_summary", "findings", "checks", "owasp_coverage",
                    "coverage_limitations", "methodology", "audit_log"):
            self.assertIn(key, doc)
        self.assertEqual(doc["findings"][0]["id"], f.id)
        self.assertEqual(doc["owasp_coverage"]["edition"], "OWASP Top 10:2025")
        self.assertEqual(len(doc["owasp_coverage"]["categories"]), 10)

        def walk(o):
            if isinstance(o, dict):
                for k, v in o.items():
                    self.assertNotIn("score", k.lower(), "a numeric score would imply false precision")
                    walk(v)
            elif isinstance(o, list):
                for v in o:
                    walk(v)
        walk(doc)

    def test_round_trips_hostile_text(self):
        doc = json.loads(render_json(result([hostile_finding(i, t) for i, t in enumerate(EVIL)])))
        self.assertEqual(len(doc["findings"]), len(EVIL))


class SarifReport(unittest.TestCase):
    def test_sarif_has_stable_rule_and_finding_identity(self):
        f = make_finding("AEG-TLS-010", module="transport", url="https://example.com/",
                         evidence=[Evidence.of("HTTP response", "200 without redirect")])
        doc = json.loads(render_sarif(result([f])))
        self.assertEqual(doc["version"], "2.1.0")
        self.assertTrue(doc["runs"][0]["invocations"][0]["executionSuccessful"])
        self.assertEqual(len(doc["runs"]), 1)
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Aegis")
        self.assertEqual(run["tool"]["driver"]["rules"][0]["id"], f.rule_id)
        finding = run["results"][0]
        self.assertEqual(finding["ruleId"], f.rule_id)
        self.assertEqual(finding["partialFingerprints"]["aegis/v1"], f.id)
        self.assertEqual(finding["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], f.url)
        self.assertIn("verification", finding["properties"])
        self.assertNotIn("region", finding["locations"][0]["physicalLocation"])

    def test_incomplete_scan_is_marked_unsuccessful_in_sarif(self):
        doc = json.loads(render_sarif(result(status=ScanStatus.INCOMPLETE)))
        self.assertFalse(doc["runs"][0]["invocations"][0]["executionSuccessful"])
        self.assertEqual(doc["runs"][0]["invocations"][0]["properties"]["aegisStatus"], "completed_with_gaps")

    def test_sarif_serializes_hostile_site_text_as_data(self):
        f = make_finding("AEG-TLS-010", module="transport", url="https://example.com/",
                         detail=EVIL[0], evidence=[Evidence.of("response", EVIL[0])])
        doc = json.loads(render_sarif(result([f])))
        payload = json.dumps(doc)
        self.assertIn("<script>alert(1)</script>", payload)
        self.assertEqual(doc["runs"][0]["results"][0]["level"], "warning")
        self.assertTrue(doc["runs"][0]["invocations"][0]["executionSuccessful"])


class PdfReport(unittest.TestCase):
    def test_hostile_content_does_not_break_or_inject(self):
        r = result([hostile_finding(i, t) for i, t in enumerate(EVIL)], checks=[CheckRecord("m", "c", EVIL[3], CheckStatus.FAILED, EVIL[5])],
                   evil_target=True)
        data = render_pdf(r)
        self.assertTrue(data.startswith(b"%PDF"))
        self.assertLess(len(data), 20_000_000)
        if pypdf:
            import io
            text = "".join(p.extract_text() for p in pypdf.PdfReader(io.BytesIO(data)).pages)
            self.assertIn("<script>alert(1)</script>", text)        # shown literally, not interpreted
            self.assertIn("</para><b>bold</b>", text)

    def test_one_enormous_value_cannot_break_the_whole_report(self):
        f = make_finding("AEG-FE-003", module="m", url="https://example.com/" + "a" * 2000, scope="x", component="C" * 500,
                         detail="D" * 100_000, evidence=[Evidence("L" * 100_000, "V" * 1_000_000)])
        data = render_pdf(result([f, f.__class__(**{**f.__dict__, "fingerprint_scope": "y"})]))
        self.assertTrue(data.startswith(b"%PDF"))

    def test_required_content(self):
        f = make_finding("AEG-TLS-012", module="transport", url="https://example.com/", evidence=[Evidence.of("Header", "absent")])
        data = render_pdf(result([f]))
        if pypdf:
            import io
            text = "".join(p.extract_text() for p in pypdf.PdfReader(io.BytesIO(data)).pages)
            for needle in ("Executive summary", "Overall security assessment", f.id, "Remediation", "Coverage limitations",
                           "Scoring methodology", "OWASP Top 10 coverage", "Scan configuration"):
                self.assertIn(needle, text)
        else:
            self.assertGreater(len(data), 2000)

    def test_empty_report(self):
        self.assertTrue(render_pdf(result()).startswith(b"%PDF"))


class WriteReports(unittest.TestCase):
    def test_writes_requested_formats_only(self):
        with tempfile.TemporaryDirectory() as d:
            out = write_reports(result(), Path(d) / "nested", ("json", "html"))
            self.assertEqual(set(out), {"json", "html"})
            self.assertTrue(all(p.stat().st_size > 100 for p in out.values()))
            with self.assertRaises(ValueError):
                write_reports(result(), Path(d), ("docx",))

    def test_reports_are_owner_only(self):
        import os
        import stat
        if os.name != "posix":
            self.skipTest("POSIX permissions only")
        with tempfile.TemporaryDirectory() as d:
            for path in write_reports(result(), Path(d)).values():
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)


def F(rule, **kw):
    return make_finding(rule, module="m", url="https://x/", evidence=[Evidence.of("a", "b")], **kw)


class Assessment(unittest.TestCase):
    def level(self, findings, status=ScanStatus.COMPLETED, checks=()):
        return assess(list(findings), status, list(checks))

    def test_levels(self):
        self.assertEqual(self.level([]).level, "no_significant_findings")
        self.assertEqual(self.level([F("AEG-HDR-006")]).level, "no_significant_findings")           # informational only
        self.assertEqual(self.level([F("AEG-HDR-001")]).level, "hardening_advised")                  # low
        self.assertEqual(self.level([F("AEG-TLS-010")]).level, "review_recommended")                 # medium
        self.assertEqual(self.level([F("AEG-COR-001")]).level, "review_recommended")                 # high but unverified
        self.assertEqual(self.level([F("AEG-EXP-001")]).level, "action_required")                    # confirmed high
        self.assertEqual(self.level([F("AEG-FE-003", severity=Severity.CRITICAL)]).level, "review_recommended")   # potential critical
        self.assertEqual(self.level([F("AEG-FE-003", severity=Severity.CRITICAL, verification=Verification.CONFIRMED,
                                       finding_type=FindingType.CONFIRMED)]).level, "action_required")

    def test_missing_headers_alone_never_escalate_beyond_hardening(self):
        missing = [F("AEG-HDR-001"), F("AEG-HDR-004"), F("AEG-HDR-005"), F("AEG-TLS-012"), F("AEG-HDR-006"), F("AEG-HDR-007")]
        self.assertEqual(self.level(missing).level, "hardening_advised")

    def test_incomplete_scans_are_labelled(self):
        a = self.level([], ScanStatus.CANCELLED)
        self.assertFalse(a.complete)
        self.assertIn("incomplete", a.headline)
        a = self.level([], checks=[CheckRecord("m", "c", "DNS", CheckStatus.FAILED, "timeout")])
        self.assertFalse(a.complete)
        self.assertIn("DNS: timeout", a.gaps)
        self.assertTrue(self.level([], checks=[CheckRecord("m", "c", "x", CheckStatus.PARTIAL, "p")]).complete)

    def test_counts(self):
        a = self.level([F("AEG-HDR-001"), F("AEG-HDR-005"), F("AEG-TLS-010")])
        self.assertEqual((a.by_severity["low"], a.by_severity["medium"]), (2, 1))
        self.assertEqual(a.by_type["security_misconfiguration"], 3)


if __name__ == "__main__":
    unittest.main()
