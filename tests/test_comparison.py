import json
import tempfile
import unittest
from pathlib import Path

from aegis.comparison import ComparisonError, compare_reports, render_comparison_text


def report(target, scan_id, findings):
    return {
        "schema_version": "1.0",
        "scan": {"id": scan_id, "target": target, "status": "completed", "started_at": "2026-11-19T10:00:00Z"},
        "findings": findings,
    }


def finding(fid, severity, confidence="high", verification="confirmed"):
    return {
        "id": fid, "title": f"Finding {fid}", "severity": severity,
        "confidence": confidence, "verification": verification, "url": "https://example.com/",
    }


class ReportComparison(unittest.TestCase):
    def write(self, root, name, document):
        path = root / name
        path.write_text(json.dumps(document), encoding="utf-8")
        return path

    def test_classifies_new_resolved_persistent_and_changed_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before = self.write(root, "before.json", report(
                "https://example.com/", "old",
                [finding("F-keep", "medium", "medium", "requires_manual_verification"),
                 finding("F-gone", "high")],
            ))
            after = self.write(root, "after.json", report(
                "https://example.com/app", "new",
                [finding("F-keep", "low", "high", "confirmed"), finding("F-new", "critical")],
            ))
            compared = compare_reports(before, after)
        self.assertEqual(compared["summary"], {"new": 1, "resolved": 1, "persistent": 1, "changed": 1})
        self.assertEqual(compared["new_findings"][0]["id"], "F-new")
        self.assertEqual(compared["resolved_findings"][0]["id"], "F-gone")
        self.assertEqual(compared["changed_findings"][0]["changes"]["severity"],
                         {"before": "medium", "after": "low"})
        self.assertIn("not independently verified as fixed", compared["note"])
        self.assertIn("1 new", render_comparison_text(compared))

    def test_rejects_comparing_different_origins(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            before = self.write(root, "before.json", report("https://one.example/", "a", []))
            after = self.write(root, "after.json", report("https://two.example/", "b", []))
            with self.assertRaisesRegex(ComparisonError, "different origins"):
                compare_reports(before, after)

    def test_rejects_malformed_and_unsupported_reports(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            malformed = root / "bad.json"
            malformed.write_text("{", encoding="utf-8")
            with self.assertRaises(ComparisonError):
                compare_reports(malformed, malformed)
            unsupported = self.write(root, "old.json", {"schema_version": "99.0"})
            with self.assertRaisesRegex(ComparisonError, "unsupported"):
                compare_reports(unsupported, unsupported)

    def test_rejects_duplicate_ids_and_invalid_severity(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            duplicate = self.write(root, "duplicate.json", report(
                "https://example.com/", "x", [finding("F-same", "low"), finding("F-same", "low")],
            ))
            with self.assertRaisesRegex(ComparisonError, "duplicate"):
                compare_reports(duplicate, duplicate)
            bad_severity = self.write(root, "severity.json", report(
                "https://example.com/", "x", [finding("F-bad", "extreme")],
            ))
            with self.assertRaisesRegex(ComparisonError, "unknown severity"):
                compare_reports(bad_severity, bad_severity)


if __name__ == "__main__":
    unittest.main()
