import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from aegis.cli import main
from tests.support import apps
from tests.support.servers import SiteServer


def cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class Informational(unittest.TestCase):
    def test_modules_and_rules(self):
        code, out, _ = cli("modules")
        self.assertEqual(code, 0)
        for m in ("transport", "http_headers", "cookies", "cors", "dns", "exposure", "frontend"):
            self.assertIn(m, out)
        code, out, _ = cli("rules")
        self.assertEqual(code, 0)
        self.assertIn("AEG-TLS-002", out)
        self.assertGreater(len(out.splitlines()), 60)


class UsageErrors(unittest.TestCase):
    def test_exit_code_2_for_bad_usage(self):
        with tempfile.TemporaryDirectory() as d:
            base = ["scan", "--output-dir", d]
            cases = {
                "bad format": [*base, "--format", "docx", "http://127.0.0.1:9/"],
                "unknown module": [*base, "--modules", "nope", "http://127.0.0.1:9/"],
                "rps above hard limit": [*base, "--rps", "1000", "http://127.0.0.1:9/"],
                "bad target": [*base, "ftp://example.com"],
                "loopback outside lab mode": [*base, "http://127.0.0.1:9/"],
                "link-local metadata even in lab mode": [*base, "--lab-mode", "http://169.254.169.254/"],
            }
            for name, argv in cases.items():
                with self.subTest(name):
                    code, out, err = cli(*argv)
                    self.assertEqual(code, 2, (out, err))
                    self.assertTrue(err)
            _, _, err = cli(*cases["loopback outside lab mode"])
            self.assertIn("--lab-mode", err)

    def test_lab_mode_scans_without_a_token(self):
        with SiteServer(apps.hardened_app) as srv, tempfile.TemporaryDirectory() as d:
            code, out, err = cli("scan", "--output-dir", d, "--lab-mode", srv.url("/"))
            self.assertEqual(code, 0, err)
            self.assertIn("Target:", out)
            paths = srv.paths()
        self.assertGreater(len(paths), 1)
        self.assertNotIn("/.well-known/aegis-verification.txt", paths)


class EndToEnd(unittest.TestCase):
    def run_scan(self, app, *extra):
        with SiteServer(app) as srv, tempfile.TemporaryDirectory() as d:
            code, out, err = cli("scan", "--output-dir", d, "--lab-mode", "--rps", "20", *extra, srv.url("/"))
            artifacts = sorted(p for p in Path(d).rglob("*") if p.is_file())
            files = [p.relative_to(d).as_posix() for p in artifacts]
            docs = {p.suffix: p.read_bytes() for p in artifacts}
        return code, out, err, files, docs

    def test_clean_site_exits_zero_and_writes_all_artifacts(self):
        code, out, err, files, docs = self.run_scan(apps.hardened_app)
        self.assertEqual(code, 0, err)
        self.assertEqual({Path(f).suffix for f in files}, {".html", ".json", ".pdf", ".sarif", ".jsonl"})
        relative = [Path(f) for f in files]
        self.assertEqual({p.parts[0] for p in relative}, {"127.0.0.1"})
        self.assertEqual(len({p.parts[1] for p in relative}), 1)
        self.assertRegex(relative[0].parts[1], r"^\d{8}T\d{12}Z$")
        self.assertTrue(all(len(p.parts) == 3 for p in relative))
        self.assertIn("No significant findings", out)
        self.assertTrue(docs[".pdf"].startswith(b"%PDF"))
        report = json.loads(docs[".json"])
        sarif = json.loads(docs[".sarif"])
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(sarif["runs"][0]["tool"]["driver"]["name"], "Aegis")
        self.assertEqual(report["scan"]["status"], "completed")
        self.assertTrue(any(json.loads(l)["event"] == "scan_start" for l in docs[".jsonl"].decode().splitlines()))

    def test_vulnerable_site_exit_codes_follow_fail_on(self):
        code, out, _, _, docs = self.run_scan(apps.vulnerable_app)
        self.assertEqual(code, 1)
        self.assertIn("Action required", out)
        self.assertEqual(self.run_scan(apps.vulnerable_app, "--fail-on", "never")[0], 0)
        self.assertEqual(self.run_scan(apps.vulnerable_app, "--fail-on", "critical")[0], 1)
        self.assertEqual(self.run_scan(apps.vulnerable_app, "--format", "json", "--no-probes", "--fail-on", "critical")[0], 1)    # .git etc. skipped; secrets in JS remain

    def test_format_and_module_selection(self):
        _, _, _, files, _ = self.run_scan(apps.hardened_app, "--format", "json", "--modules", "cookies,http_headers")
        self.assertEqual({Path(f).suffix for f in files}, {".json", ".jsonl"})

    def test_unreachable_target_exit_code(self):
        import socket
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        with tempfile.TemporaryDirectory() as d:
            code, out, err = cli("scan", "--output-dir", d, "--lab-mode", "--format", "json", f"http://127.0.0.1:{port}/")
        self.assertEqual(code, 3)
        self.assertIn("failed", out)


class CompareCommand(unittest.TestCase):
    def test_compare_gate_fails_for_new_high_findings(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            baseline = root / "baseline.json"
            current = root / "current.json"
            baseline.write_text(json.dumps({
                "schema_version": "1.0",
                "scan": {"id": "old", "target": "https://example.com/", "status": "completed"},
                "findings": [],
            }), encoding="utf-8")
            current.write_text(json.dumps({
                "schema_version": "1.0",
                "scan": {"id": "new", "target": "https://example.com/", "status": "completed"},
                "findings": [{
                    "id": "F-new", "title": "New high finding", "severity": "high",
                    "confidence": "high", "verification": "confirmed",
                }],
            }), encoding="utf-8")
            code, _, err = cli("compare", str(baseline), str(current))
            self.assertEqual(code, 1, err)
            self.assertEqual(cli("compare", str(baseline), str(current), "--fail-on", "never")[0], 0)

    def test_compare_command_emits_json_and_prevents_input_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            baseline = root / "baseline.json"
            current = root / "current.json"
            baseline.write_text(json.dumps({
                "schema_version": "1.0",
                "scan": {"id": "old", "target": "https://example.com/", "status": "completed"},
                "findings": [],
            }), encoding="utf-8")
            current.write_text(json.dumps({
                "schema_version": "1.0",
                "scan": {"id": "new", "target": "https://example.com/", "status": "completed"},
                "findings": [],
            }), encoding="utf-8")
            code, out, err = cli("compare", str(baseline), str(current), "--format", "json")
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["summary"]["new"], 0)
            code, _, err = cli("compare", str(baseline), str(current), "--output", str(baseline))
            self.assertEqual(code, 3)
            self.assertIn("must not overwrite", err)


if __name__ == "__main__":
    unittest.main()
