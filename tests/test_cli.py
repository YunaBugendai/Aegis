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

    def test_auth_token_instructions(self):
        with tempfile.TemporaryDirectory() as d:
            code, out, _ = cli("auth-token", "Example.com", "--state-dir", d)
            code2, out2, _ = cli("auth-token", "example.com", "--state-dir", d)
        self.assertEqual(code, 0)
        self.assertEqual(out, out2)                                   # deterministic for a given secret
        self.assertIn("_aegis-challenge.example.com", out)
        self.assertIn("/.well-known/aegis-verification.txt", out)
        self.assertIn("aegis-verify=", out)

    def test_invalid_host_for_token(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(cli("auth-token", "ftp://x", "--state-dir", d)[0], 2)


class UsageErrors(unittest.TestCase):
    def test_exit_code_2_for_bad_usage(self):
        with tempfile.TemporaryDirectory() as d:
            base = ["scan", "--output-dir", d, "--state-dir", d]
            cases = {
                "lab without attestation": [*base, "--lab-mode", "http://127.0.0.1:9/"],
                "bad format": [*base, "--format", "docx", "http://127.0.0.1:9/"],
                "unknown module": [*base, "--modules", "nope", "http://127.0.0.1:9/"],
                "rps above hard limit": [*base, "--rps", "1000", "http://127.0.0.1:9/"],
                "bad target": [*base, "ftp://example.com"],
                "loopback outside lab mode": [*base, "http://127.0.0.1:9/"],
                "link-local metadata even in lab mode": [*base, "--lab-mode", "--confirm-authorized", "http://169.254.169.254/"],
            }
            for name, argv in cases.items():
                with self.subTest(name):
                    code, out, err = cli(*argv)
                    self.assertEqual(code, 2, (out, err))
                    self.assertTrue(err)
            _, _, err = cli(*cases["loopback outside lab mode"])
            self.assertIn("--lab-mode", err)

    def test_unauthorised_lab_target_is_refused_without_scanning(self):
        with SiteServer(apps.vulnerable_app) as srv, tempfile.TemporaryDirectory() as d:
            code, _, err = cli("scan", "--output-dir", d, "--state-dir", d, "--lab-mode", srv.url("/"))
            self.assertEqual(code, 2)
            paths = srv.paths()
        self.assertTrue(set(paths) <= {"/.well-known/aegis-verification.txt"}, paths)     # ownership probe only


class EndToEnd(unittest.TestCase):
    def run_scan(self, app, *extra):
        with SiteServer(app) as srv, tempfile.TemporaryDirectory() as d:
            code, out, err = cli("scan", "--output-dir", d, "--state-dir", d, "--lab-mode", "--confirm-authorized",
                                 "--rps", "20", *extra, srv.url("/"))
            files = sorted(p.name for p in Path(d).iterdir())
            docs = {p.suffix: p.read_bytes() for p in Path(d).iterdir()}
        return code, out, err, files, docs

    def test_clean_site_exits_zero_and_writes_all_artifacts(self):
        code, out, err, files, docs = self.run_scan(apps.hardened_app)
        self.assertEqual(code, 0, err)
        self.assertEqual({Path(f).suffix for f in files}, {".html", ".json", ".pdf", ".jsonl"})
        self.assertIn("No significant findings", out)
        self.assertTrue(docs[".pdf"].startswith(b"%PDF"))
        report = json.loads(docs[".json"])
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
            code, out, err = cli("scan", "--output-dir", d, "--state-dir", d, "--lab-mode", "--confirm-authorized", "--format", "json", f"http://127.0.0.1:{port}/")
        self.assertEqual(code, 3)
        self.assertIn("failed", out)


if __name__ == "__main__":
    unittest.main()
