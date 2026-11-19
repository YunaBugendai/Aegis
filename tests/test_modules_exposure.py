import gzip
import unittest

from aegis.models import Severity
from aegis.modules import exposure as ex
from aegis.modules.exposure import ExposureModule
from tests.support.helpers import fake_ctx, fake_resp, find, make_client, rules_of
from tests.support.servers import SiteServer

R = lambda body, ct="text/plain", status=200: fake_resp("https://example.com/x", status, [], body, ct=ct)
HTML_404 = R("<html><body>Not Found</body></html>", "text/html")
SPA = R('<!doctype html><html><body><div id="root"></div></body></html>', "text/html")


def hit(validator, resp):
    return validator(resp, resp.text)


class Validators(unittest.TestCase):
    def test_every_validator_rejects_html_and_spa_shells(self):
        for probe in ex.PROBES:
            for resp in (HTML_404, SPA):
                with self.subTest(path=probe.path, page=resp.text[:20]):
                    self.assertIsNone(hit(probe.validate, resp))

    def test_every_validator_rejects_empty_and_garbage(self):
        for probe in ex.PROBES:
            for body in ("", "lorem ipsum dolor sit amet", "{}", "[]", "null", "\x00\x01\x02"):
                with self.subTest(path=probe.path, body=body[:10]):
                    self.assertIsNone(hit(probe.validate, R(body)))

    def test_git_and_vcs(self):
        self.assertIsNotNone(hit(ex.v_git_head, R("ref: refs/heads/main\n")))
        self.assertIsNotNone(hit(ex.v_git_head, R("a" * 40 + "\n")))
        self.assertIsNone(hit(ex.v_git_head, R("ref: something else")))
        self.assertIsNotNone(hit(ex.v_git_config, R("[core]\n\trepositoryformatversion = 0\n")))
        self.assertIsNone(hit(ex.v_git_config, R("<html>[core]</html>", "text/html")))
        self.assertIsNotNone(hit(ex.v_svn_entries, R("12\n\ndir\n0\n")))
        self.assertIsNone(hit(ex.v_svn_entries, R("12\nsomething")))
        self.assertIsNotNone(hit(ex.v_sqlite, R(b"SQLite format 3\x00rest", "application/octet-stream")))

    def test_env_files_and_severity(self):
        h = hit(ex.v_env, R("APP_NAME=demo\nDEBUG=true\n"))
        self.assertEqual(h.severity, Severity.HIGH)                         # config exposed, no credentials seen
        h = hit(ex.v_env, R("DB_PASSWORD=hunter2hunter2\nAPI_TOKEN=abcdef1234567890abcdef\n"))
        self.assertEqual(h.severity, Severity.CRITICAL)
        blob = " ".join(e.value for e in h.evidence)
        self.assertNotIn("hunter2hunter2", blob)
        self.assertNotIn("abcdef1234567890abcdef", blob)
        self.assertIsNone(hit(ex.v_env, R("# only a comment\n\n")))
        self.assertIsNone(hit(ex.v_env, R("just some text without equals")))
        self.assertIsNotNone(hit(ex.v_env, R("export FOO=bar\n")))

    def test_json_and_yaml_configs_only_flag_real_secrets(self):
        self.assertIsNone(hit(ex.v_json_config, R('{"apiUrl": "https://api.example.com", "theme": "dark"}', "application/json")))
        self.assertIsNone(hit(ex.v_json_config, R('{"password": "changeme", "api_key": "your_api_key_here"}', "application/json")))
        h = hit(ex.v_json_config, R('{"db": {"password": "Zq8x1Lm0Pw4Rt7Vb3Nc9"}}', "application/json"))
        self.assertIsNotNone(h)
        self.assertNotIn("Zq8x1Lm0Pw4Rt7Vb3Nc9", " ".join(e.value for e in h.evidence))
        self.assertIsNotNone(hit(ex.v_yaml_config, R("database:\n  password: Zq8x1Lm0Pw4Rt7Vb3Nc9\n")))
        self.assertIsNone(hit(ex.v_yaml_config, R("title: My Site\nversion: 1.2.3\n")))

    def test_php_backup_source(self):
        h = hit(ex.v_php_backup, R("<?php\ndefine('DB_PASSWORD', 'RealPassw0rd!');\n"))
        self.assertEqual(h.severity, Severity.CRITICAL)
        self.assertNotIn("RealPassw0rd", " ".join(e.value for e in h.evidence))
        self.assertEqual(hit(ex.v_php_backup, R("<?php echo 'hi';")).severity, Severity.HIGH)

    def test_backup_signatures(self):
        self.assertIsNotNone(hit(ex.v_backup, R(b"PK\x03\x04rest", "application/zip")))
        self.assertIsNotNone(hit(ex.v_backup, R(b"\x1f\x8b\x08rest", "application/gzip")))
        self.assertIsNotNone(hit(ex.v_backup, R("-- MySQL dump 10.13\nCREATE TABLE t (id int);")))
        self.assertIsNone(hit(ex.v_backup, R("<html>CREATE TABLE is a SQL keyword</html>", "text/html")))
        self.assertIsNone(hit(ex.v_backup, R("PK is a word")))

    def test_access_control_files(self):
        self.assertIsNotNone(hit(ex.v_htaccess, R("RewriteEngine On\nRewriteRule ^a$ /b\n")))
        self.assertIsNone(hit(ex.v_htaccess, R("hello world")))
        h = hit(ex.v_htpasswd, R("admin:$apr1$abc$defghijklmnopqrstuv\n"))
        self.assertEqual(h.severity, Severity.HIGH)
        self.assertNotIn("$apr1$abc", " ".join(e.value for e in h.evidence))
        self.assertIsNone(hit(ex.v_htpasswd, R("user:notahash")))
        self.assertIsNotNone(hit(ex.v_webconfig, R("<?xml version='1.0'?><configuration></configuration>", "text/xml")))

    def test_debug_and_api_docs(self):
        self.assertIsNotNone(hit(ex.v_phpinfo, R("<title>phpinfo()</title>PHP Version 8.1", "text/html")))
        self.assertIsNone(hit(ex.v_phpinfo, R("<p>about PHP Version</p>", "text/html")))
        self.assertEqual(hit(ex.v_actuator_env, R('{"activeProfiles":[],"propertySources":[]}', "application/json")).severity, Severity.HIGH)
        self.assertIsNone(hit(ex.v_actuator_env, R('{"status":"UP"}', "application/json")))
        self.assertIsNotNone(hit(ex.v_vscode, R('{"editor.tabSize": 2}', "application/json")))
        self.assertIsNone(hit(ex.v_vscode, R('{"status": "ok", "items": []}', "application/json")))
        self.assertIsNotNone(hit(ex.v_openapi, R('{"openapi":"3.0.0","paths":{"/a":{}}}', "application/json")))
        self.assertIsNone(hit(ex.v_openapi, R('{"name":"thing"}', "application/json")))

    def test_crossdomain(self):
        self.assertIsNotNone(hit(ex.v_crossdomain, R('<cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>', "text/xml")))
        self.assertIsNone(hit(ex.v_crossdomain, R('<cross-domain-policy><allow-access-from domain="a.example.com"/></cross-domain-policy>', "text/xml")))


def server_app(routes, fallback=(404, [("Content-Type", "text/html")], "<html>Not Found</html>")):
    def app(req):
        path = req.path.split("?")[0]
        return routes.get(path, fallback)
    return app


async def run_module(app, **cfg):
    with SiteServer(app) as srv:
        client, _, target = make_client(srv.url("/"), **cfg)
        ctx = fake_ctx(srv.url("/"), client=client)
        await ExposureModule().run(ctx)
    return ctx, srv


class ExposureLive(unittest.IsolatedAsyncioTestCase):
    async def test_real_hits_are_found_and_clean_sites_are_clean(self):
        ctx, srv = await run_module(server_app({"/.git/HEAD": (200, [("Content-Type", "text/plain")], "ref: refs/heads/main\n"),
                                               "/.well-known/security.txt": (200, [], "Contact: mailto:a@b.c\n")}))
        self.assertEqual(rules_of(ctx), ["AEG-EXP-001"])
        ctx, _ = await run_module(server_app({"/.well-known/security.txt": (200, [("Content-Type", "text/plain")], "Contact: mailto:a@b.c\n")}))
        self.assertEqual(rules_of(ctx), [])

    async def test_wildcard_200_server_with_identical_body_is_not_flagged(self):
        body = "ref: refs/heads/main\n"          # even a body that WOULD validate is ignored when it equals the baseline
        ctx, _ = await run_module(lambda req: (200, [("Content-Type", "text/plain")], body))
        self.assertNotIn("AEG-EXP-001", rules_of(ctx))
        self.assertTrue(any("200 for unknown" in c.detail for c in ctx.checks))

    async def test_large_files_are_never_fully_downloaded(self):
        big = b"PK\x03\x04" + b"\0" * 50_000_000
        ctx, srv = await run_module(server_app({"/backup.zip": (200, [("Content-Type", "application/zip")], big)}))
        f = find(ctx, "AEG-EXP-003")
        self.assertEqual(len(f), 1)
        inspected = int(next(e.value for e in f[0].evidence if e.label == "Bytes inspected"))
        self.assertLessEqual(inspected, 4096)

    async def test_probes_are_get_only_fixed_paths_with_no_query_strings(self):
        ctx, srv = await run_module(server_app({}))
        for r in srv.requests:
            self.assertEqual(r.method, "GET")
            self.assertNotIn("?", r.path)
        self.assertEqual(len([p for p in srv.paths() if p == "/.git/HEAD"]), 1)

    async def test_directory_listing_detected_via_probe(self):
        listing = '<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1></body></html>'
        ctx, _ = await run_module(server_app({"/uploads/": (200, [("Content-Type", "text/html")], listing)}))
        self.assertEqual(len(find(ctx, "AEG-EXP-004")), 1)

    async def test_robots_paths_are_reported_but_never_requested(self):
        ctx = fake_ctx("https://example.com/")
        ctx.robots_text = "User-agent: *\nDisallow: /admin/\nDisallow: /search\nDisallow: /private-backup/\n"
        ctx.config = type(ctx.config)(probe_well_known_paths=False)
        await ExposureModule().run(ctx)
        f = find(ctx, "AEG-EXP-011")
        self.assertEqual(len(f), 1)
        self.assertIn("/admin/", f[0].evidence[0].value)
        self.assertNotIn("/search", f[0].evidence[0].value)
        self.assertEqual(ctx.client.requests_made, 0)

    async def test_probing_can_be_disabled(self):
        ctx, srv = await run_module(server_app({}), probe_well_known_paths=False)
        self.assertEqual(srv.requests, [])

    async def test_server_errors_are_recorded_as_partial(self):
        def app(req):
            if req.path == "/.env":
                return 200, [("Content-Length", "100")], "short"       # incomplete body, not a crash
            return 500, [], "boom"
        ctx, _ = await run_module(app)
        self.assertEqual(rules_of(ctx), ["AEG-EXP-012"])


if __name__ == "__main__":
    unittest.main()
