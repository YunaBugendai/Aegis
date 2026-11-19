import asyncio
import gzip
import socket
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from aegis.cancel import CancelToken
from aegis.errors import HttpError, RequestBudgetExceeded, ScanCancelled, ScopeViolation, SSRFBlocked
from tests.support import pki
from tests.support.helpers import make_client
from tests.support.resolvers import SequenceResolver, StaticResolver
from tests.support.servers import RawServer, SiteServer


def ok_app(req):
    return 200, [("Content-Type", "text/plain"), ("Set-Cookie", "sid=abc")], f"hello {req.path}"


class BasicBehaviour(unittest.IsolatedAsyncioTestCase):
    async def test_get_returns_response_details(self):
        with SiteServer(ok_app) as srv:
            client, audit, _ = make_client(srv.url("/"))
            r = await client.request("GET", srv.url("/x"))
        self.assertEqual((r.status, r.body, r.remote_ip), (200, b"hello /x", "127.0.0.1"))
        self.assertEqual(r.headers.get("CONTENT-TYPE"), "text/plain")
        self.assertEqual(audit.count("request"), 1)

    async def test_only_safe_methods_are_ever_sent(self):
        with SiteServer(ok_app) as srv:
            client, _, _ = make_client(srv.url("/"))
            for m in ("POST", "PUT", "DELETE", "PATCH", "TRACE", "CONNECT", "FOO"):
                with self.subTest(method=m), self.assertRaises(ValueError):
                    await client.request(m, srv.url("/"))
            self.assertEqual(srv.requests, [])

    async def test_header_injection_is_rejected(self):
        with SiteServer(ok_app) as srv:
            client, _, _ = make_client(srv.url("/"))
            with self.assertRaises(ValueError):
                await client.request("GET", srv.url("/"), headers={"X-A": "b\r\nInjected: 1"})
            self.assertEqual(srv.requests, [])

    async def test_cookies_and_credentials_are_never_replayed(self):
        with SiteServer(ok_app) as srv:
            client, _, _ = make_client(srv.url("/"))
            await client.request("GET", srv.url("/"))
            await client.request("GET", srv.url("/"))
        for req in srv.requests:
            self.assertNotIn("cookie", req.headers)
            self.assertNotIn("authorization", req.headers)
        self.assertEqual(srv.requests[0].headers["accept-encoding"], "identity")

    async def test_user_agent_identifies_scanner(self):
        with SiteServer(ok_app) as srv:
            client, _, _ = make_client(srv.url("/"))
            await client.request("GET", srv.url("/"))
        self.assertIn("Aegis-Scanner", srv.requests[0].headers["user-agent"])

    async def test_connection_refused_maps_to_http_error(self):
        s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()
        client, _, _ = make_client(f"http://127.0.0.1:{port}/")
        with self.assertRaises(HttpError) as cm:
            await client.request("GET", f"http://127.0.0.1:{port}/")
        self.assertEqual(cm.exception.kind, "refused")

    async def test_dns_failure_maps_to_http_error(self):
        client, _, _ = make_client("http://nx.test:9/", resolver=StaticResolver({}))
        with self.assertRaises(HttpError) as cm:
            await client.request("GET", "http://nx.test:9/")
        self.assertEqual(cm.exception.kind, "dns")


class ScopeAndSsrf(unittest.IsolatedAsyncioTestCase):
    async def test_out_of_scope_url_is_refused_before_any_io(self):
        with SiteServer(ok_app) as srv:
            res = StaticResolver({"site.test": ["127.0.0.1"], "other.test": ["127.0.0.1"]})
            client, audit, _ = make_client(f"http://site.test:{srv.port}/", resolver=res)
            with self.assertRaises(ScopeViolation):
                await client.request("GET", f"http://other.test:{srv.port}/")
            self.assertEqual(srv.requests, [])
            self.assertEqual(res.calls, [])          # not even resolved
            self.assertEqual(audit.count("scope_blocked"), 1)

    async def test_private_destination_blocked_when_not_lab_mode(self):
        with SiteServer(ok_app) as srv:
            res = StaticResolver({"internal.test": ["127.0.0.1"]})
            client, audit, _ = make_client(f"http://internal.test:{srv.port}/", lab=False, resolver=res)
            with self.assertRaises(SSRFBlocked):
                await client.request("GET", f"http://internal.test:{srv.port}/")
            self.assertEqual(srv.requests, [])
            self.assertEqual(audit.count("ssrf_blocked"), 1)

    async def test_mixed_public_and_private_answers_blocked(self):
        res = StaticResolver({"mixed.test": ["93.184.216.34", "10.0.0.1"]})
        client, _, _ = make_client("http://mixed.test:80/", lab=False, resolver=res)
        with self.assertRaises(SSRFBlocked):
            await client.request("GET", "http://mixed.test:80/")

    async def test_ip_literal_metadata_endpoint_blocked_even_in_lab_mode(self):
        client, _, _ = make_client("http://169.254.169.254/")
        with self.assertRaises(SSRFBlocked):
            await client.request("GET", "http://169.254.169.254/latest/meta-data/")

    async def test_dns_rebinding_revalidated_on_every_request(self):
        with SiteServer(ok_app) as srv:
            res = SequenceResolver("rebind.test", [["127.0.0.1"], ["169.254.169.254"]])
            client, _, _ = make_client(f"http://rebind.test:{srv.port}/", resolver=res)
            first = await client.request("GET", f"http://rebind.test:{srv.port}/a")
            self.assertEqual(first.status, 200)
            with self.assertRaises(SSRFBlocked):
                await client.request("GET", f"http://rebind.test:{srv.port}/b")
            self.assertEqual(srv.paths(), ["/a"])

    async def test_connection_is_pinned_to_the_validated_ip(self):
        """The socket must be opened to the validated IP literal, never to the hostname (no 2nd lookup)."""
        with SiteServer(ok_app) as srv:
            res = StaticResolver({"pin.test": ["127.0.0.1"]})
            client, _, _ = make_client(f"http://pin.test:{srv.port}/", resolver=res)
            real = socket.create_connection
            seen = []

            def spy(address, *a, **k):
                seen.append(address)
                return real(address, *a, **k)

            with mock.patch("socket.create_connection", spy):
                r = await client.request("GET", f"http://pin.test:{srv.port}/")
        self.assertEqual(r.status, 200)
        self.assertEqual(seen, [("127.0.0.1", srv.port)])
        self.assertEqual(srv.requests[0].host, f"pin.test:{srv.port}")   # Host header keeps the name


class Redirects(unittest.IsolatedAsyncioTestCase):
    def _app(self, port):
        def app(req):
            p = req.path
            if p == "/a":
                return 302, [("Location", "/b")], ""
            if p == "/b":
                return 200, [], "final"
            if p == "/to-other-host":
                return 302, [("Location", f"http://other.test:{port}/x")], ""
            if p == "/to-other-port":
                return 302, [("Location", f"http://site.test:{port + 1}/x")], ""
            if p == "/to-ip":
                return 302, [("Location", f"http://127.0.0.1:{port}/x")], ""
            if p == "/to-metadata":
                return 302, [("Location", "http://169.254.169.254/latest/meta-data/")], ""
            if p == "/to-https":
                return 302, [("Location", f"https://site.test:{port}/x")], ""
            if p == "/to-ftp":
                return 302, [("Location", "ftp://site.test/x")], ""
            if p == "/loop1":
                return 302, [("Location", "/loop2")], ""
            if p == "/loop2":
                return 302, [("Location", "/loop1")], ""
            if p.startswith("/chain/"):
                n = int(p.split("/")[-1])
                return 302, [("Location", f"/chain/{n + 1}")], ""
            if p == "/space":
                return 302, [("Location", "/b c")], ""
            if p == "/ctrl":
                return 302, [("Location", "/b\x7f")], ""
            return 404, [], "nf"
        return app

    async def _setup(self):
        srv = SiteServer(lambda r: (500, [], "unset"))
        srv.app = self._app(srv.port)
        res = StaticResolver({"site.test": ["127.0.0.1"], "other.test": ["127.0.0.1"]})
        client, audit, _ = make_client(f"http://site.test:{srv.port}/", resolver=res, max_redirects=3)
        return srv, client, audit

    async def test_in_scope_redirect_is_followed_and_recorded(self):
        srv, client, _ = await self._setup()
        with srv:
            r = await client.request("GET", f"http://site.test:{srv.port}/a")
        self.assertEqual((r.status, r.body, r.url.endswith("/b")), (200, b"final", True))
        self.assertEqual([h.followed for h in r.chain], [True])

    async def test_redirects_leaving_scope_are_never_followed(self):
        srv, client, audit = await self._setup()
        with srv:
            for path in ("/to-other-host", "/to-other-port", "/to-ip", "/to-metadata", "/to-https", "/to-ftp"):
                with self.subTest(path=path):
                    r = await client.request("GET", f"http://site.test:{srv.port}{path}")
                    self.assertEqual(r.status, 302)
                    self.assertIsNotNone(r.blocked_redirect, path)
                    self.assertFalse(r.blocked_redirect.followed)
            hosts = {q.host for q in srv.requests}
            self.assertEqual(hosts, {f"site.test:{srv.port}"})       # no request ever reached other.test
            self.assertEqual(audit.count("redirect_blocked"), 6)

    async def test_follow_redirects_false_returns_the_3xx(self):
        srv, client, _ = await self._setup()
        with srv:
            r = await client.request("GET", f"http://site.test:{srv.port}/a", follow_redirects=False)
        self.assertEqual(r.status, 302)
        self.assertEqual(srv.paths(), ["/a"])

    async def test_redirect_loop_detected(self):
        srv, client, _ = await self._setup()
        with srv, self.assertRaises(HttpError) as cm:
            await client.request("GET", f"http://site.test:{srv.port}/loop1")
        self.assertEqual(cm.exception.kind, "redirect_loop")

    async def test_redirect_limit_enforced(self):
        srv, client, _ = await self._setup()
        with srv, self.assertRaises(HttpError) as cm:
            await client.request("GET", f"http://site.test:{srv.port}/chain/0")
        self.assertEqual(cm.exception.kind, "too_many_redirects")
        self.assertEqual(len(srv.requests), 4)       # initial + 3 redirects, then stop

    async def test_location_with_illegal_characters_is_not_followed(self):
        srv, client, _ = await self._setup()
        with srv:
            for path in ("/space", "/ctrl"):
                with self.subTest(path=path):
                    r = await client.request("GET", f"http://site.test:{srv.port}{path}")
                    self.assertIsNotNone(r.blocked_redirect)
            self.assertEqual(srv.paths(), ["/space", "/ctrl"])


class Limits(unittest.IsolatedAsyncioTestCase):
    async def test_response_size_cap(self):
        with SiteServer(lambda r: (200, [], b"A" * 3_000_000)) as srv:
            client, _, _ = make_client(srv.url("/"), max_response_bytes=100_000)
            r = await client.request("GET", srv.url("/"))
        self.assertEqual(len(r.body), 100_000)
        self.assertTrue(r.truncated)

    async def test_per_request_cap_cannot_exceed_global_cap(self):
        with SiteServer(lambda r: (200, [], b"A" * 500_000)) as srv:
            client, _, _ = make_client(srv.url("/"), max_response_bytes=50_000)
            r = await client.request("GET", srv.url("/"), max_bytes=10_000_000)
        self.assertEqual(len(r.body), 50_000)

    async def test_small_probe_cap(self):
        with SiteServer(lambda r: (200, [], b"B" * 100_000)) as srv:
            client, _, _ = make_client(srv.url("/"))
            r = await client.request("GET", srv.url("/"), max_bytes=1024)
        self.assertEqual((len(r.body), r.truncated), (1024, True))

    async def test_exact_limit_is_not_truncated(self):
        with SiteServer(lambda r: (200, [], b"C" * 1000)) as srv:
            client, _, _ = make_client(srv.url("/"))
            r = await client.request("GET", srv.url("/"), max_bytes=1000)
        self.assertEqual((len(r.body), r.truncated), (1000, False))

    async def test_gzip_bomb_is_capped(self):
        bomb = gzip.compress(b"\0" * 60_000_000, 9)
        with SiteServer(lambda r: (200, [("Content-Encoding", "gzip")], bomb)) as srv:
            client, _, _ = make_client(srv.url("/"), max_response_bytes=100_000)
            r = await client.request("GET", srv.url("/"))
        self.assertLessEqual(len(r.body), 100_000)
        self.assertTrue(r.truncated)

    async def test_gzip_body_is_decoded(self):
        with SiteServer(lambda r: (200, [("Content-Encoding", "gzip")], gzip.compress(b"plain text"))) as srv:
            client, _, _ = make_client(srv.url("/"))
            r = await client.request("GET", srv.url("/"))
        self.assertEqual(r.body, b"plain text")

    async def test_request_budget(self):
        with SiteServer(ok_app) as srv:
            client, _, _ = make_client(srv.url("/"), max_requests=3)
            for _ in range(3):
                await client.request("GET", srv.url("/"))
            with self.assertRaises(RequestBudgetExceeded):
                await client.request("GET", srv.url("/"))
            self.assertEqual(len(srv.requests), 3)
            self.assertEqual(client.requests_made, 3)

    async def test_request_budget_holds_under_a_concurrent_burst(self):
        """Regression: check-then-increment across an await let `max_concurrency - 1` extra requests through."""
        with SiteServer(ok_app) as srv:
            client, _, _ = make_client(srv.url("/"), max_requests=5, max_concurrency=4, requests_per_second=20)
            results = await asyncio.gather(*[client.request("GET", srv.url(f"/{i}")) for i in range(25)],
                                           return_exceptions=True)
            ok = [r for r in results if not isinstance(r, Exception)]
            refused = [r for r in results if isinstance(r, RequestBudgetExceeded)]
            self.assertEqual(len(srv.requests), 5)
            self.assertEqual((len(ok), len(refused)), (5, 20))

    async def test_concurrency_cap(self):
        with SiteServer(ok_app, delay=0.25) as srv:
            client, _, _ = make_client(srv.url("/"), max_concurrency=2, requests_per_second=20)
            await asyncio.gather(*[client.request("GET", srv.url(f"/{i}")) for i in range(6)])
            self.assertEqual(len(srv.requests), 6)
            self.assertLessEqual(srv.max_concurrent, 2)
            self.assertEqual(srv.max_concurrent, 2)

    async def test_rate_limit_is_enforced_in_real_time(self):
        with SiteServer(ok_app) as srv:
            client, _, _ = make_client(srv.url("/"), requests_per_second=8, max_concurrency=8)
            t0 = time.monotonic()
            await asyncio.gather(*[client.request("GET", srv.url(f"/{i}")) for i in range(6)])
            elapsed = time.monotonic() - t0
        self.assertGreaterEqual(elapsed, 5 / 8 - 0.02)     # 6 requests need >= 5 intervals of 125 ms

    async def test_cancellation_stops_new_requests(self):
        token = CancelToken()
        with SiteServer(ok_app) as srv:
            client, _, _ = make_client(srv.url("/"), cancel=token)
            await client.request("GET", srv.url("/1"))
            token.cancel()
            with self.assertRaises(ScanCancelled):
                await client.request("GET", srv.url("/2"))
            self.assertEqual(srv.paths(), ["/1"])

    async def test_total_deadline_defeats_slow_responses(self):
        def dribble(sock):
            sock.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
            for _ in range(100):
                sock.sendall(b"x")
                time.sleep(0.2)

        with RawServer(dribble) as srv:
            client, _, _ = make_client(srv.url("/"), total_timeout=1.0, read_timeout=5.0)
            t0 = time.monotonic()
            with self.assertRaises(HttpError) as cm:
                await client.request("GET", srv.url("/"))
        self.assertEqual(cm.exception.kind, "timeout")
        self.assertLess(time.monotonic() - t0, 3.5)

    async def test_read_timeout_on_silent_server(self):
        with RawServer(lambda sock: time.sleep(3)) as srv:
            client, _, _ = make_client(srv.url("/"), read_timeout=0.5)
            with self.assertRaises(HttpError) as cm:
                await client.request("GET", srv.url("/"))
        self.assertEqual(cm.exception.kind, "timeout")


class MalformedResponses(unittest.IsolatedAsyncioTestCase):
    async def _expect(self, behavior, kinds=("malformed",)):
        with RawServer(behavior) as srv:
            client, audit, _ = make_client(srv.url("/"))
            with self.assertRaises(HttpError) as cm:
                await client.request("GET", srv.url("/"))
        self.assertIn(cm.exception.kind, kinds)
        self.assertEqual(audit.count("request"), 1)           # failure is audited, never silent

    async def test_garbage_instead_of_http(self):
        await self._expect(lambda s: s.sendall(b"\x00\x01\x02 not http at all\r\n\r\n"))

    async def test_invalid_status_line(self):
        await self._expect(lambda s: s.sendall(b"HTTP/1.1 abc OK\r\n\r\n"))

    async def test_connection_closed_without_response(self):
        await self._expect(lambda s: None)

    async def test_header_line_too_long(self):
        await self._expect(lambda s: s.sendall(b"HTTP/1.1 200 OK\r\nX: " + b"a" * 70_000 + b"\r\n\r\n"))

    async def test_too_many_headers(self):
        hdrs = b"".join(b"X-%d: v\r\n" % i for i in range(150))
        await self._expect(lambda s: s.sendall(b"HTTP/1.1 200 OK\r\n" + hdrs + b"\r\n"))

    async def test_broken_chunked_stream(self):
        await self._expect(lambda s: s.sendall(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZ\r\nabc"))

    async def test_content_length_longer_than_body_is_flagged_incomplete(self):
        with RawServer(lambda s: s.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\nshort")) as srv:
            client, _, _ = make_client(srv.url("/"))
            r = await client.request("GET", srv.url("/"))
        self.assertTrue(r.incomplete)
        self.assertEqual(r.body, b"short")

    async def test_corrupt_gzip_is_flagged_not_crashing(self):
        with SiteServer(lambda r: (200, [("Content-Encoding", "gzip")], b"definitely not gzip")) as srv:
            client, _, _ = make_client(srv.url("/"))
            r = await client.request("GET", srv.url("/"))
        self.assertTrue(r.incomplete)

    async def test_unknown_content_encoding_is_flagged(self):
        with SiteServer(lambda r: (200, [("Content-Encoding", "br")], b"\x1b\x03")) as srv:
            client, _, _ = make_client(srv.url("/"))
            r = await client.request("GET", srv.url("/"))
        self.assertTrue(r.incomplete)


class TlsClient(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.ca = pki.make_ca()
        self.ca_file = pki.write_ca(self.dir, self.ca)

    def tearDown(self):
        self.tmp.cleanup()

    def _server(self, cn, sans):
        key, cert = pki.issue(self.ca, cn, sans)
        return SiteServer(ok_app, tls=pki.write_pem(self.dir, cn, key, cert))

    async def test_valid_certificate_chain(self):
        with self._server("site.test", ["site.test"]) as srv:
            res = StaticResolver({"site.test": ["127.0.0.1"]})
            client, _, _ = make_client(f"https://site.test:{srv.port}/", resolver=res, ca_file=self.ca_file)
            r = await client.request("GET", f"https://site.test:{srv.port}/")
        self.assertEqual(r.status, 200)
        self.assertTrue(r.tls_version.startswith("TLSv1"))
        self.assertTrue(r.tls_cipher)

    async def test_untrusted_ca_fails_closed_by_default(self):
        with self._server("site.test", ["site.test"]) as srv:
            res = StaticResolver({"site.test": ["127.0.0.1"]})
            client, _, _ = make_client(f"https://site.test:{srv.port}/", resolver=res)   # no ca_file
            with self.assertRaises(HttpError) as cm:
                await client.request("GET", f"https://site.test:{srv.port}/")
        self.assertEqual(cm.exception.kind, "tls_verify")

    async def test_hostname_mismatch_fails_closed(self):
        with self._server("other.test", ["other.test"]) as srv:
            res = StaticResolver({"site.test": ["127.0.0.1"]})
            client, _, _ = make_client(f"https://site.test:{srv.port}/", resolver=res, ca_file=self.ca_file)
            with self.assertRaises(HttpError) as cm:
                await client.request("GET", f"https://site.test:{srv.port}/")
        self.assertEqual(cm.exception.kind, "tls_verify")

    async def test_verification_can_be_disabled_explicitly(self):
        with self._server("other.test", ["other.test"]) as srv:
            res = StaticResolver({"site.test": ["127.0.0.1"]})
            client, _, _ = make_client(f"https://site.test:{srv.port}/", resolver=res)
            client.verify_tls = False
            r = await client.request("GET", f"https://site.test:{srv.port}/")
        self.assertEqual(r.status, 200)

    async def test_plain_http_to_tls_port_is_an_error_not_a_hang(self):
        with self._server("site.test", ["site.test"]) as srv:
            client, _, _ = make_client(f"http://127.0.0.1:{srv.port}/", read_timeout=2)
            with self.assertRaises(HttpError):
                await client.request("GET", f"http://127.0.0.1:{srv.port}/")


if __name__ == "__main__":
    unittest.main()
