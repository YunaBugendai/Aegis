import asyncio
import unittest

from aegis.crawler import Crawler, normalise_url
from tests.support.helpers import fake_ctx, make_client
from tests.support.resolvers import StaticResolver
from tests.support.servers import SiteServer

HTML = [("Content-Type", "text/html")]


def page(body):
    return 200, HTML, f"<html><body>{body}</body></html>"


async def crawl(routes, **cfg):
    def app(req):
        path = req.path
        return routes.get(path) or routes.get(path.split("?")[0]) or (404, HTML, "<html>nf</html>")
    with SiteServer(app) as srv:
        res = StaticResolver({"site.test": ["127.0.0.1"], "other.test": ["127.0.0.1"]})
        url = f"http://site.test:{srv.port}/"
        client, _, _ = make_client(url, resolver=res, **cfg)
        ctx = fake_ctx(url, client=client)
        await Crawler(ctx).run()
    return ctx, srv


class Boundaries(unittest.IsolatedAsyncioTestCase):
    async def test_only_same_origin_is_ever_requested(self):
        routes = {"/": page('<a href="/a">a</a><a href="http://other.test:1/x">o</a><a href="//other.test/y">p</a>'
                            '<a href="https://site.test/z">https</a><a href="ftp://site.test/f">ftp</a>'
                            '<a href="mailto:a@b.c">m</a><a href="javascript:void(0)">j</a>'),
                  "/a": page("a")}
        ctx, srv = await crawl(routes)
        self.assertEqual(sorted(srv.paths()), ["/", "/a", "/robots.txt"])
        self.assertTrue(all(r.host.startswith("site.test:") for r in srv.requests))

    async def test_depth_limit(self):
        routes = {"/": page('<a href="/d1">1</a>'), "/d1": page('<a href="/d2">2</a>'), "/d2": page('<a href="/d3">3</a>'), "/d3": page("end")}
        ctx, srv = await crawl(routes, max_crawl_depth=2)
        self.assertIn("/d2", srv.paths())
        self.assertNotIn("/d3", srv.paths())
        ctx, srv = await crawl(routes, max_crawl_depth=0)
        self.assertNotIn("/d1", srv.paths())

    async def test_url_limit_is_reported_as_a_limitation(self):
        links = "".join(f'<a href="/p{i}">p</a>' for i in range(30))
        ctx, srv = await crawl({"/": page(links)}, max_urls=5)
        fetched = [p for p in srv.paths() if p.startswith("/p")]
        self.assertLessEqual(len(ctx.html_pages()), 5)
        self.assertLessEqual(len(fetched), 4)
        self.assertTrue(any("configured limit of 5 URLs" in l for l in ctx.limitations))

    async def test_state_changing_looking_links_are_never_followed(self):
        links = "".join(f'<a href="{u}">x</a>' for u in ("/logout", "/sign-out", "/delete?id=1", "/account/remove", "/unsubscribe", "/reset-password"))
        ctx, srv = await crawl({"/": page(links + '<a href="/safe">s</a>'), "/safe": page("ok")})
        self.assertEqual(sorted(p for p in srv.paths() if p != "/robots.txt"), ["/", "/safe"])

    async def test_robots_txt_is_obeyed_but_can_be_disabled(self):
        routes = {"/": page('<a href="/private/x">p</a><a href="/public">q</a>'), "/robots.txt": (200, [("Content-Type", "text/plain")], "User-agent: *\nDisallow: /private/\n"),
                  "/private/x": page("secret"), "/public": page("ok")}
        ctx, srv = await crawl(routes)
        self.assertNotIn("/private/x", srv.paths())
        self.assertIn("/public", srv.paths())
        self.assertIn("Disallow", ctx.robots_text)
        ctx, srv = await crawl(routes, respect_robots_txt=False)
        self.assertIn("/private/x", srv.paths())

    async def test_query_variant_trap_is_capped(self):
        links = "".join(f'<a href="/cal?month={i}">m</a>' for i in range(40))
        ctx, srv = await crawl({"/": page(links), "/cal": page("c")})
        self.assertLessEqual(len([p for p in srv.paths() if p.startswith("/cal")]), 4)

    async def test_binary_assets_and_fragments(self):
        ctx, srv = await crawl({"/": page('<a href="/a.pdf">d</a><a href="/img.png">i</a><a href="/page#frag">f</a><a href="/page#other">g</a>'), "/page": page("p")})
        self.assertEqual(sorted(p for p in srv.paths() if p != "/robots.txt"), ["/", "/page"])    # fragments dedupe, assets skipped

    async def test_base_href_and_meta_refresh(self):
        routes = {"/": (200, HTML, '<html><head><base href="/sub/"><meta http-equiv="refresh" content="0; url=/refreshed"></head><body><a href="rel">r</a></body></html>'),
                  "/sub/rel": page("r"), "/refreshed": page("x")}
        ctx, srv = await crawl(routes)
        self.assertIn("/sub/rel", srv.paths())
        self.assertIn("/refreshed", srv.paths())

    async def test_only_same_origin_scripts_are_fetched_and_capped(self):
        scripts = '<script src="/a.js"></script><script src="https://cdn.other.test/x.js"></script>' + "".join(f'<script src="/s{i}.js"></script>' for i in range(10))
        ctx, srv = await crawl({"/": page(scripts), "/a.js": (200, [("Content-Type", "application/javascript")], "1")}, max_js_files=3)
        js = [p for p in srv.paths() if p.endswith(".js")]
        self.assertEqual(len(js), 3)
        self.assertEqual(len(ctx.js_pages()), 1)               # only /a.js returned 200
        self.assertFalse([r for r in srv.requests if "cdn.other.test" in r.host])

    async def test_cross_host_redirect_on_start_is_recorded_not_followed(self):
        routes = {"/": (302, [("Location", "http://other.test/x")], "")}
        ctx, srv = await crawl(routes)
        self.assertIsNotNone(ctx.base.blocked_redirect)
        self.assertEqual(len(ctx.html_pages()), 0)
        self.assertFalse([r for r in srv.requests if r.host.startswith("other.test")])

    async def test_fetch_errors_are_recorded_and_404_pages_kept(self):
        ctx, srv = await crawl({"/": page('<a href="/missing">m</a>')})
        self.assertTrue(any(p.response.status == 404 for p in ctx.pages))

    async def test_request_budget_stops_the_crawl_and_is_reported(self):
        links = "".join(f'<a href="/p{i}">p</a>' for i in range(20))
        ctx, srv = await crawl({"/": page(links)}, max_requests=4)
        self.assertTrue(ctx.budget_exhausted)
        self.assertEqual(len(srv.requests), 4)
        self.assertTrue(any("budget" in l for l in ctx.limitations))


class NoOrphanedTasks(unittest.IsolatedAsyncioTestCase):
    async def test_no_request_is_still_in_flight_when_the_crawl_returns(self):
        """Regression: gather() without return_exceptions left sibling fetches running after a budget error."""
        links = "".join(f'<a href="/p{i}">p</a>' for i in range(20))
        def app(req):
            return page(links) if req.path == "/" else page("x")
        with SiteServer(app, delay=0.05) as srv:
            url = f"http://site.test:{srv.port}/"
            client, _, _ = make_client(url, resolver=StaticResolver({"site.test": ["127.0.0.1"]}), max_requests=6)
            ctx = fake_ctx(url, client=client)
            await Crawler(ctx).run()
            seen_at_return = len(srv.requests)
            await asyncio.sleep(0.5)                 # give any orphan time to hit the server
            self.assertEqual(len(srv.requests), seen_at_return)
            self.assertEqual(client.requests_made, 6)
            self.assertEqual(seen_at_return, 6)
            self.assertTrue(ctx.budget_exhausted)


class UrlNormalisation(unittest.TestCase):
    def test_normalise(self):
        self.assertEqual(normalise_url("HTTP://Example.COM/a#x"), "http://example.com/a")
        self.assertEqual(normalise_url("http://example.com"), "http://example.com/")


if __name__ == "__main__":
    unittest.main()
