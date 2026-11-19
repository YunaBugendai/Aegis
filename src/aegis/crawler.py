"""Bounded, same-origin, GET-only crawler.

Follows static links only (no JavaScript execution, no form submission). Obeys depth / URL limits,
robots.txt (optional), and skips links that look state-changing (logout, delete, ...).
"""
from __future__ import annotations

import asyncio
import re
import urllib.robotparser
from urllib.parse import urldefrag, urljoin, urlsplit

from .context import ScanContext
from .errors import HttpError, RequestBudgetExceeded, ScanCancelled, ScopeViolation, SSRFBlocked
from .httpclient import HttpResponse
from .models import CheckStatus
from .pages import Page, looks_like_html, parse_html

_DANGEROUS = re.compile(r"(?i)(log-?out|sign-?out|delete|remove|unsubscribe|destroy|revoke|deactivate|reset|cancel)")
_MAX_VARIANTS_PER_PATH = 3
_SKIP_EXT = re.compile(r"(?i)\.(png|jpe?g|gif|svg|ico|webp|css|woff2?|ttf|eot|pdf|zip|gz|mp[34]|avi|mov|exe|dmg)$")
MODULE = "crawler"


def normalise_url(url: str) -> str:
    url, _ = urldefrag(url)
    parts = urlsplit(url)
    return parts._replace(scheme=parts.scheme.lower(), netloc=parts.netloc.lower(),
                          path=parts.path or "/").geturl()


class Crawler:
    def __init__(self, ctx: ScanContext) -> None:
        self.ctx = ctx
        self.robots: urllib.robotparser.RobotFileParser | None = None
        self._variants: dict[str, int] = {}

    async def run(self) -> None:
        ctx = self.ctx
        cfg = ctx.config
        start = normalise_url(ctx.target.url)
        await self._load_robots()
        visited: set[str] = set()
        level: list[tuple[str, int]] = [(start, 0)]
        truncated = False
        try:
            while level:
                batch: list[tuple[str, int]] = []
                for url, depth in level:
                    if url in visited:
                        continue
                    if len(visited) + len(batch) < cfg.max_urls:
                        batch.append((url, depth))
                    else:
                        truncated = True            # a discovered URL was dropped because of the limit
                if not batch:
                    break
                visited.update(u for u, _ in batch)
                outcomes = await asyncio.gather(*(self._fetch(u, d) for u, d in batch), return_exceptions=True)
                pages = self._settle(outcomes)
                if ctx.budget_exhausted:
                    ctx.limit("The request budget was exhausted; crawling and some checks were cut short.")
                    break
                level = []
                for page in pages:
                    if page is None or page.kind != "html" or page.html is None or page.depth >= cfg.max_crawl_depth:
                        continue
                    for link in self._links(page):
                        if link not in visited and all(link != u for u, _ in level):
                            level.append((link, page.depth + 1))
        except RequestBudgetExceeded:
            ctx.budget_exhausted = True
            ctx.limit("The request budget was exhausted; crawling and some checks were cut short.")
        if truncated:
            ctx.limit(f"Crawl stopped at the configured limit of {cfg.max_urls} URLs; further pages were not assessed.")
        if cfg.max_js_files:
            await self._fetch_scripts()
        status = CheckStatus.COMPLETED if ctx.pages else CheckStatus.FAILED
        detail = (f"{len(ctx.html_pages())} HTML page(s), {len(ctx.js_pages())} script(s) fetched; "
                  f"{len(ctx.fetch_errors)} fetch error(s)")
        ctx.record(MODULE, "crawl", "Same-origin crawl", status, detail)

    # ------------------------------------------------------------------------------------------
    async def _load_robots(self) -> None:
        ctx = self.ctx
        url = ctx.target.url_for("/robots.txt")
        try:
            resp = await ctx.client.request("GET", url, max_bytes=100_000)
        except ScanCancelled:
            raise
        except (HttpError, ScopeViolation, SSRFBlocked) as exc:
            ctx.fetch_errors.append((url, str(exc)))
            return
        ctx.responses.append(resp)
        if resp.status == 200 and "html" not in resp.content_type:
            ctx.robots_text = resp.text
            if ctx.config.respect_robots_txt:
                rp = urllib.robotparser.RobotFileParser()
                rp.parse(resp.text.splitlines())
                self.robots = rp

    def _settle(self, outcomes: list) -> list[Page | None]:
        """Called only after ALL sibling tasks finished, so none can outlive the crawl."""
        pages: list[Page | None] = []
        cancelled: ScanCancelled | None = None
        for o in outcomes:
            if isinstance(o, ScanCancelled):
                cancelled = o
            elif isinstance(o, RequestBudgetExceeded):
                self.ctx.budget_exhausted = True
            elif isinstance(o, BaseException):
                raise o
            else:
                pages.append(o)
        if cancelled is not None:
            raise cancelled
        return pages

    async def _fetch(self, url: str, depth: int) -> Page | None:
        ctx = self.ctx
        try:
            resp = await ctx.client.request("GET", url)
        except (ScanCancelled, RequestBudgetExceeded):
            raise
        except (HttpError, ScopeViolation, SSRFBlocked) as exc:
            ctx.fetch_errors.append((url, str(exc)))
            return None
        ctx.responses.append(resp)
        if ctx.base is None and depth == 0:
            ctx.base = resp
        kind = "html" if looks_like_html(resp) else "other"
        page = Page(resp.url, resp, kind, parse_html(resp.text) if kind == "html" else None, depth)
        ctx.pages.append(page)
        return page

    def _links(self, page: Page) -> list[str]:
        assert page.html is not None
        base = urljoin(page.url, page.html.base_href) if page.html.base_href else page.url
        out: list[str] = []
        for raw in [*page.html.links, *page.html.meta_refresh]:
            if raw.lower().startswith(("javascript:", "mailto:", "tel:", "data:", "#")):
                continue
            url = normalise_url(urljoin(base, raw))
            if not self.ctx.scope.allows(url) or _SKIP_EXT.search(urlsplit(url).path):
                continue
            parts = urlsplit(url)
            if _DANGEROUS.search(parts.path + "?" + parts.query):
                continue
            if self.robots is not None and not self.robots.can_fetch(self.ctx.config.user_agent, url):
                continue
            key = parts.path
            self._variants[key] = self._variants.get(key, 0) + (1 if parts.query else 0)
            if parts.query and self._variants[key] > _MAX_VARIANTS_PER_PATH:
                continue          # crawl-trap guard: many query variants of one path
            out.append(url)
        return out

    async def _fetch_scripts(self) -> None:
        ctx = self.ctx
        wanted: list[str] = []
        for page in ctx.html_pages():
            assert page.html is not None
            base = urljoin(page.url, page.html.base_href) if page.html.base_href else page.url
            for s in page.html.scripts:
                url = normalise_url(urljoin(base, s.src))
                if ctx.scope.allows(url) and url not in wanted:
                    wanted.append(url)
        wanted = wanted[: ctx.config.max_js_files]

        async def one(url: str) -> None:
            try:
                resp = await ctx.client.request("GET", url)
            except (ScanCancelled, RequestBudgetExceeded):
                raise
            except (HttpError, ScopeViolation, SSRFBlocked) as exc:
                ctx.fetch_errors.append((url, str(exc)))
                return
            ctx.responses.append(resp)
            if resp.status == 200:
                ctx.pages.append(Page(resp.url, resp, "js", None, 99))

        self._settle(await asyncio.gather(*(one(u) for u in wanted), return_exceptions=True))
        if ctx.budget_exhausted:
            ctx.limit("The request budget was exhausted while fetching scripts.")


__all__ = ["Crawler", "normalise_url", "HttpResponse"]
