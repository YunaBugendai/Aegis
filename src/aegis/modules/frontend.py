"""Frontend security: SRI, mixed content, cleartext forms, library versions, embedded secrets, DOM sinks, source maps.

Only same-origin scripts are fetched. Third-party scripts are *not* contacted: they are out of scope.
Discovered credentials are reported (redacted) and never used.
"""
from __future__ import annotations

import base64
import re

from typing import Any
from urllib.parse import urljoin, urlsplit

from ..advisories import advisories_for, eol_for, libs_from_banner, libs_from_url
from ..context import ScanContext
from ..errors import HttpError, RequestBudgetExceeded, ScanCancelled, ScopeViolation, SSRFBlocked
from ..models import CheckStatus, Confidence, FindingType, Severity, Verification, clean_text
from ..pages import Page
from ..secrets_scan import find_secrets
from ._util import ev
from .base import DetectionModule, register

_SRI_EXEMPT_HOSTS = {"fonts.googleapis.com", "fonts.gstatic.com"}     # dynamic CSS cannot carry stable hashes
_SOURCE = r"(?:location\.(?:hash|search|href)|document\.(?:URL|documentURI|referrer)|window\.name)"
_SINKS = (
    re.compile(r"\.innerHTML\s*\+?="), re.compile(r"\.outerHTML\s*="), re.compile(r"document\.write(?:ln)?\s*\("),
    re.compile(r"\.insertAdjacentHTML\s*\("), re.compile(r"\beval\s*\("), re.compile(r"new\s+Function\s*\("),
    re.compile(r"\$\(\s*(?:window\.)?location\.(?:hash|search)"),
)
_SOURCE_RX = re.compile(_SOURCE)
_KNOWN_LIB_FILE = re.compile(r"(?i)(jquery|bootstrap|angular|lodash|moment|react|vue|polyfill|popper|axios|gtag|analytics)")
_SOURCEMAP_COMMENT = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")
_ACTIVE_TAGS = {"object", "embed", "iframe"}
_STRING_LITERAL = re.compile(r"""(["'`])(?:(?!\1)[^\\\n]|\\.){8,}?\1""")
_LONG_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=]{24,}")


def scrub_snippet(code: str) -> str:
    """Code excerpts must show structure only: string literals and long tokens may be secrets."""
    code = _STRING_LITERAL.sub(lambda m: m.group(1) + "..." + m.group(1), code)
    return _LONG_TOKEN.sub("<token>", code)


@register
class FrontendModule(DetectionModule):
    id = "frontend"
    name = "Frontend security"
    description = "SRI, mixed content, insecure forms, library versions, embedded secrets, DOM sinks, source maps."
    order = 80

    async def run(self, ctx: ScanContext) -> None:
        if not ctx.pages:
            self.check(ctx, "frontend.analysis", "Frontend analysis", CheckStatus.NOT_APPLICABLE, "no pages were fetched")
            return
        html, js = ctx.html_pages(), ctx.js_pages()
        self._resources(ctx, html)
        self._forms(ctx, html)
        self._libraries(ctx, html, js)
        self._secrets(ctx, html, js)
        self._dom(ctx, html, js)
        await self._source_maps(ctx, js)
        self.check(ctx, "frontend.analysis", "Frontend analysis", CheckStatus.COMPLETED,
                   f"{len(html)} HTML page(s) and {len(js)} same-origin script(s) analysed; "
                   "third-party scripts were not fetched and JavaScript was not executed")

    # ------------------------------------------------------------------------------------------
    def _resources(self, ctx: ScanContext, pages: list[Page]) -> None:
        for page in pages:
            assert page.html is not None
            base = urljoin(page.url, page.html.base_href) if page.html.base_href else page.url
            https = page.url.startswith("https://")
            third_party = []
            for s in page.html.scripts:
                third_party.append(("script", urljoin(base, s.src), s.integrity))
            for sh in page.html.sheets:
                third_party.append(("stylesheet", urljoin(base, sh.href), sh.integrity))
            for tag, url, integrity in third_party:
                p = urlsplit(url)
                if p.scheme in ("http", "https") and (p.hostname or "") != ctx.target.host and not integrity \
                        and (p.hostname or "") not in _SRI_EXEMPT_HOSTS:
                    self.find(ctx, "AEG-FE-005", page.url, component=url, scope=url, evidence=[
                        ev("Resource", url), ev("Element", tag), ev("Found on", page.url)])
            if not https:
                continue
            active = [("script", urljoin(base, s.src)) for s in page.html.scripts] + \
                     [("stylesheet", urljoin(base, sh.href)) for sh in page.html.sheets]
            for r in page.html.resources:
                active.append((r.tag, urljoin(base, r.url)) if r.tag in _ACTIVE_TAGS else (r.tag, "~" + urljoin(base, r.url)))
            for tag, url in active:
                passive = url.startswith("~")
                url = url.lstrip("~")
                if url.lower().startswith("http://"):
                    self.find(ctx, "AEG-FE-006", page.url, component=url, scope=url,
                              severity=Severity.LOW if passive else Severity.MEDIUM,
                              evidence=[ev("Insecure resource", url), ev("Element", tag),
                                        ev("Type", "passive (display)" if passive else "active (can change the page)"),
                                        ev("Found on", page.url)])

    def _forms(self, ctx: ScanContext, pages: list[Page]) -> None:
        for page in pages:
            assert page.html is not None
            page_https = page.url.startswith("https://")
            for f in page.html.forms:
                action = urljoin(page.url, f.action) if f.action else page.url
                insecure_action = page_https and action.lower().startswith("http://")
                if f.has_password and (not page_https or insecure_action or f.method == "get"):
                    why = "page served over HTTP" if not page_https else (
                        "form posts to an http:// URL" if insecure_action else "password submitted with GET (appears in URLs)")
                    self.find(ctx, "AEG-FE-007", page.url, component=action, scope=f"{page.url}|{action}",
                              evidence=[ev("Page", page.url), ev("Form action", action), ev("Method", f.method.upper()),
                                        ev("Why flagged", why)])
                elif insecure_action:
                    self.find(ctx, "AEG-FE-007", page.url, component=action, scope=f"{page.url}|{action}",
                              severity=Severity.MEDIUM, finding_type=FindingType.MISCONFIGURATION,
                              evidence=[ev("Page", page.url), ev("Form action", action), ev("Method", f.method.upper()),
                                        ev("Why flagged", "form on an HTTPS page submits to http://")],
                              title_suffix="no password field")
            if not page_https and page.html.has_password_input and not any(f.has_password for f in page.html.forms):
                self.find(ctx, "AEG-FE-007", page.url, component=page.url, scope=f"{page.url}|loose",
                          evidence=[ev("Page", page.url), ev("Why flagged", "password input on a page served over HTTP")])

    # ------------------------------------------------------------------------------------------
    def _libraries(self, ctx: ScanContext, html: list[Page], js: list[Page]) -> None:
        found: dict[tuple[str, str], dict] = {}

        def note(lib: str, ver: str, how: str, where: str, conf: Confidence) -> None:
            e = found.setdefault((lib, ver), {"where": [], "conf": conf})
            e["where"].append(f"{how}: {where}")
            if conf.rank > e["conf"].rank:
                e["conf"] = conf

        for page in html:
            assert page.html is not None
            for s in page.html.scripts:
                u = urljoin(page.url, s.src)
                for lib, ver in libs_from_url(urlsplit(u).path):
                    note(lib, ver, "URL", u, Confidence.MEDIUM)
        for page in js:
            for lib, ver in libs_from_url(urlsplit(page.url).path):
                note(lib, ver, "URL", page.url, Confidence.MEDIUM)
            for lib, ver in libs_from_banner(page.text):
                note(lib, ver, "banner", page.url, Confidence.HIGH)

        for (lib, ver), info in sorted(found.items()):
            advs = advisories_for(lib, ver)
            where = "; ".join(dict.fromkeys(info["where"]))[:300]
            if advs:
                sev = max((a.severity for a in advs), key=lambda s: s.rank)
                self.find(ctx, "AEG-FE-001", ctx.target.url, component=f"{lib} {ver}", scope=f"{lib}@{ver}",
                          severity=sev, confidence=info["conf"], title_suffix=f"{lib} {ver}",
                          evidence=[ev("Detected library", f"{lib} {ver}"), ev("Detection", where)] + [
                              ev(", ".join(a.ids), f"{a.summary} (fixed in {a.fixed_in(ver)})", 200) for a in advs])
            eol = eol_for(lib, ver)
            if eol:
                self.find(ctx, "AEG-FE-002", ctx.target.url, component=f"{lib} {ver}", scope=f"eol:{lib}@{ver}",
                          confidence=info["conf"], title_suffix=eol[0],
                          evidence=[ev("Detected library", f"{lib} {ver}"), ev("End of life", eol[1]), ev("Detection", where)])
        self.check(ctx, "frontend.libraries", "Library versions", CheckStatus.PARTIAL,
                   f"{len(found)} versioned librar(ies) identified; compared with a small built-in advisory snapshot "
                   "(use a dedicated SCA tool for full coverage)")

    # ------------------------------------------------------------------------------------------
    def _secrets(self, ctx: ScanContext, html: list[Page], js: list[Page]) -> None:
        for page in [*html, *js]:
            for hit in find_secrets(page.text):
                kw: dict[str, Any] = {}
                if hit.is_private_key:
                    kw = {"finding_type": FindingType.CONFIRMED, "verification": Verification.CONFIRMED,
                          "confidence": Confidence.HIGH}
                else:
                    kw = {"confidence": hit.confidence}
                self.find(ctx, "AEG-FE-003", page.url, component=hit.kind, scope=f"{hit.kind}:{hit.fingerprint}",
                          severity=hit.severity, title_suffix=hit.kind, **kw,
                          evidence=[ev("Type", hit.kind), ev("Location", f"{page.url} line {hit.line}"),
                                    ev("Value (redacted)", hit.redacted)])
        self.check(ctx, "frontend.secrets", "Embedded credentials", CheckStatus.COMPLETED,
                   "pattern-based; discovered values were neither tested nor used")

    # ------------------------------------------------------------------------------------------
    def _dom(self, ctx: ScanContext, html: list[Page], js: list[Page]) -> None:
        units: list[tuple[str, str]] = []
        for p in js:
            if not _KNOWN_LIB_FILE.search(p.url) and not libs_from_banner(p.text):
                units.append((p.url, p.text))
        for p in html:
            assert p.html is not None
            units.extend((p.url + " (inline script)", s) for s in p.html.inline_scripts)
        for where, text in units:
            hits = []
            for rx in _SINKS:
                for m in rx.finditer(text):
                    window = text[max(0, m.start() - 160): m.end() + 160]
                    src = _SOURCE_RX.search(window)
                    if src or rx.pattern.startswith(r"\$\("):
                        snippet = scrub_snippet(re.sub(r"\s+", " ", window))[:160]
                        hits.append((m.group(0).strip(), src.group(0) if src else "location", snippet))
                    if len(hits) >= 3:
                        break
            if hits:
                self.find(ctx, "AEG-FE-008", where.split(" (")[0], component=where, scope=where, evidence=[
                    ev("Location", where), *[ev(f"Sink/source #{i + 1}", f"{s} <- {r}") for i, (s, r, _) in enumerate(hits)],
                    ev("Snippet", clean_text(hits[0][2], 160))])
        self.check(ctx, "frontend.dom", "DOM source-to-sink heuristics", CheckStatus.PARTIAL,
                   "static pattern matching on first-party scripts only; data flow was not analysed and "
                   "DOM-based XSS cannot be confirmed without executing the page")

    # ------------------------------------------------------------------------------------------
    async def _source_maps(self, ctx: ScanContext, js: list[Page]) -> None:
        checked: set[str] = set()
        failures = 0
        for page in js[:10]:
            ctx.cancel.raise_if_cancelled()
            tail = page.text[-1500:]
            m = list(_SOURCEMAP_COMMENT.finditer(tail))
            ref = m[-1].group(1) if m else None
            if ref and ref.startswith("data:"):
                self._inline_map(ctx, page, ref)
                continue
            candidate = urljoin(page.url, ref) if ref else (page.url.split("?")[0] + ".map" if page.url.split("?")[0].endswith(".js") else None)
            if not candidate or candidate in checked or not ctx.scope.allows(candidate):
                continue
            checked.add(candidate)
            try:
                r = await ctx.client.request("GET", candidate, max_bytes=16_384)
            except (ScanCancelled, RequestBudgetExceeded):
                raise
            except (HttpError, ScopeViolation, SSRFBlocked) as exc:
                failures += 1
                ctx.fetch_errors.append((candidate, str(exc)))
                continue
            ctx.responses.append(r)
            t = r.text
            if r.status == 200 and re.search(r'"version"\s*:\s*3', t) and re.search(r'"sources"\s*:', t):
                has_content = '"sourcesContent"' in t
                self.find(ctx, "AEG-FE-004", candidate, component=candidate, scope=candidate,
                          severity=Severity.MEDIUM if has_content else Severity.LOW,
                          evidence=[ev("Source map", candidate), ev("Referenced by", page.url),
                                    ev("Referenced via", "sourceMappingURL comment" if ref else "conventional .map path"),
                                    ev("sourcesContent seen in first bytes", "yes" if has_content else "not in the bytes inspected"),
                                    ev("Bytes inspected", len(r.body))])
        self.check(ctx, "frontend.sourcemaps", "Source maps", CheckStatus.PARTIAL if failures else CheckStatus.COMPLETED,
                   f"{len(checked)} candidate map(s) requested (first 16 KB only)")

    def _inline_map(self, ctx: ScanContext, page: Page, ref: str) -> None:
        try:
            payload = ref.split(",", 1)[1]
            raw = base64.b64decode(payload[:60_000] + "=" * (-len(payload[:60_000]) % 4), validate=False)[:20_000]
            text = raw.decode("utf-8", "replace")
        except (IndexError, ValueError):
            return
        if re.search(r'"version"\s*:\s*3', text):
            has_content = '"sourcesContent"' in text
            self.find(ctx, "AEG-FE-004", page.url, component=page.url + " (inline)", scope=page.url + "#inline",
                      severity=Severity.MEDIUM if has_content else Severity.LOW,
                      evidence=[ev("Script", page.url), ev("Source map", "embedded as a data: URI"),
                                ev("sourcesContent seen", "yes" if has_content else "no")])
