"""HTTP security headers, information disclosure and redirect behaviour."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..context import ScanContext
from ..models import CheckStatus, FindingType, Severity
from ..pages import Page
from ._util import ev, is_session_like, origin_of
from .base import DetectionModule, register

_VERSION = re.compile(r"\d+\.\d+")
_SENSITIVE_PATH = re.compile(r"(?i)/(login|signin|sign-in|account|admin|checkout|profile|dashboard|my[-_]?\w*)(/|$|\?)")
_UNSAFE_REFERRER = {"unsafe-url", "no-referrer-when-downgrade"}
_DISCLOSURE_HEADERS = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")


def parse_csp(policy: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in policy.split(";"):
        toks = part.strip().split()
        if toks:
            out.setdefault(toks[0].lower(), toks[1:])       # first occurrence wins (CSP spec)
    return out


def csp_weaknesses(directives: dict[str, list[str]]) -> list[str]:
    script = directives.get("script-src", directives.get("default-src"))
    if script is None:
        return []
    s = [t.lower() for t in script]
    protected = any(t.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or t == "'strict-dynamic'" for t in s)
    issues: list[str] = []
    if "'unsafe-inline'" in s and not protected:
        issues.append("script sources allow 'unsafe-inline' without a nonce or hash")
    if "'unsafe-eval'" in s:
        issues.append("script sources allow 'unsafe-eval'")
    if "'strict-dynamic'" not in s:
        for tok in s:
            if tok == "*":
                issues.append("script sources contain the wildcard '*'")
            elif tok in ("https:", "http:", "data:"):
                issues.append(f"script sources allow any {tok} URL")
    if any(t.startswith("http://") for t in s):
        issues.append("script sources include plain-http origins")
    return list(dict.fromkeys(issues))


@register
class HttpHeadersModule(DetectionModule):
    id = "http_headers"
    name = "HTTP security headers"
    description = "CSP, framing, MIME sniffing, referrer, permissions, caching, banners and redirect behaviour."
    order = 20
    phase = 2

    async def run(self, ctx: ScanContext) -> None:
        docs = [p for p in ctx.html_pages() if 200 <= p.response.status < 300]
        if ctx.base is not None and ctx.base.status < 300 and all(p.response is not ctx.base for p in docs):
            docs.insert(0, Page(ctx.base.url, ctx.base, "html"))
        if not docs:
            self.check(ctx, "headers.document", "Security headers on HTML documents", CheckStatus.NOT_APPLICABLE,
                       "no successful HTML responses were captured")
        for page in docs:
            self._document(ctx, page)
        if docs:
            self.check(ctx, "headers.document", "Security headers on HTML documents", CheckStatus.COMPLETED,
                       f"{len(docs)} HTML response(s) evaluated")
        self._disclosure(ctx)
        self._redirects(ctx)
        self.check(ctx, "headers.disclosure", "Server information disclosure", CheckStatus.COMPLETED,
                   f"{len(ctx.responses)} response(s) inspected")

    # ------------------------------------------------------------------------------------------
    def _document(self, ctx: ScanContext, page: Page) -> None:
        r, url = page.response, page.url
        origin = origin_of(url)
        https = url.startswith("https://")
        h = r.headers
        meta = page.html
        csp = h.get("content-security-policy")
        report_only = h.get("content-security-policy-report-only")
        effective_csp = csp or (meta.meta_csp if meta else None)

        if not effective_csp:
            if report_only:
                self.find(ctx, "AEG-HDR-003", url, scope=origin, evidence=[ev("CSP-Report-Only", report_only, 200)])
            else:
                self.find(ctx, "AEG-HDR-001", url, scope=origin, evidence=[ev("Checked URL", url),
                          ev("Header", "Content-Security-Policy absent")])
        else:
            issues = csp_weaknesses(parse_csp(effective_csp))
            if issues:
                self.find(ctx, "AEG-HDR-002", url, scope=origin, evidence=[
                    ev("Policy", effective_csp, 300), ev("Weaknesses", "; ".join(issues))])

        xfo = (h.get("x-frame-options") or "").strip().upper()
        frame_ancestors = "frame-ancestors" in parse_csp(csp or "")
        if xfo not in ("DENY", "SAMEORIGIN") and not frame_ancestors:
            self.find(ctx, "AEG-HDR-004", url, scope=origin, evidence=[
                ev("X-Frame-Options", h.get("x-frame-options") or "absent"),
                ev("CSP frame-ancestors", "absent")])

        if (h.get("x-content-type-options") or "").strip().lower() != "nosniff":
            self.find(ctx, "AEG-HDR-005", url, scope=origin, evidence=[
                ev("X-Content-Type-Options", h.get("x-content-type-options") or "absent")])

        ref = h.get("referrer-policy") or (meta.meta_referrer if meta else None)
        if not ref:
            self.find(ctx, "AEG-HDR-006", url, scope=origin, evidence=[ev("Referrer-Policy", "absent")])
        elif any(v.strip().lower() in _UNSAFE_REFERRER for v in ref.split(",")):
            self.find(ctx, "AEG-HDR-006", url, scope=origin, severity=Severity.LOW,
                      evidence=[ev("Referrer-Policy", ref)], title_suffix="unsafe value")

        if "permissions-policy" not in h and "feature-policy" not in h:
            self.find(ctx, "AEG-HDR-007", url, scope=origin, evidence=[ev("Permissions-Policy", "absent")])

        xss = (h.get("x-xss-protection") or "").strip().lower()
        if xss.startswith("1") and "mode=block" not in xss:
            self.find(ctx, "AEG-HDR-011", url, scope=origin, evidence=[ev("X-XSS-Protection", xss)])

        cc = (h.get("cache-control") or "").lower()
        sensitive = bool(_SENSITIVE_PATH.search(urlsplit(url).path + "/")) or any(
            is_session_like(c.split("=", 1)[0].strip()) for c in h.get_all("set-cookie"))
        if sensitive and https and "no-store" not in cc and "private" not in cc:
            self.find(ctx, "AEG-HDR-008", url, evidence=[ev("Cache-Control", h.get("cache-control") or "absent"),
                      ev("Reason flagged", "session-like Set-Cookie or login/account-style path")])

    def _disclosure(self, ctx: ScanContext) -> None:
        reported: set[tuple[str, str]] = set()
        for r in ctx.responses:
            origin = origin_of(r.url)
            server = r.headers.get("server")
            if server and _VERSION.search(server) and (origin, "server") not in reported:
                reported.add((origin, "server"))
                self.find(ctx, "AEG-HDR-009", r.url, component="Server", scope=origin, severity=Severity.LOW,
                          finding_type=FindingType.MISCONFIGURATION,
                          evidence=[ev("Server", server), ev("Seen at", r.url)])
            for name in _DISCLOSURE_HEADERS:
                v = r.headers.get(name)
                if v and (origin, name) not in reported:
                    reported.add((origin, name))
                    versioned = bool(_VERSION.search(v))
                    self.find(ctx, "AEG-HDR-009", r.url, component=name, scope=origin,
                              severity=Severity.LOW if versioned else Severity.INFO,
                              finding_type=FindingType.MISCONFIGURATION if versioned else FindingType.INFORMATIONAL,
                              evidence=[ev(name, v), ev("Seen at", r.url)])

    def _redirects(self, ctx: ScanContext) -> None:
        for r in ctx.responses:
            hop = r.blocked_redirect
            if hop is None:
                continue
            if "downgrade" in (hop.reason or ""):
                self.find(ctx, "AEG-HDR-010", hop.url, scope=hop.url, evidence=[
                    ev("From", hop.url), ev("Location", hop.location or ""), ev("Status", hop.status)])
            else:
                dest = urlsplit(hop.location or "").netloc or "unparseable"
                self.find(ctx, "AEG-HDR-012", hop.url, scope=dest, component=dest, evidence=[
                    ev("From", hop.url), ev("Location", hop.location or ""), ev("Reason", hop.reason or "")])
