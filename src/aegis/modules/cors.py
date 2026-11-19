"""CORS policy probing using inert, clearly fake Origin header values (no third-party host is contacted)."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..context import ScanContext
from ..errors import HttpError, ScopeViolation, SSRFBlocked
from ..httpclient import HttpResponse
from ..models import CheckStatus, Severity
from ._util import ev
from .base import DetectionModule, register

PROBE_ORIGIN = "https://aegis-cors-probe.invalid"
_API_LIKE = re.compile(r"(?i)(/api/|/graphql|/rest/|/v\d+/|\.json($|\?))")
_DANGEROUS_METHODS = {"PUT", "DELETE", "PATCH"}


def _cors(resp: HttpResponse) -> tuple[str | None, bool, list[str]]:
    acao = resp.headers.get("access-control-allow-origin")
    acac = (resp.headers.get("access-control-allow-credentials") or "").strip().lower() == "true"
    vary = [v.strip().lower() for v in (resp.headers.get("vary") or "").split(",")]
    return (acao.strip() if acao else None), acac, vary


@register
class CorsModule(DetectionModule):
    id = "cors"
    name = "CORS configuration"
    description = "Reflected/null/wildcard origins, credential combinations, allow-list bypasses and preflight."
    order = 40

    async def run(self, ctx: ScanContext) -> None:
        limit = ctx.config.cors_probe_limit
        if limit <= 0:
            self.check(ctx, "cors.simple", "CORS simple requests", CheckStatus.SKIPPED, "disabled by configuration")
            return
        urls = [ctx.base.url if ctx.base else ctx.target.url]
        for p in ctx.pages:
            if p.kind != "js" and p.response.status < 400 and _API_LIKE.search(p.url) and p.url not in urls:
                urls.append(p.url)
        urls = urls[:limit]
        host = ctx.target.host
        full = ctx.target.is_ip_literal is False
        origins = {"null": "null"}
        if full:
            origins["prefix"] = f"https://{host}.aegis-cors-probe.invalid"
            origins["suffix"] = f"https://aegis-cors-probe-{host}"
        if urls[0].startswith("https://"):
            port = ctx.target.port
            origins["http"] = f"http://{host}" + ("" if port in (80, 443) else f":{port}")
        errors = 0
        for i, url in enumerate(urls):
            try:
                await self._simple(ctx, url, origins if i == 0 else {"null": "null"})
            except (HttpError, ScopeViolation, SSRFBlocked) as exc:
                errors += 1
                ctx.fetch_errors.append((url, f"cors probe: {exc}"))
        try:
            await self._preflight(ctx, urls[0])
            pre = CheckStatus.COMPLETED
        except (HttpError, ScopeViolation, SSRFBlocked) as exc:
            pre = CheckStatus.PARTIAL
            ctx.fetch_errors.append((urls[0], f"cors preflight: {exc}"))
        self.check(ctx, "cors.simple", "CORS simple requests", CheckStatus.PARTIAL if errors else CheckStatus.COMPLETED,
                   f"{len(urls)} URL(s) probed" + (f", {errors} failed" if errors else ""))
        self.check(ctx, "cors.preflight", "CORS preflight", pre, urls[0])

    async def _get(self, ctx: ScanContext, url: str, origin: str) -> HttpResponse:
        r = await ctx.client.request("GET", url, headers={"Origin": origin}, follow_redirects=True, max_bytes=50_000)
        ctx.responses.append(r)
        return r

    async def _simple(self, ctx: ScanContext, url: str, origins: dict[str, str]) -> None:
        r = await self._get(ctx, url, PROBE_ORIGIN)
        acao, acac, vary = _cors(r)
        reflected_any = acao == PROBE_ORIGIN
        component = f"CORS {urlsplit(url).path or '/'}"
        base_ev = [ev("URL", url), ev("Request Origin", PROBE_ORIGIN), ev("Access-Control-Allow-Origin", acao or "absent"),
                   ev("Access-Control-Allow-Credentials", r.headers.get("access-control-allow-credentials") or "absent")]
        dynamic_resp = r if reflected_any else None      # the response that carried a reflected ACAO

        if reflected_any:
            self.find(ctx, "AEG-COR-001" if acac else "AEG-COR-003", url, component=component, evidence=base_ev)
        elif acao == "*":
            if acac:
                self.find(ctx, "AEG-COR-004", url, component=component, evidence=base_ev)
            elif "json" in r.content_type or _API_LIKE.search(url):
                self.find(ctx, "AEG-COR-008", url, component=component, evidence=base_ev)

        for label, origin in origins.items():
            r2 = await self._get(ctx, url, origin)
            acao2, acac2, _ = _cors(r2)
            if acao2 != origin:
                continue
            dynamic_resp = dynamic_resp or r2
            e = [ev("URL", url), ev("Request Origin", origin), ev("Access-Control-Allow-Origin", acao2),
                 ev("Access-Control-Allow-Credentials", r2.headers.get("access-control-allow-credentials") or "absent")]
            if label == "null":
                self.find(ctx, "AEG-COR-002" if acac2 else "AEG-COR-003", url, component=component + " (null)", evidence=e)
            elif label in ("prefix", "suffix") and not reflected_any:
                self.find(ctx, "AEG-COR-005", url, component=component + f" ({label})", evidence=e,
                          severity=Severity.HIGH if acac2 else Severity.MEDIUM)
            elif label == "http":
                self.find(ctx, "AEG-COR-009", url, component=component, evidence=e)

        if dynamic_resp is not None:
            _, _, dvary = _cors(dynamic_resp)
            if "origin" not in dvary and "*" not in dvary:
                self.find(ctx, "AEG-COR-006", url, component=component,
                          evidence=[ev("URL", url), ev("Vary", dynamic_resp.headers.get("vary") or "absent")])

    async def _preflight(self, ctx: ScanContext, url: str) -> None:
        r = await ctx.client.request(
            "OPTIONS", url, follow_redirects=False, max_bytes=20_000,
            headers={"Origin": PROBE_ORIGIN, "Access-Control-Request-Method": "PUT",
                     "Access-Control-Request-Headers": "authorization, x-aegis-probe"})
        ctx.responses.append(r)
        if r.status not in (200, 204):
            return
        acao, acac, _ = _cors(r)
        if acao not in (PROBE_ORIGIN, "*"):
            return
        methods = {m.strip().upper() for m in (r.headers.get("access-control-allow-methods") or "").split(",")}
        headers = (r.headers.get("access-control-allow-headers") or "").lower()
        problems = []
        if methods & _DANGEROUS_METHODS or "*" in methods:
            problems.append(f"allows state-changing methods ({', '.join(sorted(methods & _DANGEROUS_METHODS)) or '*'})")
        if "x-aegis-probe" in headers or headers.strip() == "*":
            problems.append("accepts arbitrary request headers")
        if acao == PROBE_ORIGIN:
            problems.append("reflects an arbitrary Origin")
        if len(problems) >= 2 and (methods & _DANGEROUS_METHODS or "x-aegis-probe" in headers):
            self.find(ctx, "AEG-COR-007", url, component=f"CORS preflight {urlsplit(url).path or '/'}", evidence=[
                ev("URL", url), ev("Allow-Origin", acao), ev("Allow-Methods", r.headers.get("access-control-allow-methods") or "absent"),
                ev("Allow-Headers", r.headers.get("access-control-allow-headers") or "absent"),
                ev("Observations", "; ".join(problems))])
