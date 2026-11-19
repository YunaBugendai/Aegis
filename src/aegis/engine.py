"""Scan engine: validates the target, applies network safety policy, then runs the pipeline.

Aegis does not verify ownership or permission; that remains the operator's responsibility.
The engine knows nothing about the user interface; the CLI (or any other front-end) only calls
``Scanner.scan`` and renders the returned ``ScanResult``.
"""
from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import UTC, datetime
from pathlib import Path

from . import owasp
from .audit import AuditLog
from .cancel import CancelToken
from .config import ScanConfig
from .context import ScanContext
from .crawler import Crawler
from .dnswire import DnsResolver, WireResolver, system_dns_servers
from .errors import RequestBudgetExceeded, ScanCancelled, SSRFBlocked, TargetError
from .httpclient import RateLimiter, SafeHttpClient
from .models import CheckRecord, CheckStatus, ScanResult, ScanStatus
from .modules.base import DetectionModule, discover_modules
from .netpolicy import NetworkPolicy, Resolver
from .normalize import dedupe
from .target import parse_target
from .tls import inspect_tls

log = logging.getLogger("aegis.engine")

STATIC_LIMITATIONS = (
    "Aegis performs passive inspection and a bounded number of non-destructive GET, HEAD and OPTIONS requests. "
    "It cannot discover every vulnerability and makes no claim to.",
    "No attack payloads are sent. Injection flaws (SQLi, XSS, command injection, XXE, SSRF), authentication and "
    "authorization bypass, business-logic flaws and race conditions are not tested and need authorized manual assessment.",
    "Authenticated areas are not assessed: no credentials are used or attempted, so anything behind a login is out of coverage.",
    "JavaScript is not executed. Client-rendered content, runtime behaviour and DOM state are not observed; the crawler "
    "follows static links only, within the configured depth and URL limits.",
    "Library vulnerability data is a small built-in snapshot of well-known advisories, not a vulnerability database.",
    "TLS observations are made from the scanner's network position; CDNs or load balancers may present other configurations elsewhere.",
    "DNS results come from the configured recursive resolver. DNSSEC is checked for presence only (no signature validation) "
    "and DKIM selectors cannot be enumerated, so only common selector names were tried.",
    "Certificate Transparency queries and subdomain enumeration are not performed. Only the explicitly supplied host is assessed.",
    "Only HTTP/1.1 is spoken. HTTP/2 and HTTP/3 specific issues, WAF behaviour and rate-limit-triggered content changes are not assessed.",
    "Aegis does not verify target ownership or permission. Only scan systems you own or have explicit permission to assess.",
    "A report without findings is not proof that the target is secure.",
)


def _now() -> datetime:
    return datetime.now(UTC)


class Scanner:
    """Single-use scan runner (one ``scan`` call per instance)."""

    def __init__(self, config: ScanConfig | None = None, *, resolver: Resolver | None = None,
                 dns: DnsResolver | None = None, audit_path: Path | None = None,
                 modules: list[type[DetectionModule]] | None = None) -> None:
        self.config = config or ScanConfig()
        self._resolver = resolver
        self._dns = dns
        self.audit_path = audit_path
        self._module_classes = modules
        self.cancel_token = CancelToken()

    def cancel(self) -> None:
        self.cancel_token.cancel()

    # ------------------------------------------------------------------------------------------
    async def scan(self, raw_target: str) -> ScanResult:
        cfg = self.config
        started = _now()
        audit = AuditLog(self.audit_path)
        try:
            target = parse_target(raw_target)
            scope = target.scope()
            policy = NetworkPolicy(lab_mode=cfg.lab_mode)
            limiter = RateLimiter(cfg.requests_per_second)
            client = SafeHttpClient(cfg, scope, policy, audit, resolver=self._resolver, cancel=self.cancel_token,
                                    limiter=limiter)
            scan_id = uuid.uuid4().hex[:12]
            audit.record("scan_start", scan_id=scan_id, target=target.url, lab_mode=cfg.lab_mode,
                         ownership_verified=False, config=cfg.to_public_dict())
            try:
                await policy.resolve_validated(target.host, target.port, client.resolver)
            except SSRFBlocked as exc:
                audit.record("target_blocked", reason=str(exc))
                raise
            except OSError as exc:
                raise TargetError(f"cannot resolve {target.host}: {exc}") from exc

            dns = self._make_dns(limiter, audit)
            audit.record("ownership_verification", status="not_performed",
                         note="operator is responsible for ensuring permission to scan this target")
            ctx = ScanContext(config=cfg, target=target, scope=scope, client=client, audit=audit,
                              cancel=self.cancel_token, dns=dns,
                              dns_domain=None if cfg.lab_mode or target.is_ip_literal else target.host)
            status, error = ScanStatus.COMPLETED, None
            try:
                await asyncio.wait_for(self._pipeline(ctx, policy, limiter), cfg.scan_timeout)
            except ScanCancelled:
                status, error = ScanStatus.CANCELLED, "cancelled by operator"
            except TimeoutError:
                self.cancel_token.cancel()
                status, error = ScanStatus.CANCELLED, f"overall scan time limit of {cfg.scan_timeout:.0f}s reached"
                ctx.limit(error)
            return self._finalize(ctx, scan_id, status, error, started, audit)
        finally:
            audit.close()

    # ------------------------------------------------------------------------------------------
    def _make_dns(self, limiter: RateLimiter, audit: AuditLog) -> DnsResolver | None:
        if self._dns is not None:
            return self._dns
        if self.config.lab_mode:
            return None
        servers = list(self.config.dns_servers) or system_dns_servers()
        if not servers:
            return None
        return WireResolver(servers, timeout=self.config.dns_timeout, pace=limiter.acquire,
                            on_query=lambda n, t: audit.record("dns_query", name=n, rtype=t))

    async def _pipeline(self, ctx: ScanContext, policy: NetworkPolicy, limiter: RateLimiter) -> None:
        cfg = self.config
        https_port = next((p for s, p in ctx.scope.origins if s == "https"), None)
        if https_port is not None:
            ips = await policy.resolve_validated(ctx.target.host, https_port, ctx.client.resolver)
            ctx.tls = await inspect_tls(ips, https_port, ctx.target.host, ca_file=cfg.ca_file,
                                        timeout=cfg.connect_timeout, pace=limiter.acquire, audit=ctx.audit)
            if ctx.tls.protocol and not ctx.tls.verified:
                ctx.client.verify_tls = False
                ctx.audit.record("tls_verification_disabled", reason=ctx.tls.verify_error)
                ctx.limit("The server's TLS certificate did not validate, so content checks were performed over a connection "
                          "whose server identity is not authenticated. Observations could have been tampered with in transit.")
        ctx.cancel.raise_if_cancelled()
        await Crawler(ctx).run()
        if ctx.base is None:
            first = ctx.fetch_errors[0][1] if ctx.fetch_errors else "no response"
            ctx.record("engine", "engine.fetch", "Fetch target", CheckStatus.FAILED, f"target page could not be fetched: {first}")
        classes = self._module_classes or list(discover_modules().values())
        mods = [c() for c in classes if cfg.module_enabled(c.id)]
        for c in classes:
            if not cfg.module_enabled(c.id):
                ctx.record(c.id, f"{c.id}.disabled", c.name, CheckStatus.SKIPPED, "disabled by configuration")
        for phase in sorted({m.phase for m in mods}):
            group = [m for m in mods if m.phase == phase]
            results = await asyncio.gather(*(self._run_module(ctx, m) for m in group), return_exceptions=True)
            for r in results:
                if isinstance(r, ScanCancelled):
                    raise r

    async def _run_module(self, ctx: ScanContext, m: DetectionModule) -> None:
        ctx.audit.record("module_start", module=m.id)
        try:
            await m.run(ctx)
        except ScanCancelled:
            raise
        except RequestBudgetExceeded:
            ctx.budget_exhausted = True
            ctx.record(m.id, f"{m.id}.budget", m.name, CheckStatus.PARTIAL, "request budget exhausted; results are partial")
        except Exception as exc:  # noqa: BLE001 - a failing module must never abort the scan or hide that it failed
            log.exception("module %s failed", m.id)
            ctx.audit.record("module_failed", module=m.id, error=f"{type(exc).__name__}: {exc}")
            ctx.record(m.id, f"{m.id}.error", m.name, CheckStatus.FAILED, f"module error: {type(exc).__name__}: {exc}")
        ctx.audit.record("module_end", module=m.id)

    # ------------------------------------------------------------------------------------------
    def _finalize(self, ctx: ScanContext, scan_id: str, status: ScanStatus, error: str | None,
                  started: datetime, audit: AuditLog) -> ScanResult:
        for cat, (cov, note) in owasp.COVERAGE_NOTES.items():
            if cov != "good":
                ctx.record("owasp", f"owasp.{cat[:3]}", cat, CheckStatus.MANUAL_REQUIRED, note)
        if status == ScanStatus.COMPLETED:
            if ctx.base is None:
                status, error = ScanStatus.FAILED, error or "target could not be fetched"
            elif ctx.budget_exhausted or any(c.status == CheckStatus.FAILED for c in ctx.checks):
                status = ScanStatus.INCOMPLETE
        audit.record("scan_end", scan_id=scan_id, status=status.value, findings=len(ctx.findings))
        checks: list[CheckRecord] = sorted(ctx.checks, key=lambda c: (c.module, c.check_id))
        return ScanResult(
            scan_id=scan_id, target=ctx.target.url, status=status, started_at=started, finished_at=_now(),
            config=self.config.to_public_dict(),
            authorization={"method": "not_verified", "domain": ctx.target.host, "verified_at": None,
                           "detail": "Aegis does not verify ownership; operator is responsible for permission."},
            findings=dedupe(ctx.findings), checks=checks,
            limitations=[*STATIC_LIMITATIONS, *ctx.limitations],
            stats={"requests_sent": ctx.client.requests_made, "pages_fetched": len(ctx.pages),
                   "html_pages": len(ctx.html_pages()), "scripts_fetched": len(ctx.js_pages()),
                   "fetch_errors": len(ctx.fetch_errors), "budget_exhausted": ctx.budget_exhausted,
                   "audit_events": len(audit.entries)},
            audit=audit.entries, error=error, lab_mode=self.config.lab_mode,
        )
