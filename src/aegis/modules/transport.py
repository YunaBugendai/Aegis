"""Transport security: HTTPS availability, certificate, protocol versions, HTTP->HTTPS redirect, HSTS."""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlsplit

from ..context import ScanContext
from ..errors import HttpError, ScopeViolation, SSRFBlocked
from ..models import CheckStatus, Confidence, Severity
from ..tls import is_weak_cipher, is_weak_sig_hash
from ._util import ev
from .base import DetectionModule, register

_NOT_EXPLAINED_BY_OWN_CHECKS = {10, 9, 62}     # expired / not yet valid / hostname mismatch are checked separately
HSTS_MIN_AGE = 15_552_000                      # 180 days
HSTS_PRELOAD_AGE = 31_536_000


def parse_hsts(value: str) -> dict:
    out: dict = {"max_age": None, "include_subdomains": False, "preload": False, "valid": True}
    for part in value.split(";"):
        part = part.strip()
        low = part.lower()
        if low.startswith("max-age"):
            m = re.fullmatch(r"max-age\s*=\s*\"?(\d+)\"?", low)
            if m:
                out["max_age"] = int(m.group(1))
            else:
                out["valid"] = False
        elif low == "includesubdomains":
            out["include_subdomains"] = True
        elif low == "preload":
            out["preload"] = True
    if out["max_age"] is None:
        out["valid"] = False
    return out


@register
class TransportModule(DetectionModule):
    id = "transport"
    name = "Transport security (TLS, HTTPS, HSTS)"
    description = "Certificate validity, protocol versions, cipher, HTTP-to-HTTPS redirect and HSTS."
    order = 10

    async def run(self, ctx: ScanContext) -> None:
        https_port = next((p for s, p in ctx.scope.origins if s == "https"), None)
        if https_port is None:
            for cid, nm in (("tls", "TLS configuration"), ("redirect", "HTTP to HTTPS redirect"), ("hsts", "HSTS")):
                self.check(ctx, f"transport.{cid}", nm, CheckStatus.NOT_APPLICABLE,
                           "the authorised scope contains no HTTPS origin (custom plain-HTTP port)")
            return
        https_root = ctx.target.url_for("/", scheme="https")
        tls_ok = self._tls(ctx, https_root)
        if ("http", 80) in ctx.scope.origins:
            await self._redirect(ctx, tls_ok)
        else:
            self.check(ctx, "transport.redirect", "HTTP to HTTPS redirect", CheckStatus.NOT_APPLICABLE,
                       "plain-HTTP port 80 is not part of the authorised scope")
        self._hsts(ctx, tls_ok)

    # ------------------------------------------------------------------------------------------
    def _tls(self, ctx: ScanContext, url: str) -> bool:
        tls = ctx.tls
        if tls is None:
            self.check(ctx, "transport.tls", "TLS configuration", CheckStatus.FAILED, "TLS inspection did not run")
            return False
        if tls.protocol is None:
            self.find(ctx, "AEG-TLS-001", url, scope=url,
                      confidence=Confidence.HIGH if tls.reachable else Confidence.MEDIUM,
                      evidence=[ev("Handshake result", tls.error or "no TLS session established")],
                      detail="" if tls.reachable else
                      "The connection could not be established at all, which may also indicate a firewall or outage.")
            self.check(ctx, "transport.tls", "TLS configuration", CheckStatus.COMPLETED, "no TLS service available")
            return False

        cert = tls.cert
        if cert is not None:
            days = cert.days_left()
            if days < 0:
                self.find(ctx, "AEG-TLS-002", url, scope=url, evidence=[
                    ev("notAfter", cert.not_after.isoformat()), ev("Subject CN", cert.subject_cn),
                    ev("Days since expiry", f"{-days:.0f}")])
            elif days < 30:
                self.find(ctx, "AEG-TLS-003", url, scope=url,
                          severity=Severity.MEDIUM if days < 7 else Severity.LOW,
                          evidence=[ev("notAfter", cert.not_after.isoformat()), ev("Days remaining", f"{days:.0f}")])
            if tls.hostname_ok is False:
                self.find(ctx, "AEG-TLS-004", url, scope=url, evidence=[
                    ev("Requested host", ctx.target.host), ev("Certificate CN", cert.subject_cn),
                    ev("Certificate SANs", ", ".join(cert.dns_names + cert.ip_addresses) or "(none)")])
            if not tls.verified and tls.verify_code not in _NOT_EXPLAINED_BY_OWN_CHECKS:
                self.find(ctx, "AEG-TLS-005", url, scope=url, confidence=Confidence.MEDIUM, evidence=[
                    ev("Verification error", tls.verify_error or "unknown"), ev("Issuer", cert.issuer),
                    ev("Self-signed", cert.self_signed)],
                    detail="Aegis validates against the scanner host's trust store (plus any operator-supplied CA file), "
                           "so a private CA unknown to this host is reported too.")
            weak_key = cert.key_type == "RSA" and cert.key_bits is not None and cert.key_bits < 2048
            if weak_key or is_weak_sig_hash(cert.sig_hash):
                self.find(ctx, "AEG-TLS-008", url, scope=url, evidence=[
                    ev("Key", f"{cert.key_type} {cert.key_bits or ''}".strip()),
                    ev("Signature hash", cert.sig_hash or "n/a")])
        else:
            self.check(ctx, "transport.certificate", "Certificate details", CheckStatus.PARTIAL,
                       "the certificate could not be read or parsed; " + "; ".join(tls.notes))

        legacy_on = sorted(v for v, ok in tls.legacy.items() if ok)
        if legacy_on:
            self.find(ctx, "AEG-TLS-006", url, scope=url,
                      evidence=[ev("Accepted legacy versions", ", ".join(legacy_on))])
        if is_weak_cipher(tls.cipher):
            self.find(ctx, "AEG-TLS-007", url, scope=url, evidence=[ev("Negotiated cipher", tls.cipher or "")])
        if tls.tls13 is False:
            self.find(ctx, "AEG-TLS-009", url, scope=url,
                      evidence=[ev("Negotiated protocol", tls.protocol or ""), ev("TLS 1.3 handshake", "rejected")])

        inconclusive = [v for v, ok in tls.legacy.items() if ok is None] + (["TLSv1.3"] if tls.tls13 is None else [])
        self.check(ctx, "transport.tls", "TLS configuration",
                   CheckStatus.PARTIAL if inconclusive or tls.cert is None else CheckStatus.COMPLETED,
                   f"negotiated {tls.protocol} / {tls.cipher}" + (
                       f"; inconclusive probes: {', '.join(inconclusive)}" if inconclusive else ""))
        return True

    # ------------------------------------------------------------------------------------------
    async def _redirect(self, ctx: ScanContext, https_ok: bool) -> None:
        url = ctx.target.url_for("/", scheme="http")
        try:
            resp = await ctx.client.request("GET", url, follow_redirects=False, max_bytes=20_000)
        except (HttpError, ScopeViolation, SSRFBlocked) as exc:
            kind = getattr(exc, "kind", "blocked")
            status = CheckStatus.COMPLETED if kind in ("refused", "timeout") else CheckStatus.PARTIAL
            self.check(ctx, "transport.redirect", "HTTP to HTTPS redirect", status,
                       f"plain-HTTP request failed ({kind}); nothing is served over HTTP or it is filtered")
            return
        ctx.responses.append(resp)
        loc = resp.headers.get("location")
        if 300 <= resp.status < 400 and loc:
            target = urljoin(url, loc)
            if urlsplit(target).scheme == "https":
                self.check(ctx, "transport.redirect", "HTTP to HTTPS redirect", CheckStatus.COMPLETED,
                           f"HTTP {resp.status} redirects to {target}")
                return
            bad = True
        else:
            bad = resp.status < 400
        if bad and https_ok:
            self.find(ctx, "AEG-TLS-010", url, scope=url, evidence=[
                ev("Request", f"GET {url}"), ev("Response", f"HTTP {resp.status}"),
                ev("Location", loc or "(none)"), ev("Content-Type", resp.content_type or "(none)")])
        self.check(ctx, "transport.redirect", "HTTP to HTTPS redirect", CheckStatus.COMPLETED,
                   f"HTTP {resp.status}" + ("" if https_ok else "; HTTPS unavailable so no redirect expected"))

    # ------------------------------------------------------------------------------------------
    def _hsts(self, ctx: ScanContext, tls_ok: bool) -> None:
        if not tls_ok:
            self.check(ctx, "transport.hsts", "HSTS", CheckStatus.NOT_APPLICABLE, "no working HTTPS")
            return
        candidates = ([ctx.base] if ctx.base else []) + [p.response for p in ctx.html_pages()]
        resp = next((r for r in candidates if r.url.startswith("https://")), None)
        if resp is None:
            self.check(ctx, "transport.hsts", "HSTS", CheckStatus.PARTIAL, "no HTTPS response was fetched")
            return
        origin = f"https://{urlsplit(resp.url).netloc}"
        value = resp.headers.get("strict-transport-security")
        if value is None:
            self.find(ctx, "AEG-TLS-012", resp.url, scope=origin, evidence=[ev("Checked URL", resp.url),
                      ev("Header", "Strict-Transport-Security absent")])
        else:
            h = parse_hsts(value)
            if not h["valid"] or h["max_age"] < HSTS_MIN_AGE:
                self.find(ctx, "AEG-TLS-013", resp.url, scope=origin, evidence=[
                    ev("Strict-Transport-Security", value), ev("Parsed max-age", h["max_age"])])
            if h["preload"] and (not h["include_subdomains"] or (h["max_age"] or 0) < HSTS_PRELOAD_AGE):
                self.find(ctx, "AEG-TLS-014", resp.url, scope=origin, evidence=[ev("Strict-Transport-Security", value)])
        self.check(ctx, "transport.hsts", "HSTS", CheckStatus.COMPLETED, f"evaluated {resp.url}")
