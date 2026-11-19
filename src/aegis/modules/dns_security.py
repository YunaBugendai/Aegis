"""DNS and email-authentication posture (SPF, DMARC, DKIM, DNSSEC presence, CAA)."""
from __future__ import annotations

import base64
import binascii
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from ..context import ScanContext
from ..dnswire import DnsError, DnsResponse
from ..models import CheckStatus, Confidence, Severity
from ._util import ev
from .base import DetectionModule, register

_MECH = re.compile(r"^[+\-~?]?(include|a|mx|ptr|exists|redirect)(?:[:=/].*)?$", re.I)
_ALL = re.compile(r"^([+\-~?]?)all$", re.I)
_POLICY_RANK = {"none": 0, "quarantine": 1, "reject": 2}
SPF_QUERY_BUDGET = 12


def dkim_key_info(txt: str) -> tuple[str, int | None]:
    m = re.search(r"(?:^|;)\s*p=([^;]*)", txt)
    if not m:
        return "invalid", None
    b64 = re.sub(r"\s+", "", m.group(1))
    if not b64:
        return "revoked", None            # an explicitly empty p= means the key was revoked
    try:
        key = serialization.load_der_public_key(base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=True))
    except (ValueError, binascii.Error):
        return "invalid", None
    return ("rsa", key.key_size) if isinstance(key, rsa.RSAPublicKey) else ("other", None)


def parse_dmarc(record: str) -> dict[str, str]:
    tags = {}
    for part in record.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()
    return tags


@register
class DnsSecurityModule(DetectionModule):
    id = "dns"
    name = "DNS and email security"
    description = "SPF, DMARC, DKIM (common selectors), DNSSEC presence and CAA for the authorised domain."
    order = 60

    async def run(self, ctx: ScanContext) -> None:
        domain, dns = ctx.dns_domain, ctx.dns
        self.check(ctx, "dns.ct", "Certificate Transparency lookup", CheckStatus.SKIPPED,
                   "not implemented in this release (would need third-party CT log queries)")
        self.check(ctx, "dns.subdomains", "Subdomain enumeration", CheckStatus.SKIPPED,
                   "out of scope: only the explicitly authorised host/domain is assessed")
        if dns is None or domain is None:
            reason = "no DNS resolver configured or target is a lab/IP target"
            for cid, nm in (("spf", "SPF"), ("dmarc", "DMARC"), ("dkim", "DKIM"), ("dnssec", "DNSSEC"), ("caa", "CAA")):
                self.check(ctx, f"dns.{cid}", nm, CheckStatus.SKIPPED, reason)
            return
        self._failed = 0
        has_mail = await self._has_mail(ctx, domain)
        await self._spf(ctx, domain, has_mail)
        await self._dmarc(ctx, domain, has_mail)
        await self._dkim(ctx, domain)
        await self._dnssec(ctx, domain)
        await self._caa(ctx, domain)

    async def _q(self, ctx: ScanContext, name: str, rtype: str) -> DnsResponse | None:
        assert ctx.dns is not None
        try:
            return await ctx.dns.query(name, rtype)
        except (DnsError, OSError) as exc:
            self._failed += 1
            ctx.fetch_errors.append((f"dns:{name}/{rtype}", str(exc)))
            return None

    async def _has_mail(self, ctx: ScanContext, domain: str) -> bool | None:
        r = await self._q(ctx, domain, "MX")
        if r is None:
            return None
        real = [x for x in r.texts("MX") if x.split(" ", 1)[-1].strip() not in ("", ".")]
        return bool(real)

    # ---------------------------------------------------------------------------------- SPF
    async def _spf(self, ctx: ScanContext, domain: str, has_mail: bool | None) -> None:
        r = await self._q(ctx, domain, "TXT")
        if r is None:
            self.check(ctx, "dns.spf", "SPF", CheckStatus.FAILED, "TXT lookup failed")
            return
        spf = [t for t in r.texts("TXT") if re.match(r"(?i)v=spf1(\s|$)", t.strip())]
        where = f"TXT {domain}"
        if not spf:
            self.find(ctx, "AEG-DNS-001", domain, scope=domain, severity=Severity.MEDIUM if has_mail else Severity.INFO,
                      evidence=[ev("Query", where), ev("Domain receives mail (MX present)", has_mail)],
                      detail="" if has_mail else "No MX record was found, so the domain may not handle mail; "
                      "publishing 'v=spf1 -all' is still recommended for non-sending domains.")
            self.check(ctx, "dns.spf", "SPF", CheckStatus.COMPLETED, "no SPF record")
            return
        if len(spf) > 1:
            # RFC 7208: multiple SPF records are a permanent error, so the content of any one of them is moot.
            self.find(ctx, "AEG-DNS-002", domain, scope=domain, evidence=[ev("Records", " | ".join(spf), 400)])
            self.check(ctx, "dns.spf", "SPF", CheckStatus.PARTIAL,
                       "multiple SPF records found; their contents were not analysed because evaluation is undefined")
            return
        record = spf[0].strip()
        terms = record.split()[1:]
        all_term = next((_ALL.match(t) for t in reversed(terms) if _ALL.match(t)), None)
        has_redirect = any(t.lower().startswith("redirect=") for t in terms)
        if all_term is not None and all_term.group(1) in ("", "+", "?"):
            sev = Severity.HIGH if all_term.group(1) in ("", "+") else Severity.MEDIUM
            self.find(ctx, "AEG-DNS-003", domain, scope=domain, severity=sev, evidence=[ev("SPF", record, 300)])
        elif all_term is None and not has_redirect:
            self.find(ctx, "AEG-DNS-003", domain, scope=domain, severity=Severity.MEDIUM, evidence=[ev("SPF", record, 300)],
                      detail="The record has no terminating 'all' or 'redirect', so unmatched senders get a neutral result.")
        if any(t.lstrip("+-~?").lower().startswith("ptr") for t in terms):
            self.find(ctx, "AEG-DNS-005", domain, scope=domain, evidence=[ev("SPF", record, 300)])
        budget = [SPF_QUERY_BUDGET]
        count = await self._lookups(ctx, record, {domain}, budget)
        if count > 10:
            self.find(ctx, "AEG-DNS-004", domain, scope=domain, evidence=[
                ev("DNS-querying terms counted", f">= {count}"), ev("SPF", record, 300)],
                detail="" if budget[0] > 0 else "Include chains were only followed partially, so the real count may be higher.")
        self.check(ctx, "dns.spf", "SPF", CheckStatus.COMPLETED if budget[0] > 0 else CheckStatus.PARTIAL,
                   f"{count} lookup term(s) counted" + ("" if budget[0] > 0 else " (query budget reached)"))

    async def _lookups(self, ctx: ScanContext, record: str, visited: set[str], budget: list[int]) -> int:
        total = 0
        for tok in record.split()[1:]:
            m = _MECH.match(tok)
            if not m:
                continue
            total += 1
            mech = m.group(1).lower()
            if mech not in ("include", "redirect"):
                continue
            target = tok.split(":", 1)[1] if mech == "include" else tok.split("=", 1)[1]
            if target in visited or budget[0] <= 0:
                continue
            visited.add(target)
            budget[0] -= 1
            r = await self._q(ctx, target, "TXT")
            if r is None:
                continue
            nested = next((t for t in r.texts("TXT") if re.match(r"(?i)v=spf1(\s|$)", t.strip())), None)
            if nested:
                total += await self._lookups(ctx, nested.strip(), visited, budget)
        return total

    # -------------------------------------------------------------------------------- DMARC
    async def _dmarc(self, ctx: ScanContext, domain: str, has_mail: bool | None) -> None:
        name = f"_dmarc.{domain}"
        r = await self._q(ctx, name, "TXT")
        if r is None:
            self.check(ctx, "dns.dmarc", "DMARC", CheckStatus.FAILED, "TXT lookup failed")
            return
        recs = [t for t in r.texts("TXT") if re.match(r"(?i)v=dmarc1\b", t.strip())]
        if not recs:
            self.find(ctx, "AEG-DNS-006", domain, scope=domain, severity=Severity.MEDIUM if has_mail else Severity.INFO,
                      evidence=[ev("Query", f"TXT {name}"), ev("Domain receives mail (MX present)", has_mail)])
        elif len(recs) > 1:
            self.find(ctx, "AEG-DNS-009", domain, scope=domain, evidence=[ev("Records", " | ".join(recs), 400)])
        else:
            tags = parse_dmarc(recs[0])
            p = tags.get("p", "").lower()
            if p == "none":
                self.find(ctx, "AEG-DNS-007", domain, scope=domain, evidence=[ev("DMARC", recs[0], 300)])
            weak = []
            pct = tags.get("pct")
            if pct and pct.isdigit() and int(pct) < 100:
                weak.append(f"pct={pct}")
            sp = tags.get("sp", "").lower()
            if sp in _POLICY_RANK and p in _POLICY_RANK and _POLICY_RANK[sp] < _POLICY_RANK[p]:
                weak.append(f"sp={sp} is weaker than p={p}")
            if "rua" not in tags:
                weak.append("no rua reporting address")
            if weak:
                self.find(ctx, "AEG-DNS-008", domain, scope=domain, evidence=[ev("DMARC", recs[0], 300),
                          ev("Observations", "; ".join(weak))])
        self.check(ctx, "dns.dmarc", "DMARC", CheckStatus.COMPLETED, f"queried {name}")

    # --------------------------------------------------------------------------------- DKIM
    async def _dkim(self, ctx: ScanContext, domain: str) -> None:
        found = 0
        for sel in ctx.config.dkim_selectors:
            ctx.cancel.raise_if_cancelled()
            name = f"{sel}._domainkey.{domain}"
            r = await self._q(ctx, name, "TXT")
            if r is None:
                continue
            for txt in r.texts("TXT"):
                if "p=" not in txt:
                    continue
                found += 1
                kind, bits = dkim_key_info(txt)
                if kind == "rsa" and bits is not None and bits < 2048:
                    self.find(ctx, "AEG-DNS-010", domain, component=f"selector {sel}", scope=f"{domain}:{sel}",
                              severity=Severity.MEDIUM if bits < 1024 else Severity.LOW,
                              evidence=[ev("Selector", name), ev("RSA key bits", bits)])
        if not found:
            self.find(ctx, "AEG-DNS-011", domain, scope=domain, evidence=[
                ev("Selectors tried", ", ".join(ctx.config.dkim_selectors))])
        self.check(ctx, "dns.dkim", "DKIM", CheckStatus.PARTIAL,
                   f"{found} selector(s) found among {len(ctx.config.dkim_selectors)} common names; "
                   "selectors cannot be enumerated, so absence is not proof")

    # ------------------------------------------------------------------------------- DNSSEC
    async def _dnssec(self, ctx: ScanContext, domain: str) -> None:
        key = await self._q(ctx, domain, "DNSKEY")
        ds = await self._q(ctx, domain, "DS")
        if ds is None or key is None:
            self.check(ctx, "dns.dnssec", "DNSSEC", CheckStatus.FAILED, "DS/DNSKEY lookup failed")
            return
        has_ds, has_key = bool(ds.records("DS")), bool(key.records("DNSKEY"))
        note = f"evaluated at {domain}; if this is not a zone apex, check the parent zone"
        if not has_ds and not has_key:
            self.find(ctx, "AEG-DNS-012", domain, scope=domain, detail=note,
                      evidence=[ev("DS", "absent"), ev("DNSKEY", "absent")])
        elif has_ds != has_key:
            self.find(ctx, "AEG-DNS-013", domain, scope=domain, evidence=[
                ev("DS", "present" if has_ds else "absent"), ev("DNSKEY", "present" if has_key else "absent")])
        self.check(ctx, "dns.dnssec", "DNSSEC", CheckStatus.PARTIAL,
                   f"presence check only (DS={has_ds}, DNSKEY={has_key}, resolver AD flag={key.ad}); "
                   "signatures were not validated by Aegis")

    async def _caa(self, ctx: ScanContext, domain: str) -> None:
        r = await self._q(ctx, domain, "CAA")
        if r is None:
            self.check(ctx, "dns.caa", "CAA", CheckStatus.FAILED, "lookup failed")
            return
        if not r.records("CAA"):
            self.find(ctx, "AEG-DNS-014", domain, scope=domain, confidence=Confidence.MEDIUM,
                      evidence=[ev("Query", f"CAA {domain}")],
                      detail="CAA is evaluated by climbing the tree, so a parent domain may publish one.")
        self.check(ctx, "dns.caa", "CAA", CheckStatus.COMPLETED, f"queried {domain}")
