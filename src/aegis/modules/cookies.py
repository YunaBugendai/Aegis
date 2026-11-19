"""Cookie security attributes. Cookie *values* are never recorded anywhere."""
from __future__ import annotations

import re

from typing import Any
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime

from ..context import ScanContext
from ..models import CheckStatus, Severity
from ._util import ev, is_session_like, origin_of
from .base import DetectionModule, register

_NAME_OK = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
LONG_LIVED = timedelta(days=30)


@dataclass
class Cookie:
    name: str
    attrs: dict[str, str | bool] = field(default_factory=dict)

    def describe(self) -> str:
        """Header text with the value replaced, safe for reports."""
        parts = [f"{self.name}=<redacted>"]
        for k, v in self.attrs.items():
            parts.append(k if v is True else f"{k}={v}")
        return "; ".join(parts)


def parse_set_cookie(raw: str) -> Cookie | None:
    first, *rest = raw.split(";")
    if "=" not in first:
        return None
    name = first.split("=", 1)[0].strip()
    if not name or not _NAME_OK.match(name):
        return None
    attrs: dict[str, str | bool] = {}
    for piece in rest:
        piece = piece.strip()
        if not piece:
            continue
        k, sep, v = piece.partition("=")
        attrs[k.strip().lower()] = v.strip() if sep else True
    return Cookie(name, attrs)


def _lifetime(c: Cookie) -> timedelta | None:
    ma = c.attrs.get("max-age")
    if isinstance(ma, str) and re.fullmatch(r"-?\d+", ma):
        return timedelta(seconds=int(ma))
    ex = c.attrs.get("expires")
    if isinstance(ex, str):
        try:
            dt = parsedate_to_datetime(ex)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=UTC)
            return dt - datetime.now(UTC)
        except (TypeError, ValueError):
            return None
    return None


@register
class CookieModule(DetectionModule):
    id = "cookies"
    name = "Cookie security"
    description = "Secure, HttpOnly, SameSite, prefixes, scope and lifetime of cookies set by the site."
    order = 30
    phase = 2

    async def run(self, ctx: ScanContext) -> None:
        seen = 0
        for r in ctx.responses:
            for raw in r.headers.get_all("set-cookie"):
                c = parse_set_cookie(raw)
                if c is None:
                    continue
                seen += 1
                self._evaluate(ctx, c, r.url)
        self.check(ctx, "cookies.attributes", "Cookie attributes", CheckStatus.COMPLETED,
                   f"{seen} Set-Cookie header(s) evaluated" if seen else "no cookies were set on the pages crawled "
                   "(cookies set only after login or JavaScript execution are not observed)")

    def _evaluate(self, ctx: ScanContext, c: Cookie, url: str) -> None:
        origin = origin_of(url)
        https = url.startswith("https://")
        session = is_session_like(c.name)
        a = c.attrs
        kw: dict[str, Any] = dict(component=c.name, scope=origin)
        evidence = [ev("Set-Cookie", c.describe()), ev("Seen at", url),
                    ev("Session-like name (heuristic)", "yes" if session else "no")]

        if https and "secure" not in a:
            self.find(ctx, "AEG-CKE-001", url, evidence=evidence, severity=Severity.MEDIUM if session else None, **kw)
        if session and "httponly" not in a:
            self.find(ctx, "AEG-CKE-002", url, evidence=evidence, severity=Severity.MEDIUM, **kw)
        samesite = str(a.get("samesite", "")).lower()
        if "samesite" not in a:
            self.find(ctx, "AEG-CKE-003", url, evidence=evidence, **kw)
        elif samesite == "none" and "secure" not in a:
            self.find(ctx, "AEG-CKE-004", url, evidence=evidence, **kw)
        if c.name.startswith("__Host-") and ("secure" not in a or a.get("path") != "/" or "domain" in a):
            self.find(ctx, "AEG-CKE-005", url, evidence=evidence, **kw)
        elif c.name.startswith("__Secure-") and "secure" not in a:
            self.find(ctx, "AEG-CKE-005", url, evidence=evidence, **kw)
        if session and "domain" in a:
            self.find(ctx, "AEG-CKE-006", url, evidence=evidence, **kw)
        life = _lifetime(c)
        if session and life is not None and life > LONG_LIVED:
            self.find(ctx, "AEG-CKE-007", url, evidence=[*evidence, ev("Lifetime (days)", f"{life.days}")], **kw)
