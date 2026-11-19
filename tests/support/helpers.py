from __future__ import annotations

from aegis.audit import AuditLog
from aegis.cancel import CancelToken
from aegis.config import ScanConfig
from aegis.httpclient import RateLimiter, SafeHttpClient
from aegis.netpolicy import NetworkPolicy
from aegis.target import parse_target

from .resolvers import StaticResolver


def make_client(target_url: str, *, lab: bool = True, resolver=None, cancel: CancelToken | None = None,
                limiter: RateLimiter | None = None, **cfg):
    cfg.setdefault("requests_per_second", 20.0)
    config = ScanConfig(lab_mode=lab, **cfg)
    target = parse_target(target_url)
    audit = AuditLog()
    client = SafeHttpClient(config, target.scope(), NetworkPolicy(lab_mode=lab), audit,
                            resolver=resolver or StaticResolver({}), cancel=cancel, limiter=limiter)
    return client, audit, target


# ---------------------------------------------------------------------------------------------
# Offline fixtures for module unit tests (no sockets involved)
# ---------------------------------------------------------------------------------------------
from datetime import UTC, datetime  # noqa: E402

from aegis.auth import AuthMethod, AuthorizationRecord  # noqa: E402
from aegis.context import ScanContext  # noqa: E402
from aegis.httpclient import Headers, HttpResponse  # noqa: E402
from aegis.pages import Page, parse_html  # noqa: E402


def fake_resp(url, status=200, headers=None, body="", ct="text/html; charset=utf-8", blocked=None):
    hdrs = Headers(([("Content-Type", ct)] if ct else []) + list(headers or []))
    data = body.encode() if isinstance(body, str) else body
    r = HttpResponse(requested_url=url, url=url, method="GET", status=status, reason="", headers=hdrs, body=data)
    r.blocked_redirect = blocked
    return r


def html_page(url, body="<html><body>x</body></html>", headers=None, status=200):
    resp = fake_resp(url, status, headers, body)
    return Page(url, resp, "html", parse_html(resp.text))


def js_page(url, body):
    return Page(url, fake_resp(url, 200, [], body, ct="application/javascript"), "js", None, 99)


def fake_ctx(url="https://example.com/", *, pages=(), responses=(), tls=None, client=None, dns=None,
             dns_domain=None, **cfg):
    target = parse_target(url)
    config = client.config if client is not None and hasattr(client, "config") else ScanConfig(**cfg)
    client = client or SafeHttpClient(config, target.scope(), NetworkPolicy(), AuditLog(), resolver=StaticResolver({}))
    auth = AuthorizationRecord(target.host, AuthMethod.DNS_TXT, datetime.now(UTC), "test")
    ctx = ScanContext(config=config, target=target, scope=target.scope(), client=client, audit=client.audit,
                      cancel=client.cancel, auth=auth, dns=dns, dns_domain=dns_domain, tls=tls)
    for p in pages:
        ctx.pages.append(p)
        ctx.responses.append(p.response)
    ctx.responses.extend(responses)
    ctx.base = ctx.pages[0].response if pages else None
    return ctx


def rules_of(ctx):
    return sorted(f.rule_id for f in ctx.findings)


def find(ctx, rule_id):
    return [f for f in ctx.findings if f.rule_id == rule_id]


class StubClient:
    """Stands in for SafeHttpClient in module tests: returns canned responses or raises canned errors."""

    def __init__(self, scope, handler):
        from aegis.audit import AuditLog
        from aegis.cancel import CancelToken
        self.scope, self.handler, self.audit, self.cancel = scope, handler, AuditLog(), CancelToken()
        self.calls = []
        self.requests_made = 0
        self.resolver = None

    async def request(self, method, url, **kw):
        self.calls.append((method, url, kw))
        self.requests_made += 1
        out = self.handler(method, url, kw)
        if isinstance(out, Exception):
            raise out
        return out
