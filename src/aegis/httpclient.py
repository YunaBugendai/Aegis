"""Safe HTTP client.

Safety properties enforced here (and covered by tests):
  * only GET / HEAD / OPTIONS are ever sent;
  * every hop is checked against the authorised scope *before* any connection;
  * every hostname is resolved once, validated (SSRF policy) and the socket is pinned to the
    validated IP, so DNS rebinding cannot redirect the connection;
  * redirects are followed manually, each hop re-validated; out-of-scope and https->http
    downgrades are never followed;
  * global rate limit, concurrency cap, request budget, per-request deadline, response size cap
    and decompression-bomb protection; no cookies or credentials are ever sent.
"""
from __future__ import annotations

import asyncio
import http.client
import re
import socket
import ssl
import time
import zlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from .audit import AuditLog
from .cancel import CancelToken
from .config import ScanConfig
from .errors import HttpError, RequestBudgetExceeded, ScopeViolation, SSRFBlocked
from .netpolicy import NetworkPolicy, Resolver, SystemResolver
from .target import Scope

ALLOWED_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
_HEADER_VALUE_BAD = re.compile(r"[\r\n\x00]")


class Headers:
    """Case-insensitive, order-preserving, multi-value header collection."""

    def __init__(self, pairs: list[tuple[str, str]] | None = None) -> None:
        self._pairs = list(pairs or [])

    def get(self, name: str, default: str | None = None) -> str | None:
        lname = name.lower()
        for k, v in self._pairs:
            if k.lower() == lname:
                return v
        return default

    def get_all(self, name: str) -> list[str]:
        lname = name.lower()
        return [v for k, v in self._pairs if k.lower() == lname]

    def items(self) -> list[tuple[str, str]]:
        return list(self._pairs)

    def __contains__(self, name: object) -> bool:
        return isinstance(name, str) and self.get(name) is not None

    def names(self) -> list[str]:
        return [k for k, _ in self._pairs]


@dataclass(frozen=True)
class RedirectHop:
    url: str
    status: int
    location: str | None
    followed: bool
    reason: str | None = None


@dataclass
class HttpResponse:
    requested_url: str
    url: str
    method: str
    status: int
    reason: str
    headers: Headers
    body: bytes
    truncated: bool = False
    incomplete: bool = False
    elapsed: float = 0.0
    remote_ip: str = ""
    tls_version: str | None = None
    tls_cipher: str | None = None
    chain: list[RedirectHop] = field(default_factory=list)
    blocked_redirect: RedirectHop | None = None

    @property
    def content_type(self) -> str:
        return (self.headers.get("content-type") or "").split(";")[0].strip().lower()

    @property
    def text(self) -> str:
        charset = "utf-8"
        m = re.search(r"charset=([\w.-]+)", self.headers.get("content-type") or "", re.I)
        if m:
            charset = m.group(1)
        try:
            return self.body.decode(charset, errors="replace")
        except LookupError:
            return self.body.decode("utf-8", errors="replace")


# --------------------------------------------------------------------------- rate limiting
class RateLimiter:
    """Strict spacing between request starts: at most ``rps`` per second, globally."""

    def __init__(
        self,
        rps: float,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        self._interval = 1.0 / rps
        self._clock = clock
        self._sleep = sleep
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self) -> float:
        """Wait for a slot; returns the delay that was imposed."""
        async with self._lock:
            now = self._clock()
            start = max(now, self._next)
            self._next = start + self._interval
            delay = start - now
        if delay > 0:
            await self._sleep(delay)
        return max(delay, 0.0)


# --------------------------------------------------------------------------- pinned connections
class _HoldCloseMixin:
    """http.client closes the socket inside getresponse() for 'Connection: close' replies.

    We keep it open until the body has been read so per-read timeouts can still be applied.
    """

    hold_close = False

    def close(self) -> None:
        if self.hold_close:
            return
        super().close()  # type: ignore[misc]


class _PinnedHTTPConnection(_HoldCloseMixin, http.client.HTTPConnection):
    def __init__(self, host: str, port: int, ips: list[str], timeout: float) -> None:
        super().__init__(host, port, timeout=timeout)
        self._ips = ips

    def connect(self) -> None:
        # The scanner always supplies a finite connect timeout in ScanConfig.
        assert self.timeout is not None
        self.sock = _connect_any(self._ips, self.port, self.timeout)


class _PinnedHTTPSConnection(_HoldCloseMixin, http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, ips: list[str], timeout: float, ctx: ssl.SSLContext) -> None:
        super().__init__(host, port, timeout=timeout, context=ctx)
        self._ips = ips
        self._ctx = ctx

    def connect(self) -> None:
        # The scanner always supplies a finite connect timeout in ScanConfig.
        assert self.timeout is not None
        raw = _connect_any(self._ips, self.port, self.timeout)
        try:
            self.sock = self._ctx.wrap_socket(raw, server_hostname=self.host)
        except BaseException:
            raw.close()
            raise


def _connect_any(ips: list[str], port: int, timeout: float) -> socket.socket:
    last: OSError | None = None
    for ip in ips[:3]:
        try:
            return socket.create_connection((ip, port), timeout)
        except OSError as exc:
            last = exc
    assert last is not None
    raise last


def _decode_body(raw: bytes, encoding: str, limit: int) -> tuple[bytes, bool, bool]:
    """Decode Content-Encoding with a hard output cap. Returns (body, truncated, undecodable)."""
    enc = encoding.strip().lower()
    if enc in ("", "identity"):
        return raw, False, False
    if enc in ("gzip", "x-gzip", "deflate"):
        wbits = 16 + zlib.MAX_WBITS if enc != "deflate" else zlib.MAX_WBITS
        d = zlib.decompressobj(wbits)
        try:
            out = d.decompress(raw, limit + 1)
        except zlib.error:
            return raw, False, True
        return out[:limit], len(out) > limit or bool(d.unconsumed_tail), False
    return raw, False, True


@dataclass
class _Raw:
    status: int
    reason: str
    headers: Headers
    body: bytes
    truncated: bool
    incomplete: bool
    ip: str
    tls_version: str | None
    tls_cipher: str | None


def _fetch_once(*, scheme: str, host: str, port: int, target: str, method: str, headers: dict[str, str],
                ips: list[str], ctx: ssl.SSLContext | None, connect_timeout: float, read_timeout: float,
                total_timeout: float, max_bytes: int) -> _Raw:
    deadline = time.monotonic() + total_timeout
    if scheme == "https":
        assert ctx is not None
        conn: http.client.HTTPConnection = _PinnedHTTPSConnection(host, port, ips, connect_timeout, ctx)
    else:
        conn = _PinnedHTTPConnection(host, port, ips, connect_timeout)
    try:
        conn.connect()
        assert conn.sock is not None
        conn.sock.settimeout(read_timeout)
        conn.request(method, target, headers=headers)
        # Capture connection facts now: http.client drops conn.sock for "Connection: close" responses.
        sock = conn.sock
        version = cipher = None
        if isinstance(sock, ssl.SSLSocket):
            version = sock.version()
            c = sock.cipher()
            cipher = c[0] if c else None
        assert sock is not None
        peer = sock.getpeername()[0]
        conn.hold_close = True  # type: ignore[attr-defined]
        resp = conn.getresponse()
        chunks: list[bytes] = []
        total = 0
        truncated = False
        wire_limit = max_bytes + 1 if resp.getheader("content-encoding", "identity").lower() == "identity" \
            else max_bytes * 4 + 1  # allow compressed input; the decoded size is capped below
        while method != "HEAD":
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise HttpError("timeout", "total request deadline exceeded")
            # Bound every blocking read by the time left, so a slow-drip server cannot outlive the deadline.
            sock.settimeout(max(0.05, min(read_timeout, remaining)))
            chunk = resp.read1(min(65536, wire_limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total >= wire_limit:
                truncated = True
                break
        body = b"".join(chunks)
        incomplete = False
        declared = resp.getheader("content-length")
        if (declared and declared.isdigit() and not truncated and method != "HEAD"
                and resp.getheader("content-encoding", "identity").lower() == "identity"
                and len(body) < int(declared)):
            incomplete = True
        body, trunc2, undecodable = _decode_body(body, resp.getheader("content-encoding", "identity"), max_bytes)
        if len(body) > max_bytes:
            body, truncated = body[:max_bytes], True
        truncated = truncated or trunc2
        hdrs = Headers([(k, v) for k, v in resp.getheaders()])
        if undecodable:
            incomplete = True
        return _Raw(resp.status, resp.reason or "", hdrs, body, truncated, incomplete, str(peer), version, cipher)
    finally:
        conn.hold_close = False  # type: ignore[attr-defined]
        conn.close()


def _map_exception(exc: BaseException, url: str) -> HttpError:
    if isinstance(exc, HttpError):
        return exc
    if isinstance(exc, ssl.SSLCertVerificationError):
        return HttpError("tls_verify", exc.verify_message or str(exc), url)
    if isinstance(exc, ssl.SSLError):
        return HttpError("tls", str(exc), url)
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return HttpError("timeout", "operation timed out", url)
    if isinstance(exc, ConnectionRefusedError):
        return HttpError("refused", "connection refused", url)
    if isinstance(exc, (http.client.HTTPException, ValueError)):
        return HttpError("malformed", f"{type(exc).__name__}: {exc}", url)
    if isinstance(exc, OSError):
        return HttpError("network", f"{type(exc).__name__}: {exc}", url)
    raise exc


class SafeHttpClient:
    def __init__(
        self,
        config: ScanConfig,
        scope: Scope,
        policy: NetworkPolicy,
        audit: AuditLog,
        *,
        resolver: Resolver | None = None,
        cancel: CancelToken | None = None,
        limiter: RateLimiter | None = None,
    ) -> None:
        self.config = config
        self.scope = scope
        self.policy = policy
        self.audit = audit
        self.resolver: Resolver = resolver or SystemResolver(config.connect_timeout)
        self.cancel = cancel or CancelToken()
        self.limiter = limiter or RateLimiter(config.requests_per_second)
        self.verify_tls = True
        self._sem = asyncio.Semaphore(config.max_concurrency)
        self._requests = 0
        self._ctx_verified: ssl.SSLContext | None = None
        self._ctx_unverified: ssl.SSLContext | None = None

    @property
    def requests_made(self) -> int:
        return self._requests

    def _ssl_context(self) -> ssl.SSLContext:
        if self.verify_tls:
            if self._ctx_verified is None:
                self._ctx_verified = ssl.create_default_context(cafile=self.config.ca_file)
            return self._ctx_verified
        if self._ctx_unverified is None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            self._ctx_unverified = ctx
        return self._ctx_unverified

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        follow_redirects: bool = True,
        max_bytes: int | None = None,
    ) -> HttpResponse:
        method = method.upper()
        if method not in ALLOWED_METHODS:
            raise ValueError(f"method {method!r} is not permitted; only {sorted(ALLOWED_METHODS)} are allowed")
        for k, v in (headers or {}).items():
            if _HEADER_VALUE_BAD.search(k) or _HEADER_VALUE_BAD.search(v):
                raise ValueError("header names/values must not contain line breaks")
        limit = min(max_bytes or self.config.max_response_bytes, self.config.max_response_bytes)
        chain: list[RedirectHop] = []
        seen = {url}
        current = url
        for _ in range(self.config.max_redirects + 1):
            resp = await self._hop(method, current, headers or {}, limit)
            resp.requested_url = url
            location = resp.headers.get("location")
            if resp.status in REDIRECT_STATUSES and location:
                if not follow_redirects:
                    resp.chain = chain
                    return resp
                nxt = urljoin(resp.url, location.strip())
                reason = self._redirect_block_reason(resp.url, nxt)
                if reason:
                    hop = RedirectHop(resp.url, resp.status, location, False, reason)
                    self.audit.record("redirect_blocked", url=resp.url, location=location, reason=reason)
                    resp.chain = chain + [hop]
                    resp.blocked_redirect = hop
                    return resp
                if nxt in seen:
                    raise HttpError("redirect_loop", "redirect loop detected", url)
                seen.add(nxt)
                chain.append(RedirectHop(resp.url, resp.status, location, True))
                current = nxt
                continue
            resp.chain = chain
            return resp
        raise HttpError("too_many_redirects", f"more than {self.config.max_redirects} redirects", url)

    def _redirect_block_reason(self, current: str, nxt: str) -> str | None:
        reason = self.scope.check(nxt)
        if reason:
            return reason
        if urlsplit(current).scheme == "https" and urlsplit(nxt).scheme == "http":
            return "https to http downgrade is never followed"
        return None

    async def _hop(self, method: str, url: str, headers: dict[str, str], limit: int) -> HttpResponse:
        self.cancel.raise_if_cancelled()
        reason = self.scope.check(url)
        if reason:
            self.audit.record("scope_blocked", url=url, reason=reason)
            raise ScopeViolation(reason)
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port or (443 if scheme == "https" else 80)
        target = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        try:
            ips = await self.policy.resolve_validated(host, port, self.resolver)
        except SSRFBlocked as exc:
            self.audit.record("ssrf_blocked", url=url, reason=str(exc))
            raise
        except OSError as exc:
            self.audit.record("request", method=method, url=url, error=f"dns: {exc}")
            raise HttpError("dns", str(exc), url) from exc

        req_headers = {
            "User-Agent": self.config.user_agent,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
            "Connection": "close",
            **headers,
        }
        async with self._sem:
            self.cancel.raise_if_cancelled()
            if self._requests >= self.config.max_requests:
                raise RequestBudgetExceeded(f"request budget of {self.config.max_requests} exhausted")
            # Reserve the budget slot BEFORE any await: otherwise concurrent tasks all pass the check
            # while waiting on the rate limiter and the budget is overshot.
            self._requests += 1
            await self.limiter.acquire()
            self.cancel.raise_if_cancelled()
            start = time.monotonic()
            try:
                raw = await asyncio.to_thread(
                    _fetch_once, scheme=scheme, host=host, port=port, target=target, method=method,
                    headers=req_headers, ips=ips, ctx=self._ssl_context() if scheme == "https" else None,
                    connect_timeout=self.config.connect_timeout, read_timeout=self.config.read_timeout,
                    total_timeout=self.config.total_timeout, max_bytes=limit,
                )
            except BaseException as exc:
                if isinstance(exc, (asyncio.CancelledError, KeyboardInterrupt, SystemExit)):
                    raise
                err = _map_exception(exc, url)
                self.audit.record("request", method=method, url=url, ip=ips[0], error=err.kind,
                                  detail=err.message, elapsed_ms=int((time.monotonic() - start) * 1000))
                raise err from exc
        elapsed = time.monotonic() - start
        self.audit.record("request", method=method, url=url, ip=raw.ip, status=raw.status,
                          bytes=len(raw.body), truncated=raw.truncated, incomplete=raw.incomplete,
                          elapsed_ms=int(elapsed * 1000))
        return HttpResponse(
            requested_url=url, url=url, method=method, status=raw.status, reason=raw.reason,
            headers=raw.headers, body=raw.body, truncated=raw.truncated, incomplete=raw.incomplete,
            elapsed=elapsed, remote_ip=raw.ip, tls_version=raw.tls_version, tls_cipher=raw.tls_cipher,
        )
