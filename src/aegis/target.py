"""Target parsing/normalisation and the authorised scope derived from it."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

from .errors import TargetError
from .netpolicy import is_noncanonical_ip_literal, parse_ip

_DEFAULT_PORTS = {"http": 80, "https": 443}
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$")
_BAD_CHARS = re.compile(r"[\x00-\x20\x7f\\]")
MAX_URL_LENGTH = 2048


def normalise_host(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    if not host:
        raise TargetError("empty host")
    if parse_ip(host) is not None:
        return host.strip("[]")
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise TargetError(f"invalid internationalised hostname: {host!r}") from exc
    if not _HOST_RE.match(ascii_host) or len(ascii_host) > 253:
        raise TargetError(f"invalid hostname: {host!r}")
    return ascii_host


@dataclass(frozen=True)
class Scope:
    """The set of (scheme, port) origins on a single host that the scan may touch."""

    host: str
    origins: frozenset[tuple[str, int]]

    def check(self, url: str) -> str | None:
        """Return None if ``url`` is in scope, otherwise a human-readable reason."""
        if len(url) > MAX_URL_LENGTH:
            return "URL too long"
        if _BAD_CHARS.search(url):
            return "URL contains whitespace or control characters"
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            return "unparseable URL"
        scheme = parts.scheme.lower()
        if scheme not in _DEFAULT_PORTS:
            return f"scheme {scheme!r} is not allowed"
        if parts.username is not None or parts.password is not None:
            return "URLs with embedded credentials are not allowed"
        host = (parts.hostname or "").rstrip(".").lower()
        try:
            host = normalise_host(host)
        except TargetError:
            return "invalid host"
        if host != self.host:
            return f"host {host!r} is outside the authorized scope ({self.host!r})"
        eff_port = port or _DEFAULT_PORTS[scheme]
        if (scheme, eff_port) not in self.origins:
            return f"origin {scheme}://{host}:{eff_port} is outside the authorized scope"
        return None

    def allows(self, url: str) -> bool:
        return self.check(url) is None


@dataclass(frozen=True)
class Target:
    url: str
    scheme: str
    host: str
    port: int
    explicit_port: bool

    @property
    def origin(self) -> str:
        default = _DEFAULT_PORTS[self.scheme]
        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"{self.scheme}://{host}" + ("" if self.port == default else f":{self.port}")

    @property
    def is_ip_literal(self) -> bool:
        return parse_ip(self.host) is not None

    def scope(self) -> Scope:
        if self.explicit_port and self.port not in _DEFAULT_PORTS.values():
            return Scope(self.host, frozenset({(self.scheme, self.port)}))
        return Scope(self.host, frozenset({("http", 80), ("https", 443)}))

    def url_for(self, path: str, scheme: str | None = None) -> str:
        scheme = scheme or self.scheme
        port = self.port if scheme == self.scheme else _DEFAULT_PORTS[scheme]
        host = f"[{self.host}]" if ":" in self.host else self.host
        netloc = host if port == _DEFAULT_PORTS[scheme] else f"{host}:{port}"
        return urlunsplit((scheme, netloc, path, "", ""))


def parse_target(raw: str) -> Target:
    """Validate and normalise operator input. Bare hostnames default to https://."""
    raw = raw.strip()
    if not raw:
        raise TargetError("no target supplied")
    if len(raw) > MAX_URL_LENGTH:
        raise TargetError("target URL is too long")
    if _BAD_CHARS.search(raw):
        raise TargetError("target contains whitespace or control characters")
    if "://" not in raw:
        raw = "https://" + raw
    try:
        parts = urlsplit(raw)
        port = parts.port
    except ValueError as exc:
        raise TargetError(f"cannot parse target: {exc}") from exc
    scheme = parts.scheme.lower()
    if scheme not in _DEFAULT_PORTS:
        raise TargetError(f"unsupported scheme {scheme!r}; only http and https are allowed")
    if parts.username is not None or parts.password is not None:
        raise TargetError("credentials in the target URL are not allowed")
    if not parts.hostname:
        raise TargetError("target has no host")
    if is_noncanonical_ip_literal(parts.hostname):
        raise TargetError("non-canonical IP address notation is not accepted; use dotted-quad or IPv6")
    host = normalise_host(parts.hostname)
    path = parts.path or "/"
    host_part = f"[{host}]" if ":" in host else host
    netloc = host_part + (f":{port}" if port is not None else "")
    url = urlunsplit((scheme, netloc, path, parts.query, ""))
    return Target(url=url, scheme=scheme, host=host, port=port or _DEFAULT_PORTS[scheme],
                  explicit_port=port is not None)
