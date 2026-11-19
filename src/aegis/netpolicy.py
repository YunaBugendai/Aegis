"""Network safety policy: SSRF and DNS-rebinding protection.

Design: a hostname is resolved exactly once per request, *every* returned address must pass
the policy, and the HTTP client then connects to the validated IP literal ("pinning"). A second
DNS lookup never happens between validation and use, so rebinding cannot swap the address.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Protocol

from .errors import SSRFBlocked

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_SIXTOFOUR = ipaddress.ip_network("2002::/16")


def parse_ip(host: str) -> IPAddress | None:
    host = host.strip("[]")
    if "%" in host:  # IPv6 zone id
        host = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def unwrap_embedded(ip: IPAddress) -> IPAddress:
    """Return the IPv4 address embedded in IPv4-mapped, NAT64 or 6to4 IPv6 addresses."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip in _NAT64:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if ip in _SIXTOFOUR:
            return ipaddress.IPv4Address((int(ip) >> 80) & 0xFFFFFFFF)
        if int(ip) >> 32 == 0:  # IPv4-compatible ::a.b.c.d (deprecated)
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return ip


def blocked_reason(ip: IPAddress, *, lab_mode: bool = False) -> str | None:
    """Why the scanner must not contact ``ip``, or None if it is acceptable.

    Link-local (cloud metadata), multicast, reserved and unspecified ranges are blocked even in
    lab mode. Loopback and private ranges are only allowed in lab mode.
    """
    ip = unwrap_embedded(ip)
    if ip.is_unspecified:
        return "unspecified address"
    if ip.is_link_local:
        return "link-local address (includes cloud metadata services)"
    if ip.is_multicast:
        return "multicast address"
    if ip.is_reserved:
        return "reserved address"
    if getattr(ip, "is_site_local", False):
        return "site-local address"
    if ip.is_loopback:
        return None if lab_mode else "loopback address"
    if ip.is_private:
        return None if lab_mode else "private-range address"
    if not ip.is_global:
        return "non-global address range (shared/benchmark/documentation)"
    return None


def is_noncanonical_ip_literal(host: str) -> bool:
    """True for forms like ``2130706433``, ``0x7f.1`` or ``017700000001`` that resolvers expand to IPs."""
    if parse_ip(host) is not None:
        return False
    try:
        socket.inet_aton(host)
    except (OSError, ValueError):
        return False
    return True


class Resolver(Protocol):
    async def resolve(self, host: str, port: int) -> list[str]: ...


class SystemResolver:
    """Resolves via the operating system (getaddrinfo) with a timeout."""

    def __init__(self, timeout: float = 5.0) -> None:
        self._timeout = timeout

    async def resolve(self, host: str, port: int) -> list[str]:
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(host, port, type=socket.SOCK_STREAM), self._timeout
            )
        except (TimeoutError, socket.gaierror) as exc:
            raise OSError(f"DNS resolution failed for {host}: {exc}") from exc
        out: list[str] = []
        for info in infos:
            addr = str(info[4][0])
            if addr not in out:
                out.append(addr)
        return out


class NetworkPolicy:
    def __init__(self, *, lab_mode: bool = False) -> None:
        self.lab_mode = lab_mode

    def check_ip(self, ip: IPAddress, context: str = "") -> None:
        reason = blocked_reason(ip, lab_mode=self.lab_mode)
        if reason:
            raise SSRFBlocked(f"{context or ip} -> {ip}: {reason}")

    async def resolve_validated(self, host: str, port: int, resolver: Resolver) -> list[str]:
        """Resolve ``host`` once; return pinned, policy-approved IP literals or raise SSRFBlocked."""
        literal = parse_ip(host)
        if literal is not None:
            self.check_ip(literal, host)
            return [str(literal)]
        if is_noncanonical_ip_literal(host):
            raise SSRFBlocked(f"{host}: non-canonical IP literal notation is refused")
        addresses = await resolver.resolve(host, port)
        if not addresses:
            raise OSError(f"{host} did not resolve to any address")
        approved: list[str] = []
        for raw in addresses:
            ip = parse_ip(raw)
            if ip is None:
                raise SSRFBlocked(f"{host}: resolver returned a non-IP value {raw!r}")
            # Reject the whole answer if ANY record is disallowed: mixed answers are a rebinding tell.
            self.check_ip(ip, host)
            approved.append(str(ip))
        return approved
