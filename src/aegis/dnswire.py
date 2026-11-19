"""Minimal, dependency-free DNS client (UDP with TCP fallback) and response parser.

Only what the DNS module needs: A/AAAA/NS/CNAME/MX/TXT/CAA/DS/DNSKEY/RRSIG/SOA. The parser treats the
packet as hostile: bounds-checked everywhere, compression-pointer loops rejected, IDs/questions verified.
"""
from __future__ import annotations

import asyncio
import base64
import ipaddress
import random
import re
import socket
import struct
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

RTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "DS": 43, "RRSIG": 46,
          "DNSKEY": 48, "CAA": 257}
_RTYPE_NAMES = {v: k for k, v in RTYPES.items()}
_NAME_OK = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")


class DnsError(Exception):
    pass


@dataclass(frozen=True)
class DnsRecord:
    name: str
    rtype: str
    ttl: int
    data: str


@dataclass
class DnsResponse:
    rcode: int = 0
    ad: bool = False
    tc: bool = False
    answers: list[DnsRecord] = field(default_factory=list)

    @property
    def nxdomain(self) -> bool:
        return self.rcode == 3

    def records(self, rtype: str) -> list[DnsRecord]:
        return [r for r in self.answers if r.rtype == rtype]

    def texts(self, rtype: str = "TXT") -> list[str]:
        return [r.data for r in self.records(rtype)]


class DnsResolver(Protocol):
    async def query(self, name: str, rtype: str) -> DnsResponse: ...


def _encode_name(name: str) -> bytes:
    name = name.rstrip(".")
    out = b""
    for label in name.split("."):
        if not _NAME_OK.match(label):
            raise DnsError(f"invalid DNS label {label!r}")
        out += bytes([len(label)]) + label.encode("ascii")
    if len(name) > 253:
        raise DnsError("name too long")
    return out + b"\0"


def build_query(name: str, rtype: str, qid: int, *, dnssec: bool = True) -> bytes:
    flags = 0x0100  # recursion desired
    header = struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 1 if dnssec else 0)
    question = _encode_name(name) + struct.pack("!HH", RTYPES[rtype], 1)
    opt = b""
    if dnssec:  # EDNS0 OPT with DO bit and a 1232-byte UDP payload
        opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0x00008000, 0)
    return header + question + opt


def _read_name(msg: bytes, off: int) -> tuple[str, int]:
    labels: list[str] = []
    end: int | None = None
    hops = 0
    total = 0
    while True:
        if off >= len(msg):
            raise DnsError("truncated name")
        ln = msg[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                raise DnsError("truncated pointer")
            ptr = ((ln & 0x3F) << 8) | msg[off + 1]
            if end is None:
                end = off + 2
            hops += 1
            if hops > 20:
                raise DnsError("compression pointer loop")
            if ptr >= len(msg):
                raise DnsError("pointer out of range")
            off = ptr
            continue
        if ln & 0xC0:
            raise DnsError("invalid label type")
        off += 1
        if off + ln > len(msg):
            raise DnsError("label exceeds message")
        total += ln + 1
        if total > 255:
            raise DnsError("name too long")
        labels.append(msg[off:off + ln].decode("ascii", "replace"))
        off += ln
    return ".".join(labels), (end if end is not None else off)


def _parse_rdata(msg: bytes, off: int, rdlen: int, rtype: int) -> str:
    end = off + rdlen
    if end > len(msg):
        raise DnsError("rdata exceeds message")
    rd = msg[off:end]
    try:
        if rtype == 1 and rdlen == 4:
            return str(ipaddress.IPv4Address(rd))
        if rtype == 28 and rdlen == 16:
            return str(ipaddress.IPv6Address(rd))
        if rtype in (2, 5):
            return _read_name(msg, off)[0]
        if rtype == 15:
            pref = struct.unpack("!H", rd[:2])[0]
            return f"{pref} {_read_name(msg, off + 2)[0]}"
        if rtype == 16:
            parts, i = [], 0
            while i < rdlen:
                n = rd[i]
                if i + 1 + n > rdlen:
                    raise DnsError("TXT string exceeds rdata")
                parts.append(rd[i + 1:i + 1 + n].decode("utf-8", "replace"))
                i += 1 + n
            return "".join(parts)
        if rtype == 43:
            tag, alg, dt = struct.unpack("!HBB", rd[:4])
            return f"{tag} {alg} {dt} {rd[4:].hex()}"
        if rtype == 48:
            flags, proto, alg = struct.unpack("!HBB", rd[:4])
            return f"{flags} {proto} {alg} {base64.b64encode(rd[4:]).decode()}"
        if rtype == 46:
            return f"covers={_RTYPE_NAMES.get(struct.unpack('!H', rd[:2])[0], '?')}"
        if rtype == 257:
            flags, taglen = rd[0], rd[1]
            return f"{flags} {rd[2:2 + taglen].decode('ascii', 'replace')} {rd[2 + taglen:].decode('utf-8', 'replace')}"
        if rtype == 6:
            m, o = _read_name(msg, off)
            r, _ = _read_name(msg, o)
            return f"{m} {r}"
    except (struct.error, IndexError, ValueError) as exc:
        raise DnsError(f"malformed rdata: {exc}") from exc
    return rd.hex()


def parse_response(msg: bytes, expected_id: int, qname: str, qtype: str) -> DnsResponse:
    if len(msg) < 12:
        raise DnsError("short packet")
    rid, flags, qd, an, _ns, _ar = struct.unpack("!HHHHHH", msg[:12])
    if rid != expected_id:
        raise DnsError("transaction id mismatch")
    if not flags & 0x8000:
        raise DnsError("not a response")
    if qd != 1:
        raise DnsError("unexpected question count")
    off = 12
    name, off = _read_name(msg, off)
    if off + 4 > len(msg):
        raise DnsError("truncated question")
    t, c = struct.unpack("!HH", msg[off:off + 4])
    off += 4
    if name.lower().rstrip(".") != qname.lower().rstrip(".") or t != RTYPES[qtype] or c != 1:
        raise DnsError("response does not match the question")
    resp = DnsResponse(rcode=flags & 0xF, ad=bool(flags & 0x0020), tc=bool(flags & 0x0200))
    for _ in range(min(an, 200)):
        rname, off = _read_name(msg, off)
        if off + 10 > len(msg):
            raise DnsError("truncated record header")
        rt, _cls, ttl, rdlen = struct.unpack("!HHIH", msg[off:off + 10])
        off += 10
        data = _parse_rdata(msg, off, rdlen, rt)
        off += rdlen
        resp.answers.append(DnsRecord(rname, _RTYPE_NAMES.get(rt, str(rt)), ttl, data))
    return resp


def system_dns_servers(path: str = "/etc/resolv.conf") -> list[str]:
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver":
            try:
                out.append(str(ipaddress.ip_address(parts[1].split("%")[0])))
            except ValueError:
                continue
    return out


class WireResolver:
    """Recursive-resolver client. Servers are operator-configured, never derived from the target."""

    def __init__(self, servers: list[str], timeout: float = 3.0, port: int = 53,
                 pace: Callable[[], Awaitable[object]] | None = None,
                 on_query: Callable[[str, str], None] | None = None) -> None:
        self.servers = servers
        self.timeout = timeout
        self.port = port
        self.pace = pace
        self.on_query = on_query

    async def query(self, name: str, rtype: str) -> DnsResponse:
        if not self.servers:
            raise DnsError("no DNS servers configured")
        if self.pace:
            await self.pace()
        if self.on_query:
            self.on_query(name, rtype)
        return await asyncio.to_thread(self._query_sync, name, rtype)

    def _query_sync(self, name: str, rtype: str) -> DnsResponse:
        qid = random.SystemRandom().randrange(0, 65536)
        packet = build_query(name, rtype, qid)
        last: Exception | None = None
        for server in self.servers[:2]:
            try:
                resp = self._udp(server, packet, qid, name, rtype)
                if resp.tc:
                    resp = self._tcp(server, packet, qid, name, rtype)
                return resp
            except (OSError, DnsError) as exc:
                last = exc
        raise DnsError(f"all DNS servers failed: {last}")

    def _udp(self, server: str, packet: bytes, qid: int, name: str, rtype: str) -> DnsResponse:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.settimeout(self.timeout)
            s.connect((server, self.port))      # connected UDP: kernel drops datagrams from other sources
            s.send(packet)
            for _ in range(3):
                data = s.recv(65535)
                try:
                    return parse_response(data, qid, name, rtype)
                except DnsError as exc:
                    if "transaction id" in str(exc):
                        continue
                    raise
        raise DnsError("no matching response")

    def _tcp(self, server: str, packet: bytes, qid: int, name: str, rtype: str) -> DnsResponse:
        family = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.settimeout(self.timeout)
            s.connect((server, self.port))
            s.sendall(struct.pack("!H", len(packet)) + packet)
            hdr = _recv_exact(s, 2)
            ln = struct.unpack("!H", hdr)[0]
            return parse_response(_recv_exact(s, ln), qid, name, rtype)


def _recv_exact(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise DnsError("connection closed early")
        buf += chunk
    return buf
