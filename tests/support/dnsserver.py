"""Fixture DNS server (UDP + TCP) with an encoder written independently of aegis.dnswire."""
from __future__ import annotations

import socket
import struct
import threading

TYPES = {"A": 1, "NS": 2, "MX": 15, "TXT": 16, "AAAA": 28, "DS": 43, "DNSKEY": 48, "CAA": 257}


def enc_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\0"


def enc_rdata(rtype: str, value) -> bytes:
    if rtype == "A":
        return socket.inet_aton(value)
    if rtype == "AAAA":
        return socket.inet_pton(socket.AF_INET6, value)
    if rtype == "NS":
        return enc_name(value)
    if rtype == "MX":
        return struct.pack("!H", value[0]) + enc_name(value[1])
    if rtype == "TXT":
        raw = value.encode()
        chunks = [raw[i:i + 255] for i in range(0, len(raw), 255)] or [b""]
        return b"".join(bytes([len(c)]) + c for c in chunks)
    if rtype == "CAA":
        flags, tag, val = value
        return bytes([flags, len(tag)]) + tag.encode() + val.encode()
    if rtype in ("DS", "DNSKEY"):
        a, b, c, blob = value
        return struct.pack("!HBB", a, b, c) + blob
    raise ValueError(rtype)


class FixtureDns:
    """zone: {name: {TYPE: [values]}}. mode: normal | truncate_udp | loop | badid | garbage | silent | short."""

    def __init__(self, zone: dict[str, dict[str, list]], *, mode: str = "normal", ad: bool = False) -> None:
        self.zone = {k.lower(): v for k, v in zone.items()}
        self.mode = mode
        self.ad = ad
        self.queries: list[tuple[str, str]] = []
        self._stop = False
        # DNS needs the same port number on UDP and TCP; an ephemeral UDP port may already be taken for TCP, so retry.
        for _ in range(50):
            self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            self.udp.bind(("127.0.0.1", 0))
            self.port = self.udp.getsockname()[1]
            self.tcp = socket.socket()
            self.tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                self.tcp.bind(("127.0.0.1", self.port))
                break
            except OSError:
                self.udp.close()
                self.tcp.close()
        else:
            raise RuntimeError("could not allocate a UDP+TCP port pair")
        self.tcp.listen(5)
        self.udp.settimeout(0.05)
        self.tcp.settimeout(0.05)
        self._threads = [threading.Thread(target=self._udp_loop, daemon=True),
                         threading.Thread(target=self._tcp_loop, daemon=True)]

    # -- protocol -------------------------------------------------------------------------------
    def _parse_q(self, data: bytes):
        qid = struct.unpack("!H", data[:2])[0]
        i = 12
        labels = []
        while data[i]:
            labels.append(data[i + 1:i + 1 + data[i]].decode())
            i += 1 + data[i]
        qtype = struct.unpack("!H", data[i + 1:i + 3])[0]
        name = ".".join(labels).lower()
        tname = next(k for k, v in TYPES.items() if v == qtype)
        return qid, name, tname, data[12:i + 5]

    def _answer(self, data: bytes, udp: bool) -> bytes | None:
        qid, name, tname, question = self._parse_q(data)
        self.queries.append((name, tname))
        if self.mode == "silent" and udp:
            return None
        if self.mode == "garbage":
            return b"\x00\x01garbage"
        if self.mode == "short":
            return struct.pack("!H", qid) + b"\x81"
        rid = qid ^ 0xFFFF if self.mode == "badid" else qid
        flags = 0x8180 | (0x0020 if self.ad else 0)
        if self.mode == "truncate_udp" and udp:
            return struct.pack("!HHHHHH", rid, flags | 0x0200, 1, 0, 0, 0) + question
        if self.mode == "loop":
            # The answer's owner name is a compression pointer that points at itself.
            self_ptr = bytes([0xC0, 12 + len(question)])
            hdr = struct.pack("!HHHHHH", rid, flags, 1, 1, 0, 0)
            return hdr + question + self_ptr + struct.pack("!HHIH", 16, 1, 60, 1) + b"\0"
        node = self.zone.get(name)
        rcode = 0 if node is not None else 3
        values = (node or {}).get(tname, [])
        answers = b""
        for v in values:
            rd = enc_rdata(tname, v)
            answers += b"\xc0\x0c" + struct.pack("!HHIH", TYPES[tname], 1, 300, len(rd)) + rd
        hdr = struct.pack("!HHHHHH", rid, flags | rcode, 1, len(values), 0, 0)
        return hdr + question + answers

    def _udp_loop(self) -> None:
        while not self._stop:
            try:
                data, addr = self.udp.recvfrom(4096)
            except (TimeoutError, OSError):
                continue
            out = self._answer(data, True)
            if out is not None:
                self.udp.sendto(out, addr)

    def _tcp_loop(self) -> None:
        while not self._stop:
            try:
                conn, _ = self.tcp.accept()
            except (TimeoutError, OSError):
                continue
            with conn:
                try:
                    conn.settimeout(1)
                    ln = struct.unpack("!H", conn.recv(2))[0]
                    data = conn.recv(ln)
                    out = self._answer(data, False)
                    if out is not None:
                        conn.sendall(struct.pack("!H", len(out)) + out)
                except OSError:
                    pass

    def __enter__(self) -> FixtureDns:
        for t in self._threads:
            t.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self._stop = True
        for t in self._threads:
            t.join(1)
        self.udp.close()
        self.tcp.close()


class FakeDns:
    """In-memory DnsResolver used by module tests: {(name, TYPE): [text, ...]} -> DnsResponse."""

    def __init__(self, data: dict[tuple[str, str], list[str]], *, ad: bool = False, fail: set | None = None):
        from aegis.dnswire import DnsRecord, DnsResponse
        self._rec, self._resp = DnsRecord, DnsResponse
        self.data = {(k[0].lower(), k[1]): v for k, v in data.items()}
        self.names = {k[0] for k in self.data}
        self.ad = ad
        self.fail = fail or set()
        self.queries: list[tuple[str, str]] = []

    async def query(self, name: str, rtype: str):
        from aegis.dnswire import DnsError
        name = name.lower()
        self.queries.append((name, rtype))
        if (name, rtype) in self.fail:
            raise DnsError("simulated failure")
        vals = self.data.get((name, rtype), [])
        rc = 0 if name in self.names or vals else 3
        return self._resp(rcode=rc, ad=self.ad, answers=[self._rec(name, rtype, 300, v) for v in vals])
