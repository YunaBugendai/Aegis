import struct
import tempfile
import unittest
from pathlib import Path

from aegis.dnswire import (DnsError, WireResolver, build_query, parse_response, system_dns_servers)
from tests.support.dnsserver import FixtureDns, enc_name

ZONE = {
    "example.com": {
        "TXT": ["v=spf1 include:_spf.example.net -all", "x" * 700],
        "MX": [(10, "mail.example.com"), (20, "mail2.example.com")],
        "A": ["192.0.2.10"], "AAAA": ["2001:db8::1"], "NS": ["ns1.example.com"],
        "CAA": [(0, "issue", "letsencrypt.org")],
        "DS": [(12345, 13, 2, bytes.fromhex("aabbccdd"))],
        "DNSKEY": [(257, 3, 13, b"\x01\x02\x03\x04\x05")],
    },
    "_dmarc.example.com": {"TXT": ["v=DMARC1; p=reject"]},
    "empty.example.com": {},
}


class QueryBuilding(unittest.TestCase):
    def test_header_and_edns(self):
        q = build_query("example.com", "TXT", 0x1234)
        qid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", q[:12])
        self.assertEqual((qid, flags & 0x0100, qd, an, ns, ar), (0x1234, 0x0100, 1, 0, 0, 1))
        self.assertTrue(q.endswith(struct.pack("!HHIH", 41, 1232, 0x8000, 0)))   # DO bit set

    def test_invalid_names_are_rejected(self):
        for bad in ("exa mple.com", "a..b", "-x.com", "x" * 64 + ".com", "a\r\nb.com", "ü.com"):
            with self.subTest(name=bad), self.assertRaises(DnsError):
                build_query(bad, "A", 1)


class AgainstFixtureServer(unittest.IsolatedAsyncioTestCase):
    async def _q(self, srv, name, rtype, **kw):
        return await WireResolver(["127.0.0.1"], timeout=1.0, port=srv.port, **kw).query(name, rtype)

    async def test_record_types_decoded(self):
        with FixtureDns(ZONE) as srv:
            txt = await self._q(srv, "example.com", "TXT")
            self.assertEqual(txt.texts(), ["v=spf1 include:_spf.example.net -all", "x" * 700])  # >255 B joined
            self.assertEqual((await self._q(srv, "example.com", "MX")).texts("MX"),
                             ["10 mail.example.com", "20 mail2.example.com"])
            self.assertEqual((await self._q(srv, "example.com", "A")).texts("A"), ["192.0.2.10"])
            self.assertEqual((await self._q(srv, "example.com", "AAAA")).texts("AAAA"), ["2001:db8::1"])
            self.assertEqual((await self._q(srv, "example.com", "NS")).texts("NS"), ["ns1.example.com"])
            self.assertEqual((await self._q(srv, "example.com", "CAA")).texts("CAA"), ["0 issue letsencrypt.org"])
            self.assertEqual((await self._q(srv, "example.com", "DS")).texts("DS"), ["12345 13 2 aabbccdd"])
            self.assertTrue((await self._q(srv, "example.com", "DNSKEY")).texts("DNSKEY")[0].startswith("257 3 13 "))

    async def test_nxdomain_and_empty_noerror(self):
        with FixtureDns(ZONE) as srv:
            nx = await self._q(srv, "missing.example.com", "TXT")
            self.assertTrue(nx.nxdomain)
            empty = await self._q(srv, "empty.example.com", "TXT")
            self.assertEqual((empty.rcode, empty.answers), (0, []))

    async def test_ad_flag_reported(self):
        with FixtureDns(ZONE, ad=True) as srv:
            self.assertTrue((await self._q(srv, "example.com", "A")).ad)
        with FixtureDns(ZONE, ad=False) as srv:
            self.assertFalse((await self._q(srv, "example.com", "A")).ad)

    async def test_truncated_udp_falls_back_to_tcp(self):
        with FixtureDns(ZONE, mode="truncate_udp") as srv:
            r = await self._q(srv, "example.com", "A")
            self.assertEqual(r.texts("A"), ["192.0.2.10"])
            self.assertEqual(len(srv.queries), 2)       # one UDP, one TCP

    async def test_hostile_responses_raise_dns_error(self):
        for mode in ("loop", "badid", "garbage", "short", "silent"):
            with self.subTest(mode=mode), FixtureDns(ZONE, mode=mode) as srv:
                with self.assertRaises(DnsError):
                    await WireResolver(["127.0.0.1"], timeout=0.4, port=srv.port).query("example.com", "TXT")

    async def test_no_servers_configured(self):
        with self.assertRaises(DnsError):
            await WireResolver([]).query("example.com", "A")

    async def test_pace_hook_called_for_every_query(self):
        calls = []

        async def pace():
            calls.append(1)

        with FixtureDns(ZONE) as srv:
            await self._q(srv, "example.com", "A", pace=pace)
            await self._q(srv, "example.com", "TXT", pace=pace)
        self.assertEqual(len(calls), 2)


class ParserHardening(unittest.TestCase):
    def _resp(self, answer: bytes, an=1, qname="a.com", qtype=16):
        q = enc_name(qname) + struct.pack("!HH", qtype, 1)
        return struct.pack("!HHHHHH", 7, 0x8180, 1, an, 0, 0) + q + answer

    def test_valid_packet_parses(self):
        ans = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, 3) + b"\x02hi"
        r = parse_response(self._resp(ans), 7, "a.com", "TXT")
        self.assertEqual(r.answers[0].data, "hi")

    def test_rejects_malformed_packets(self):
        good_hdr_q = self._resp(b"", an=0)
        cases = {
            "short": b"\x00\x07",
            "wrong id": good_hdr_q[:0] + struct.pack("!H", 9) + good_hdr_q[2:],
            "not response": struct.pack("!HHHHHH", 7, 0x0100, 1, 0, 0, 0) + good_hdr_q[12:],
            "wrong question": self._resp(b"", an=0, qname="b.com"),
            "wrong type": self._resp(b"", an=0, qtype=1),
            "pointer out of range": self._resp(b"\xff\xff" + struct.pack("!HHIH", 16, 1, 60, 0)),
            "rdata overruns": self._resp(b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, 500) + b"\x01a"),
            "txt string overruns": self._resp(b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, 2) + b"\x09a"),
            "truncated record header": self._resp(b"\xc0\x0c\x00\x10"),
            "label overruns": self._resp(b"\x3fabc"),
            "reserved label type": self._resp(b"\x80abc"),
        }
        for label, pkt in cases.items():
            with self.subTest(case=label), self.assertRaises(DnsError):
                parse_response(pkt, 7, "a.com", "TXT")

    def test_huge_answer_count_does_not_loop_forever(self):
        pkt = self._resp(b"", an=65535)
        with self.assertRaises(DnsError):
            parse_response(pkt, 7, "a.com", "TXT")


class SystemServers(unittest.TestCase):
    def test_parses_resolv_conf(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "resolv.conf"
            p.write_text("# c\nnameserver 9.9.9.9\nnameserver 2620:fe::fe\nnameserver bogus\nsearch x\n")
            self.assertEqual(system_dns_servers(str(p)), ["9.9.9.9", "2620:fe::fe"])
        self.assertEqual(system_dns_servers("/nonexistent/file"), [])


if __name__ == "__main__":
    unittest.main()
