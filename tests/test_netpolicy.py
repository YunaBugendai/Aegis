import ipaddress
import unittest

from aegis.errors import SSRFBlocked
from aegis.netpolicy import NetworkPolicy, blocked_reason, is_noncanonical_ip_literal
from tests.support.resolvers import StaticResolver

BLOCKED = [
    "127.0.0.1", "127.1.2.3", "10.0.0.5", "172.16.0.1", "172.31.255.255", "192.168.1.1",
    "169.254.169.254", "169.254.0.1", "0.0.0.0", "100.64.0.1", "224.0.0.1", "240.0.0.1",
    "255.255.255.255", "198.18.0.1", "192.0.2.1",
    "::1", "::", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1",
    "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::ffff:169.254.169.254",
    "64:ff9b::7f00:1",          # NAT64 wrapping 127.0.0.1
    "2002:7f00:1::1",           # 6to4 wrapping 127.0.0.1
    "::7f00:1",                 # IPv4-compatible 127.0.0.1
]
ALLOWED = ["8.8.8.8", "1.1.1.1", "93.184.216.34", "2606:4700:4700::1111", "2001:4860:4860::8888"]
ALWAYS_BLOCKED_EVEN_IN_LAB = ["169.254.169.254", "0.0.0.0", "224.0.0.1", "fe80::1", "::ffff:169.254.169.254",
                              "100.64.0.1", "240.0.0.1"]


class ClassifyIp(unittest.TestCase):
    def test_blocked_ranges(self):
        for ip in BLOCKED:
            with self.subTest(ip=ip):
                self.assertIsNotNone(blocked_reason(ipaddress.ip_address(ip)), ip)

    def test_public_addresses_allowed(self):
        for ip in ALLOWED:
            with self.subTest(ip=ip):
                self.assertIsNone(blocked_reason(ipaddress.ip_address(ip)), ip)

    def test_lab_mode_allows_only_loopback_and_private(self):
        for ip in ("127.0.0.1", "::1", "10.1.2.3", "192.168.0.9", "fd00::1", "::ffff:127.0.0.1"):
            with self.subTest(ip=ip):
                self.assertIsNone(blocked_reason(ipaddress.ip_address(ip), lab_mode=True))
        for ip in ALWAYS_BLOCKED_EVEN_IN_LAB:
            with self.subTest(ip=ip):
                self.assertIsNotNone(blocked_reason(ipaddress.ip_address(ip), lab_mode=True), ip)

    def test_noncanonical_literals_detected(self):
        for host in ("2130706433", "0x7f000001", "0x7f.1", "017700000001", "127.1", "1"):
            with self.subTest(host=host):
                self.assertTrue(is_noncanonical_ip_literal(host), host)
        for host in ("example.com", "127.0.0.1", "::1", "1e100.net", "a.b.c"):
            with self.subTest(host=host):
                self.assertFalse(is_noncanonical_ip_literal(host), host)


class ResolveValidated(unittest.IsolatedAsyncioTestCase):
    async def test_public_resolution_returned_pinned(self):
        r = StaticResolver({"ok.test": ["93.184.216.34"]})
        ips = await NetworkPolicy().resolve_validated("ok.test", 443, r)
        self.assertEqual(ips, ["93.184.216.34"])

    async def test_private_resolution_blocked(self):
        r = StaticResolver({"intranet.test": ["10.0.0.7"]})
        with self.assertRaises(SSRFBlocked):
            await NetworkPolicy().resolve_validated("intranet.test", 443, r)

    async def test_mixed_answer_is_rejected_entirely(self):
        r = StaticResolver({"mixed.test": ["93.184.216.34", "127.0.0.1"]})
        with self.assertRaises(SSRFBlocked):
            await NetworkPolicy().resolve_validated("mixed.test", 80, r)

    async def test_ip_literals_checked_without_dns(self):
        r = StaticResolver({})
        with self.assertRaises(SSRFBlocked):
            await NetworkPolicy().resolve_validated("169.254.169.254", 80, r)
        with self.assertRaises(SSRFBlocked):
            await NetworkPolicy().resolve_validated("[::1]", 80, r)
        self.assertEqual(r.calls, [])

    async def test_obscure_literal_forms_refused(self):
        for host in ("2130706433", "0x7f.0.0.1", "017700000001"):
            with self.subTest(host=host), self.assertRaises(SSRFBlocked):
                await NetworkPolicy(lab_mode=True).resolve_validated(host, 80, StaticResolver({}))

    async def test_lab_mode_allows_loopback_hostnames(self):
        r = StaticResolver({"lab.test": ["127.0.0.1"]})
        self.assertEqual(await NetworkPolicy(lab_mode=True).resolve_validated("lab.test", 80, r), ["127.0.0.1"])

    async def test_metadata_ip_blocked_even_in_lab_mode(self):
        r = StaticResolver({"meta.test": ["169.254.169.254"]})
        with self.assertRaises(SSRFBlocked):
            await NetworkPolicy(lab_mode=True).resolve_validated("meta.test", 80, r)


if __name__ == "__main__":
    unittest.main()
