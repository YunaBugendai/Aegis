import unittest

from aegis.errors import TargetError
from aegis.target import Scope, parse_target


class ParseTarget(unittest.TestCase):
    def test_bare_hostname_defaults_to_https(self):
        t = parse_target("Example.COM")
        self.assertEqual((t.scheme, t.host, t.port, t.url), ("https", "example.com", 443, "https://example.com/"))

    def test_idn_is_punycoded(self):
        self.assertEqual(parse_target("https://bücher.example/").host, "xn--bcher-kva.example")

    def test_trailing_dot_and_fragment_removed(self):
        t = parse_target("http://Example.com./a?b=1#frag")
        self.assertEqual((t.host, t.url), ("example.com", "http://example.com/a?b=1"))

    def test_rejections(self):
        bad = [
            "", "   ", "ftp://example.com", "file:///etc/passwd", "javascript:alert(1)",
            "http://user:pw@example.com/", "http://", "http://exa mple.com", "http://example.com:99999/",
            "http://example.com:abc/", "http://-bad-.com/", "http://a..b/", "http://2130706433/",
            "http://0x7f.0.0.1/", "http://example.com/\r\nX: y", "https://" + "a" * 300 + ".com",
            "http://exam\\ple.com/", "http://" + "a" * 2100,
        ]
        for raw in bad:
            with self.subTest(raw=raw[:40]), self.assertRaises(TargetError):
                parse_target(raw)

    def test_ipv6_literal(self):
        t = parse_target("http://[::1]:8080/x")
        self.assertEqual((t.host, t.port, t.origin), ("::1", 8080, "http://[::1]:8080"))


class ScopeChecks(unittest.TestCase):
    def setUp(self):
        self.default = parse_target("https://example.com").scope()
        self.custom = parse_target("http://example.com:8080").scope()

    def test_default_scope_allows_http_and_https_on_default_ports(self):
        for u in ("https://example.com/a", "http://example.com/", "https://EXAMPLE.com./x", "https://example.com:443/"):
            self.assertIsNone(self.default.check(u), u)

    def test_other_hosts_ports_schemes_blocked(self):
        for u in ("https://evil.com/", "https://www.example.com/", "https://example.com.evil.com/",
                  "https://example.com:8443/", "http://example.com:8080/", "ftp://example.com/",
                  "https://user@example.com/", "https://example.com@evil.com/", "https://127.0.0.1/",
                  "https://example.com/\r\n", "https://exa mple.com/", "//example.com/", "javascript:1"):
            with self.subTest(url=u):
                self.assertIsNotNone(self.default.check(u), u)

    def test_explicit_port_scope_is_exact(self):
        self.assertIsNone(self.custom.check("http://example.com:8080/x"))
        for u in ("http://example.com/", "https://example.com:8080/", "http://example.com:8081/"):
            self.assertIsNotNone(self.custom.check(u), u)

    def test_scope_is_value_object(self):
        self.assertEqual(self.default, Scope("example.com", frozenset({("http", 80), ("https", 443)})))


if __name__ == "__main__":
    unittest.main()
