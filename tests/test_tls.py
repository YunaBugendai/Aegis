import ssl
import tempfile
import unittest
import warnings
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cryptography.hazmat.primitives import serialization

from aegis.tls import (analyze_certificate, classify_probe_error, hostname_matches, inspect_tls,
                       is_weak_cipher, is_weak_sig_hash)
from tests.support import pki
from tests.support.servers import SiteServer, TlsOnlyServer

warnings.simplefilter("ignore", DeprecationWarning)


def der(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


class CertificateAnalysis(unittest.TestCase):
    def setUp(self):
        self.ca = pki.make_ca()

    def test_fields_extracted(self):
        _, c = pki.issue(self.ca, "site.test", ["site.test", "*.site.test", "10.1.2.3"])
        info = analyze_certificate(der(c))
        self.assertEqual((info.subject_cn, info.key_type, info.key_bits, info.sig_hash, info.self_signed),
                         ("site.test", "RSA", 2048, "sha256", False))
        self.assertEqual(info.dns_names, ("site.test", "*.site.test"))
        self.assertEqual(info.ip_addresses, ("10.1.2.3",))
        self.assertAlmostEqual(info.days_left(), 89, delta=1.5)

    def test_weak_key_and_ec_self_signed(self):
        # (cryptography refuses to *sign* with SHA-1, so the SHA-1 path is covered by is_weak_sig_hash
        # below and was verified once by hand against an openssl-generated SHA-1 certificate.)
        _, weak = pki.issue(self.ca, "w.test", ["w.test"], key_size=1024)
        info = analyze_certificate(der(weak))
        self.assertEqual((info.key_bits, info.sig_hash), (1024, "sha256"))
        _, ec = pki.issue(self.ca, "e.test", ["e.test"], ec_key=True, self_signed=True)
        info = analyze_certificate(der(ec))
        self.assertEqual((info.key_type, info.key_bits, info.self_signed), ("EC", 256, True))

    def test_garbage_is_rejected_not_crashing(self):
        with self.assertRaises(ValueError):
            analyze_certificate(b"not a certificate")


class HostnameMatching(unittest.TestCase):
    def _cert(self, cn, sans):
        _, c = pki.issue(pki.make_ca(), cn, sans)
        return analyze_certificate(der(c))

    def test_matching_rules(self):
        cases = [
            (("a.test", ["a.test"]), "a.test", True),
            (("a.test", ["A.TEST"]), "a.test", True),
            (("x", ["*.a.test"]), "www.a.test", True),
            (("x", ["*.a.test"]), "a.test", False),              # wildcard does not match the bare domain
            (("x", ["*.a.test"]), "x.y.a.test", False),          # ... nor multiple labels
            (("x", ["*.test"]), "a.test", False),                # wildcard at TLD level is refused
            (("x", ["w*.a.test"]), "www.a.test", False),         # partial-label wildcards refused
            (("a.test", ["other.test"]), "a.test", False),       # SAN present: CN ignored
            (("a.test", []), "a.test", True),                    # no SAN: CN fallback
            (("x", ["10.0.0.1"]), "10.0.0.1", True),
            (("10.0.0.1", ["a.test"]), "10.0.0.1", False),
        ]
        for (cn, sans), host, expected in cases:
            with self.subTest(cn=cn, sans=sans, host=host):
                self.assertEqual(hostname_matches(self._cert(cn, sans), host), expected)


class CipherAndErrors(unittest.TestCase):
    def test_weak_cipher_detection(self):
        for weak in ("DES-CBC3-SHA", "RC4-SHA", "ECDHE-RSA-RC4-SHA", "NULL-SHA", "EXP-RC4-MD5", "ADH-AES128-SHA"):
            self.assertTrue(is_weak_cipher(weak), weak)
        for ok in ("ECDHE-RSA-AES256-GCM-SHA384", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", None):
            self.assertFalse(is_weak_cipher(ok), ok)

    def test_weak_signature_hash_predicate(self):
        for h in ("md5", "sha1", "SHA1"):
            self.assertTrue(is_weak_sig_hash(h), h)
        for h in ("sha256", "sha384", "sha512", None):
            self.assertFalse(is_weak_sig_hash(h), h)

    def test_probe_error_classification(self):
        e = ssl.SSLError(1, "[SSL: TLSV1_ALERT_PROTOCOL_VERSION] tlsv1 alert protocol version")
        e.reason = "TLSV1_ALERT_PROTOCOL_VERSION"
        self.assertIs(classify_probe_error(e), False)
        e2 = ssl.SSLError(1, "[SSL: NO_PROTOCOLS_AVAILABLE] no protocols available")
        e2.reason = "NO_PROTOCOLS_AVAILABLE"
        self.assertIsNone(classify_probe_error(e2))          # client limitation: inconclusive, NOT "secure"
        self.assertIs(classify_probe_error(ConnectionResetError()), False)
        self.assertIsNone(classify_probe_error(TimeoutError()))


class LiveTls(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.ca = pki.make_ca()
        self.ca_file = pki.write_ca(self.dir, self.ca)

    def tearDown(self):
        self.tmp.cleanup()

    def ctx(self, key, cert, name="c", minv=ssl.TLSVersion.TLSv1_2, maxv=ssl.TLSVersion.TLSv1_3, legacy=False):
        pair = pki.write_pem(self.dir, name, key, cert)
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain(*pair)
        if legacy:
            c.set_ciphers("ALL:@SECLEVEL=0")
        c.minimum_version, c.maximum_version = minv, maxv
        return c

    async def inspect(self, port, host="site.test"):
        return await inspect_tls(["127.0.0.1"], port, host, ca_file=self.ca_file, timeout=3)

    async def test_modern_valid_server(self):
        key, cert = pki.issue(self.ca, "site.test", ["site.test"])
        with TlsOnlyServer(self.ctx(key, cert)) as srv:
            o = await self.inspect(srv.port)
        self.assertTrue(o.reachable and o.verified and o.hostname_ok)
        self.assertEqual((o.protocol, o.tls13, o.legacy), ("TLSv1.3", True, {"TLSv1.0": False, "TLSv1.1": False}))
        self.assertGreater(o.cert.days_left(), 80)

    async def test_tls12_only_server_reports_no_tls13(self):
        key, cert = pki.issue(self.ca, "site.test", ["site.test"])
        with TlsOnlyServer(self.ctx(key, cert, maxv=ssl.TLSVersion.TLSv1_2)) as srv:
            o = await self.inspect(srv.port)
        self.assertEqual((o.protocol, o.tls13), ("TLSv1.2", False))

    async def test_legacy_protocols_detected_when_accepted(self):
        key, cert = pki.issue(self.ca, "site.test", ["site.test"])
        with TlsOnlyServer(self.ctx(key, cert, minv=ssl.TLSVersion.TLSv1, maxv=ssl.TLSVersion.TLSv1_2, legacy=True)) as srv:
            o = await self.inspect(srv.port)
        self.assertEqual(o.legacy, {"TLSv1.0": True, "TLSv1.1": True})

    async def test_expired_certificate(self):
        now = datetime.now(UTC)
        key, cert = pki.issue(self.ca, "site.test", ["site.test"], not_before=now - timedelta(days=60),
                              not_after=now - timedelta(days=10))
        with TlsOnlyServer(self.ctx(key, cert)) as srv:
            o = await self.inspect(srv.port)
        self.assertFalse(o.verified)
        self.assertEqual(o.verify_code, 10)
        self.assertLess(o.cert.days_left(), -9)

    async def test_hostname_mismatch(self):
        key, cert = pki.issue(self.ca, "other.test", ["other.test"])
        with TlsOnlyServer(self.ctx(key, cert)) as srv:
            o = await self.inspect(srv.port)
        self.assertFalse(o.verified)
        self.assertEqual(o.verify_code, 62)
        self.assertFalse(o.hostname_ok)

    async def test_self_signed_and_unknown_issuer(self):
        key, cert = pki.issue(self.ca, "site.test", ["site.test"], self_signed=True)
        with TlsOnlyServer(self.ctx(key, cert)) as srv:
            o = await self.inspect(srv.port)
        self.assertEqual((o.verified, o.verify_code, o.cert.self_signed), (False, 18, True))
        other_ca = pki.make_ca("Other CA")
        key, cert = pki.issue(other_ca, "site.test", ["site.test"])
        with TlsOnlyServer(self.ctx(key, cert, name="d")) as srv:
            o = await self.inspect(srv.port)
        self.assertEqual((o.verified, o.verify_code, o.cert.self_signed), (False, 20, False))

    async def test_closed_port_is_unreachable(self):
        o = await self.inspect(1)
        self.assertFalse(o.reachable)
        self.assertTrue(o.error)

    async def test_plain_http_server_is_not_https(self):
        with SiteServer(lambda r: (200, [], "plain")) as srv:
            o = await self.inspect(srv.port)
        self.assertFalse(o.verified)
        self.assertIsNone(o.protocol)
        self.assertIsNone(o.cert)

    async def test_pace_hook_and_audit_cover_every_connection(self):
        from aegis.audit import AuditLog
        key, cert = pki.issue(self.ca, "site.test", ["site.test"])
        paced = []

        async def pace():
            paced.append(1)

        audit = AuditLog()
        with TlsOnlyServer(self.ctx(key, cert)) as srv:
            await inspect_tls(["127.0.0.1"], srv.port, "site.test", ca_file=self.ca_file, timeout=3,
                              pace=pace, audit=audit)
        self.assertEqual(len(paced), 4)          # primary + TLS1.0 + TLS1.1 + TLS1.3
        self.assertEqual(audit.count("tls_probe"), 4)


if __name__ == "__main__":
    unittest.main()
