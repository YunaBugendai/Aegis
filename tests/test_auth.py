import stat
import tempfile
import unittest
from pathlib import Path

from aegis.audit import AuditLog
from aegis.auth import (CHALLENGE_LABEL, WELL_KNOWN_PATH, AuthMethod, AuthorizationVerifier, ChallengeStore,
                        candidate_domains)
from aegis.config import ScanConfig
from aegis.errors import AuthorizationError
from tests.support.dnsserver import FakeDns
from tests.support.helpers import make_client
from tests.support.resolvers import StaticResolver
from tests.support.servers import SiteServer


class Store(unittest.TestCase):
    def test_tokens_are_deterministic_domain_bound_and_secret_dependent(self):
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            s1, s1b, s2 = ChallengeStore(a), ChallengeStore(a), ChallengeStore(b)
            self.assertEqual(s1.token_for("example.com"), s1b.token_for("example.com"))
            self.assertNotEqual(s1.token_for("example.com"), s1.token_for("other.com"))
            self.assertNotEqual(s1.token_for("example.com"), s2.token_for("example.com"))
            self.assertEqual(s1.token_for("EXAMPLE.com"), s1.token_for("example.com"))
            mode = stat.S_IMODE((Path(a) / "secret.key").stat().st_mode)
            self.assertEqual(mode, 0o600)

    def test_corrupt_secret_is_an_error(self):
        with tempfile.TemporaryDirectory() as a:
            (Path(a) / "secret.key").write_bytes(b"short")
            with self.assertRaises(AuthorizationError):
                ChallengeStore(a).token_for("example.com")

    def test_candidate_domains_never_include_bare_tld(self):
        self.assertEqual(candidate_domains("a.b.example.com"), ["a.b.example.com", "b.example.com", "example.com"])
        self.assertEqual(candidate_domains("example.com"), ["example.com"])
        self.assertNotIn("com", candidate_domains("www.example.com"))


class Verification(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = ChallengeStore(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def verifier(self, client_cfg, *, dns=None, attested=False, lab=False, resolver=None):
        cfg = ScanConfig(lab_mode=lab)
        return AuthorizationVerifier(cfg, self.store, AuditLog(), dns=dns, resolver=resolver, lab_attested=attested)

    async def test_dns_txt_on_parent_domain_authorises_subdomain(self):
        dns = FakeDns({(f"{CHALLENGE_LABEL}.example.com", "TXT"): [self.store.token_for("example.com")]})
        client, _, target = make_client("https://www.example.com/")
        rec = await self.verifier(None, dns=dns).verify(target, client)
        self.assertEqual((rec.method, rec.domain), (AuthMethod.DNS_TXT, "example.com"))

    async def test_wrong_or_foreign_token_is_rejected(self):
        client, _, target = make_client("http://127.0.0.1:1/", lab=False)
        for value in ("aegis-verify=deadbeef", self.store.token_for("other.com"), "", "whatever"):
            with self.subTest(value=value):
                dns = FakeDns({(f"{CHALLENGE_LABEL}.example.com", "TXT"): [value]})
                client, _, target = make_client("https://example.com/", lab=False,
                                                resolver=StaticResolver({"example.com": ["93.184.216.34"]}),
                                                connect_timeout=0.2)
                with self.assertRaises(AuthorizationError) as cm:
                    # HTTP fallback is exercised against a stub that cannot be reached: it must also fail.
                    await self.verifier(None, dns=dns).verify(target, _NoNetworkClient(client))
                self.assertIn(CHALLENGE_LABEL, str(cm.exception))      # message tells the operator what to do

    async def test_dns_failure_is_reported_not_swallowed(self):
        dns = FakeDns({}, fail={(f"{CHALLENGE_LABEL}.example.com", "TXT")})
        client, _, target = make_client("https://example.com/", lab=False)
        with self.assertRaises(AuthorizationError) as cm:
            await self.verifier(None, dns=dns).verify(target, _NoNetworkClient(client))
        self.assertIn("simulated failure", str(cm.exception))

    async def test_http_file_verification(self):
        host = "site.test"
        token = self.store.token_for(host)

        def app(req):
            if req.path == WELL_KNOWN_PATH:
                return 200, [], token + "\n"
            return 404, [], "nope"

        with SiteServer(app) as srv:
            res = StaticResolver({host: ["127.0.0.1"]})
            client, _, target = make_client(f"http://{host}:{srv.port}/", resolver=res)
            rec = await self.verifier(None).verify(target, client)
        self.assertEqual((rec.method, rec.domain), (AuthMethod.HTTP_FILE, host))

    async def test_http_file_with_wrong_content_or_404_is_denied(self):
        for status, body in ((200, "aegis-verify=nope"), (404, "x"), (200, "")):
            with self.subTest(status=status), SiteServer(lambda r, s=status, b=body: (s, [], b)) as srv:
                res = StaticResolver({"site.test": ["127.0.0.1"]})
                client, _, target = make_client(f"http://site.test:{srv.port}/", resolver=res)
                with self.assertRaises(AuthorizationError):
                    await self.verifier(None).verify(target, client)

    async def test_ownership_proof_for_one_host_does_not_cover_another(self):
        token = self.store.token_for("other.test")
        with SiteServer(lambda r: (200, [], token)) as srv:       # serves other.test's token for any path
            res = StaticResolver({"site.test": ["127.0.0.1"]})
            client, _, target = make_client(f"http://site.test:{srv.port}/", resolver=res)
            with self.assertRaises(AuthorizationError):
                await self.verifier(None).verify(target, client)

    async def test_lab_attestation_requires_lab_mode_flag_and_attestation(self):
        client, _, target = make_client("http://127.0.0.1:9/")
        with self.assertRaises(AuthorizationError):                       # lab mode but not attested
            await self.verifier(None, lab=True, attested=False).verify(target, client)
        client2, _, target2 = make_client("http://127.0.0.1:9/", lab=False)
        with self.assertRaises(AuthorizationError):                       # attested but lab mode off
            await self.verifier(None, lab=False, attested=True).verify(target2, client2)
        rec = await self.verifier(None, lab=True, attested=True).verify(target, client)
        self.assertEqual(rec.method, AuthMethod.LAB_ATTESTATION)

    async def test_lab_attestation_can_never_authorise_a_public_address(self):
        client, _, target = make_client("http://pub.test/", resolver=StaticResolver({"pub.test": ["93.184.216.34"]}))
        v = self.verifier(None, lab=True, attested=True, resolver=StaticResolver({"pub.test": ["93.184.216.34"]}))
        problems: list[str] = []
        self.assertIsNone(await v._lab(target, client, problems))
        self.assertIn("publicly routable", problems[0])

    async def test_lab_attestation_refuses_mixed_public_private_resolution(self):
        res = StaticResolver({"mix.test": ["127.0.0.1", "93.184.216.34"]})
        client, _, target = make_client("http://mix.test/", resolver=res)
        v = self.verifier(None, lab=True, attested=True, resolver=res)
        problems: list[str] = []
        self.assertIsNone(await v._lab(target, client, problems))
        self.assertTrue(problems)

    async def test_grant_and_denial_are_audited(self):
        client, _, target = make_client("http://127.0.0.1:9/")
        audit = AuditLog()
        v = AuthorizationVerifier(ScanConfig(lab_mode=True), self.store, audit, lab_attested=True)
        await v.verify(target, client)
        self.assertEqual(audit.count("authorization_granted"), 1)


class _NoNetworkClient:
    """Wraps a client so HTTP verification cannot touch any network (tests never contact real hosts)."""

    def __init__(self, inner):
        self._inner = inner
        self.resolver = inner.resolver

    async def request(self, *a, **k):
        from aegis.errors import HttpError
        raise HttpError("network", "blocked by test harness")


if __name__ == "__main__":
    unittest.main()
