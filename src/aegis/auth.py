"""Authorization: Aegis refuses to scan until the operator proves control of the target.

Methods (tried in this order):
  * LAB_ATTESTATION - only with ``lab_mode`` AND an explicit operator attestation AND a target whose
    addresses are all loopback/private. It can never authorise a publicly routable host.
  * DNS_TXT   - TXT record ``_aegis-challenge.<domain>`` holding a token bound to that domain. The
    domain may be the host itself or any parent that still has two or more labels.
  * HTTP_FILE - ``/.well-known/aegis-verification.txt`` on the exact host, fetched through the same
    scope/SSRF-protected client as the scan itself.

Tokens are HMACs of the domain under a local secret, so nobody else can derive them.
"""
from __future__ import annotations

import enum
import hashlib
import hmac
import ipaddress
import os
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .audit import AuditLog
from .config import ScanConfig
from .dnswire import DnsError, DnsResolver
from .errors import AegisError, AuthorizationError
from .httpclient import SafeHttpClient
from .netpolicy import NetworkPolicy, Resolver, blocked_reason, parse_ip
from .target import Target

CHALLENGE_LABEL = "_aegis-challenge"
WELL_KNOWN_PATH = "/.well-known/aegis-verification.txt"


class AuthMethod(str, enum.Enum):
    DNS_TXT = "dns_txt"
    HTTP_FILE = "http_file"
    LAB_ATTESTATION = "lab_attestation"


@dataclass(frozen=True)
class AuthorizationRecord:
    domain: str
    method: AuthMethod
    verified_at: datetime
    detail: str

    def to_dict(self) -> dict[str, Any]:
        return {"domain": self.domain, "method": self.method.value,
                "verified_at": self.verified_at.isoformat(timespec="seconds"), "detail": self.detail}


class ChallengeStore:
    """Holds the local HMAC secret (mode 0600) and derives per-domain challenge tokens."""

    def __init__(self, state_dir: Path | str | None = None) -> None:
        self.dir = Path(state_dir) if state_dir else Path.home() / ".aegis"
        self._secret: bytes | None = None

    def _load(self) -> bytes:
        if self._secret is not None:
            return self._secret
        self.dir.mkdir(parents=True, exist_ok=True)
        path = self.dir / "secret.key"
        if not path.exists():
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(secrets.token_bytes(32))
        data = path.read_bytes()
        if len(data) < 32:
            raise AuthorizationError(f"{path} is corrupt; delete it to generate a new secret (old tokens become invalid)")
        self._secret = data
        return data

    def token_for(self, domain: str) -> str:
        mac = hmac.new(self._load(), f"aegis-challenge:{domain.lower()}".encode(), hashlib.sha256)
        return "aegis-verify=" + mac.hexdigest()[:40]

    def instructions(self, domain: str) -> str:
        t = self.token_for(domain)
        return (
            f"To authorise scanning of {domain}, prove control using ONE of:\n"
            f"  1. DNS:  create a TXT record  {CHALLENGE_LABEL}.{domain}  with the value  {t}\n"
            f"  2. HTTP: serve  {WELL_KNOWN_PATH}  on {domain} containing exactly  {t}\n"
        )


def candidate_domains(host: str) -> list[str]:
    """host and its parents, stopping before the final single label (no bare TLDs)."""
    labels = host.split(".")
    return [".".join(labels[i:]) for i in range(len(labels) - 1)] or [host]


class AuthorizationVerifier:
    def __init__(self, config: ScanConfig, store: ChallengeStore, audit: AuditLog, *,
                 dns: DnsResolver | None = None, resolver: Resolver | None = None,
                 lab_attested: bool = False) -> None:
        self.config = config
        self.store = store
        self.audit = audit
        self.dns = dns
        self.resolver = resolver
        self.lab_attested = lab_attested

    async def verify(self, target: Target, client: SafeHttpClient) -> AuthorizationRecord:
        host = target.host
        problems: list[str] = []

        if self.config.lab_mode and self.lab_attested:
            record = await self._lab(target, client, problems)
            if record:
                return self._granted(record)
        elif self.config.lab_mode:
            problems.append("lab mode requires an explicit operator attestation (--confirm-authorized)")

        if self.dns is not None and not target.is_ip_literal:
            record = await self._dns(host, problems)
            if record:
                return self._granted(record)
        elif not target.is_ip_literal:
            problems.append("DNS verification unavailable (no DNS servers configured)")

        record = await self._http(target, client, problems)
        if record:
            return self._granted(record)

        self.audit.record("authorization_denied", host=host, problems=problems)
        raise AuthorizationError(
            f"Could not verify authorization for {host}.\n" + self.store.instructions(host)
            + "Details: " + "; ".join(problems)
        )

    def _granted(self, record: AuthorizationRecord) -> AuthorizationRecord:
        self.audit.record("authorization_granted", **record.to_dict())
        return record

    async def _lab(self, target: Target, client: SafeHttpClient, problems: list[str]) -> AuthorizationRecord | None:
        host = target.host
        try:
            ips = await NetworkPolicy(lab_mode=True).resolve_validated(
                host, target.port, self.resolver or client.resolver)
        except (AegisError, OSError) as exc:
            problems.append(f"lab attestation refused: {exc}")
            return None
        public = [ip for ip in ips if blocked_reason(ipaddress.ip_address(ip), lab_mode=False) is None]
        if public:
            problems.append(f"lab attestation refused: {host} resolves to publicly routable address(es) {public}")
            return None
        return AuthorizationRecord(host, AuthMethod.LAB_ATTESTATION, datetime.now(UTC),
                                   "operator attested authorization for a private/loopback lab target")

    async def _dns(self, host: str, problems: list[str]) -> AuthorizationRecord | None:
        assert self.dns is not None
        for cand in candidate_domains(host):
            expected = self.store.token_for(cand)
            try:
                resp = await self.dns.query(f"{CHALLENGE_LABEL}.{cand}", "TXT")
            except (DnsError, OSError) as exc:
                problems.append(f"DNS lookup for {CHALLENGE_LABEL}.{cand} failed: {exc}")
                continue
            for txt in resp.texts("TXT"):
                if hmac.compare_digest(txt.strip().strip('"'), expected):
                    return AuthorizationRecord(cand, AuthMethod.DNS_TXT, datetime.now(UTC),
                                               f"TXT record at {CHALLENGE_LABEL}.{cand} matched")
        problems.append("no matching DNS TXT challenge record found")
        return None

    async def _http(self, target: Target, client: SafeHttpClient, problems: list[str]) -> AuthorizationRecord | None:
        url = target.url_for(WELL_KNOWN_PATH)
        try:
            resp = await client.request("GET", url, max_bytes=512)
        except (AegisError, OSError, ValueError) as exc:
            problems.append(f"HTTP verification request failed: {exc}")
            return None
        if resp.status == 200 and hmac.compare_digest(resp.text.strip(), self.store.token_for(target.host)):
            return AuthorizationRecord(target.host, AuthMethod.HTTP_FILE, datetime.now(UTC),
                                       f"{WELL_KNOWN_PATH} contained the expected token")
        problems.append(f"{WELL_KNOWN_PATH} returned HTTP {resp.status} without the expected token")
        return None


__all__ = ["AuthMethod", "AuthorizationRecord", "AuthorizationVerifier", "ChallengeStore", "candidate_domains"]
