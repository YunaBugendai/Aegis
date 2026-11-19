"""TLS observation: certificate validity, hostname match, protocol versions, negotiated cipher.

Everything here is a plain handshake (no application data is sent). The scanner first attempts a
*verified* handshake to learn whether a normal client would accept the connection, then, if that
fails, repeats it unverified purely to read the certificate so the reason can be reported.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import ssl
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

import asyncio
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa

from .audit import AuditLog
from .netpolicy import parse_ip

_WEAK_CIPHER = re.compile(r"\b(RC4|RC2|3DES|DES|NULL|EXPORT|EXP|MD5|ADH|AECDH|anon)\b", re.I)
_REJECTED_REASONS = {
    "TLSV1_ALERT_PROTOCOL_VERSION", "TLSV1_ALERT_INSUFFICIENT_SECURITY", "SSLV3_ALERT_HANDSHAKE_FAILURE",
    "HANDSHAKE_FAILURE_ON_CLIENT_HELLO", "UNEXPECTED_EOF_WHILE_READING", "TLSV1_ALERT_INTERNAL_ERROR",
}


@dataclass(frozen=True)
class CertInfo:
    subject_cn: str
    issuer: str
    dns_names: tuple[str, ...]
    ip_addresses: tuple[str, ...]
    not_before: datetime
    not_after: datetime
    sig_hash: str | None
    key_type: str
    key_bits: int | None
    self_signed: bool

    def days_left(self, now: datetime | None = None) -> float:
        return ((self.not_after - (now or datetime.now(UTC))).total_seconds()) / 86400


@dataclass
class TlsObservation:
    reachable: bool = False
    error: str | None = None
    verified: bool = False
    verify_error: str | None = None
    verify_code: int | None = None
    protocol: str | None = None
    cipher: str | None = None
    cert: CertInfo | None = None
    hostname_ok: bool | None = None
    legacy: dict[str, bool | None] = field(default_factory=dict)   # True accepted / False rejected / None unknown
    tls13: bool | None = None
    notes: list[str] = field(default_factory=list)


def analyze_certificate(der: bytes) -> CertInfo:
    cert = x509.load_der_x509_certificate(der)
    cn_attrs = cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
    cn = str(cn_attrs[0].value) if cn_attrs else ""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = tuple(san.get_values_for_type(x509.DNSName))
        ips = tuple(str(i) for i in san.get_values_for_type(x509.IPAddress))
    except x509.ExtensionNotFound:
        dns, ips = (), ()
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        ktype, bits = "RSA", pub.key_size
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        ktype, bits = "EC", pub.curve.key_size
    elif isinstance(pub, ed25519.Ed25519PublicKey):
        ktype, bits = "Ed25519", None
    elif isinstance(pub, ed448.Ed448PublicKey):
        ktype, bits = "Ed448", None
    else:
        ktype, bits = type(pub).__name__, None
    h = cert.signature_hash_algorithm
    return CertInfo(
        subject_cn=cn, issuer=cert.issuer.rfc4514_string(), dns_names=dns, ip_addresses=ips,
        not_before=cert.not_valid_before_utc, not_after=cert.not_valid_after_utc,
        sig_hash=h.name if h else None, key_type=ktype, key_bits=bits,
        self_signed=cert.issuer == cert.subject,
    )


def _match_dns(pattern: str, host: str) -> bool:
    p, h = pattern.lower().rstrip("."), host.lower().rstrip(".")
    if "*" not in p:
        return p == h
    pl, hl = p.split("."), h.split(".")
    # RFC 6125: wildcard only as the entire left-most label, matching exactly one label.
    if pl[0] != "*" or len(pl) < 3 or len(pl) != len(hl) or any("*" in x for x in pl[1:]):
        return False
    return pl[1:] == hl[1:]


def hostname_matches(cert: CertInfo, host: str) -> bool:
    ip = parse_ip(host)
    if ip is not None:
        return any(ipaddress.ip_address(a) == ip for a in cert.ip_addresses)
    if cert.dns_names:                       # SAN present: the CN must be ignored (RFC 6125)
        return any(_match_dns(n, host) for n in cert.dns_names)
    return bool(cert.subject_cn) and _match_dns(cert.subject_cn, host)


def is_weak_sig_hash(name: str | None) -> bool:
    return (name or "").lower() in {"md5", "md2", "md4", "sha1"}


def is_weak_cipher(name: str | None) -> bool:
    return bool(name and _WEAK_CIPHER.search(name))


def _connect(ips: list[str], port: int, timeout: float) -> socket.socket:
    last: OSError | None = None
    for ip in ips[:3]:
        try:
            return socket.create_connection((ip, port), timeout)
        except OSError as exc:
            last = exc
    assert last is not None
    raise last


def _handshake(ips: list[str], port: int, host: str, ctx: ssl.SSLContext, timeout: float):
    raw = _connect(ips, port, timeout)
    try:
        raw.settimeout(timeout)
        tls = ctx.wrap_socket(raw, server_hostname=host if parse_ip(host) is None else None)
    except BaseException:
        raw.close()
        raise
    try:
        return tls.version(), (tls.cipher() or (None,))[0], tls.getpeercert(binary_form=True)
    finally:
        tls.close()


def _unverified_ctx(min_v: ssl.TLSVersion | None = None, max_v: ssl.TLSVersion | None = None,
                    legacy: bool = False) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if legacy:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    if min_v is not None:
        ctx.minimum_version = min_v
    if max_v is not None:
        ctx.maximum_version = max_v
    return ctx


def classify_probe_error(exc: BaseException) -> bool | None:
    """False = the server refused this protocol version; None = inconclusive (client limits, network)."""
    if isinstance(exc, ssl.SSLError):
        reason = (getattr(exc, "reason", None) or "").upper()
        text = str(exc).lower()
        if reason in _REJECTED_REASONS or "alert protocol version" in text or "handshake failure" in text:
            return False
        return None
    if isinstance(exc, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return False        # many stacks simply drop connections using unsupported versions
    return None


def probe_version(ips: list[str], port: int, host: str, version: ssl.TLSVersion, timeout: float,
                  legacy: bool) -> bool | None:
    try:
        ctx = _unverified_ctx(version, version, legacy=legacy)
    except (ValueError, ssl.SSLError):
        return None
    try:
        _handshake(ips, port, host, ctx, timeout)
        return True
    except (ValueError, OSError) as exc:
        return classify_probe_error(exc)


def inspect_primary(ips: list[str], port: int, host: str, ca_file: str | None, timeout: float) -> TlsObservation:
    obs = TlsObservation()
    ctx = ssl.create_default_context(cafile=ca_file)
    der: bytes | None = None
    try:
        obs.protocol, obs.cipher, der = _handshake(ips, port, host, ctx, timeout)
        obs.reachable = obs.verified = True
    except ssl.SSLCertVerificationError as exc:
        obs.reachable = True
        obs.verify_error, obs.verify_code = exc.verify_message or str(exc), exc.verify_code
    except (ssl.SSLError, OSError, ValueError) as exc:
        obs.error = f"{type(exc).__name__}: {exc}"
        # An SSL protocol error on a reachable port is different from "nothing listening".
        if isinstance(exc, ssl.SSLError):
            obs.reachable = True
    if obs.reachable and der is None:
        try:
            obs.protocol, obs.cipher, der = _handshake(ips, port, host, _unverified_ctx(), timeout)
        except (ssl.SSLError, OSError, ValueError) as exc:
            obs.notes.append(f"unverified handshake failed: {exc}")
    if der:
        try:
            obs.cert = analyze_certificate(der)
            obs.hostname_ok = hostname_matches(obs.cert, host)
        except ValueError as exc:
            obs.notes.append(f"certificate could not be parsed: {exc}")
    return obs


async def inspect_tls(
    ips: list[str], port: int, host: str, *, ca_file: str | None, timeout: float,
    pace: Callable[[], Awaitable[object]] | None = None, audit: AuditLog | None = None,
) -> TlsObservation:
    """Full TLS observation. ``pace`` is awaited before every connection (shared rate limiter)."""

    async def step(name: str, fn, *args):
        if pace:
            await pace()
        if audit:
            audit.record("tls_probe", probe=name, host=host, port=port)
        return await asyncio.to_thread(fn, *args)

    obs: TlsObservation = await step("primary", inspect_primary, ips, port, host, ca_file, timeout)
    if not obs.reachable:
        return obs
    for label, ver in (("TLSv1.0", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1)):
        obs.legacy[label] = await step(label, probe_version, ips, port, host, ver, timeout, True)
    obs.tls13 = await step("TLSv1.3", probe_version, ips, port, host, ssl.TLSVersion.TLSv1_3, timeout, False)
    if any(v is None for v in obs.legacy.values()):
        obs.notes.append("legacy protocol probe inconclusive for at least one version (client-side limits or network error)")
    return obs
