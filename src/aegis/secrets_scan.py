"""Credential-format detection for public content. Findings are always redacted; nothing is ever *used*."""
from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass

from .models import Confidence, Severity, redact


@dataclass(frozen=True)
class SecretHit:
    kind: str
    severity: Severity
    confidence: Confidence
    redacted: str
    fingerprint: str          # hash of the value: used only to deduplicate, never shown
    line: int
    is_private_key: bool = False


# kind, regex, severity, confidence. Group "v" (or the whole match) is the secret value.
_PATTERNS: list[tuple[str, re.Pattern[str], Severity, Confidence]] = [
    ("AWS access key ID", re.compile(r"\b(?P<v>(?:AKIA|ASIA)[0-9A-Z]{16})\b"), Severity.MEDIUM, Confidence.MEDIUM),
    ("AWS secret access key", re.compile(
        r"(?i)aws.{0,30}secret.{0,30}[\"'](?P<v>[A-Za-z0-9/+=]{40})[\"']"), Severity.CRITICAL, Confidence.MEDIUM),
    ("GitHub token", re.compile(r"\b(?P<v>gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,})\b"),
     Severity.HIGH, Confidence.HIGH),
    ("Slack token", re.compile(r"\b(?P<v>xox[baprs]-[A-Za-z0-9-]{10,})\b"), Severity.HIGH, Confidence.HIGH),
    ("Slack webhook URL", re.compile(
        r"(?P<v>https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})"),
     Severity.MEDIUM, Confidence.HIGH),
    ("Stripe live secret key", re.compile(r"\b(?P<v>(?:sk|rk)_live_[0-9a-zA-Z]{20,})\b"), Severity.CRITICAL, Confidence.HIGH),
    ("SendGrid API key", re.compile(r"\b(?P<v>SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,})\b"), Severity.HIGH, Confidence.HIGH),
    ("Google API key", re.compile(r"\b(?P<v>AIza[0-9A-Za-z_\-]{35})\b"), Severity.LOW, Confidence.LOW),
    ("JSON Web Token", re.compile(r"\b(?P<v>eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"),
     Severity.LOW, Confidence.LOW),
]
_PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----")
_GENERIC = re.compile(
    r"(?i)\b(?P<k>api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token|"
    r"password|passwd|private[_-]?key)[\"']?\s*[:=]\s*[\"'](?P<v>[^\"'\s]{12,})[\"']")
_PLACEHOLDER = re.compile(
    r"(?i)^(x+|\*+|your[_-]|example|changeme|placeholder|test|dummy|sample|null|undefined|<.*>|\$\{.*\}|\{\{.*\}\}|"
    r"process\.env|env\.|%.*%|none$|true$|false$)")
SECRET_KEY_NAME = re.compile(r"(?i)(pass(?:word|wd)?|secret|token|api[_-]?key|private|credential|auth|pwd|dsn|connection)")


def shannon(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def looks_like_real_value(v: str) -> bool:
    """Filter placeholders, identifiers and prose that merely sit next to a secret-ish key name."""
    if _PLACEHOLDER.match(v) or v.startswith(("http://", "https://", "/", "./", "#")):
        return False
    has_digit, has_alpha = any(c.isdigit() for c in v), any(c.isalpha() for c in v)
    return has_digit and has_alpha and shannon(v) >= 3.3


def _fp(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:12]


def find_secrets(text: str, max_hits: int = 20) -> list[SecretHit]:
    hits: list[SecretHit] = []
    seen: set[str] = set()

    def line_of(pos: int) -> int:
        return text.count("\n", 0, pos) + 1

    def add(kind: str, value: str, sev: Severity, conf: Confidence, pos: int, private_key: bool = False) -> None:
        fp = _fp(kind + value)
        if fp in seen or len(hits) >= max_hits:
            return
        seen.add(fp)
        hits.append(SecretHit(kind, sev, conf, "[private key block]" if private_key else redact(value), fp,
                              line_of(pos), private_key))

    for m in _PRIVATE_KEY.finditer(text):
        add("Private key", m.group(0), Severity.CRITICAL, Confidence.HIGH, m.start(), True)
    for kind, rx, sev, conf in _PATTERNS:
        for m in rx.finditer(text):
            add(kind, m.group("v"), sev, conf, m.start("v"))
    for m in _GENERIC.finditer(text):
        v = m.group("v")
        if looks_like_real_value(v):
            add(f"Hard-coded {m.group('k').lower()} value", v, Severity.LOW, Confidence.LOW, m.start("v"))
    return hits


_ENV_LINE = re.compile(r"^\s*(?:export\s+)?(?P<k>[A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(?P<v>.*?)\s*$")


def parse_env(text: str) -> list[tuple[str, str]]:
    out = []
    for line in text.splitlines()[:500]:
        if line.lstrip().startswith("#"):
            continue
        m = _ENV_LINE.match(line)
        if m:
            out.append((m.group("k"), m.group("v").strip("\"'")))
    return out
