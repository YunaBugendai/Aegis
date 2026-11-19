"""Core data model: findings, evidence, check records and scan results."""
from __future__ import annotations

import enum
import hashlib
import re
from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
# Query/matrix parameters that commonly carry credentials. Stored/logged text never contains their values.
_SENSITIVE_PARAM = re.compile(
    r"(?i)([?&;][\w.\-]*?(?:token|key|secret|passw(?:or)?d|pwd|auth|session|sid|signature|sig|jwt|code|otp|credential)"
    r"[\w.\-]*=)([^&#\s\"'<>]+)")


def scrub_secrets(text: str) -> str:
    """Replace the values of credential-like URL parameters (the scanner itself uses the real URL; reports don't)."""
    return _SENSITIVE_PARAM.sub(r"\1REDACTED", text)
MAX_EVIDENCE_PER_FINDING = 8


def clean_text(value: object, limit: int = 400) -> str:
    """Strip control characters and truncate. Target-controlled text is untrusted."""
    s = scrub_secrets(_CTRL.sub(" ", str(value)))
    return s if len(s) <= limit else s[: limit - 15] + "...[truncated]"


def redact(secret: str, keep: int = 4) -> str:
    """Never reveal short secrets (passwords); for long keys show only a short, type-identifying prefix."""
    if len(secret) < 20:
        return f"{'*' * 6} (len={len(secret)})"
    return f"{secret[:keep]}{'*' * 6} (len={len(secret)})"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "informational"

    @property
    def rank(self) -> int:  # higher = more severe
        return _SEV_RANK[self]


_SEV_RANK = {Severity.CRITICAL: 4, Severity.HIGH: 3, Severity.MEDIUM: 2, Severity.LOW: 1, Severity.INFO: 0}


class Confidence(str, enum.Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {Confidence.HIGH: 2, Confidence.MEDIUM: 1, Confidence.LOW: 0}[self]


class FindingType(str, enum.Enum):
    CONFIRMED = "confirmed_vulnerability"
    POTENTIAL = "potential_vulnerability"
    MISCONFIGURATION = "security_misconfiguration"
    INFORMATIONAL = "informational_observation"


class Verification(str, enum.Enum):
    CONFIRMED = "confirmed"
    MANUAL = "requires_manual_verification"


class CheckStatus(str, enum.Enum):
    COMPLETED = "completed"
    PARTIAL = "partial"
    SKIPPED = "skipped"
    NOT_APPLICABLE = "not_applicable"
    FAILED = "failed"
    MANUAL_REQUIRED = "manual_assessment_required"


@dataclass(frozen=True)
class Evidence:
    label: str
    value: str

    @classmethod
    def of(cls, label: str, value: object, limit: int = 400) -> Evidence:
        return cls(clean_text(label, 80), clean_text(value, limit))


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    category: str
    module: str
    severity: Severity
    confidence: Confidence
    finding_type: FindingType
    verification: Verification
    url: str
    component: str
    description: str
    impact: str
    remediation: str
    evidence: tuple[Evidence, ...]
    references: tuple[str, ...]
    owasp: tuple[str, ...]
    affected_urls: tuple[str, ...] = ()
    fingerprint_scope: str = ""

    @property
    def id(self) -> str:
        """Stable ID: identical rule + component + scope always yields the same ID."""
        raw = f"{self.rule_id}|{self.component}|{self.fingerprint_scope or self.url}"
        return "F-" + hashlib.sha256(raw.encode()).hexdigest()[:10]

    def merged_with(self, other: Finding) -> Finding:
        """Combine two findings with the same fingerprint (deduplication)."""
        urls = list(dict.fromkeys([*self.affected_urls, self.url, *other.affected_urls, other.url]))
        evidence = list(dict.fromkeys([*self.evidence, *other.evidence]))[:MAX_EVIDENCE_PER_FINDING]
        sev = max(self.severity, other.severity, key=lambda s: s.rank)
        conf = max(self.confidence, other.confidence, key=lambda c: c.rank)
        return replace(
            self, severity=sev, confidence=conf, evidence=tuple(evidence),
            affected_urls=tuple(u for u in urls if u != self.url)[:20],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "module": self.module,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "finding_type": self.finding_type.value,
            "verification": self.verification.value,
            "url": self.url,
            "affected_urls": list(self.affected_urls),
            "component": self.component,
            "description": self.description,
            "impact": self.impact,
            "remediation": self.remediation,
            "evidence": [{"label": e.label, "value": e.value} for e in self.evidence],
            "references": list(self.references),
            "owasp": list(self.owasp),
        }


@dataclass(frozen=True)
class CheckRecord:
    module: str
    check_id: str
    name: str
    status: CheckStatus
    detail: str = ""

    def to_dict(self) -> dict[str, str]:
        return {
            "module": self.module, "check_id": self.check_id, "name": self.name,
            "status": self.status.value, "detail": self.detail,
        }


class ScanStatus(str, enum.Enum):
    COMPLETED = "completed"
    INCOMPLETE = "completed_with_gaps"
    CANCELLED = "cancelled"
    FAILED = "failed"


@dataclass
class ScanResult:
    scan_id: str
    target: str
    status: ScanStatus
    started_at: datetime
    finished_at: datetime
    config: dict[str, Any]
    authorization: dict[str, Any]
    findings: list[Finding] = field(default_factory=list)
    checks: list[CheckRecord] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)
    audit: list[dict[str, Any]] = field(default_factory=list)
    error: str | None = None
    lab_mode: bool = False

    def by_severity(self) -> dict[Severity, list[Finding]]:
        out: dict[Severity, list[Finding]] = {s: [] for s in Severity}
        for f in self.findings:
            out[f.severity].append(f)
        return out
