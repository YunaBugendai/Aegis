"""Shared state handed to every detection module."""
from __future__ import annotations

from dataclasses import dataclass, field

from .audit import AuditLog
from .auth import AuthorizationRecord
from .cancel import CancelToken
from .config import ScanConfig
from .dnswire import DnsResolver
from .httpclient import HttpResponse, SafeHttpClient
from .models import CheckRecord, CheckStatus, Finding
from .pages import Page
from .target import Scope, Target
from .tls import TlsObservation


@dataclass
class ScanContext:
    config: ScanConfig
    target: Target
    scope: Scope
    client: SafeHttpClient
    audit: AuditLog
    cancel: CancelToken
    auth: AuthorizationRecord
    dns: DnsResolver | None = None
    dns_domain: str | None = None
    tls: TlsObservation | None = None
    base: HttpResponse | None = None
    pages: list[Page] = field(default_factory=list)
    responses: list[HttpResponse] = field(default_factory=list)
    robots_text: str | None = None
    fetch_errors: list[tuple[str, str]] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    checks: list[CheckRecord] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    budget_exhausted: bool = False

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)

    def record(self, module: str, check_id: str, name: str, status: CheckStatus, detail: str = "") -> None:
        self.checks.append(CheckRecord(module, check_id, name, status, detail))

    def limit(self, text: str) -> None:
        if text not in self.limitations:
            self.limitations.append(text)

    def html_pages(self) -> list[Page]:
        return [p for p in self.pages if p.kind == "html"]

    def js_pages(self) -> list[Page]:
        return [p for p in self.pages if p.kind == "js"]
