"""OWASP Top 10:2025 mapping and coverage statement.

The edition is a single constant table: switching editions means editing this file only.
"""
from __future__ import annotations

EDITION = "OWASP Top 10:2025"

A01 = "A01:2025 Broken Access Control"
A02 = "A02:2025 Security Misconfiguration"
A03 = "A03:2025 Software Supply Chain Failures"
A04 = "A04:2025 Cryptographic Failures"
A05 = "A05:2025 Injection"
A06 = "A06:2025 Insecure Design"
A07 = "A07:2025 Authentication Failures"
A08 = "A08:2025 Software or Data Integrity Failures"
A09 = "A09:2025 Logging & Alerting Failures"
A10 = "A10:2025 Mishandling of Exceptional Conditions"

ALL_CATEGORIES = (A01, A02, A03, A04, A05, A06, A07, A08, A09, A10)

# What this release can and cannot say about each category without intrusive testing.
COVERAGE_NOTES: dict[str, tuple[str, str]] = {
    A01: ("partial",
          "Observes CORS policy, exposed files and directory listings. Authorization logic, IDOR and "
          "privilege escalation (and server-side request forgery, now part of this category) need "
          "authenticated, authorized manual testing."),
    A02: ("good",
          "Security headers, cookie attributes, CORS, server banners, exposed configuration/debug "
          "endpoints, directory listing and DNS mail-security records."),
    A03: ("partial",
          "Detects client-side libraries with a version visible in URLs or banners and compares them "
          "with a small built-in advisory list. Server-side dependencies and build pipelines are not visible."),
    A04: ("good",
          "TLS certificate validity, protocol versions, negotiated cipher, HSTS, cookie Secure flag and "
          "secrets embedded in public JavaScript. Application-level cryptography is not observable."),
    A05: ("not_testable",
          "Injection flaws (SQLi, XSS, command injection) cannot be established without sending attack "
          "payloads. Only heuristic DOM source-to-sink patterns are reported, as potential issues needing review."),
    A06: ("not_testable",
          "Insecure design is a property of requirements and architecture; it needs threat modelling and manual review."),
    A07: ("partial",
          "Cookie flags and credentials sent over cleartext are observed. Password policy, MFA, lockout and "
          "session handling require authorized interactive testing (brute-force testing is out of scope by design)."),
    A08: ("partial",
          "Subresource Integrity usage and mixed content are checked. CI/CD and update-mechanism integrity are not visible."),
    A09: ("not_testable",
          "Logging and alerting are internal controls and cannot be observed from outside."),
    A10: ("not_testable",
          "Error-handling robustness needs fault-injection style testing, which is excluded. Verbose error "
          "pages are only noticed incidentally."),
}
