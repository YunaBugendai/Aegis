# Implementation plan and status

## 1. Repository inspection
The project started from an **empty directory** (only the specification existed). Constraints discovered in the build
environment: CPython 3.12, OpenSSL 3.0.13, **no network**, and only `cryptography`, `Jinja2` and `reportlab` installed
(no pytest, mypy, ruff, dnspython, httpx or aiohttp).

## 2. Resulting technical decisions
| Decision | Reason |
|---|---|
| Standard-library HTTP client (`http.client` in worker threads) with **IP pinning** | Full control over the socket is needed for SSRF/DNS-rebinding protection; third-party clients resolve internally. |
| Own minimal DNS wire client (UDP + TCP fallback) | dnspython unavailable; also keeps the dependency set small. |
| `unittest` (works under pytest too) | pytest unavailable offline. |
| Three runtime dependencies | `cryptography` (certificates, DKIM keys), `Jinja2` (auto-escaping HTML report), `reportlab` (PDF). |
| Qualitative assessment, no numeric score | A number would imply a validated measurement that does not exist (see METHODOLOGY.md). |
| OWASP Top 10:**2025** mapping | Current edition at time of writing; one table in `owasp.py` if you need another edition. |

## 3. Build order (each step finished with tests before the next)
1. Models, rule catalogue, config, audit log -> 2. SSRF policy, target/scope -> 3. Safe HTTP client -> 4. TLS inspector,
DNS client, authorization -> 5. HTML model, crawler, module framework -> 6. Detection modules -> 7. Engine,
normalisation, assessment -> 8. Reports (JSON/HTML/PDF) -> 9. CLI -> 10. End-to-end tests against intentionally
vulnerable / hardened / SPA fixtures -> 11. Documentation, CI.

## 4. Risks in the scanner itself
See THREAT_MODEL.md. The ones that shaped the design: SSRF through redirects and DNS, scanning without permission,
load on the target, hostile target content reaching the report reader, and secret leakage into reports/logs.

## 5. Dependencies and continuous integration
- `requirements.txt` pins the runtime dependency versions used by the supported install path.
- `requirements-dev.txt` adds pinned test, lint and build tools.
- `pyproject.toml` pins the direct runtime dependencies and the isolated build backend to match those files.
- `.github/workflows/ci.yml` runs the local fixture suite plus mandatory Ruff and mypy checks on Python 3.11 and 3.12.
- The build job creates wheel and source distributions and verifies report templates are packaged in the wheel.
- These requirements files pin versions but do not contain hashes. A hash-verified lock remains a separate verification task.

## 6. Status
**Implemented and tested previously** (automated tests, local fixtures only): target validation, scope enforcement, SSRF/rebinding
protection, redirect boundaries, rate/concurrency/budget/size/time limits, cancellation, audit log, authorization
(DNS TXT, HTTP file, lab attestation), TLS certificate/protocol/cipher checks, HSTS, HTTP->HTTPS redirect, security
headers, cookies, CORS, SPF/DMARC/DKIM/DNSSEC-presence/CAA, exposure probes with soft-404 control, directory listing,
source maps, embedded secrets, library versions, SRI, mixed content, cleartext forms, DOM-sink heuristics, dedup,
assessment, JSON/HTML/PDF reports, CLI, plugin registration.

**Deliberately not implemented** (reported as skipped/manual in every scan, never silently omitted):
- Certificate Transparency lookups and subdomain enumeration (third-party queries; out of authorized scope).
- DNSSEC signature-chain validation (presence only).
- Injection / authentication / access-control testing (would require attack payloads or credentials).
- JavaScript execution, authenticated crawling, HTTP/2 and HTTP/3 specific checks.
- A complete vulnerability database (small built-in snapshot only).

## 7. Verification gaps (honest list)
- The new GitHub Actions workflow has not yet completed its first run. Python 3.11, Ruff, mypy, wheel packaging and sdist
  packaging should be treated as unverified until CI passes.
- Never run against a real public site (by design: only local fixtures), so real-world behaviour of the DNS client,
  CDNs, WAFs and unusual servers is unverified.
- TLS legacy-protocol probing was verified only against OpenSSL 3.0.13 on the original machine; other client libraries may
  report "inconclusive", which the scanner reports as such rather than as "secure".
- Advisory entries were curated from memory without network access; verify each cited CVE before relying on it.
- The HTML report was parsed and security-tested but not opened in a browser; the PDF was inspected visually on two pages.
- Runtime and developer requirements pin package versions, but hashes have not yet been generated and verified.
