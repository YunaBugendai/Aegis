# Aegis - authorization-gated web security assessment

Aegis assesses a website **you are authorized to test** using passive inspection and a small number of controlled,
non-destructive requests (GET/HEAD/OPTIONS only). It produces evidence-based findings and honest reports (HTML, JSON,
PDF) that state what was and was not checked. It never claims to find every vulnerability, never exploits anything, and
never uses a credential it discovers.

## Quick start
```bash
pip install -r requirements.txt && pip install --no-deps -e .

aegis auth-token example.com          # 1. get a challenge: DNS TXT record or a /.well-known/ file
# ... publish it ...
aegis scan https://example.com        # 2. scan (refuses to run until ownership is verified)
```
Outputs go to `./aegis-reports/`: `aegis-<id>.html|json|pdf` and a JSON-lines audit log of every network action.
That directory is intentionally excluded from version control because reports and logs can contain target metadata.

| Exit code | Meaning |
|---|---|
| 0 | scan finished, nothing at/above `--fail-on` (default `high`) |
| 1 | at least one finding at/above `--fail-on` (CI gate) |
| 2 | usage, configuration, target or **authorization** error (nothing was scanned) |
| 3 | the target could not be assessed |
| 130 | cancelled / timed out (partial report is still written) |

Useful options: `--max-urls --max-depth --rps --max-requests --concurrency --timeout --modules --skip-modules --no-probes
--no-robots --dns-server --ca-file --format html,json,pdf --fail-on`. Also `aegis modules`, `aegis rules`.

### Testing your own lab / private environment
Loopback and private addresses are refused by default (SSRF protection). For your own test environments:
`aegis scan --lab-mode --confirm-authorized http://127.0.0.1:8080/` - an explicit attestation that is recorded in the
report. Link-local/cloud-metadata/reserved ranges are never allowed, and lab attestation can never authorize a publicly
routable address.

## Safety model (enforced in code, covered by tests)
- **Authorization first**: DNS TXT (host or parent domain), HTTP file, or lab attestation; tokens are HMACs bound to the domain.
- **Scope**: single host; redirects are validated per hop and never followed out of scope or from https to http.
- **SSRF / DNS rebinding**: one resolution per request, every answer validated, socket pinned to the validated IP.
- **Load limits** (with hard ceilings that **reject** rather than clamp): rate, concurrency, request budget, crawl depth, URL
  count, response size (incl. decompression bombs), per-request and total time; cooperative cancellation (Ctrl-C).
- **No** cookies, credentials, payloads, brute force, uploads, state-changing links, or third-party hosts.
- **Secrets are redacted** before reaching findings, logs or reports; reports are written owner-only.
- **Audit log**: one JSON event per request, redirect block, SSRF block, authorization decision and module run.

## What it checks
Transport (TLS validity/expiry/hostname/protocols/cipher, HTTP->HTTPS, HSTS) - HTTP security headers - cookies - CORS
(reflection, null, wildcard+credentials, prefix/suffix bypass, preflight) - DNS/email (SPF incl. lookup count, DMARC,
DKIM common selectors, DNSSEC presence, CAA) - exposure (`.git`, `.env`, backups, debug endpoints, directory listing,
robots, security.txt; validated by content, soft-404 aware) - frontend (SRI, mixed content, cleartext forms, vulnerable and
end-of-life libraries, embedded secrets, source maps, DOM source->sink heuristics) - mapped to OWASP Top 10:2025.
75 rules; `aegis rules` lists them. See `docs/METHODOLOGY.md` for severity/confidence semantics and coverage.

## Reports
Executive summary - overall assessment (a **qualitative category, not a score**) - findings grouped by severity, each
with ID, category, URL, severity, confidence, explanation, evidence, impact, remediation, references, OWASP mapping and
"confirmed vs requires manual verification" - checks not completed / manual assessment required - OWASP coverage -
coverage limitations - scoring methodology - scan configuration and timestamps.

## Development
Use CPython 3.11 or 3.12. The same pinned dependency set is used in CI and in the documented local workflow:

```bash
python -m pip install -r requirements-dev.txt
python -m pip install --no-deps -e .
python -m unittest discover -s tests -t .
ruff check src tests
mypy src/aegis
python -m build --no-isolation
```

GitHub Actions runs the test suite and static checks on Python 3.11 and 3.12, then builds a wheel and source
distribution and checks that report templates are present in the wheel. A passing CI run is required; static-analysis
jobs are not advisory. The workflow itself still needs its first successful run after this change.

Architecture, adding modules and the threat model: `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`;
plan and status: `docs/IMPLEMENTATION_PLAN.md`. Tests use intentionally vulnerable, hardened and SPA fixture apps bound to
loopback, mock TLS/DNS servers and malformed-response servers; **no test contacts a real host**.

## Verification status (please read)
The existing test suite was previously run on CPython 3.12 / OpenSSL 3.0.13 / Linux against local fixtures. This change
adds CI coverage for CPython 3.11 and 3.12 plus mandatory Ruff/mypy checks, but those checks are not verified until the
workflow completes successfully. The project has not been validated against real internet hosts (by design), a real
recursive DNS resolver, or browser rendering of the HTML report. The built-in library advisory snapshot was curated
without network access - verify each cited CVE before relying on it. `requirements.txt` and `requirements-dev.txt`
pin package versions, but they do not yet enforce hashes. See `docs/IMPLEMENTATION_PLAN.md` section 7.

## Known limitations
No injection/authentication/access-control testing, no JavaScript execution, no authenticated scanning, no Certificate
Transparency or subdomain enumeration, no DNSSEC signature validation, HTTP/1.1 only. These appear as *skipped* or *manual
assessment required* in every report. A clean report is not proof of security.

License: proprietary placeholder in `pyproject.toml` - set it before distribution.
