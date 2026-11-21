# Aegis - non-destructive web security assessment

Aegis assesses a website **you are authorized to test** using passive inspection and a small number of controlled,
non-destructive requests (GET/HEAD/OPTIONS only). It produces evidence-based findings and honest reports (HTML, JSON, PDF and SARIF 2.1.0) that state what was and was not checked. It never claims to find every vulnerability, never exploits anything, and
never uses a credential it discovers.

## Windows release package

The GitHub Release includes `aegis-<version>-windows.zip`, an offline Windows installation/update bundle.
Extract it and double-click `install.bat`. The PowerShell wizard detects 64-bit Python 3.11–3.14, creates
Aegis's private `%LOCALAPPDATA%\Aegis\.venv`, and installs bundled wheels without requiring admin rights
or downloading packages. Open a new Command Prompt and run `aegis --help`. For later releases, download the new
Windows bundle and run the same wizard again; it replaces only `.venv` and preserves reports and other files.

The separate `-source.zip` is the source-code archive; it is not the offline installer.

### One-file online installer (Windows)

For a version-independent installer, download
[`packaging/windows/install-latest.bat`](https://raw.githubusercontent.com/YunaBugendai/Aegis/main/packaging/windows/install-latest.bat)
and run it. Because the repository is private, the computer must have GitHub CLI installed and authenticated
(`gh auth login`). The bootstrap reuses that login, checks GitHub for the latest stable release, downloads
its Windows bundle, verifies the published SHA-256 digest and launches the bundled setup wizard. Internet access is required.\nThe updater intentionally selects stable releases: pushing a version tag (for example, `v0.2.0`) publishes a stable release; manual workflow dispatch creates a preview. The wizard manages only Aegis-owned
installation files and preserves reports and audit logs. It keeps a rollback copy of the previous virtual
environment until the new installation passes its checks.

### Development launcher (PowerShell)

When running from a source checkout, use:

```powershell
.\run.ps1 scan https://your-own-site.example
```

The launcher creates `.venv` when absent, installs dependencies only when the dependency/project
configuration changes, and runs Aegis with that environment's Python. Activation is not required,
and PowerShell does not need to load a profile or change its execution policy permanently.

## Quick start
```bash
pip install -r requirements.txt && pip install --no-deps -e .

aegis scan https://example.com       # scan a site you own or have explicit permission to assess
```
Outputs go to `./aegis-reports/<host>/<UTC timestamp>/`. Each scan gets its own folder containing `aegis-<id>.html|json|pdf|sarif` (depending on `--format`) and `aegis-audit.jsonl`, a JSON-lines record of every network action. Re-scanning the same host creates a new timestamped folder and does not overwrite earlier results.
That directory is intentionally excluded from version control because reports and logs can contain target metadata.

### Local source-code audit

Inspect a local project without running it:

```powershell
aegis audit . --format html,json,pdf,sarif
```

This separate audit reads Python and JavaScript/TypeScript source files and writes the same report formats.
It looks for remote-response-to-dynamic-execution paths, encoded code combined with execution, unsafe
deserialization, shell invocation, suspicious autorun registration and credential-like values. Secret values
are redacted. It excludes common generated/dependency folders and has per-file and file-count limits.

The source audit is a static heuristic, not a malware verdict. It does not execute inspected files, install
dependencies, contact remote systems or verify whether a credential is live. Python is analysed with AST;
JavaScript/TypeScript uses conservative patterns. Other languages and complex cross-file flows are not covered.
A suspicious autorun API or dynamic execution call can be legitimate and must be reviewed in context.

| Exit code | Meaning |
|---|---|
| 0 | scan finished, nothing at/above `--fail-on` (default `high`) |
| 1 | at least one finding at/above `--fail-on` (CI gate) |
| 2 | usage, configuration or target error (nothing was scanned) |
| 3 | the target could not be assessed |
| 130 | cancelled / timed out (partial report is still written) |

Useful options: `--max-urls --max-depth --rps --max-requests --concurrency --timeout --modules --skip-modules --no-probes
--no-robots --dns-server --ca-file --format html,json,pdf,sarif --fail-on`. Also `aegis modules`, `aegis rules`.

Compare two JSON reports from the same origin to track remediation:
```bash
aegis compare aegis-reports/example.com/older/aegis-old.json aegis-reports/example.com/newer/aegis-new.json
aegis compare older.json newer.json --format json --output comparison.json --fail-on high
```
The comparison reports new, resolved, persistent and severity/confidence/verification-changed findings. By default, it exits with code 1 when a new High or Critical finding appears; use `--fail-on never` to disable the gate. A finding absent
from the newer scan is described as no longer observed, not proven fixed. SARIF 2.1.0 output can be selected with
`--format sarif` for CI/security dashboard ingestion.

### Testing your own lab / private environment
Loopback and private addresses are refused by default (SSRF protection). For your own test environments:
`aegis scan --lab-mode http://127.0.0.1:8080/` - explicitly enables scanning of your own loopback/private test environment and is recorded in the
report. It does not permit link-local, cloud-metadata or reserved addresses.

## Safety model (enforced in code, covered by tests)
- **Operator responsibility**: Aegis does not verify site ownership or permission. Only scan sites you own or have explicit permission to assess.
- **Scope**: single host; redirects are validated per hop and never followed out of scope or from https to http.
- **SSRF / DNS rebinding**: one resolution per request, every answer validated, socket pinned to the validated IP.
- **Load limits** (with hard ceilings that **reject** rather than clamp): rate, concurrency, request budget, crawl depth, URL
  count, response size (incl. decompression bombs), per-request and total time; cooperative cancellation (Ctrl-C).
- **No** cookies, credentials, payloads, brute force, uploads, state-changing links, or third-party hosts.
- **Secrets are redacted** before reaching findings, logs or reports; reports are written owner-only.
- **Audit log**: one JSON event per request, redirect block, SSRF block, ownership-verification status and module run.

## What it checks
Transport (TLS validity/expiry/hostname/protocols/cipher, HTTP->HTTPS, HSTS) - HTTP security headers - cookies - CORS
(reflection, null, wildcard+credentials, prefix/suffix bypass, preflight) - DNS/email (SPF incl. lookup count, DMARC,
DKIM common selectors, DNSSEC presence, CAA) - exposure (`.git`, `.env`, backups, debug endpoints, directory listing,
robots, security.txt; validated by content, soft-404 aware) - frontend (SRI, mixed content, cleartext forms, vulnerable and
end-of-life libraries, embedded secrets, source maps, DOM source->sink heuristics) - mapped to OWASP Top 10:2025.
75 web-assessment rules and 7 local source-audit rules; `aegis rules` lists all 82. See `docs/METHODOLOGY.md` for severity/confidence semantics and coverage.

## Reports
Executive summary - overall assessment (a **qualitative category, not a score**) - findings grouped by severity, each
with ID, category, URL, severity, confidence, explanation, evidence, impact, remediation, references, OWASP mapping and
"confirmed vs requires manual verification" - checks not completed / manual assessment required - OWASP coverage -
coverage limitations - scoring methodology - scan configuration and timestamps.

## Development
Use CPython 3.11, 3.12, 3.13 or 3.14. The same pinned dependency set is used in CI and in the documented local workflow:

```bash
python -m pip install -r requirements-dev.txt
python -m pip install --no-deps -e .
python -m unittest discover -s tests -t .
ruff check src tests
mypy src/aegis
python -m build --no-isolation
```

GitHub Actions runs the test suite, Ruff and mypy on Python 3.11–3.14, and runs Windows installer/update smoke tests on all four versions. It then builds
a wheel and source distribution and checks that report templates are present in the wheel. Mypy checks annotated code
and function bodies, but it is not configured in strict mode because several legacy helpers remain unannotated. A
passing CI run is required before a release is created.

Architecture, adding modules and the threat model: `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`;
plan and status: `docs/IMPLEMENTATION_PLAN.md`. Tests use intentionally vulnerable, hardened and SPA fixture apps bound to
loopback, mock TLS/DNS servers and malformed-response servers; **no test contacts a real host**.

## Verification status (please read)
CI now covers CPython 3.11, 3.12, 3.13 and 3.14, including Windows installer/update smoke tests. The checks must complete successfully before a release is created. The project has not been validated against real internet hosts (by design), a real recursive DNS resolver, or browser rendering of the HTML report. The built-in library advisory snapshot is limited; verify each cited CVE before relying on it. `requirements.txt` and `requirements-dev.txt` pin package versions but do not yet enforce hashes. See `docs/IMPLEMENTATION_PLAN.md` section 7.

## Known limitations
No injection/authentication/access-control testing, no JavaScript execution, no authenticated scanning, no Certificate
Transparency or subdomain enumeration, no DNSSEC signature validation, HTTP/1.1 only. These appear as *skipped* or *manual
assessment required* in every report. A clean report is not proof of security.

License: proprietary placeholder in `pyproject.toml` - set it before distribution.


## Authenticated API for Spes

This repository includes an optional Flask API facade for Spes. Deploy it as a separate Render web service using the root `render.yaml` Blueprint. During initial Blueprint setup, provide a long random value for `AEGIS_API_TOKEN`; keep it secret.

The API exposes:
- `GET /healthz` — public liveness check.
- `POST /v1/scan` — authenticated scan endpoint. It accepts only a bare hostname and a short operator note, and applies bounded, non-destructive scan settings.

After the API service is live, configure the Spes web service with:
- `SPES_AEGIS_API_URL` — the Aegis service's HTTPS `onrender.com` base URL.
- `SPES_AEGIS_API_TOKEN` — the same secret configured as `AEGIS_API_TOKEN` on this service.

Do not put the token in source control, issue comments, or chat messages. Render's free web services can spin down when idle, so the first request after inactivity can be slower; this is not a 24/7 availability guarantee.
