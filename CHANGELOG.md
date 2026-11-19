# Aegis release notes

## v0.2.0 — Python 3.14 and Windows installer

- Support CPython 3.11–3.14 and update ReportLab to 5.1.0.
- Add a Windows setup/update wizard that manages Aegis in a private `.venv` and installs from bundled wheels offline.
- Preserve reports and other user data when replacing the managed virtual environment; restore the previous environment if an update fails.
- Add Windows installer smoke tests across Python 3.11–3.14.


## Unreleased

- Add SARIF 2.1.0 output for CI and security-dashboard ingestion.
- Add offline report comparison for new, no-longer-observed, persistent and metadata-changed findings.
- Keep comparison scoped to the same origin and explicitly avoid claiming that an absent finding is fixed.


## v0.1.0 — Preview

First preview release of Aegis, a non-destructive web security assessment CLI.

### Included

- Checks TLS certificates and transport configuration, HTTP security headers, cookies, CORS, DNS/email security records, exposed files, and selected frontend risks.
- Produces HTML, JSON, and PDF reports.
- Keeps each scan's reports and audit log together under `aegis-reports/<host>/<UTC timestamp>/`.
- Uses bounded, non-destructive GET, HEAD, and OPTIONS requests.
- Includes request budgets, rate limits, scope checks, redirect validation, SSRF protections, and secret redaction.
- Supports scanning a local test service with `--lab-mode`.

### Usage

```powershell
python -m pip install -r requirements.txt
python -m pip install --no-deps -e .
aegis scan https://your-domain.example
```

For an intentionally local test service:

```powershell
aegis scan --lab-mode http://127.0.0.1:8080/
```

### Important limitations

- Aegis does not verify site ownership or permission. Only scan systems you own or are explicitly authorized to assess.
- It does not test SQL injection, XSS through active payloads, authentication or access-control bypasses, business-logic flaws, or authenticated pages.
- JavaScript is not executed; runtime-only behaviour is outside coverage.
- DNSSEC is checked for presence, not by validating the signature chain. Subdomain enumeration is not included.
- A clean report is not proof that a website is secure. Review findings and manually assess the documented coverage gaps.

### Distribution note

The project metadata currently identifies the license as proprietary. This preview is not presented as an open-source release.
