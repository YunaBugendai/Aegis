# Architecture

```
                 CLI (cli.py)  ---- any other front-end (API, UI) can call the same engine ----
                      |
                 engine.Scanner.scan(target) -> ScanResult         (no UI imports, no printing)
                      |
 target.py  netpolicy.py  httpclient.py  tls.py  dnswire.py  crawler.py
 (scope)    (SSRF)      (ownership) (safe HTTP)  (TLS)   (DNS)       (bounded crawl)
                      |
                 modules/*  (transport, http_headers, cookies, cors, dns, exposure, frontend)
                      |
 rules.py (catalogue) -> models.Finding -> normalize.dedupe -> scoring.assess -> reporting/* (JSON, HTML, PDF, SARIF)
```

## Layers and responsibilities
| Concern | Module | Notes |
|---|---|---|
| Target validation | `target.py` | Scheme/host/port/IDN normalisation, rejects credentials, control chars, obscure IP notations. `Scope` = host + allowed (scheme, port) origins. |
| Network safety | `netpolicy.py` | Classifies IPs (incl. IPv4-mapped, NAT64, 6to4, IPv4-compatible); resolve once, validate all answers, pin. |
| HTTP client | `httpclient.py` | Only GET/HEAD/OPTIONS; manual redirects; rate limiter, concurrency semaphore, budget, deadlines, size and decompression caps. |
| Crawling | `crawler.py` | Same-origin, GET-only, depth/URL/script limits, robots.txt, state-changing-link skip, query-variant cap. |
| DNS | `dnswire.py` | UDP+TCP, EDNS0 DO bit, compression-loop-safe parser, ID/question validation. |
| TLS | `tls.py` | Verified handshake, unverified re-handshake for diagnosis, version probes, certificate analysis. |
| Detection | `modules/` | Independent; emit findings through the rule catalogue. Auto-discovered. |
| Normalisation | `normalize.py`, `models.py` | Stable IDs (hash of rule+component+scope), merge by fingerprint. |
| Risk assessment | `scoring.py` | Qualitative; rules documented in METHODOLOGY.md. |
| Reporting | `reporting/` | JSON, HTML (Jinja2 autoescape + CSP), PDF, SARIF 2.1.0; all written owner-only. |
| Config / logging | `config.py`, `audit.py` | Hard ceilings reject (not clamp). Audit log is JSON-lines, one event per network action. |

## Operator responsibility

Aegis does not independently verify ownership or permission. The operator must only scan systems they own or have explicit permission to assess. The scanner still enforces single-host scope, SSRF protections and non-destructive request limits.

## Execution model
`asyncio` with strict limits: one global `RateLimiter` shared by HTTP, TLS probes and DNS queries; a semaphore caps
concurrent HTTP requests; blocking socket work runs in threads; each request has connect, read and total deadlines.
Modules run in **phases**: phase 1 gathers (may send requests), phase 2 analyses everything captured (headers, cookies),
so results do not depend on scheduling. A module that raises is recorded as a FAILED check; it never aborts the scan and
is never silently dropped. `gather(..., return_exceptions=True)` is used everywhere so no task outlives its stage.

## Adding a detection module
1. Add rule(s) to `rules.py` (title, severity, explanation, impact, remediation, references, OWASP mapping).
2. Create `modules/my_check.py`:
```python
from aegis.modules.base import DetectionModule, register
from aegis.models import CheckStatus, Evidence

@register
class MyCheck(DetectionModule):
    id, name, description = "my_check", "My check", "What it looks at"
    async def run(self, ctx):
        for page in ctx.html_pages():
            ...
            self.find(ctx, "AEG-XXX-001", page.url, evidence=[Evidence.of("what", "why")], scope=ctx.target.origin)
        self.check(ctx, "my_check.main", "My check", CheckStatus.COMPLETED, "N pages inspected")
```
3. Done: discovery imports it; `--modules my_check` / `--skip-modules my_check` work. External packages can expose modules
through the `aegis.modules` entry-point group. Requests must go through `ctx.client` (never a raw socket/HTTP library) so
scope, SSRF, rate and budget rules apply. Test it with `tests/support/helpers.py` (`fake_ctx`, `html_page`, `StubClient`).


## Report comparison and CI integration

`aegis compare baseline.json current.json` compares two Aegis JSON reports without making network
requests. Reports must describe the same scheme/host/port. Stable finding IDs are grouped as new,
no longer observed, persistent, or metadata-changed. "No longer observed" is deliberately not
called "fixed": a changed crawl, incomplete scan, or changed application behaviour can make a
finding disappear. SARIF 2.1.0 export is available through `--format sarif`; findings are mapped
to rule IDs, severity levels, URL locations, stable fingerprints, evidence and remediation metadata.
