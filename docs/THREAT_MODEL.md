# Threat model: risks in the scanner itself

| # | Risk | Mitigation (where) | Test |
|---|---|---|---|
| 1 | **SSRF**: scanner coaxed into hitting internal services/metadata endpoints | Every destination resolved once and *all* answers validated; loopback/private blocked unless lab mode; link-local/metadata/multicast/reserved **never** allowed; IPv4-mapped, NAT64, 6to4, IPv4-compatible unwrapped; obscure IP notations refused (`netpolicy.py`) | `test_netpolicy`, `test_httpclient.ScopeAndSsrf` |
| 2 | **DNS rebinding** | Connection pinned to the validated IP literal; Host/SNI keep the name; re-validated per request and per redirect hop (`httpclient.py`) | `test_dns_rebinding_*`, `test_connection_is_pinned_*` |
| 3 | **Redirect escape** | Redirects followed manually; target must be in scope; https->http never followed; 3xx to out-of-scope recorded, not followed | `test_httpclient.Redirects` |
| 4 | **Scanning without permission** | Not technically prevented: Aegis does not verify ownership. Operator must only scan systems they own or have explicit permission to assess. Single-host scope and safe request limits remain enforced. | Operator responsibility; scope and network-policy tests |
| 5 | **Harming the target** (load, side effects) | Only GET/HEAD/OPTIONS; no cookies/credentials; rate, concurrency, budget, depth, URL limits with hard ceilings; state-changing links skipped; probe reads capped (4-64 KB); CORS "PUT" is only a *requested* method | `test_httpclient.Limits`, `test_crawler`, `test_modules_cors.CorsSafety` |
| 6 | **Hostile target attacks the scanner** (decompression bomb, huge headers, slow-drip, garbage, comp. loops) | Decoded-size cap, header limits, total deadline enforced between reads, malformed-response mapping, hostile-DNS parser | `test_gzip_bomb_*`, `MalformedResponses`, `test_total_deadline_*`, `test_dnswire.ParserHardening` |
| 7 | **Hostile target attacks the report reader** (XSS, markup injection, layout DoS) | Jinja2 autoescape + CSP `default-src 'none'`; PDF markup escaped, Latin-1 reduced, per-cell caps with progressive fallback; control chars stripped | `test_reporting` |
| 8 | **Secret leakage** | Secrets/cookie values/DB passwords redacted before they enter any finding; short secrets fully masked; code snippets mask literals; credential-like URL parameters scrubbed in findings **and** audit log; discovered credentials are never used; reports are written 0600 | `test_engine_integration.test_secrets_never_leave_the_process`, `SecretScrubbing`, `test_reports_are_owner_only` |
| 9 | **False positives eroding trust** | Content-signature validation, soft-404 baseline, SPA fixture, heuristics labelled Low confidence / needs manual verification, absence of a header never above Low | `test_modules_*`, `HardenedApp`, `test_spa_catch_all_*` |
| 10 | **Silent failure / overclaiming** | Failed modules become FAILED checks; inconclusive TLS probes reported as such; skipped/manual checks listed; assessment labelled incomplete; static limitation list in every report | `test_engine_behaviour`, `Assessment` tests |
| 11 | **Supply chain** | 3 runtime dependencies, exact pins; no network at runtime except to the specified target and the configured DNS resolver | `requirements.txt` |
| 12 | **Budget/limit bypass through concurrency** | Budget slot reserved before any await; sibling tasks always joined | `test_request_budget_holds_under_a_concurrent_burst`, `test_no_request_is_still_in_flight_*` |

## Residual risks (not fully mitigated)
- **Private-range access is opt-in** through `--lab-mode`; link-local, cloud-metadata and reserved ranges remain blocked.
- **HTTP-file verification** relies on the target's own TLS/HTTP; an on-path attacker could forge it. Prefer DNS TXT.
- **Unverifiable certificates**: the scan continues over an unauthenticated connection and says so in the report.
- **Reports are not signed**; protect them like any vulnerability report.
- **DNS answers** from the configured resolver are trusted (no DNSSEC validation).
- **Thread cancellation**: an in-flight socket operation is bounded by its timeouts rather than interrupted; cancel
  latency is at most the request deadline.
