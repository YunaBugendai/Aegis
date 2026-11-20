# Methodology: severity, confidence, assessment and coverage

## Why there is no score
Outside-in scanning cannot measure "security" on a numeric scale; a figure such as 87/100 would imply precision that does
not exist and invite false comfort. Aegis reports findings, what could and could not be checked, and a qualitative
assessment derived from explicit rules.

## Finding attributes
- **Severity** (Critical/High/Medium/Low/Informational): potential impact and conditions for exploitation. Defaults come
  from the rule catalogue (`rules.py`); modules adjust with evidence (e.g. a session-like cookie lacking `HttpOnly` is
  Medium, a preference cookie is not reported). *A missing header is never above Low.*
- **Confidence** (High/Medium/Low): how sure Aegis is that the **observation** is accurate. Name-based session
  detection, pattern-based secret detection and DOM-sink matching are Low/Medium.
- **Type**: `confirmed_vulnerability` (the observation itself proves it, e.g. a served `.git/HEAD`),
  `potential_vulnerability` (needs manual verification, e.g. reflected CORS origin with credentials),
  `security_misconfiguration`, `informational_observation`.
- **Verification**: `confirmed` or `requires_manual_verification`.
- **ID**: `F-` + 10 hex of SHA-256(rule, component, scope) - stable across scans. Origin-wide issues (headers, cookies)
  are one finding listing affected URLs.

## Overall assessment (`scoring.py`)
| Category | Rule |
|---|---|
| Action required | at least one **confirmed** High/Critical finding |
| Review recommended | no confirmed High/Critical, but a High/Critical *potential* finding or any Medium finding |
| Hardening advised | Low findings only |
| No significant findings in the tested scope | nothing above informational |

A scan that was cancelled, timed out, ran out of request budget, or had a failed check is labelled
"(assessment incomplete)" and the reasons are listed.

## OWASP Top 10:2025 mapping
Every rule maps to one or more categories (`rules.py`). Coverage statements per category live in `owasp.py` and are printed
in each report; categories that cannot be assessed without intrusive testing appear as **manual assessment required**.

| Category | Coverage | What is checked / what is not |
|---|---|---|
| A01 Broken Access Control | Partial | CORS, exposed files, directory listings. Not: IDOR, privilege escalation, SSRF (need authenticated/attack traffic). |
| A02 Security Misconfiguration | Good | Headers, cookies, CORS, banners, debug endpoints, DNS mail records. |
| A03 Software Supply Chain Failures | Partial | Client-side library versions vs. a small snapshot; manifests exposed. Not: server-side dependencies, build pipeline. |
| A04 Cryptographic Failures | Good | TLS, HSTS, cookie `Secure`, embedded secrets. |
| A05 Injection | Not testable | Only heuristic DOM source->sink patterns (Low confidence, manual verification). |
| A06 Insecure Design | Not testable | Needs threat modelling. |
| A07 Authentication Failures | Partial | Cookie flags, cleartext credentials. Not: password policy, MFA, lockout (brute force is excluded by design). |
| A08 Software or Data Integrity Failures | Partial | SRI, mixed content. |
| A09 Logging & Alerting Failures | Not testable | Internal controls. |
| A10 Mishandling of Exceptional Conditions | Not testable | Needs fault injection. |

## Check inventory (rule IDs)
`aegis rules` prints the full catalogue (75 rules): TLS (001-014), headers (HDR-001-012), cookies (CKE-001-007),
CORS (COR-001-009), DNS (DNS-001-014), exposure (EXP-001-012), frontend (FE-001-008).

## Local source-code audit

The separate \`aegis audit PATH\` command performs a bounded, non-executing review of Python and
JavaScript/TypeScript source files. It does not import the inspected project, execute its code, install
its dependencies or make network requests. Common dependency, version-control and generated-output
directories are excluded by default.

The local rules identify potentially risky dynamic execution, remote-response data reaching an execution
sink, encoded data combined with execution, unsafe deserialization APIs, shell invocation, startup/autorun
registration and credential-like strings. Credential values are redacted before report generation.

These are review indicators, not malware verdicts. In particular, \`eval\`, \`exec\`, process creation,
serialization and startup registration may be legitimate. The remote-loader heuristic uses a limited
intra-file data-flow model; JavaScript uses a lower-confidence co-occurrence heuristic. Findings require
manual review of the complete program and deployment context. Other languages, runtime-generated code,
complex aliases and cross-file flows may be missed. A clean source audit is not proof that a repository
contains no backdoor.
