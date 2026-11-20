"""Rule catalogue: the single source of truth for finding text, references and OWASP mapping.

Modules decide *whether* a rule fires and supply the evidence; the catalogue supplies the
explanation, impact, remediation and references so every finding is complete by construction.
"""
from __future__ import annotations

from dataclasses import dataclass

from .models import Confidence, Evidence, Finding, FindingType, Severity, Verification, clean_text
from .owasp import A01, A02, A03, A04, A05, A07, A08, A09

S, C, F = Severity, Confidence, FindingType
V = Verification


def cwe(n: int) -> str:
    return f"https://cwe.mitre.org/data/definitions/{n}.html"


def rfc(n: int) -> str:
    return f"https://www.rfc-editor.org/rfc/rfc{n}"


MDN = "https://developer.mozilla.org/en-US/docs/Web/HTTP/"
OWASP_HEADERS = "https://owasp.org/www-project-secure-headers/"
OWASP_CHEATS = "https://cheatsheetseries.owasp.org/cheatsheets/"


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    category: str
    severity: Severity
    finding_type: FindingType
    confidence: Confidence
    verification: Verification
    description: str
    impact: str
    remediation: str
    references: tuple[str, ...]
    owasp: tuple[str, ...]


RULES: dict[str, Rule] = {}


def _r(id: str, title: str, category: str, sev: Severity, ftype: FindingType, conf: Confidence,
       ver: Verification, description: str, impact: str, remediation: str,
       refs: list[str], owasp: list[str]) -> None:
    assert id not in RULES, id
    RULES[id] = Rule(id, title, category, sev, ftype, conf, ver, description, impact, remediation,
                     tuple(refs), tuple(owasp))


TLS_CAT, HDR_CAT, CKE_CAT, COR_CAT = "Transport Security", "HTTP Security Headers", "Cookie Security", "CORS"
DNS_CAT, EXP_CAT, FE_CAT = "DNS & Email Security", "Information Exposure", "Frontend Security"

# ----------------------------------------------------------------------------- transport
_r("AEG-TLS-001", "HTTPS is not available", TLS_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "The server did not complete a TLS handshake on its HTTPS port.",
   "Traffic between users and the site can be read or modified by anyone on the network path.",
   "Serve the site over HTTPS with a certificate from a trusted CA and redirect all HTTP traffic to HTTPS.",
   [cwe(319), OWASP_CHEATS + "Transport_Layer_Security_Cheat_Sheet.html"], [A04])
_r("AEG-TLS-002", "TLS certificate has expired", TLS_CAT, S.HIGH, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "The certificate presented by the server is past its notAfter date.",
   "Browsers show a blocking warning; users learn to click through warnings, which enables interception.",
   "Renew the certificate and automate renewal (for example ACME) with expiry monitoring.",
   [cwe(298), rfc(5280)], [A04])
_r("AEG-TLS-003", "TLS certificate expires soon", TLS_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "The certificate will expire within the warning window.",
   "An unnoticed expiry causes an outage and browser warnings.",
   "Renew the certificate and verify that automated renewal works.",
   [cwe(298)], [A04])
_r("AEG-TLS-004", "TLS certificate does not match the hostname", TLS_CAT, S.HIGH, F.MISCONFIGURATION, C.HIGH,
   V.CONFIRMED,
   "Neither the subject alternative names nor the common name of the certificate cover the requested host.",
   "Clients cannot authenticate the server; a man-in-the-middle cannot be distinguished from the real site.",
   "Issue a certificate whose subjectAltName includes every hostname the site is served on.",
   [cwe(297), rfc(6125)], [A04])
_r("AEG-TLS-005", "TLS certificate is not trusted", TLS_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "Chain validation failed (self-signed, unknown issuer or incomplete chain) against the trust store used for the scan.",
   "Clients that do not already trust the issuer will reject the connection or be trained to ignore warnings.",
   "Use a certificate from a publicly trusted CA and serve the full intermediate chain.",
   [cwe(295), rfc(5280)], [A04])
_r("AEG-TLS-006", "Deprecated TLS protocol versions are accepted", TLS_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH,
   V.CONFIRMED,
   "The server completed a handshake using TLS 1.0 and/or TLS 1.1, which RFC 8996 deprecates.",
   "Legacy protocol versions have known weaknesses and are removed from modern clients.",
   "Disable TLS 1.0 and 1.1; offer TLS 1.2 and TLS 1.3 only.",
   [rfc(8996), cwe(327)], [A04])
_r("AEG-TLS-007", "Weak cipher negotiated", TLS_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "The negotiated cipher suite uses an algorithm considered weak (for example RC4, 3DES, DES, NULL or EXPORT).",
   "Weak ciphers may allow traffic to be decrypted or forged.",
   "Restrict cipher suites to AEAD suites with forward secrecy (for example Mozilla's 'intermediate' profile).",
   [cwe(327), "https://wiki.mozilla.org/Security/Server_Side_TLS"], [A04])
_r("AEG-TLS-008", "Weak certificate key or signature algorithm", TLS_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH,
   V.CONFIRMED,
   "The certificate uses an RSA key shorter than 2048 bits or a signature algorithm based on MD5/SHA-1.",
   "Weak keys or signatures can be broken or forged with feasible resources.",
   "Reissue the certificate with RSA >= 2048 bits (or ECDSA P-256) and a SHA-256 or stronger signature.",
   [cwe(326), cwe(327)], [A04])
_r("AEG-TLS-009", "TLS 1.3 is not offered", TLS_CAT, S.INFO, F.INFORMATIONAL, C.MEDIUM, V.CONFIRMED,
   "A TLS 1.3-only handshake did not succeed, so the server appears to offer TLS 1.2 at most.",
   "No direct vulnerability; TLS 1.3 removes legacy features and improves handshake privacy.",
   "Enable TLS 1.3 on the server or CDN.",
   [rfc(8446)], [A04])
_r("AEG-TLS-010", "HTTP is served without redirecting to HTTPS", TLS_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH,
   V.CONFIRMED,
   "A plain-HTTP request returned content instead of redirecting to the HTTPS origin.",
   "Users who start on http:// stay on an unprotected connection and are exposed to interception and downgrade.",
   "Redirect all HTTP requests to HTTPS (301/308) and enable HSTS.",
   [cwe(319), rfc(6797)], [A04])
_r("AEG-TLS-012", "HSTS header is missing", TLS_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "HTTPS responses do not include Strict-Transport-Security. This is a hardening gap, not a directly exploitable flaw.",
   "Browsers will not enforce HTTPS, so a network attacker can strip TLS on a user's first or later plain-HTTP visit.",
   "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on all HTTPS responses once HTTPS is fully deployed.",
   [rfc(6797), MDN + "Headers/Strict-Transport-Security"], [A04, A02])
_r("AEG-TLS-013", "HSTS max-age is short", TLS_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "The Strict-Transport-Security max-age is below 180 days (15552000 s) or is zero.",
   "A short policy lapses quickly and gives little protection against downgrade.",
   "Raise max-age to at least 31536000 (one year).",
   [rfc(6797)], [A04, A02])
_r("AEG-TLS-014", "HSTS preload directive without eligibility", TLS_CAT, S.INFO, F.INFORMATIONAL, C.HIGH, V.CONFIRMED,
   "The header contains 'preload' but lacks includeSubDomains or a max-age of at least one year.",
   "The domain would not be accepted into browser preload lists, so the directive has no effect.",
   "Add includeSubDomains and max-age>=31536000, or remove 'preload'.",
   ["https://hstspreload.org/"], [A02])

# ----------------------------------------------------------------------------- headers
_r("AEG-HDR-001", "Content-Security-Policy header is missing", HDR_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH,
   V.CONFIRMED,
   "HTML responses carry no Content-Security-Policy. A missing header is a defence-in-depth gap, not proof of an exploitable flaw.",
   "If an XSS flaw exists elsewhere, there is no policy to limit its impact.",
   "Define a CSP that restricts script sources (prefer nonces/hashes) and test it in report-only mode first.",
   [MDN + "CSP", OWASP_CHEATS + "Content_Security_Policy_Cheat_Sheet.html"], [A02])
_r("AEG-HDR-002", "Content-Security-Policy is weak", HDR_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "The policy allows inline/eval script execution, wildcard or plain-http script sources, or omits object-src/base-uri hardening.",
   "A permissive policy gives little protection against script injection.",
   "Remove 'unsafe-inline'/'unsafe-eval' from script sources, use nonces or hashes, and add object-src 'none' and base-uri 'self'.",
   [MDN + "CSP", cwe(693)], [A02])
_r("AEG-HDR-003", "CSP is only delivered in report-only mode", HDR_CAT, S.INFO, F.INFORMATIONAL, C.HIGH, V.CONFIRMED,
   "Only Content-Security-Policy-Report-Only is sent, so nothing is enforced.",
   "The policy has no protective effect until it is enforced.",
   "After reviewing reports, deliver the policy in Content-Security-Policy.",
   [MDN + "Headers/Content-Security-Policy-Report-Only"], [A02])
_r("AEG-HDR-004", "Clickjacking protection is missing", HDR_CAT, S.LOW, F.POTENTIAL, C.MEDIUM, V.MANUAL,
   "Neither X-Frame-Options nor CSP frame-ancestors was found. Exploitability depends on whether the framed pages perform sensitive actions.",
   "Pages could be embedded in a hostile site to trick users into clicking hidden controls.",
   "Send Content-Security-Policy: frame-ancestors 'none' (or 'self'), optionally with X-Frame-Options: DENY.",
   [cwe(1021), OWASP_CHEATS + "Clickjacking_Defense_Cheat_Sheet.html"], [A02])
_r("AEG-HDR-005", "X-Content-Type-Options: nosniff is missing", HDR_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "Responses do not set X-Content-Type-Options to nosniff.",
   "Browsers may MIME-sniff responses and execute content as a different type than declared.",
   "Send X-Content-Type-Options: nosniff and set accurate Content-Type headers.",
   [MDN + "Headers/X-Content-Type-Options", cwe(693)], [A02])
_r("AEG-HDR-006", "Referrer-Policy is missing or unsafe", HDR_CAT, S.INFO, F.INFORMATIONAL, C.HIGH, V.CONFIRMED,
   "No Referrer-Policy is set, or it uses a value that leaks full URLs cross-origin.",
   "Full URLs (which may contain tokens or identifiers) can be sent to third parties.",
   "Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).",
   [MDN + "Headers/Referrer-Policy"], [A02])
_r("AEG-HDR-007", "Permissions-Policy is missing", HDR_CAT, S.INFO, F.INFORMATIONAL, C.HIGH, V.CONFIRMED,
   "No Permissions-Policy header restricts powerful browser features.",
   "Embedded third-party content may request features (camera, geolocation) the site never needs.",
   "Send a Permissions-Policy that disables features the application does not use.",
   [MDN + "Headers/Permissions-Policy"], [A02])
_r("AEG-HDR-008", "Sensitive-looking response may be cacheable", HDR_CAT, S.LOW, F.POTENTIAL, C.LOW, V.MANUAL,
   "A response that sets a session-like cookie or lives under a login/account path lacks Cache-Control: no-store/private. This is heuristic.",
   "Shared caches or the browser history cache could retain personalised content.",
   "Send Cache-Control: no-store on authenticated or personalised responses.",
   [cwe(525), MDN + "Headers/Cache-Control"], [A02, A04])
_r("AEG-HDR-009", "Server technology or version disclosed", HDR_CAT, S.INFO, F.INFORMATIONAL, C.HIGH, V.CONFIRMED,
   "Response headers reveal the server software and/or its version.",
   "Version information helps attackers pick known exploits; it is not itself a vulnerability.",
   "Remove or genericise Server, X-Powered-By and similar headers.",
   [cwe(200), OWASP_HEADERS], [A02])
_r("AEG-HDR-010", "HTTPS redirects to HTTP", HDR_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "An HTTPS response redirects to an http:// URL. The scanner did not follow the downgrade.",
   "Users are moved from an encrypted to an unencrypted connection.",
   "Redirect only to https:// URLs.",
   [cwe(319)], [A04])
_r("AEG-HDR-011", "Deprecated X-XSS-Protection enabled", HDR_CAT, S.INFO, F.INFORMATIONAL, C.HIGH, V.CONFIRMED,
   "X-XSS-Protection: 1 activates a removed browser filter that has caused vulnerabilities in the past.",
   "Legacy XSS auditors could be abused to selectively disable page scripts.",
   "Send X-XSS-Protection: 0 (or omit it) and rely on CSP.",
   [MDN + "Headers/X-XSS-Protection"], [A02])
_r("AEG-HDR-012", "Redirect to an out-of-scope destination (not followed)", HDR_CAT, S.INFO, F.INFORMATIONAL, C.HIGH,
   V.CONFIRMED,
   "A response redirected to a host or port outside the authorized scope; the scanner refused to follow it.",
   "No direct impact; this limits coverage because the destination was not assessed.",
   "Authorize and scan the destination separately if it belongs to you.",
   [], [A02])

# ----------------------------------------------------------------------------- cookies
_r("AEG-CKE-001", "Cookie without the Secure attribute", CKE_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "A cookie was set on an HTTPS origin without Secure, so browsers may also send it over plain HTTP.",
   "The cookie can be observed by a network attacker if any request is made over HTTP.",
   "Set the Secure attribute on every cookie, especially session cookies.",
   [cwe(614), rfc(6265)], [A04, A07])
_r("AEG-CKE-002", "Cookie without the HttpOnly attribute", CKE_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "The cookie is readable from JavaScript. For session-like cookies this raises the impact of any XSS flaw.",
   "A script-injection bug could steal the cookie value.",
   "Set HttpOnly on cookies that scripts do not need to read.",
   [cwe(1004), OWASP_CHEATS + "Session_Management_Cheat_Sheet.html"], [A07, A02])
_r("AEG-CKE-003", "Cookie without a SameSite attribute", CKE_CAT, S.INFO, F.INFORMATIONAL, C.HIGH, V.CONFIRMED,
   "No SameSite attribute is set; modern browsers default to Lax but older ones do not.",
   "Where the default is not applied, cross-site requests include the cookie (CSRF exposure).",
   "Set SameSite=Lax or Strict explicitly (None only with Secure and a documented need).",
   [cwe(1275), MDN + "Headers/Set-Cookie"], [A07, A02])
_r("AEG-CKE-004", "SameSite=None without Secure", CKE_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "SameSite=None requires Secure; browsers reject such cookies.",
   "The cookie will be dropped or behave inconsistently, breaking functionality or security assumptions.",
   "Add Secure, or use SameSite=Lax/Strict.",
   [rfc(6265), MDN + "Headers/Set-Cookie"], [A02])
_r("AEG-CKE-005", "Cookie name prefix rules are violated", CKE_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "A __Host- or __Secure- cookie does not satisfy the attribute requirements of its prefix.",
   "Browsers will ignore the cookie; the intended protections do not apply.",
   "__Host- cookies need Secure, Path=/ and no Domain; __Secure- cookies need Secure.",
   [MDN + "Headers/Set-Cookie"], [A02])
_r("AEG-CKE-006", "Session-like cookie is scoped to the parent domain", CKE_CAT, S.INFO, F.INFORMATIONAL, C.MEDIUM,
   V.CONFIRMED,
   "The Domain attribute makes the cookie available to every subdomain.",
   "A compromised or untrusted subdomain can read or overwrite the cookie.",
   "Omit Domain so the cookie is host-only, or use the __Host- prefix.",
   [cwe(1275)], [A07])
_r("AEG-CKE-007", "Long-lived session-like cookie", CKE_CAT, S.LOW, F.POTENTIAL, C.LOW, V.MANUAL,
   "A cookie that looks like a session identifier persists for more than 30 days (name-based heuristic).",
   "Stolen long-lived session identifiers remain useful for a long time.",
   "Use session cookies or short lifetimes with server-side expiry and rotation.",
   [OWASP_CHEATS + "Session_Management_Cheat_Sheet.html"], [A07])

# ----------------------------------------------------------------------------- CORS
_r("AEG-COR-001", "Arbitrary Origin is reflected with credentials allowed", COR_CAT, S.HIGH, F.POTENTIAL, C.HIGH,
   V.MANUAL,
   "The server echoes an unrelated Origin in Access-Control-Allow-Origin and sets Access-Control-Allow-Credentials: true. Impact depends on whether the endpoint returns user-specific data.",
   "Any website could read authenticated responses on behalf of a logged-in visitor.",
   "Validate Origin against an exact allow-list; never reflect it blindly when credentials are allowed.",
   [cwe(942), cwe(346), "https://portswigger.net/web-security/cors"], [A01, A02])
_r("AEG-COR-002", "Origin 'null' is allowed with credentials", COR_CAT, S.HIGH, F.POTENTIAL, C.HIGH, V.MANUAL,
   "Access-Control-Allow-Origin: null together with credentials can be abused from sandboxed iframes or data: URLs.",
   "A hostile page can obtain a 'null' origin and read credentialed responses.",
   "Remove 'null' from the allow-list.",
   [cwe(942), cwe(346)], [A01, A02])
_r("AEG-COR-003", "Arbitrary Origin is reflected (no credentials)", COR_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH,
   V.CONFIRMED,
   "Any Origin is echoed in Access-Control-Allow-Origin, but credentials are not allowed.",
   "Third-party pages can read unauthenticated responses from this origin (relevant for intranet or IP-restricted content).",
   "Restrict allowed origins to those that need cross-origin access.",
   [cwe(942)], [A02])
_r("AEG-COR-004", "Wildcard origin combined with credentials", COR_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "Access-Control-Allow-Origin: * together with Allow-Credentials: true is invalid; browsers refuse it.",
   "Indicates a misunderstanding of the CORS policy and may lead to unsafe 'fixes'.",
   "Use an explicit origin, or drop credentials.",
   [MDN + "CORS", cwe(942)], [A02])
_r("AEG-COR-005", "Origin allow-list can be bypassed", COR_CAT, S.MEDIUM, F.POTENTIAL, C.MEDIUM, V.MANUAL,
   "An Origin that merely begins or ends like the target host is accepted, suggesting prefix/suffix matching.",
   "An attacker may register a look-alike domain that passes validation.",
   "Compare Origin against exact, full origin strings.",
   [cwe(346), cwe(942)], [A01, A02])
_r("AEG-COR-006", "Dynamic CORS response lacks 'Vary: Origin'", COR_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "Access-Control-Allow-Origin varies with the request Origin but the response does not declare Vary: Origin.",
   "A shared cache may serve a response with the wrong CORS headers to other origins.",
   "Add Vary: Origin to responses that depend on the Origin header.",
   [MDN + "CORS#access-control-allow-origin"], [A02])
_r("AEG-COR-007", "Permissive CORS preflight", COR_CAT, S.LOW, F.MISCONFIGURATION, C.MEDIUM, V.CONFIRMED,
   "The preflight response reflects arbitrary origins, allows state-changing methods, or echoes arbitrary request headers.",
   "Widens the cross-origin attack surface beyond what the application likely needs.",
   "Allow only required methods and headers for explicitly trusted origins.",
   [MDN + "CORS#preflighted_requests", cwe(942)], [A02])
_r("AEG-COR-008", "Wildcard CORS on an API-like endpoint", COR_CAT, S.INFO, F.INFORMATIONAL, C.MEDIUM, V.MANUAL,
   "A JSON/API-like response allows any origin. This is fine for intentionally public data.",
   "If the data is not meant to be public, any site can read it.",
   "Confirm the endpoint is public; otherwise restrict origins.",
   [cwe(942)], [A02])
_r("AEG-COR-009", "HTTPS site trusts its http:// origin", COR_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "The server allows the plain-HTTP variant of its own origin via CORS.",
   "A network attacker who can inject into HTTP pages could read HTTPS responses cross-origin.",
   "Allow only https:// origins.",
   [cwe(942)], [A02, A04])

# ----------------------------------------------------------------------------- DNS
_r("AEG-DNS-001", "No SPF record", DNS_CAT, S.MEDIUM, F.MISCONFIGURATION, C.MEDIUM, V.CONFIRMED,
   "No TXT record beginning with v=spf1 was found at the domain.",
   "Without SPF, receivers cannot verify which servers may send mail for the domain, making spoofing easier.",
   "Publish an SPF record listing authorised senders and ending in -all (or '-all' only for non-mail domains).",
   [rfc(7208)], [A02])
_r("AEG-DNS-002", "Multiple SPF records", DNS_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "More than one v=spf1 record exists, which is a permanent error under RFC 7208.",
   "Receivers may ignore SPF entirely, removing spoofing protection.",
   "Merge into a single SPF record.",
   [rfc(7208)], [A02])
_r("AEG-DNS-003", "SPF record permits any sender", DNS_CAT, S.HIGH, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "The record ends with +all, all or ?all, which authorises (or fails to restrict) every sender.",
   "Anyone can send mail that passes or is not failed by SPF for this domain.",
   "End the record with -all (or ~all while rolling out).",
   [rfc(7208)], [A02])
_r("AEG-DNS-004", "SPF exceeds the DNS lookup limit", DNS_CAT, S.MEDIUM, F.MISCONFIGURATION, C.MEDIUM, V.CONFIRMED,
   "Evaluating the record needs more than 10 DNS lookups (include, a, mx, ptr, exists, redirect), producing a permanent error.",
   "SPF evaluation fails and receivers treat the domain as having no valid SPF.",
   "Flatten or reduce include chains.",
   [rfc(7208)], [A02])
_r("AEG-DNS-005", "SPF uses the discouraged 'ptr' mechanism", DNS_CAT, S.INFO, F.INFORMATIONAL, C.HIGH, V.CONFIRMED,
   "RFC 7208 says 'ptr' SHOULD NOT be used.",
   "Slow, unreliable and open to abuse.",
   "Replace ptr with ip4/ip6/include mechanisms.",
   [rfc(7208)], [A02])
_r("AEG-DNS-006", "No DMARC record", DNS_CAT, S.MEDIUM, F.MISCONFIGURATION, C.MEDIUM, V.CONFIRMED,
   "No v=DMARC1 record was found at _dmarc.<domain>. A policy may be inherited from a parent domain; that is not checked.",
   "Without DMARC the domain owner has no enforced policy or reporting for spoofed mail.",
   "Publish a DMARC record, start with p=none plus rua reporting, then move to quarantine/reject.",
   [rfc(7489)], [A02])
_r("AEG-DNS-007", "DMARC policy is p=none", DNS_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "DMARC is in monitoring mode and does not instruct receivers to act on failures.",
   "Spoofed mail is still delivered.",
   "After reviewing reports, move to p=quarantine and then p=reject.",
   [rfc(7489)], [A02])
_r("AEG-DNS-008", "DMARC configuration is weaker than it could be", DNS_CAT, S.INFO, F.INFORMATIONAL, C.HIGH,
   V.CONFIRMED,
   "pct is below 100, the subdomain policy is weaker than the domain policy, or no rua reporting address is set.",
   "Partial coverage or no visibility into abuse.",
   "Use pct=100, align sp with p, and add a rua address.",
   [rfc(7489)], [A02])
_r("AEG-DNS-009", "Multiple DMARC records", DNS_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "More than one v=DMARC1 record exists; receivers must ignore DMARC in this case.",
   "DMARC protection is silently disabled.",
   "Keep exactly one DMARC record.",
   [rfc(7489)], [A02])
_r("AEG-DNS-010", "DKIM key is weak", DNS_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "A discovered DKIM selector publishes an RSA key shorter than 2048 bits (below 1024 is considered broken).",
   "Short keys can be factored, allowing forged signatures.",
   "Rotate to a 2048-bit RSA (or Ed25519) key.",
   [rfc(6376), cwe(326)], [A04])
_r("AEG-DNS-011", "No DKIM selector discovered", DNS_CAT, S.INFO, F.INFORMATIONAL, C.LOW, V.MANUAL,
   "None of the commonly used selector names exist. DKIM selectors cannot be enumerated, so this does not prove DKIM is absent.",
   "None established.",
   "Verify DKIM with your mail provider's actual selector names.",
   [rfc(6376)], [A02])
_r("AEG-DNS-012", "DNSSEC not observed", DNS_CAT, S.INFO, F.INFORMATIONAL, C.MEDIUM, V.CONFIRMED,
   "No DS record at the parent and no DNSKEY at the zone were observed. Signatures were not cryptographically validated by Aegis.",
   "DNS answers cannot be authenticated by validating resolvers.",
   "Consider enabling DNSSEC if your registrar and DNS host support it.",
   [rfc(4033)], [A02])
_r("AEG-DNS-013", "DNSSEC records are inconsistent", DNS_CAT, S.MEDIUM, F.POTENTIAL, C.MEDIUM, V.MANUAL,
   "A DS record exists but no DNSKEY was returned (or the reverse), which can break validation for DNSSEC-validating resolvers.",
   "Validating resolvers may fail to resolve the domain.",
   "Check the delegation signer and zone keys with your DNS provider.",
   [rfc(4035)], [A02])
_r("AEG-DNS-014", "No CAA record", DNS_CAT, S.INFO, F.INFORMATIONAL, C.HIGH, V.CONFIRMED,
   "No CAA record restricts which CAs may issue certificates for the domain.",
   "Any CA may issue certificates for the domain.",
   "Publish a CAA record naming your CA(s).",
   [rfc(8659)], [A02])

# ----------------------------------------------------------------------------- exposure
_r("AEG-EXP-001", "Version-control metadata is publicly accessible", EXP_CAT, S.HIGH, F.CONFIRMED, C.HIGH, V.CONFIRMED,
   "Repository metadata (such as /.git/ or /.svn/) is served and its content matched the expected format.",
   "Source code, history and embedded credentials may be recoverable.",
   "Remove VCS directories from the web root and block them at the web server.",
   [cwe(527), OWASP_CHEATS + "Attack_Surface_Analysis_Cheat_Sheet.html"], [A02])
_r("AEG-EXP-002", "Environment or configuration file is publicly accessible", EXP_CAT, S.HIGH, F.CONFIRMED, C.HIGH,
   V.CONFIRMED,
   "A configuration file such as .env was served and its content matched the expected key=value format. Values are redacted in this report.",
   "Such files commonly contain database passwords, API keys and signing secrets.",
   "Remove the file from the web root, rotate every secret it contained and block dotfiles at the server.",
   [cwe(538), cwe(200)], [A02])
_r("AEG-EXP-003", "Backup or database dump is publicly accessible", EXP_CAT, S.HIGH, F.CONFIRMED, C.HIGH, V.CONFIRMED,
   "A file with a backup-style name was served and its leading bytes matched an archive or SQL dump signature. Only the first bytes were read.",
   "Backups often contain complete source trees or databases.",
   "Remove backups from the web root; store them in non-public locations.",
   [cwe(530)], [A02])
_r("AEG-EXP-004", "Directory listing is enabled", EXP_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "The server returned an automatic index of a directory.",
   "Reveals file names and structure, often exposing files not meant to be public.",
   "Disable directory indexing (for example 'Options -Indexes' or 'autoindex off').",
   [cwe(548)], [A02])
_r("AEG-EXP-005", "Debug or status endpoint is publicly accessible", EXP_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH,
   V.CONFIRMED,
   "An endpoint that exposes runtime or configuration details (phpinfo, server-status, actuator) is reachable without authentication.",
   "Discloses software versions, paths and sometimes environment values.",
   "Restrict these endpoints to internal networks or authenticated administrators.",
   [cwe(497), cwe(215)], [A02])
_r("AEG-EXP-006", "Web server access-control file is publicly accessible", EXP_CAT, S.MEDIUM, F.MISCONFIGURATION,
   C.HIGH, V.CONFIRMED,
   "A file such as .htaccess, .htpasswd or web.config is served as plain content. Hash values are redacted here.",
   "Discloses server configuration and, for .htpasswd, password hashes that can be cracked offline.",
   "Block these files at the server and rotate any exposed credentials.",
   [cwe(538), cwe(200)], [A02])
_r("AEG-EXP-007", "Developer or OS metadata file is publicly accessible", EXP_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH,
   V.CONFIRMED,
   "Files such as .DS_Store, IDE project files or a Dockerfile are served.",
   "Reveal directory contents and project structure.",
   "Exclude such files from deployments.",
   [cwe(538)], [A02])
_r("AEG-EXP-008", "Dependency manifest is publicly accessible", EXP_CAT, S.INFO, F.INFORMATIONAL, C.HIGH, V.CONFIRMED,
   "A manifest such as package.json or composer.lock lists the project's dependencies.",
   "Helps attackers identify vulnerable component versions.",
   "Exclude manifests and lock files from the deployed web root.",
   [cwe(200)], [A02, A03])
_r("AEG-EXP-009", "API documentation is publicly accessible", EXP_CAT, S.INFO, F.INFORMATIONAL, C.HIGH, V.MANUAL,
   "An OpenAPI/Swagger document is public. This may be intentional.",
   "Enumerates endpoints and parameters, making targeted testing easier.",
   "Confirm it is meant to be public; otherwise require authentication.",
   [cwe(200)], [A02])
_r("AEG-EXP-010", "Permissive cross-domain policy file", EXP_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "crossdomain.xml or clientaccesspolicy.xml allows access from any domain.",
   "Legacy plugins could read site content from any origin.",
   "Remove the file or restrict allowed domains.",
   [cwe(942)], [A02])
_r("AEG-EXP-011", "robots.txt names sensitive-looking paths", EXP_CAT, S.INFO, F.INFORMATIONAL, C.HIGH, V.CONFIRMED,
   "robots.txt lists paths such as admin, backup or config. Aegis did not request them.",
   "Advertises paths that someone might want to examine; robots.txt is not an access control.",
   "Protect sensitive paths with authentication rather than hiding them.",
   [cwe(200)], [A02])
_r("AEG-EXP-012", "No security.txt published", EXP_CAT, S.INFO, F.INFORMATIONAL, C.HIGH, V.CONFIRMED,
   "/.well-known/security.txt (RFC 9116) was not found.",
   "Researchers lack a documented channel to report vulnerabilities.",
   "Publish a security.txt with a contact and expiry.",
   [rfc(9116)], [A02])

# ----------------------------------------------------------------------------- frontend
_r("AEG-FE-001", "Front-end library version with known vulnerabilities", FE_CAT, S.MEDIUM, F.POTENTIAL, C.MEDIUM,
   V.MANUAL,
   "A JavaScript library version visible in a URL or banner matches an entry in Aegis' built-in advisory list. Whether the flaw is reachable depends on how the application uses the library.",
   "Known flaws in client-side libraries may be exploitable in affected code paths.",
   "Upgrade to a fixed version and run a dedicated SCA tool (npm audit, OSV-Scanner) against the source tree.",
   [cwe(1395), "https://osv.dev/"], [A03])
_r("AEG-FE-002", "End-of-life front-end framework", FE_CAT, S.LOW, F.MISCONFIGURATION, C.MEDIUM, V.CONFIRMED,
   "The framework version in use no longer receives security fixes.",
   "Newly discovered vulnerabilities will not be patched upstream.",
   "Migrate to a supported release.",
   [cwe(1104)], [A03])
_r("AEG-FE-003", "Credential or secret embedded in public content", FE_CAT, S.HIGH, F.POTENTIAL, C.MEDIUM, V.MANUAL,
   "A string matching a credential format was found in publicly served HTML/JavaScript. Aegis does not test or use it; the value is redacted.",
   "If the credential is live and not intentionally public, it grants access to the associated service.",
   "Verify whether the secret is live, revoke and rotate it, and move secrets out of client code.",
   [cwe(798), cwe(540)], [A02, A07])
_r("AEG-FE-004", "JavaScript source map is publicly accessible", FE_CAT, S.LOW, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "A .map file referenced by a script is served and parses as a source map. Only its first bytes were read.",
   "Original source code structure (and often full source) can be reconstructed, easing vulnerability research.",
   "Do not deploy source maps to production, or serve them only to authenticated developers.",
   [cwe(540)], [A02])
_r("AEG-FE-005", "Third-party resource loaded without Subresource Integrity", FE_CAT, S.LOW, F.MISCONFIGURATION,
   C.HIGH, V.CONFIRMED,
   "A script or stylesheet from another origin has no integrity attribute.",
   "If the third party is compromised, malicious code runs with full access to the page.",
   "Add integrity and crossorigin attributes, or self-host the resource.",
   [cwe(353), "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"], [A08, A03])
_r("AEG-FE-006", "Mixed content", FE_CAT, S.MEDIUM, F.MISCONFIGURATION, C.HIGH, V.CONFIRMED,
   "An HTTPS page references http:// subresources.",
   "Active mixed content can be tampered with by a network attacker; browsers usually block it, breaking functionality.",
   "Load all subresources over HTTPS.",
   [cwe(319), "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"], [A04, A08])
_r("AEG-FE-007", "Credentials or form data submitted over cleartext", FE_CAT, S.HIGH, F.CONFIRMED, C.HIGH, V.CONFIRMED,
   "A form containing a password field is served over HTTP or posts to an http:// destination.",
   "Credentials are sent unencrypted and can be intercepted.",
   "Serve the page over HTTPS and point the form action to an https:// URL.",
   [cwe(523), cwe(319)], [A04, A07])
_r("AEG-FE-008", "Potential DOM-based injection pattern", FE_CAT, S.LOW, F.POTENTIAL, C.LOW, V.MANUAL,
   "Script code appears to pass an attacker-controllable browser source (location, referrer, window.name) into an HTML/code sink. This is a static heuristic.",
   "If data flows unsanitised from source to sink, DOM-based XSS is possible.",
   "Review the code path; use textContent, safe templating or a sanitiser such as DOMPurify.",
   [cwe(79), OWASP_CHEATS + "DOM_based_XSS_Prevention_Cheat_Sheet.html"], [A05])



# ----------------------------------------------------------------------------- local source audit
SRC_CAT = "Source Code Security"
_r("AEG-SRC-001", "Dynamic code execution in source", SRC_CAT, S.MEDIUM, F.POTENTIAL, C.MEDIUM, V.MANUAL,
   "Source code calls eval, exec, compile, or an equivalent JavaScript dynamic-code constructor. These APIs may be legitimate, but their inputs and call paths need review.",
   "If untrusted or externally controlled data reaches the execution point, an attacker may execute code with the application's privileges.",
   "Avoid dynamic execution where possible. Replace it with explicit parsing, fixed dispatch tables or a constrained expression parser. If unavoidable, strictly validate trusted inputs and isolate execution.",
   [cwe(95), "https://owasp.org/www-community/attacks/Code_Injection"], [A05, A08])
_r("AEG-SRC-002", "Remote content may reach dynamic code execution", SRC_CAT, S.HIGH, F.POTENTIAL, C.HIGH, V.MANUAL,
   "A static data-flow heuristic found remote-response content flowing into eval/exec or an equivalent dynamic-code execution sink. This is a strong remote-loader/backdoor indicator, not proof of malicious intent.",
   "A remote party who controls the fetched content may be able to make the application execute code with its own privileges.",
   "Remove remote code evaluation. Treat network responses strictly as data, verify signed update artifacts, pin trusted origins and review the complete data flow.",
   [cwe(829), cwe(94)], [A08, A05])
_r("AEG-SRC-003", "Potentially unsafe deserialization", SRC_CAT, S.HIGH, F.POTENTIAL, C.MEDIUM, V.MANUAL,
   "The source uses a general-purpose deserialization primitive such as pickle, dill, marshal or yaml.load without an explicit safe loader. Safety depends on whether the input can be influenced by an untrusted party.",
   "Deserializing attacker-controlled data can trigger code execution or unexpected object construction.",
   "Do not deserialize untrusted data with pickle, dill or marshal. Prefer JSON or another data-only format. For YAML, use SafeLoader and validate the resulting schema.",
   [cwe(502), "https://owasp.org/www-community/vulnerabilities/Deserialization_of_untrusted_data"], [A08])
_r("AEG-SRC-004", "Shell command execution requires review", SRC_CAT, S.MEDIUM, F.POTENTIAL, C.MEDIUM, V.MANUAL,
   "The source invokes a shell or launches a process with shell=True. This can be safe for fixed commands, but becomes dangerous when arguments contain user-controlled data.",
   "Improperly constructed commands can cause command injection or allow unintended processes to run.",
   "Prefer subprocess.run with an argument list and shell=False. Validate each argument and avoid passing request parameters into operating-system commands.",
   [cwe(78), "https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html"], [A03, A05])
_r("AEG-SRC-005", "Potential startup or persistence mechanism", SRC_CAT, S.HIGH, F.POTENTIAL, C.MEDIUM, V.MANUAL,
   "The source references an operating-system autorun location or startup registration API. This may be legitimate software behaviour; verify that it is documented, expected and user-visible.",
   "An unauthorized autorun entry can keep unwanted code running after restart or user sign-in.",
   "Remove unexplained autorun registration. Document legitimate startup behaviour, restrict write access and monitor changes to startup locations.",
   [cwe(912), "https://attack.mitre.org/techniques/T1547/"], [A08, A09])
_r("AEG-SRC-006", "Credential-like value embedded in source", SRC_CAT, S.HIGH, F.POTENTIAL, C.MEDIUM, V.MANUAL,
   "A source file contains a string matching a known credential format or a high-entropy secret assignment. Values are redacted and never tested or used.",
   "A committed secret can be copied from source history and may grant access even after the visible value is removed.",
   "Revoke and rotate the credential, remove it from current source and history where appropriate, and load secrets from a managed environment or secret store.",
   [cwe(798), cwe(522)], [A07, A08])
_r("AEG-SRC-007", "Obfuscated data is combined with dynamic execution", SRC_CAT, S.HIGH, F.POTENTIAL, C.MEDIUM, V.MANUAL,
   "The same source file combines encoded-data decoding (for example Base64) with dynamic code execution. This pattern can be used by packers and loaders, but also appears in legitimate tooling.",
   "Obfuscated code is difficult to review and can conceal an unauthorized remote-control or payload-loading path.",
   "Remove unnecessary obfuscation. Reconstruct and review the decoded content in an isolated analysis environment, verify provenance and require code review for executable artifacts.",
   [cwe(656), cwe(506)], [A08])

def get_rule(rule_id: str) -> Rule:
    try:
        return RULES[rule_id]
    except KeyError:
        raise KeyError(f"unknown rule id {rule_id!r}") from None


def make_finding(
    rule_id: str,
    *,
    module: str,
    url: str,
    evidence: list[Evidence] | None = None,
    component: str = "",
    severity: Severity | None = None,
    confidence: Confidence | None = None,
    finding_type: FindingType | None = None,
    verification: Verification | None = None,
    detail: str = "",
    scope: str = "",
    title_suffix: str = "",
) -> Finding:
    """Build a complete finding from the catalogue. ``scope`` controls deduplication granularity."""
    rule = get_rule(rule_id)
    description = rule.description + (f" {detail}" if detail else "")
    return Finding(
        rule_id=rule.id,
        title=rule.title + (f" ({title_suffix})" if title_suffix else ""),
        category=rule.category,
        module=module,
        severity=severity or rule.severity,
        confidence=confidence or rule.confidence,
        finding_type=finding_type or rule.finding_type,
        verification=verification or rule.verification,
        url=clean_text(url, 2048),
        component=clean_text(component, 300),
        description=description,
        impact=rule.impact,
        remediation=rule.remediation,
        evidence=tuple(evidence or ()),
        references=rule.references,
        owasp=rule.owasp,
        fingerprint_scope=clean_text(scope, 2048),
    )
