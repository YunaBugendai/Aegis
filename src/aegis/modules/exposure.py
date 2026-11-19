"""Information exposure: well-known sensitive files, directory listings, public metadata.

False-positive control is the design centre of this module:
  * a hit requires the *content* to match the expected file format (HTML error pages / SPA catch-alls fail);
  * a baseline request for a random non-existent path detects "200 for everything" servers;
  * secrets found in files are redacted before they reach any report;
  * large files are never downloaded (hard 4 KB / 64 KB read caps; the connection is closed at the cap).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets as _secrets
from collections.abc import Callable
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from ..context import ScanContext
from ..errors import HttpError, RequestBudgetExceeded, ScanCancelled, ScopeViolation, SSRFBlocked
from ..httpclient import HttpResponse
from ..models import CheckStatus, Evidence, Severity, redact
from ..secrets_scan import SECRET_KEY_NAME, looks_like_real_value, parse_env
from ._util import ev
from .base import DetectionModule, register

_LISTING = re.compile(
    r"(?is)(<title>\s*Index of\s+/|<h1>\s*Index of\s+/|Directory listing for\s+/|\[To Parent Directory\]|"
    r"<a href=\"\?C=N;O=D\">)")
_SENSITIVE_ROBOTS = re.compile(r"(?i)(admin|backup|private|secret|config|\.git|\.env|database|dump|internal|staging|tmp|passwd|sql)")
_LISTING_DIRS = ("/uploads/", "/backup/", "/backups/", "/logs/", "/files/", "/tmp/")
_SQL = re.compile(rb"(?i)(CREATE TABLE|INSERT INTO|DROP TABLE|-- MySQL dump|PostgreSQL database dump|SQLite format 3)")
_ARCHIVE_MAGIC = (b"PK\x03\x04", b"\x1f\x8b", b"Rar!", b"7z\xbc\xaf\x27\x1c", b"BZh")


@dataclass
class Hit:
    evidence: list[Evidence] = field(default_factory=list)
    severity: Severity | None = None
    detail: str = ""


Validator = Callable[[HttpResponse, str], "Hit | None"]


def _base_ev(resp: HttpResponse) -> list[Evidence]:
    return [ev("URL", resp.url), ev("HTTP status", resp.status), ev("Content-Type", resp.content_type or "(none)")]


def _is_html(resp: HttpResponse, text: str) -> bool:
    return "html" in resp.content_type or text.lstrip()[:1] == "<"


def _json(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return None


def _secret_key_hits(obj, depth: int = 0) -> list[str]:
    out: list[str] = []
    if depth > 4:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, str) and SECRET_KEY_NAME.search(str(k)) and looks_like_real_value(v):
                out.append(str(k))
            else:
                out.extend(_secret_key_hits(v, depth + 1))
    elif isinstance(obj, list):
        for v in obj[:50]:
            out.extend(_secret_key_hits(v, depth + 1))
    return out


# ------------------------------------------------------------------------------------ validators
def v_git_head(r: HttpResponse, t: str) -> Hit | None:
    if not _is_html(r, t) and re.match(r"^(ref:\s*refs/\S+|[0-9a-f]{40})\s*$", t.strip()):
        return Hit(_base_ev(r) + [ev("Matched", "git HEAD format"), ev("Content", t.strip()[:60])])
    return None


def v_git_config(r: HttpResponse, t: str) -> Hit | None:
    if not _is_html(r, t) and "[core]" in t:
        return Hit(_base_ev(r) + [ev("Matched", "git config section [core]")])
    return None


def v_svn_entries(r: HttpResponse, t: str) -> Hit | None:
    if not _is_html(r, t) and re.match(r"^\d{1,2}\n", t) and "dir" in t[:300]:
        return Hit(_base_ev(r) + [ev("Matched", "Subversion entries format")])
    return None


def v_sqlite(r: HttpResponse, t: str) -> Hit | None:
    return Hit(_base_ev(r) + [ev("Matched", "SQLite database header (Subversion wc.db)")]) if r.body.startswith(b"SQLite format 3\x00") else None


def v_env(r: HttpResponse, t: str) -> Hit | None:
    if _is_html(r, t):
        return None
    entries = parse_env(t)
    if not entries:
        return None
    secret_keys = [k for k, v in entries if SECRET_KEY_NAME.search(k) and v]
    e = _base_ev(r) + [ev("Matched", f"{len(entries)} KEY=VALUE line(s)"),
                       ev("Variable names", ", ".join(k for k, _ in entries[:10]))]
    if secret_keys:
        e.append(ev("Secret-looking variables (values redacted)",
                    ", ".join(f"{k}={redact(dict(entries)[k])}" for k in secret_keys[:5])))
    return Hit(e, Severity.CRITICAL if secret_keys else Severity.HIGH)


def v_json_config(r: HttpResponse, t: str) -> Hit | None:
    keys = _secret_key_hits(_json(t))
    return Hit(_base_ev(r) + [ev("Secret-looking keys (values withheld)", ", ".join(keys[:8]))], Severity.HIGH) if keys else None


def v_yaml_config(r: HttpResponse, t: str) -> Hit | None:
    if _is_html(r, t):
        return None
    keys = [m.group(1) for m in re.finditer(r"(?m)^\s*([\w.-]*)\s*:\s*([^\s#]+)\s*$", t)
            if SECRET_KEY_NAME.search(m.group(1)) and looks_like_real_value(m.group(2))]
    return Hit(_base_ev(r) + [ev("Secret-looking keys (values withheld)", ", ".join(keys[:8]))], Severity.HIGH) if keys else None


def v_php_backup(r: HttpResponse, t: str) -> Hit | None:
    if "<?php" not in t:
        return None
    m = re.search(r"(?i)define\(\s*['\"]DB_PASSWORD['\"]\s*,\s*['\"]([^'\"]+)['\"]", t)
    e = _base_ev(r) + [ev("Matched", "PHP source served as text")]
    if m:
        e.append(ev("DB_PASSWORD", redact(m.group(1))))
    return Hit(e, Severity.CRITICAL if m else Severity.HIGH)


def v_backup(r: HttpResponse, t: str) -> Hit | None:
    head = r.body[:4096]
    if any(head.startswith(m) for m in _ARCHIVE_MAGIC):
        kind = "archive signature"
    elif not _is_html(r, t) and _SQL.search(head):
        kind = "SQL dump content"
    else:
        return None
    return Hit(_base_ev(r) + [ev("Matched", kind), ev("Bytes inspected", len(head))])


def v_htaccess(r: HttpResponse, t: str) -> Hit | None:
    if not _is_html(r, t) and re.search(r"(?im)^\s*(RewriteEngine|RewriteRule|AuthType|AuthUserFile|Require|Options|SetEnv|php_value|Header)\b", t):
        return Hit(_base_ev(r) + [ev("Matched", "Apache directives")])
    return None


def v_htpasswd(r: HttpResponse, t: str) -> Hit | None:
    m = re.search(r"(?m)^([^:\s]{1,40}):(\$apr1\$|\$2[aby]\$|\{SHA\}|\$5\$|\$6\$|[A-Za-z0-9./]{13}$)", t)
    if not _is_html(r, t) and m:
        return Hit(_base_ev(r) + [ev("Matched", f"password hash entry for user '{m.group(1)}' (hash redacted)")], Severity.HIGH)
    return None


def v_webconfig(r: HttpResponse, t: str) -> Hit | None:
    return Hit(_base_ev(r) + [ev("Matched", "<configuration> root element")]) if "<configuration" in t and "xml" in r.content_type + t[:50] else None


def v_ds_store(r: HttpResponse, t: str) -> Hit | None:
    return Hit(_base_ev(r) + [ev("Matched", "macOS .DS_Store header")]) if r.body.startswith(b"\x00\x00\x00\x01Bud1") else None


def v_idea(r: HttpResponse, t: str) -> Hit | None:
    return Hit(_base_ev(r) + [ev("Matched", "JetBrains project XML")]) if re.match(r"\s*(<\?xml[^>]*>\s*)?<project\b", t) else None


def v_vscode(r: HttpResponse, t: str) -> Hit | None:
    d = _json(t)
    # VS Code settings use dotted keys ("editor.tabSize") or "[language]" blocks; a bare {} or generic JSON is not enough.
    if isinstance(d, dict) and "html" not in r.content_type and any("." in k or k.startswith("[") for k in d):
        return Hit(_base_ev(r) + [ev("Matched", "VS Code settings JSON")])
    return None


def v_dockerfile(r: HttpResponse, t: str) -> Hit | None:
    return Hit(_base_ev(r) + [ev("Matched", "Dockerfile FROM instruction")]) if not _is_html(r, t) and re.search(r"(?m)^\s*FROM\s+\S+", t) else None


def v_compose(r: HttpResponse, t: str) -> Hit | None:
    return Hit(_base_ev(r) + [ev("Matched", "docker-compose structure")]) if not _is_html(r, t) and re.search(r"(?m)^services:\s*$", t) else None


def v_package_json(r: HttpResponse, t: str) -> Hit | None:
    d = _json(t)
    return Hit(_base_ev(r) + [ev("Matched", "npm package manifest")]) if isinstance(d, dict) and "name" in d and ("dependencies" in d or "version" in d) else None


def v_composer_json(r: HttpResponse, t: str) -> Hit | None:
    d = _json(t)
    return Hit(_base_ev(r) + [ev("Matched", "composer manifest")]) if isinstance(d, dict) and ("require" in d or "autoload" in d) else None


def v_composer_lock(r: HttpResponse, t: str) -> Hit | None:
    d = _json(t)
    return Hit(_base_ev(r) + [ev("Matched", "composer lock file")]) if isinstance(d, dict) and "packages" in d else None


def v_phpinfo(r: HttpResponse, t: str) -> Hit | None:
    return Hit(_base_ev(r) + [ev("Matched", "phpinfo() output")]) if "PHP Version" in t and "phpinfo" in t.lower() else None


def v_server_status(r: HttpResponse, t: str) -> Hit | None:
    return Hit(_base_ev(r) + [ev("Matched", "Apache server-status page")]) if "Apache Server Status" in t else None


def v_server_info(r: HttpResponse, t: str) -> Hit | None:
    return Hit(_base_ev(r) + [ev("Matched", "Apache server-info page")]) if "Apache Server Information" in t else None


def v_actuator_env(r: HttpResponse, t: str) -> Hit | None:
    d = _json(t)
    return Hit(_base_ev(r) + [ev("Matched", "Spring Boot /actuator/env (values not recorded)")], Severity.HIGH) if isinstance(d, dict) and ("propertySources" in d or "activeProfiles" in d) else None


def v_actuator_root(r: HttpResponse, t: str) -> Hit | None:
    d = _json(t)
    return Hit(_base_ev(r) + [ev("Matched", "Spring Boot actuator index")]) if isinstance(d, dict) and "_links" in d else None


def v_openapi(r: HttpResponse, t: str) -> Hit | None:
    d = _json(t)
    if isinstance(d, dict) and ("swagger" in d or "openapi" in d):
        n = len(d.get("paths", {})) if isinstance(d.get("paths"), dict) else 0
        return Hit(_base_ev(r) + [ev("Matched", f"OpenAPI/Swagger document ({n} path(s))")])
    return None


def v_crossdomain(r: HttpResponse, t: str) -> Hit | None:
    return Hit(_base_ev(r) + [ev("Matched", 'allow-access-from domain="*"')]) if re.search(r"<allow-access-from\s+domain=\"\*\"", t) else None


def v_clientaccess(r: HttpResponse, t: str) -> Hit | None:
    return Hit(_base_ev(r) + [ev("Matched", 'domain uri="*"')]) if re.search(r"<domain\s+uri=\"\*\"", t) else None


@dataclass(frozen=True)
class Probe:
    path: str
    rule: str
    validate: Validator
    max_bytes: int = 65_536


PROBES: tuple[Probe, ...] = (
    Probe("/.git/HEAD", "AEG-EXP-001", v_git_head, 2048),
    Probe("/.git/config", "AEG-EXP-001", v_git_config, 8192),
    Probe("/.svn/entries", "AEG-EXP-001", v_svn_entries, 8192),
    Probe("/.svn/wc.db", "AEG-EXP-001", v_sqlite, 512),
    Probe("/.env", "AEG-EXP-002", v_env, 16_384),
    Probe("/.env.local", "AEG-EXP-002", v_env, 16_384),
    Probe("/.env.production", "AEG-EXP-002", v_env, 16_384),
    Probe("/config.json", "AEG-EXP-002", v_json_config, 32_768),
    Probe("/config.yml", "AEG-EXP-002", v_yaml_config, 16_384),
    Probe("/wp-config.php.bak", "AEG-EXP-002", v_php_backup, 16_384),
    Probe("/wp-config.php~", "AEG-EXP-002", v_php_backup, 16_384),
    Probe("/backup.zip", "AEG-EXP-003", v_backup, 4096),
    Probe("/backup.tar.gz", "AEG-EXP-003", v_backup, 4096),
    Probe("/backup.sql", "AEG-EXP-003", v_backup, 4096),
    Probe("/db.sql", "AEG-EXP-003", v_backup, 4096),
    Probe("/dump.sql", "AEG-EXP-003", v_backup, 4096),
    Probe("/database.sql", "AEG-EXP-003", v_backup, 4096),
    Probe("/site.zip", "AEG-EXP-003", v_backup, 4096),
    Probe("/www.zip", "AEG-EXP-003", v_backup, 4096),
    Probe("/.htaccess", "AEG-EXP-006", v_htaccess, 16_384),
    Probe("/.htpasswd", "AEG-EXP-006", v_htpasswd, 8192),
    Probe("/web.config", "AEG-EXP-006", v_webconfig, 16_384),
    Probe("/.DS_Store", "AEG-EXP-007", v_ds_store, 512),
    Probe("/.idea/workspace.xml", "AEG-EXP-007", v_idea, 4096),
    Probe("/.vscode/settings.json", "AEG-EXP-007", v_vscode, 8192),
    Probe("/Dockerfile", "AEG-EXP-007", v_dockerfile, 8192),
    Probe("/docker-compose.yml", "AEG-EXP-007", v_compose, 16_384),
    Probe("/package.json", "AEG-EXP-008", v_package_json, 32_768),
    Probe("/composer.json", "AEG-EXP-008", v_composer_json, 32_768),
    Probe("/composer.lock", "AEG-EXP-008", v_composer_lock, 32_768),
    Probe("/phpinfo.php", "AEG-EXP-005", v_phpinfo, 65_536),
    Probe("/info.php", "AEG-EXP-005", v_phpinfo, 65_536),
    Probe("/server-status", "AEG-EXP-005", v_server_status, 32_768),
    Probe("/server-info", "AEG-EXP-005", v_server_info, 32_768),
    Probe("/actuator/env", "AEG-EXP-005", v_actuator_env, 32_768),
    Probe("/actuator", "AEG-EXP-005", v_actuator_root, 8192),
    Probe("/swagger.json", "AEG-EXP-009", v_openapi, 65_536),
    Probe("/openapi.json", "AEG-EXP-009", v_openapi, 65_536),
    Probe("/v2/api-docs", "AEG-EXP-009", v_openapi, 65_536),
    Probe("/crossdomain.xml", "AEG-EXP-010", v_crossdomain, 8192),
    Probe("/clientaccesspolicy.xml", "AEG-EXP-010", v_clientaccess, 8192),
)


@register
class ExposureModule(DetectionModule):
    id = "exposure"
    name = "Information exposure"
    description = "Sensitive well-known files, directory listings and public metadata, validated by content."
    order = 70

    async def run(self, ctx: ScanContext) -> None:
        self._listing_pages(ctx)
        self._robots(ctx)
        if not ctx.config.probe_well_known_paths:
            self.check(ctx, "exposure.probes", "Well-known sensitive paths", CheckStatus.SKIPPED, "disabled by configuration")
            return
        baseline = await self._baseline(ctx)
        results = await asyncio.gather(*(self._probe(ctx, p, baseline) for p in PROBES), return_exceptions=True)
        for r in results:
            if isinstance(r, (ScanCancelled, RequestBudgetExceeded)):
                raise r
        failed = sum(1 for r in results if isinstance(r, Exception) or r == "error")
        await self._listing_probes(ctx, baseline)
        await self._security_txt(ctx)
        soft = baseline is not None and baseline[0] == 200
        self.check(ctx, "exposure.probes", "Well-known sensitive paths",
                   CheckStatus.PARTIAL if failed else CheckStatus.COMPLETED,
                   f"{len(PROBES)} path(s) probed, {failed} request error(s)"
                   + ("; server answers 200 for unknown paths, so results rely on content signatures" if soft else ""))

    # ------------------------------------------------------------------------------------------
    async def _get(self, ctx: ScanContext, path: str, max_bytes: int) -> HttpResponse | None:
        try:
            r = await ctx.client.request("GET", ctx.target.url_for(path), max_bytes=max_bytes)
        except (ScanCancelled, RequestBudgetExceeded):
            raise
        except (HttpError, ScopeViolation, SSRFBlocked) as exc:
            ctx.fetch_errors.append((path, str(exc)))
            return None
        ctx.responses.append(r)
        return r

    async def _baseline(self, ctx: ScanContext) -> tuple[int, str] | None:
        r = await self._get(ctx, f"/aegis-nonexistent-{_secrets.token_hex(6)}", 65_536)
        return (r.status, hashlib.sha256(r.body).hexdigest()) if r else None

    async def _probe(self, ctx: ScanContext, probe: Probe, baseline: tuple[int, str] | None) -> str:
        r = await self._get(ctx, probe.path, probe.max_bytes)
        if r is None:
            return "error"
        if r.status not in (200, 206):
            return "miss"
        if baseline and baseline[0] == 200 and hashlib.sha256(r.body).hexdigest() == baseline[1]:
            return "soft404"
        hit = probe.validate(r, r.text)
        if hit is None:
            return "miss"
        self.find(ctx, probe.rule, r.url, component=probe.path, scope=r.url, evidence=hit.evidence,
                  severity=hit.severity, detail=hit.detail)
        return "hit"

    # ------------------------------------------------------------------------------------------
    def _listing_pages(self, ctx: ScanContext) -> None:
        for p in ctx.html_pages():
            if _LISTING.search(p.text[:20_000]):
                self._listing(ctx, p.response)

    def _listing(self, ctx: ScanContext, r: HttpResponse) -> None:
        self.find(ctx, "AEG-EXP-004", r.url, scope=r.url, component=urlsplit(r.url).path or "/",
                  evidence=_base_ev(r) + [ev("Matched", "automatic directory index markup")])

    async def _listing_probes(self, ctx: ScanContext, baseline: tuple[int, str] | None) -> None:
        known = {p.url for p in ctx.pages}
        for d in _LISTING_DIRS:
            r = await self._get(ctx, d, 20_000)
            if r is None or r.status != 200 or r.url in known:
                continue
            if baseline and baseline[0] == 200 and hashlib.sha256(r.body).hexdigest() == baseline[1]:
                continue
            if _LISTING.search(r.text):
                self._listing(ctx, r)

    def _robots(self, ctx: ScanContext) -> None:
        text = ctx.robots_text
        if not text:
            return
        paths = [m.group(1).strip() for m in re.finditer(r"(?im)^\s*Disallow:\s*(\S+)", text)]
        sens = [p for p in paths if _SENSITIVE_ROBOTS.search(p)]
        if sens:
            self.find(ctx, "AEG-EXP-011", ctx.target.url_for("/robots.txt"), scope=ctx.target.origin,
                      evidence=[ev("Disallow entries", ", ".join(sens[:8])), ev("Note", "these paths were not requested")])

    async def _security_txt(self, ctx: ScanContext) -> None:
        for path in ("/.well-known/security.txt", "/security.txt"):
            r = await self._get(ctx, path, 8192)
            if r and r.status == 200 and "html" not in r.content_type and "contact:" in r.text.lower():
                return
        self.find(ctx, "AEG-EXP-012", ctx.target.url_for("/.well-known/security.txt"), scope=ctx.target.origin,
                  evidence=[ev("Checked", "/.well-known/security.txt and /security.txt")])
