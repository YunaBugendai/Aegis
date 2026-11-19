"""Fixture web apps. Intentionally vulnerable ones live ONLY here, bound to 127.0.0.1 inside the tests."""
from __future__ import annotations

from .servers import Req

_AWS = "AKIAABCDEFGHIJKLMNOP"
_STRIPE = "sk_live_a1B2c3D4e5F6g7H8i9J0k1L2"
ENV_SECRET = "Sup3rS3cretPass9"

VULN_INDEX = f"""<!doctype html><html><head><title>Vulnerable demo</title>
<script src="/static/jquery-1.12.4.min.js"></script>
<script src="/static/app.js"></script>
<script src="https://cdn.thirdparty.test/lib.js"></script>
<script src="https://cdn.thirdparty.test/ok.js" integrity="sha384-abc" crossorigin="anonymous"></script>
</head><body>
<a href="/login">login</a> <a href="/logout">logout</a> <a href="/admin/">admin</a> <a href="/delete?id=1">delete</a>
<form action="/login" method="post"><input type="text" name="u"><input type="password" name="p"></form>
</body></html>"""

LISTING = """<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1>
<a href="?C=N;O=D">Name</a> <a href="/">Parent Directory</a></body></html>"""


def vulnerable_app(req: Req):
    p = req.path.split("?")[0]
    origin = req.headers.get("origin")
    cors = []
    if origin:
        cors = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
        if req.method == "OPTIONS":
            cors += [("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE"),
                     ("Access-Control-Allow-Headers", req.headers.get("access-control-request-headers", ""))]
    common = [("Server", "Apache/2.2.15 (CentOS)"), ("X-Powered-By", "PHP/5.3.3")] + cors
    html = common + [("Content-Type", "text/html; charset=utf-8")]
    if req.method == "OPTIONS":
        return 204, common, ""
    if p == "/":
        return 200, html + [("Set-Cookie", "PHPSESSID=abc123; Path=/"),
                            ("Set-Cookie", "remember_token=xyz; Domain=demo.test; Max-Age=31536000; Path=/"),
                            ("Set-Cookie", "theme=dark; Path=/")], VULN_INDEX
    if p in ("/login", "/admin/"):
        return 200, html, "<html><body>page</body></html>"
    if p == "/static/jquery-1.12.4.min.js":
        return 200, common + [("Content-Type", "application/javascript")], "/*! jQuery v1.12.4 | (c) jQuery Foundation */\nvar j=1;"
    if p == "/static/app.js":
        return 200, common + [("Content-Type", "application/javascript")], (
            f'var aws="{_AWS}"; var s="{_STRIPE}";\n'
            'document.getElementById("x").innerHTML = location.hash.substring(1);\n//# sourceMappingURL=app.js.map')
    if p == "/static/app.js.map":
        return 200, common + [("Content-Type", "application/json")], \
            '{"version":3,"file":"app.js","sources":["src/app.ts"],"sourcesContent":["secret"],"mappings":""}'
    if p == "/.git/HEAD":
        return 200, common + [("Content-Type", "text/plain")], "ref: refs/heads/main\n"
    if p == "/.env":
        return 200, common + [("Content-Type", "text/plain")], f"APP_NAME=demo\nDB_PASSWORD={ENV_SECRET}\n"
    if p == "/backup.sql":
        return 200, common + [("Content-Type", "application/sql")], "-- MySQL dump 10.13\nCREATE TABLE users (id int);\n"
    if p == "/phpinfo.php":
        return 200, html, "<html><head><title>phpinfo()</title></head><body>PHP Version 5.3.3</body></html>"
    if p == "/uploads/":
        return 200, html, LISTING
    if p == "/robots.txt":
        return 200, common + [("Content-Type", "text/plain")], "User-agent: *\nDisallow: /admin/\nDisallow: /backup/\n"
    if p == "/crossdomain.xml":
        return 200, common + [("Content-Type", "text/xml")], '<cross-domain-policy><allow-access-from domain="*"/></cross-domain-policy>'
    return 404, html, "<html><body>Not Found</body></html>"


HARD_HEADERS = [
    ("Content-Security-Policy", "default-src 'self'; script-src 'self' 'nonce-abc123'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"),
    ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"), ("Permissions-Policy", "geolocation=()"),
    ("Cache-Control", "no-store"),
]
HARD_INDEX = '<!doctype html><html><head><title>ok</title><script src="/app.js" nonce="abc123"></script></head><body><a href="/about">about</a></body></html>'


def hardened_app(req: Req):
    p = req.path.split("?")[0]
    origin = req.headers.get("origin")
    cors = [("Vary", "Origin")]
    if origin == "https://app.test":
        cors += [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
    if req.method == "OPTIONS":
        return 204, cors, ""
    html = HARD_HEADERS + cors + [("Content-Type", "text/html; charset=utf-8")]
    if p == "/":
        return 200, html + [("Set-Cookie", "__Host-sid=abc; Path=/; Secure; HttpOnly; SameSite=Strict")], HARD_INDEX
    if p == "/about":
        return 200, html, "<html><body>about</body></html>"
    if p == "/app.js":
        return 200, HARD_HEADERS + cors + [("Content-Type", "application/javascript")], "console.log('hi');"
    if p == "/.well-known/security.txt":
        return 200, [("Content-Type", "text/plain")], "Contact: mailto:security@example.test\nExpires: 2030-01-01T00:00:00Z\n"
    if p == "/robots.txt":
        return 200, [("Content-Type", "text/plain")], "User-agent: *\nDisallow: /search\n"
    return 404, html, "<html><body>Not Found</body></html>"


def spa_app(req: Req):
    """Single-page app: HTTP 200 + the same HTML shell for EVERY path (the classic scanner false-positive trap)."""
    html = HARD_HEADERS + [("Content-Type", "text/html; charset=utf-8")]
    if req.method == "OPTIONS":
        return 204, [], ""
    return 200, html, '<!doctype html><html><head><title>spa</title></head><body><div id="root"></div></body></html>'
