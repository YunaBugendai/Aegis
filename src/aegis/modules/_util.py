"""Helpers shared by detection modules."""
from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..models import Evidence

_SESSION = re.compile(
    r"(?i)(sess(?:ion)?(?:id)?|jsessionid|phpsessid|aspsessionid"
    r"|(?:^|[_\-.])(?:sid|auth|token|jwt|login|remember|identity|access_token|refresh_token)(?:$|[_\-.]))"
)
_CSRF = re.compile(r"(?i)csrf|xsrf")


def is_session_like(cookie_name: str) -> bool:
    """Name-based heuristic. CSRF cookies are excluded: they must usually be readable by scripts."""
    return bool(_SESSION.search(cookie_name)) and not _CSRF.search(cookie_name)


def origin_of(url: str) -> str:
    p = urlsplit(url)
    return f"{p.scheme}://{p.netloc}"


def ev(label: str, value: object, limit: int = 300) -> Evidence:
    return Evidence.of(label, value, limit)
