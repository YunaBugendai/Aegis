"""Page model and a tolerant HTML extractor (stdlib parser; never executes anything)."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from html.parser import HTMLParser

from .httpclient import HttpResponse

MAX_INLINE_SCRIPT_BYTES = 300_000
_SCRIPT_TYPES_OK = {"", "text/javascript", "application/javascript", "module", "text/ecmascript",
                    "application/x-javascript"}
_REFRESH = re.compile(r"url\s*=\s*['\"]?([^'\";]+)", re.I)


@dataclass(frozen=True)
class ScriptRef:
    src: str
    integrity: str | None
    crossorigin: str | None


@dataclass(frozen=True)
class SheetRef:
    href: str
    integrity: str | None


@dataclass(frozen=True)
class ResourceRef:
    tag: str
    url: str


@dataclass(frozen=True)
class IframeRef:
    src: str
    sandbox: bool


@dataclass
class FormInfo:
    action: str
    method: str
    inputs: list[tuple[str, str]] = field(default_factory=list)

    @property
    def has_password(self) -> bool:
        return any(t == "password" for t, _ in self.inputs)


@dataclass
class HtmlInfo:
    links: list[str] = field(default_factory=list)
    scripts: list[ScriptRef] = field(default_factory=list)
    sheets: list[SheetRef] = field(default_factory=list)
    resources: list[ResourceRef] = field(default_factory=list)
    iframes: list[IframeRef] = field(default_factory=list)
    forms: list[FormInfo] = field(default_factory=list)
    inline_scripts: list[str] = field(default_factory=list)
    base_href: str | None = None
    meta_csp: str | None = None
    meta_referrer: str | None = None
    meta_refresh: list[str] = field(default_factory=list)
    has_password_input: bool = False
    parse_error: str | None = None


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.info = HtmlInfo()
        self._script_src: str | None = None
        self._script_type = ""
        self._buf: list[str] = []
        self._in_script = False
        self._inline_bytes = 0
        self._form: FormInfo | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v if v is not None else "") for k, v in attrs}
        i = self.info
        if tag in ("a", "area") and a.get("href"):
            i.links.append(a["href"].strip())
        elif tag == "link":
            rel = a.get("rel", "").lower()
            if "stylesheet" in rel and a.get("href"):
                i.sheets.append(SheetRef(a["href"].strip(), a.get("integrity") or None))
        elif tag == "script":
            self._in_script = True
            self._script_src = a.get("src", "").strip() or None
            self._script_type = a.get("type", "").strip().lower()
            self._buf = []
            if self._script_src:
                i.scripts.append(ScriptRef(self._script_src, a.get("integrity") or None, a.get("crossorigin")))
        elif tag in ("img", "source", "video", "audio", "track", "embed") and a.get("src"):
            i.resources.append(ResourceRef(tag, a["src"].strip()))
        elif tag == "object" and a.get("data"):
            i.resources.append(ResourceRef(tag, a["data"].strip()))
        elif tag == "iframe" and a.get("src"):
            i.iframes.append(IframeRef(a["src"].strip(), "sandbox" in a))
            i.resources.append(ResourceRef(tag, a["src"].strip()))
        elif tag == "form":
            self._form = FormInfo(a.get("action", "").strip(), (a.get("method", "get") or "get").lower())
            i.forms.append(self._form)
        elif tag in ("input", "textarea", "select", "button"):
            kind = (a.get("type", "text") if tag == "input" else tag).lower()
            if kind == "password":
                i.has_password_input = True
            if self._form is not None:
                self._form.inputs.append((kind, a.get("name", "")))
        elif tag == "base" and a.get("href") and i.base_href is None:
            i.base_href = a["href"].strip()
        elif tag == "meta":
            he = a.get("http-equiv", "").lower()
            if he == "content-security-policy":
                i.meta_csp = a.get("content", "")
            elif he == "refresh":
                m = _REFRESH.search(a.get("content", ""))
                if m:
                    i.meta_refresh.append(m.group(1).strip())
            elif a.get("name", "").lower() == "referrer":
                i.meta_referrer = a.get("content", "")

    def handle_data(self, data: str) -> None:
        if self._in_script and not self._script_src and self._inline_bytes < MAX_INLINE_SCRIPT_BYTES:
            self._buf.append(data)
            self._inline_bytes += len(data)

    def handle_endtag(self, tag: str) -> None:
        if tag == "script" and self._in_script:
            self._in_script = False
            if not self._script_src and self._buf and self._script_type in _SCRIPT_TYPES_OK:
                self.info.inline_scripts.append("".join(self._buf))
            self._buf = []
        elif tag == "form":
            self._form = None


def parse_html(text: str) -> HtmlInfo:
    c = _Collector()
    try:
        c.feed(text)
        c.close()
    except Exception as exc:  # noqa: BLE001 - the parser must never take the scan down
        c.info.parse_error = f"{type(exc).__name__}: {exc}"
    return c.info


@dataclass
class Page:
    url: str
    response: HttpResponse
    kind: str                        # "html" | "js" | "other"
    html: HtmlInfo | None = None
    depth: int = 0
    _text: str | None = field(default=None, repr=False)

    @property
    def text(self) -> str:
        if self._text is None:
            self._text = self.response.text
        return self._text


def looks_like_html(resp: HttpResponse) -> bool:
    ct = resp.content_type
    if "html" in ct:
        return True
    if ct in ("", "text/plain", "application/octet-stream"):
        head = resp.body[:512].lstrip().lower()
        return head.startswith((b"<!doctype html", b"<html", b"<head", b"<body"))
    return False
