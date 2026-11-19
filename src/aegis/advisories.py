"""Tiny built-in snapshot of well-known client-side library advisories and end-of-life dates.

This is deliberately small and hand-curated. It is NOT a vulnerability database: use a real SCA tool
(npm audit, OSV-Scanner, Dependabot) for complete coverage. Each entry cites its CVE so it can be verified.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .models import Severity

Version = tuple[int, int, int]


def parse_version(v: str) -> Version:
    nums = [int(x) for x in re.findall(r"\d+", v)[:3]]
    nums += [0] * (3 - len(nums))
    return nums[0], nums[1], nums[2]


@dataclass(frozen=True)
class Advisory:
    lib: str
    ids: tuple[str, ...]
    ranges: tuple[tuple[str, str], ...]     # (introduced inclusive, fixed exclusive)
    severity: Severity
    summary: str

    def affects(self, version: str) -> bool:
        v = parse_version(version)
        return any(parse_version(a) <= v < parse_version(b) for a, b in self.ranges)

    def fixed_in(self, version: str) -> str:
        v = parse_version(version)
        for a, b in self.ranges:
            if parse_version(a) <= v < parse_version(b):
                return b
        return "?"


ADVISORIES: tuple[Advisory, ...] = (
    Advisory("jquery", ("CVE-2012-6708",), (("0.0.0", "1.9.0"),), Severity.MEDIUM,
             "selector-based XSS via location.hash"),
    Advisory("jquery", ("CVE-2015-9251",), (("0.0.0", "3.0.0"),), Severity.MEDIUM,
             "XSS when a cross-domain Ajax response with text/javascript is auto-evaluated"),
    Advisory("jquery", ("CVE-2019-11358",), (("0.0.0", "3.4.0"),), Severity.MEDIUM,
             "prototype pollution through jQuery.extend(true, ...)"),
    Advisory("jquery", ("CVE-2020-11022", "CVE-2020-11023"), (("1.2.0", "3.5.0"),), Severity.MEDIUM,
             "XSS when untrusted HTML is passed to DOM manipulation methods"),
    Advisory("jquery-ui", ("CVE-2021-41182", "CVE-2021-41183", "CVE-2021-41184"), (("0.0.0", "1.13.0"),),
             Severity.MEDIUM, "XSS in datepicker/position options"),
    Advisory("bootstrap", ("CVE-2019-8331",), (("0.0.0", "3.4.1"), ("4.0.0", "4.3.1")), Severity.MEDIUM,
             "XSS in tooltip/popover data-template"),
    Advisory("angular", ("CVE-2020-7676",), (("0.0.0", "1.8.0"),), Severity.MEDIUM,
             "XSS via unsanitised <option> content (AngularJS)"),
    Advisory("lodash", ("CVE-2019-10744",), (("0.0.0", "4.17.12"),), Severity.HIGH,
             "prototype pollution in defaultsDeep"),
    Advisory("lodash", ("CVE-2020-8203",), (("0.0.0", "4.17.19"),), Severity.HIGH,
             "prototype pollution in zipObjectDeep"),
    Advisory("lodash", ("CVE-2020-28500", "CVE-2021-23337"), (("0.0.0", "4.17.21"),), Severity.MEDIUM,
             "ReDoS and template command injection"),
    Advisory("moment", ("CVE-2022-31129",), (("2.18.0", "2.29.4"),), Severity.MEDIUM,
             "ReDoS when parsing very long date strings"),
)

# lib -> (predicate on major version, EOL date, label)
EOL = {
    "angular": (lambda major: major == 1, "2021-12-31", "AngularJS 1.x"),
    "vue": (lambda major: major == 2, "2023-12-31", "Vue 2.x"),
}

LIB_NORMALISE = {"jqueryui": "jquery-ui"}
_URL_LIB = re.compile(
    r"(?i)(?P<lib>jquery-ui|jqueryui|jquery|bootstrap|angular|lodash|moment|vue)(?:\.js)?[.\-@/_]v?(?P<ver>\d+\.\d+(?:\.\d+)?)")
_BANNERS = (
    ("jquery-ui", re.compile(r"jQuery UI\s*-?\s*v(\d+\.\d+\.\d+)")),
    ("jquery", re.compile(r"jQuery(?: JavaScript Library)?\s+v(\d+\.\d+\.\d+)")),
    ("bootstrap", re.compile(r"Bootstrap\s+v(\d+\.\d+\.\d+)")),
    ("angular", re.compile(r"AngularJS\s+v(\d+\.\d+\.\d+)")),
    ("lodash", re.compile(r"(?i)lodash\s+v?(\d+\.\d+\.\d+)")),
    ("moment", re.compile(r"(?i)moment\.js[\s\S]{0,80}?version\s*:\s*(\d+\.\d+\.\d+)")),
    ("vue", re.compile(r"Vue\.js\s+v(\d+\.\d+\.\d+)")),
)


def libs_from_url(url_path: str) -> list[tuple[str, str]]:
    found = []
    for m in _URL_LIB.finditer(url_path):
        lib = m.group("lib").lower()
        found.append((LIB_NORMALISE.get(lib, lib), m.group("ver")))
    return found


def libs_from_banner(js_text: str) -> list[tuple[str, str]]:
    head = js_text[:4000]
    return [(lib, m.group(1)) for lib, rx in _BANNERS if (m := rx.search(head))]


def advisories_for(lib: str, version: str) -> list[Advisory]:
    return [a for a in ADVISORIES if a.lib == lib and a.affects(version)]


def eol_for(lib: str, version: str) -> tuple[str, str] | None:
    entry = EOL.get(lib)
    if entry and entry[0](parse_version(version)[0]):
        return entry[2], entry[1]
    return None
