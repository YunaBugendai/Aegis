from __future__ import annotations

from jinja2 import Environment, PackageLoader, StrictUndefined

from ..models import ScanResult
from .common import build_view

# autoescape is forced ON for every template: evidence contains text controlled by the scanned site.
_env = Environment(loader=PackageLoader("aegis", "templates"), autoescape=True, undefined=StrictUndefined,
                   trim_blocks=True, lstrip_blocks=True)


def render_html(result: ScanResult) -> str:
    v = build_view(result)
    return _env.get_template("report.html.j2").render(v=v, r=result, a=v["assessment"])
