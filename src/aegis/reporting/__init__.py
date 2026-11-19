"""Report writers. The engine never imports this package; front-ends call it with a ScanResult."""
from __future__ import annotations

from pathlib import Path

from ..models import ScanResult
from .html_report import render_html
from .json_report import render_json
from .pdf_report import render_pdf

FORMATS = ("html", "json", "pdf")


def write_reports(result: ScanResult, out_dir: Path, formats: tuple[str, ...] = FORMATS) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for fmt in formats:
        if fmt not in FORMATS:
            raise ValueError(f"unknown report format {fmt!r}; choose from {FORMATS}")
        path = out_dir / f"aegis-{result.scan_id}.{fmt}"
        if fmt == "html":
            path.write_text(render_html(result), encoding="utf-8")
        elif fmt == "json":
            path.write_text(render_json(result), encoding="utf-8")
        else:
            path.write_bytes(render_pdf(result))
        try:
            path.chmod(0o600)      # reports describe vulnerabilities: owner-only by default
        except OSError:
            pass
        written[fmt] = path
    return written


__all__ = ["FORMATS", "render_html", "render_json", "render_pdf", "write_reports"]
