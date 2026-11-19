"""PDF report (reportlab/platypus). All target-controlled text is escaped and reduced to Latin-1."""
from __future__ import annotations

import contextvars
import re
from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus.doctemplate import LayoutError
from reportlab.platypus import KeepTogether, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from ..models import Finding, ScanResult, Severity
from .common import build_view

_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_SEV_COLOR = {Severity.CRITICAL: "#a40e26", Severity.HIGH: "#cf222e", Severity.MEDIUM: "#bc4c00",
              Severity.LOW: "#9a6700", Severity.INFO: "#0969da"}


# A table cell cannot be split across pages, so one huge value must not be able to break layout. Text limits
# tighten progressively (see render_pdf) if reportlab ever reports a LayoutError.
_LIMIT: contextvars.ContextVar[int] = contextvars.ContextVar("pdf_text_limit", default=2000)
LIMIT_STEPS = (2000, 600, 150)


def safe(text: object, limit: int | None = None) -> str:
    """Escape for reportlab's XML-ish Paragraph markup, drop glyphs Helvetica cannot render, cap the length."""
    limit = limit or _LIMIT.get()
    s = _CTRL.sub(" ", str(text))
    if len(s) > limit:
        s = s[: limit - 22] + " ...[truncated in PDF]"
    s = s.encode("latin-1", "replace").decode("latin-1")
    return escape(s)


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontSize=9, leading=12, wordWrap="CJK")
    return {
        "body": body,
        "small": ParagraphStyle("small", parent=body, fontSize=8, leading=10, textColor=colors.HexColor("#57606a")),
        "h1": ParagraphStyle("h1", parent=base["Title"], fontSize=20, alignment=0, wordWrap="CJK"),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontSize=14, spaceBefore=14, spaceAfter=6, keepWithNext=1),
        "h3": ParagraphStyle("h3", parent=base["Heading3"], fontSize=11, spaceBefore=8, wordWrap="CJK", keepWithNext=1),
        "mono": ParagraphStyle("mono", parent=body, fontName="Courier", fontSize=8, leading=10),
    }


def _kv_table(rows: list[tuple[str, str]], st: dict[str, ParagraphStyle], widths=(42 * mm, 128 * mm)) -> Table:
    data = [[Paragraph(f"<b>{safe(k)}</b>", st["body"]), Paragraph(safe(v).replace("\n", "<br/>"), st["body"])] for k, v in rows]
    t = Table(data, colWidths=list(widths))
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d0d7de")),
                           ("VALIGN", (0, 0), (-1, -1), "TOP"),
                           ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f6f8fa"))]))
    return t


def _finding(f: Finding, st: dict[str, ParagraphStyle]) -> KeepTogether:
    col = _SEV_COLOR[f.severity]
    head = Paragraph(f'<font color="{col}"><b>[{f.severity.value.upper()}]</b></font> {safe(f.title)}', st["h3"])
    meta = (f"{f.id} ({f.rule_id}) | confidence: {f.confidence.value} | "
            f"{f.finding_type.value.replace('_', ' ')} | "
            f"{'confirmed' if f.verification.value == 'confirmed' else 'requires manual verification'}")
    rows = [("Finding ID / type", meta), ("Category", f"{f.category} ({f.module})"),
            ("Affected URL", f.url + (f"  (also: {', '.join(f.affected_urls[:5])})" if f.affected_urls else "")),
            ("Explanation", f.description), ("Potential impact", f.impact), ("Remediation", f.remediation),
            ("OWASP", "; ".join(f.owasp)), ("References", "\n".join(f.references))]
    if f.component:
        rows.insert(3, ("Component", f.component))
    ev_rows = [[Paragraph(safe(e.label, 100), st["small"]), Paragraph(safe(e.value), st["mono"])] for e in f.evidence]
    flow: list = [head, _kv_table(rows, st)]
    if ev_rows:
        et = Table(ev_rows, colWidths=[42 * mm, 128 * mm])
        et.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#d0d7de")),
                                ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        flow += [Spacer(1, 3), Paragraph("<b>Evidence</b>", st["small"]), et]
    flow.append(Spacer(1, 6))
    return KeepTogether(flow)


def _render(result: ScanResult) -> bytes:
    v = build_view(result)
    a = v["assessment"]
    st = _styles()
    buf = BytesIO()

    def footer(canvas, doc):  # noqa: ANN001
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(colors.HexColor("#57606a"))
        canvas.drawString(18 * mm, 10 * mm, safe(f"Aegis {v['tool']['version']} | scan {result.scan_id} | {result.target}")[:110])
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm,
                            bottomMargin=18 * mm, title=f"Aegis report - {result.target}"[:120], author="Aegis")
    s: list = [Paragraph("Aegis Web Security Assessment Report", st["h1"]),
               Paragraph(safe(result.target), st["h3"]),
               Paragraph(safe(f"Scan {result.scan_id} | {result.started_at:%Y-%m-%d %H:%M} - {result.finished_at:%H:%M} UTC | "
                              f"Status: {v['status_label']}" + (" | LAB MODE" if result.lab_mode else "")), st["small"]),
               Paragraph("Executive summary", st["h2"]), Paragraph(safe(v["summary"]), st["body"]),
               Paragraph("Overall security assessment", st["h2"]),
               Paragraph(f"<b>{safe(a.headline)}</b>", st["body"])]
    s += [Paragraph("&bull; " + safe(x), st["body"]) for x in a.rationale]
    if a.gaps:
        s.append(Paragraph("<b>Why the assessment is incomplete:</b>", st["body"]))
        s += [Paragraph("&bull; " + safe(x), st["body"]) for x in a.gaps]
    s.append(Paragraph("This is a qualitative category, not a score, and is not a guarantee of security.", st["small"]))

    counts = [[sev.value.capitalize() for sev in Severity], [str(a.by_severity[sev.value]) for sev in Severity]]
    ct = Table(counts, colWidths=[34 * mm] * 5)
    ct.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#d0d7de")), ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold")]))
    s += [Spacer(1, 6), ct, Paragraph("Scan details", st["h2"]), _kv_table([
        ("Authorization", f"{result.authorization['method']} - {result.authorization['domain']} (verified {result.authorization['verified_at']})"),
        ("Started / finished", f"{result.started_at.isoformat(timespec='seconds')} / {result.finished_at.isoformat(timespec='seconds')}"),
        ("Requests sent", f"{result.stats.get('requests_sent')} (pages {result.stats.get('pages_fetched')}, scripts {result.stats.get('scripts_fetched')}, "
                          f"fetch errors {result.stats.get('fetch_errors')})"),
        *([("Error", result.error)] if result.error else [])], st)]

    s.append(Paragraph("Findings", st["h2"]))
    if not result.findings:
        s.append(Paragraph("No findings were recorded by the checks that ran.", st["body"]))
    for sev, items in v["grouped"]:
        if items:
            s.append(Paragraph(f'<font color="{_SEV_COLOR[sev]}">{sev.value.capitalize()} ({len(items)})</font>', st["h2"]))
            s += [_finding(f, st) for f in items]

    s += [PageBreak(), Paragraph("Checks not completed or requiring manual assessment", st["h2"])]
    rows = [[Paragraph("<b>Check</b>", st["body"]), Paragraph("<b>Status</b>", st["body"]), Paragraph("<b>Detail</b>", st["body"])]]
    rows += [[Paragraph(safe(c.name), st["body"]), Paragraph(safe(c.status.value.replace("_", " ")), st["body"]),
              Paragraph(safe(c.detail), st["small"])] for c in v["not_done"]]
    t = Table(rows, colWidths=[48 * mm, 30 * mm, 92 * mm], repeatRows=1)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#d0d7de")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    s.append(t)

    s.append(Paragraph(f"OWASP Top 10 coverage ({safe(v['owasp_edition'])})", st["h2"]))
    rows = [[Paragraph(f"<b>{h}</b>", st["body"]) for h in ("Category", "Coverage", "Findings", "Notes")]]
    rows += [[Paragraph(safe(c["category"]), st["body"]), Paragraph(safe(c["coverage"]), st["small"]),
              Paragraph(str(c["findings"]), st["body"]), Paragraph(safe(c["note"]), st["small"])] for c in v["coverage"]]
    t = Table(rows, colWidths=[40 * mm, 34 * mm, 14 * mm, 82 * mm], repeatRows=1)
    t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#d0d7de")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    s.append(t)

    s.append(Paragraph("Coverage limitations", st["h2"]))
    s += [Paragraph("&bull; " + safe(x), st["body"]) for x in result.limitations]
    s.append(Paragraph("Scoring methodology", st["h2"]))
    s += [Paragraph("&bull; " + safe(x), st["body"]) for x in v["methodology"]]
    s += [Spacer(1, 4), _kv_table([(sev.value, d) for sev, d in v["severity_definitions"]], st)]
    s.append(Paragraph("Scan configuration", st["h2"]))
    s.append(_kv_table([(k, str(val)) for k, val in result.config.items()], st))
    doc.build(s, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()


def render_pdf(result: ScanResult) -> bytes:
    last: LayoutError | None = None
    for limit in LIMIT_STEPS:
        token = _LIMIT.set(limit)
        try:
            return _render(result)
        except LayoutError as exc:       # hostile/huge content: degrade formatting, never lose the report
            last = exc
        finally:
            _LIMIT.reset(token)
    assert last is not None
    raise last
