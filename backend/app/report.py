"""Signed PDF report: charts, heatmap, risk detail, compliance, roadmap, SIEM summary and evidence status.

The Ed25519 signature covers SHA-256 of the *complete* data set behind the report (report-data.json), not just a summary.
`build_package` returns a ZIP with the PDF, the data, the signature and the public key so a recipient can verify it offline.
"""
import hashlib
import io
import json
import time
import zipfile

from reportlab.graphics.shapes import Drawing, Group, Line, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen import canvas as rl_canvas
from reportlab.platypus import CondPageBreak, HRFlowable, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from . import audit, crypto, db, engine, kb, legal_review

INK, MUTED, BRAND = colors.HexColor("#12151c"), colors.HexColor("#5f6878"), colors.HexColor("#2d58e0")
BAND = {"critical": colors.HexColor("#c42a32"), "high": colors.HexColor("#b04a08"), "medium": colors.HexColor("#7f5800"), "low": colors.HexColor("#16764a")}
BAND_FILL = {"critical": colors.HexColor("#f8d9db"), "high": colors.HexColor("#fbe3d0"), "medium": colors.HexColor("#f6e9c4"), "low": colors.HexColor("#d6efe2")}
STATUS = {"met": colors.HexColor("#16764a"), "partial": colors.HexColor("#7f5800"), "gap": colors.HexColor("#c42a32")}
LINE = colors.HexColor("#e3e6ec")


def _collect(conn, author: str) -> dict:
    o = engine.overview(conn)
    org = o["org"]
    levels, tags = engine.get_levels(conn), org["tags"]
    risks = sorted(engine.risk_rows(conn, tags, levels), key=lambda r: -r["live"])
    controls = {c["id"]: c for c in kb.CONTROLS}
    flags = engine.answer_flags(conn)
    chain = audit.verify_chain(conn, full=True)
    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "author": author, "overview": {k: v for k, v in o.items() if k not in ("heatmap", "top_risks", "roadmap_preview")},
        "risks": risks, "compliance": engine.compliance_rows(tags, levels), "roadmap": engine.roadmap(risks, tags, levels),
        "controls": [{"id": cid, "title": controls[cid]["title"], "domain": controls[cid]["domain"], "level": f["raw"], "effective": f["effective"], "no_evidence": f["no_evidence"], "stale": f["stale"]}
                     for cid, f in sorted(flags.items())],
        "alerts": db.rows(conn, "SELECT id, ts, rule, title, severity, tactic, technique, risk_id, status, sim FROM alerts ORDER BY ts DESC LIMIT 30"),
        "incidents": db.rows(conn, "SELECT id, ts_open, ts_close, title, severity, status, personal_data, certin_deadline, certin_reported, dpdp_deadline, dpdp_reported FROM incidents WHERE deleted IS NULL ORDER BY id DESC LIMIT 20"),
        "audit": {"ok": chain["ok"], "entries": chain["count"], "head": chain.get("head")}, "key_fingerprint": crypto.key_fingerprint(),
        "legal_content": {**kb.LEGAL_META, "reviewed_by": legal_review.headline(conn)},
    }


FW = 174 * mm  # the width between the margins; every table and drawing is exactly this wide so the edges line up down the page
PAPER, SOFT = colors.HexColor("#f7f8fa"), colors.HexColor("#eceff4")
STATUS_FILL = {"met": colors.HexColor("#d6efe2"), "partial": colors.HexColor("#f6e9c4"), "gap": colors.HexColor("#f8d9db")}
SEV_NAME = {1: "Low", 2: "Medium", 3: "High", 4: "Critical"}
SEV_BAND = {1: "low", 2: "medium", 3: "high", 4: "critical"}
EFFORT = {1: "Low", 2: "Medium", 3: "High"}


def esc(t) -> str:
    return str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def hexc(c) -> str:
    return "#" + c.hexval()[2:]


def _styles() -> dict:
    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontName="Helvetica", fontSize=9, textColor=INK, leading=13)
    return {
        "title": ParagraphStyle("t", parent=body, fontName="Helvetica-Bold", fontSize=23, leading=27, spaceAfter=3),
        "sub": ParagraphStyle("sub", parent=body, fontSize=11, leading=15, textColor=INK),
        "meta": ParagraphStyle("meta", parent=body, fontSize=8, leading=11, textColor=MUTED),
        "h2": ParagraphStyle("h2", parent=body, fontName="Helvetica-Bold", fontSize=12.5, leading=16, textColor=BRAND, spaceBefore=16, spaceAfter=2, keepWithNext=1),
        "intro": ParagraphStyle("intro", parent=body, fontSize=8.5, leading=12, textColor=MUTED, spaceAfter=7, keepWithNext=1),
        "body": body,
        "cell": ParagraphStyle("c", parent=body, fontSize=8, leading=10.5),
        "cellb": ParagraphStyle("cb", parent=body, fontSize=8, leading=10.5, fontName="Helvetica-Bold"),
        "small": ParagraphStyle("s", parent=body, fontSize=7.5, leading=10, textColor=MUTED),
        "pill": ParagraphStyle("pill", parent=body, fontSize=7.5, leading=9.5, fontName="Helvetica-Bold", alignment=1),
        "mono": ParagraphStyle("mono", parent=body, fontName="Courier", fontSize=8, leading=10.5),
        "monos": ParagraphStyle("monos", parent=body, fontName="Courier", fontSize=7.4, leading=9.6),
        "lab": ParagraphStyle("lab", parent=body, fontName="Helvetica-Bold", fontSize=7.5, leading=10, textColor=MUTED),
    }


def _table(rows, widths, aligns=None, extra=(), valign="TOP", header=True):
    """A table of exactly the widths given. `aligns` is one of L, C, R per column and applies to the header too, so numbers and their titles line up."""
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [("FONT", (0, 0), (-1, -1), "Helvetica", 8), ("TEXTCOLOR", (0, 0), (-1, -1), INK), ("VALIGN", (0, 0), (-1, -1), valign),
             ("LEFTPADDING", (0, 0), (-1, -1), 7), ("RIGHTPADDING", (0, 0), (-1, -1), 7), ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5.5),
             ("LINEBELOW", (0, 0), (-1, -1), 0.4, LINE)]
    if header:
        style += [("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, PAPER]), ("BACKGROUND", (0, 0), (-1, 0), INK), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                  ("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 7.5), ("VALIGN", (0, 0), (-1, 0), "MIDDLE"), ("TOPPADDING", (0, 0), (-1, 0), 6), ("BOTTOMPADDING", (0, 0), (-1, 0), 6)]
    for i, a in enumerate(aligns or []):
        style.append(("ALIGN", (i, 0), (i, -1), {"L": "LEFT", "C": "CENTER", "R": "RIGHT"}[a]))
    t.setStyle(TableStyle(style + list(extra)))
    return t


def _kpis(o, st):
    def card(label, value, sub="", colour=INK, own_line=False):
        return [Paragraph(f'<font size="7" color="{hexc(MUTED)}"><b>{esc(label.upper())}</b></font>', st["cell"]),
                Paragraph(f'<font size="19" color="{hexc(colour)}"><b>{value}</b></font>{(("<br/>" if own_line else " ") + f"<font size=7.5 color={chr(34)}{hexc(MUTED)}{chr(34)}>{sub}</font>") if sub else ""}', st["body"])]
    band = engine.band((100 - o["posture"]) / 5)
    cards = [card("Posture score", esc(o["posture"]), "/ 100", BAND["low"] if o["posture"] >= 70 else BAND["medium"] if o["posture"] >= 40 else BAND["critical"]),
             card("Maturity level", esc(o["maturity"]["level"]), esc(o["maturity"]["name"])),
             card("Residual risk", f'{esc(o["residual_index"])}<font size=11> %</font>', "", BAND[band if band in BAND else "medium"]),
             card("Controls assessed", esc(o["assessed"]), f'of {esc(o["controls_total"])}'),
             card("Legal status", f'<font color="{hexc(STATUS["met"])}">{o["compliance"]["met"]}</font> <font size=9 color="{hexc(MUTED)}">/</font> <font color="{hexc(STATUS["partial"])}">{o["compliance"]["partial"]}</font> <font size=9 color="{hexc(MUTED)}">/</font> <font color="{hexc(STATUS["gap"])}">{o["compliance"]["gap"]}</font>', "met / partial / gap", own_line=True)]
    w = [FW / 5] * 5
    t = Table([[c[0] for c in cards], [c[1] for c in cards]], colWidths=w)
    t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), PAPER), ("BOX", (0, 0), (-1, -1), 0.4, LINE), ("LINEAFTER", (0, 0), (-2, -1), 0.4, LINE),
                           ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 5), ("TOPPADDING", (0, 0), (-1, 0), 8), ("BOTTOMPADDING", (0, 0), (-1, 0), 0),
                           ("TOPPADDING", (0, 1), (-1, 1), 3), ("BOTTOMPADDING", (0, 1), (-1, 1), 9), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return t


def _domain_chart(domains):
    row, top, label_w, bar_x, bar_w = 15, 6, 52 * mm, 56 * mm, 100 * mm
    h = row * len(domains) + top + 20
    d = Drawing(FW, h)
    y0 = h - top
    for i, dom in enumerate(domains):
        y = y0 - row * (i + 1) + 3
        score = dom["score"]
        col = BAND["low"] if score >= 70 else BAND["medium"] if score >= 40 else BAND["critical"]
        d.add(String(0, y + 1.5, dom["name"], fontName="Helvetica", fontSize=8, fillColor=INK))
        d.add(Rect(bar_x, y, bar_w, 8, rx=2, ry=2, fillColor=SOFT, strokeColor=None))
        d.add(Rect(bar_x, y, max(1.5, score) * bar_w / 100, 8, rx=2, ry=2, fillColor=col, strokeColor=None))
        d.add(String(FW, y + 1.5, f"{score} %", fontName="Helvetica-Bold", fontSize=8, fillColor=INK, textAnchor="end"))
    for v in (40, 70):  # the lines where a bar changes colour
        x = bar_x + bar_w * v / 100
        d.add(Line(x, y0 - row * len(domains) + 1, x, y0, strokeColor=colors.HexColor("#b8bfcc"), strokeWidth=0.5, strokeDashArray=[2, 2]))
    ly = 3
    for i, (name, col) in enumerate((("70 % or more", BAND["low"]), ("40 to 69 %", BAND["medium"]), ("under 40 %", BAND["critical"]))):
        x = bar_x + i * 34 * mm
        d.add(Rect(x, ly, 7, 7, rx=1.5, ry=1.5, fillColor=col, strokeColor=None))
        d.add(String(x + 10, ly + 1.2, name, fontName="Helvetica", fontSize=7.5, fillColor=MUTED))
    return d


def _heatmap(risks):
    cw, ch, ox, oy = 17 * mm, 10.5 * mm, 12 * mm, 12 * mm
    w, h = ox + cw * 5, oy + ch * 5 + 3
    d = Drawing(w + 4, h)
    for ri, I in enumerate([5, 4, 3, 2, 1]):
        for ci, L in enumerate([1, 2, 3, 4, 5]):
            n = sum(1 for r in risks if r["L"] == L and r["I"] == I)
            band = engine.band(L * I)
            x, y = ox + ci * cw, oy + (4 - ri) * ch
            d.add(Rect(x + 0.6, y + 0.6, cw - 1.2, ch - 1.2, rx=2.5, ry=2.5, fillColor=BAND_FILL[band], strokeColor=None))
            if n:
                d.add(String(x + cw / 2, y + ch / 2 - 3.4, str(n), fontName="Helvetica-Bold", fontSize=10.5, fillColor=BAND[band], textAnchor="middle"))
    for i in range(5):
        d.add(String(ox + i * cw + cw / 2, oy - 9, str(i + 1), fontName="Helvetica", fontSize=7.5, fillColor=MUTED, textAnchor="middle"))
        d.add(String(ox - 5, oy + i * ch + ch / 2 - 2.6, str(i + 1), fontName="Helvetica", fontSize=7.5, fillColor=MUTED, textAnchor="end"))
    d.add(String(ox + cw * 2.5, 0, "Likelihood (1 unlikely, 5 almost certain)", fontName="Helvetica-Bold", fontSize=7.5, fillColor=MUTED, textAnchor="middle"))
    g = Group(String(0, 0, "Impact (1 minor, 5 severe)", fontName="Helvetica-Bold", fontSize=7.5, fillColor=MUTED, textAnchor="middle"))
    g.transform = (0, 1, -1, 0, 4, oy + ch * 2.5)
    d.add(g)
    return d


def _band_counts(risks, st):
    rows = [[Paragraph(f'<font color="{hexc(BAND[b])}"><b>{b.upper()}</b></font>', st["cell"]), Paragraph(f'<b>{sum(1 for r in risks if r["band"] == b)}</b>', st["cell"]),
             Paragraph({"critical": "act now", "high": "plan within 30 days", "medium": "plan within 90 days", "low": "accept or monitor"}[b], st["small"])] for b in ("critical", "high", "medium", "low")]
    t = Table(rows, colWidths=[21 * mm, 10 * mm, 37 * mm])
    t.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 7), ("TOPPADDING", (0, 0), (-1, -1), 5), ("BOTTOMPADDING", (0, 0), (-1, -1), 5), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                           ("LINEBELOW", (0, 0), (-1, -2), 0.4, colors.white)] + [("BACKGROUND", (0, i), (-1, i), BAND_FILL[b]) for i, b in enumerate(("critical", "high", "medium", "low"))]))
    return t


def _detail_card(r, ctl, st):
    col = BAND[r["band"]]
    head = Table([[Paragraph(f'<b>{esc(r["id"])}</b>&nbsp;&nbsp;{esc(r["title"])}', st["body"]),
                   Paragraph(f'<font color="{hexc(col)}"><b>{r["band"].upper()}</b></font><font color="{hexc(MUTED)}">&nbsp;&nbsp;live {r["live"]} · residual {r["residual"]}</font>', ParagraphStyle("hr", parent=st["small"], alignment=2))]],
                 colWidths=[96 * mm, FW - 2.4 * mm - 96 * mm - 18])
    head.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    parts = [head, Spacer(1, 4), Paragraph(esc(r["desc"]), st["cell"])]

    def column(label, items, width):
        cells = [Paragraph(esc(label.upper()), st["lab"]), Spacer(1, 2)] + [Paragraph(f'<font color="{hexc(MUTED)}">·</font>&nbsp;&nbsp;{x}', st["small"]) for x in items]
        return Table([[cells]], colWidths=[width], style=[("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)])

    levels = []
    for c in r["controls"]:
        eff = ctl.get(c, {}).get("effective")
        levels.append(f'{esc(c)} {esc(kb.CONTROL_INDEX[c]["title"])} <font color="{hexc(INK)}">({kb.LEVELS[eff] if isinstance(eff, int) and 0 <= eff < len(kb.LEVELS) else "not assessed"})</font>')
    laws = [esc(f'{kb.LAW_INDEX[x]["law"]} {kb.LAW_INDEX[x]["ref"]}') for x in r["laws"] if x in kb.LAW_INDEX]
    inner_w = FW - 2.4 * mm - 20
    cols = []
    if levels:
        cols.append((column("Controls", levels, inner_w * 0.58), inner_w * 0.58))
    if laws:
        cols.append((column("Legal", laws, inner_w * 0.42), inner_w * 0.42))
    if cols:
        two = Table([[c for c, _ in cols]], colWidths=[w for _, w in cols], style=[("VALIGN", (0, 0), (-1, -1), "TOP"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)])
        parts.extend([Spacer(1, 6), two])
    if r["observed"]:
        parts.extend([Spacer(1, 6), Paragraph(f'<font color="{hexc(BAND["high"])}"><b>{r["observed"]} SIEM alert(s)</b></font> in the last 24 hours raised this risk\'s likelihood.', st["small"])])
    inner = Table([[parts]], colWidths=[FW - 2.4 * mm])
    inner.setStyle(TableStyle([("LEFTPADDING", (0, 0), (-1, -1), 10), ("RIGHTPADDING", (0, 0), (-1, -1), 10), ("TOPPADDING", (0, 0), (-1, -1), 7), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
    card = Table([["", inner]], colWidths=[2.4 * mm, FW - 2.4 * mm])
    card.setStyle(TableStyle([("BACKGROUND", (0, 0), (0, 0), col), ("BACKGROUND", (1, 0), (1, 0), PAPER), ("BOX", (0, 0), (-1, -1), 0.4, LINE), ("LEFTPADDING", (0, 0), (-1, -1), 0),
                              ("RIGHTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return KeepTogether([card, Spacer(1, 7)])


def _chrome_canvas(org_name: str, digest: str):
    """A canvas that draws the same top band, running header and footer on every page, and knows the page count ('Page 2 of 5')."""
    class Numbered(rl_canvas.Canvas):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self._saved = []

        def showPage(self):
            self._saved.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            n = len(self._saved)
            for state in self._saved:
                self.__dict__.update(state)
                self._chrome(n)
                super().showPage()
            super().save()

        def _chrome(self, n):
            self.saveState()
            W, H = A4
            self.setFillColor(BRAND)
            self.rect(0, H - 5 * mm, W, 5 * mm, stroke=0, fill=1)
            if self._pageNumber > 1:
                self.setFont("Helvetica-Bold", 7.5)
                self.setFillColor(INK)
                self.drawString(18 * mm, H - 12.5 * mm, "Security & Privacy Framework Report")
                self.setFont("Helvetica", 7.5)
                self.setFillColor(MUTED)
                self.drawRightString(W - 18 * mm, H - 12.5 * mm, org_name)
                self.setStrokeColor(LINE)
                self.setLineWidth(0.5)
                self.line(18 * mm, H - 15 * mm, W - 18 * mm, H - 15 * mm)
            self.setStrokeColor(LINE)
            self.setLineWidth(0.5)
            self.line(18 * mm, 15 * mm, W - 18 * mm, 15 * mm)
            self.setFont("Helvetica", 7)
            self.setFillColor(MUTED)
            self.drawString(18 * mm, 10.5 * mm, f"Aegis · {org_name} · confidential · data digest {digest[:16]}")
            self.drawRightString(W - 18 * mm, 10.5 * mm, f"Page {self._pageNumber} of {n}")
            self.restoreState()

    return Numbered


def _render(data: dict, digest: str, signature: str) -> bytes:
    o, org = data["overview"], data["overview"]["org"]
    risks, comp, road = data["risks"], data["compliance"], data["roadmap"]
    st = _styles()
    P = lambda text, style="cell": Paragraph(esc(text), st[style])  # noqa: E731  plain text, never markup
    pill = lambda text, colour: Paragraph(f'<font color="{hexc(colour)}">{esc(text)}</font>', st["pill"])  # noqa: E731

    def section(title, intro=""):
        rule = HRFlowable(width="100%", thickness=0.7, color=LINE, spaceBefore=1, spaceAfter=7)
        rule.keepWithNext = 1
        return [Paragraph(esc(title), st["h2"]), rule] + ([Paragraph(esc(intro), st["intro"])] if intro else [])

    gen = data["generated_at"][:16].replace("T", " ")
    story = [Paragraph("Security &amp; Privacy Framework Report", st["title"]), Paragraph(f"{esc(org['name'])} · {esc(kb.PROFILES[org['kind']]['label'])}", st["sub"]),
             Spacer(1, 3), Paragraph(f"Generated {gen} by {esc(data['author'])} · data digest {digest[:16]}", st["meta"]), Spacer(1, 12), _kpis(o, st)]
    if o.get("capped") or o.get("stale"):
        story += [Spacer(1, 6), P(f"Scoring integrity: {o['capped']} claims of Managed or better have no evidence or sign-off and were counted as Defined; {o['stale']} answers are older than 180 days.", "small")]

    story += section("1  Maturity by domain", "How far each area has got, from the assessment answers. A claim of Managed or better counts only with evidence or a sign-off.")
    story.append(_domain_chart(o["domains"]))

    story += section("2  Risk heatmap", f"{len(risks)} risks apply to this organisation. Each square counts the risks with that likelihood and impact; the colour is the inherent rating band.")
    side = Table([[_band_counts(risks, st)]], colWidths=[FW - 106 * mm])
    outer = Table([[_heatmap(risks), side]], colWidths=[106 * mm, FW - 106 * mm])
    outer.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 0), ("TOPPADDING", (0, 0), (-1, -1), 0), ("BOTTOMPADDING", (0, 0), (-1, -1), 0)]))
    story.append(KeepTogether([outer]))

    story.append(CondPageBreak(55 * mm))
    story += section("3  Risk register", "The 15 risks with the highest live score. Live is the residual score raised by anything the SIEM has seen in the last 24 hours.")
    top = risks[:15]
    rows = [["ID", "Risk", "L × I", "Residual", "Live", "Rating"]] + [[P(r["id"], "cellb"), P(r["title"]), f"{r['L']} × {r['I']}", f"{r['residual']:.1f}", f"{r['live']:.1f}", pill(r["band"].upper(), BAND[r["band"]])] for r in top]
    story.append(_table(rows, [26 * mm, 71 * mm, 16 * mm, 18 * mm, 14 * mm, 29 * mm], aligns=["L", "L", "C", "R", "R", "C"], valign="MIDDLE",
                        extra=[("BACKGROUND", (5, i + 1), (5, i + 1), BAND_FILL[r["band"]]) for i, r in enumerate(top)] + [("LINEBELOW", (5, 1), (5, -1), 0.8, colors.white)]))

    story.append(CondPageBreak(70 * mm))
    story += section("4  Risk detail", "The eight highest risks: what could happen, which controls hold it back and how mature each is, and which laws it touches.")
    ctl = {c["id"]: c for c in data["controls"]}
    for r in risks[:8]:
        story.append(_detail_card(r, ctl, st))

    story += section("5  Legal and regulatory status", "")
    story.append(Paragraph(f'<font color="{hexc(STATUS["met"])}"><b>{o["compliance"]["met"]} met</b></font>&nbsp;&nbsp;·&nbsp;&nbsp;<font color="{hexc(STATUS["partial"])}"><b>{o["compliance"]["partial"]} partial</b></font>&nbsp;&nbsp;·&nbsp;&nbsp;'
                           f'<font color="{hexc(STATUS["gap"])}"><b>{o["compliance"]["gap"]} gaps</b></font>&nbsp;&nbsp;<font color="{hexc(MUTED)}">of {len(comp)} obligations that apply</font>', ParagraphStyle("sumline", parent=st["body"], spaceAfter=7, keepWithNext=1)))
    rows = [["Law and reference", "Obligation", "Status"]] + [[Paragraph(f'<b>{esc(x["law"])}</b><br/><font color="{hexc(MUTED)}">{esc(x["ref"])}</font>', st["cell"]), P(x["obligation"]), pill(x["status"].upper(), STATUS[x["status"]])] for x in comp]
    story.append(_table(rows, [52 * mm, 100 * mm, 22 * mm], aligns=["L", "L", "C"],
                        extra=[("BACKGROUND", (2, i + 1), (2, i + 1), STATUS_FILL[x["status"]]) for i, x in enumerate(comp)] + [("LINEBELOW", (2, 1), (2, -1), 0.8, colors.white), ("VALIGN", (2, 1), (2, -1), "MIDDLE")]))
    lm = data["legal_content"]
    story += [Spacer(1, 6), P(f"Legal content version {lm['version']}, last reviewed {lm['last_reviewed']}: {lm['reviewed_by']}. Educational summary, not legal advice. Confirm items marked 'verify' in the application.", "small")]

    story += section("6  Prioritised roadmap", "The first 15 actions, in the order to do them. Level is the control's maturity now and the level to reach; effort is a rough size.")
    rows = [["Phase", "Control", "Level", "Effort", "Closes"]] + [[P(x["phase"]), Paragraph(f'<b>{esc(x["control_id"])}</b>&nbsp;&nbsp;{esc(x["title"])}', st["cell"]), f"{x['current']} to {x['target']}", EFFORT.get(x["effort"], str(x["effort"])),
                                                                  P(f"{len(x['risks'])} risk{'' if len(x['risks']) == 1 else 's'} · {len(x['laws'])} law{'' if len(x['laws']) == 1 else 's'}")] for x in road[:15]]
    story.append(_table(rows, [24 * mm, 80 * mm, 20 * mm, 20 * mm, 30 * mm], aligns=["L", "L", "C", "C", "L"], valign="MIDDLE"))

    story.append(CondPageBreak(60 * mm))
    story += section("7  SIEM summary", "The latest alerts. Times are the server's clock.")
    alerts = data["alerts"][:12]
    if alerts:
        rows = [["Time", "Alert", "Tactic", "ATT&CK", "Severity", "Data"]] + [[P(time.strftime("%d %b %H:%M", time.localtime(a["ts"]))), P(a["title"]), P(a["tactic"]), P(a["technique"]), pill(SEV_NAME.get(a["severity"], str(a["severity"])).upper(), BAND[SEV_BAND.get(a["severity"], "low")]),
                                                                       P("Simulated" if a["sim"] else "Real")] for a in alerts]
        story.append(_table(rows, [25 * mm, 62 * mm, 28 * mm, 18 * mm, 21 * mm, 20 * mm], aligns=["L", "L", "L", "L", "C", "L"], valign="MIDDLE"))
    else:
        story.append(P("No alerts recorded.", "body"))
    if data["incidents"]:
        story += section("Incidents", "Open and recent incidents, with the two reporting clocks.")
        due = lambda reported, deadline: pill("REPORTED", STATUS["met"]) if reported else (pill("DUE", STATUS["gap"]) if deadline else pill("N/A", MUTED))  # noqa: E731
        rows = [["#", "Title", "Status", "CERT-In 6 h", "DPDP 72 h"]] + [[P(i["id"]), P(i["title"]), P(i["status"].capitalize()), due(i["certin_reported"], i["certin_deadline"]), due(i["dpdp_reported"], i["dpdp_deadline"])] for i in data["incidents"][:8]]
        story.append(_table(rows, [12 * mm, 80 * mm, 24 * mm, 29 * mm, 29 * mm], aligns=["L", "L", "L", "C", "C"], valign="MIDDLE"))

    a = data["audit"]
    story += section("8  Integrity", "Anyone holding the downloaded package can check these offline: the data, the digest, the signature and the public key are all in it.")
    ok = Paragraph(f'<font color="{hexc(STATUS["met"] if a["ok"] else STATUS["gap"])}"><b>{"Intact" if a["ok"] else "BROKEN"}</b></font>&nbsp;&nbsp;{a["entries"]} entries, full verification', st["cell"])
    rows = [[Paragraph("AUDIT CHAIN", st["lab"]), ok], [Paragraph("REPORT DATA SHA-256", st["lab"]), Paragraph(esc(digest), st["mono"])], [Paragraph("ED25519 SIGNATURE", st["lab"]), Paragraph(esc(signature), st["monos"])],
            [Paragraph("SIGNING KEY", st["lab"]), Paragraph(f'fingerprint {esc(data["key_fingerprint"])}', st["mono"])]]
    box = Table(rows, colWidths=[40 * mm, FW - 40 * mm])
    box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), PAPER), ("BOX", (0, 0), (-1, -1), 0.4, LINE), ("LINEBELOW", (0, 0), (-1, -2), 0.4, LINE), ("LEFTPADDING", (0, 0), (-1, -1), 9), ("RIGHTPADDING", (0, 0), (-1, -1), 9),
                             ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 7), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story += [KeepTogether([box]), Spacer(1, 6), P("The signature covers the SHA-256 digest of the complete report data (report-data.json), not only what is printed here. The package download contains the data, signature and public key.", "small")]

    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm - 6, rightMargin=18 * mm - 6,  # the frame keeps 6 pt of its own padding, so the content is exactly 174 mm wide and starts at 18 mm
                       topMargin=22 * mm, bottomMargin=21 * mm, title="Aegis Security Report", author=data["author"]).build(story, canvasmaker=_chrome_canvas(org["name"], digest))
    return buf.getvalue()


def _build(conn, author: str) -> dict:
    data = _collect(conn, author)
    payload = json.dumps(data, sort_keys=True, separators=(",", ":"), default=str)
    digest = hashlib.sha256(payload.encode()).hexdigest()
    signature = crypto.sign(digest.encode())
    return {"pdf": _render(data, digest, signature), "payload": payload, "digest": digest, "signature": signature}


def build(conn, author: str) -> bytes:
    return _build(conn, author)["pdf"]


def build_package(conn, author: str) -> bytes:
    r = _build(conn, author)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("aegis-report.pdf", r["pdf"])
        z.writestr("report-data.json", r["payload"])
        z.writestr("signature.json", json.dumps({"algorithm": "Ed25519", "signed": "SHA-256 hex digest of report-data.json (as UTF-8 text)", "digest": r["digest"],
                                                  "signature": r["signature"], "key_fingerprint": crypto.key_fingerprint()}, indent=2))
        z.writestr("public-key.pem", crypto.public_key_pem())
        z.writestr("VERIFY.txt", "1. SHA-256 of report-data.json must equal the digest in signature.json and the one printed in section 8 of the PDF.\n"
                                 "2. The Ed25519 signature (base64url) must verify over the digest text using public-key.pem.\n"
                                 "Any change to the data, the digest or the signature makes verification fail.\n")
    return buf.getvalue()
