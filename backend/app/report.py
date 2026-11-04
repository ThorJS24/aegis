"""Signed PDF report: charts, heatmap, risk detail, compliance, roadmap, SIEM summary and evidence status.

The Ed25519 signature covers SHA-256 of the *complete* data set behind the report (report-data.json), not just a summary.
`build_package` returns a ZIP with the PDF, the data, the signature and the public key so a recipient can verify it offline.
"""
import hashlib
import io
import json
import time
import zipfile

from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import CondPageBreak, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from . import audit, crypto, db, engine, kb, legal_review

INK, MUTED, BRAND = colors.HexColor("#12151c"), colors.HexColor("#5f6878"), colors.HexColor("#2d58e0")
BAND = {"critical": colors.HexColor("#c42a32"), "high": colors.HexColor("#b04a08"), "medium": colors.HexColor("#7f5800"), "low": colors.HexColor("#16764a")}
BAND_FILL = {"critical": colors.HexColor("#f8d9db"), "high": colors.HexColor("#fbe3d0"), "medium": colors.HexColor("#f6e9c4"), "low": colors.HexColor("#d6efe2")}
STATUS = {"met": colors.HexColor("#16764a"), "partial": colors.HexColor("#7f5800"), "gap": colors.HexColor("#c42a32")}
LINE = colors.HexColor("#e3e6ec")


def _table(rows, widths, header=True, extra=()):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [("FONT", (0, 0), (-1, -1), "Helvetica", 8), ("TEXTCOLOR", (0, 0), (-1, -1), INK), ("VALIGN", (0, 0), (-1, -1), "TOP"),
             ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f7f8fa")]), ("LINEBELOW", (0, 0), (-1, -1), 0.25, LINE),
             ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4)]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), INK), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("FONT", (0, 0), (-1, 0), "Helvetica-Bold", 8)]
    t.setStyle(TableStyle(style + list(extra)))
    return t


def _domain_chart(domains, width=170 * mm):
    h = 14 * len(domains) + 6
    d = Drawing(width, h)
    for i, dom in enumerate(domains):
        y = h - 14 * (i + 1)
        score = dom["score"]
        col = BAND["low"] if score >= 70 else BAND["medium"] if score >= 40 else BAND["critical"]
        d.add(String(0, y + 2, dom["name"], fontName="Helvetica", fontSize=7.5, fillColor=INK))
        d.add(Rect(48 * mm, y, 100 * mm, 8, fillColor=colors.HexColor("#eceff4"), strokeColor=None))
        d.add(Rect(48 * mm, y, max(0.5, score) * 100 * mm / 100, 8, fillColor=col, strokeColor=None))
        d.add(String(150 * mm, y + 2, f"{score} %", fontName="Helvetica-Bold", fontSize=7.5, fillColor=INK))
    return d


def _heatmap(risks):
    cell = lambda L, I: sum(1 for r in risks if r["L"] == L and r["I"] == I)
    rows, extra = [], []
    for ri, I in enumerate([5, 4, 3, 2, 1]):
        row = [f"I={I}"]
        for ci, L in enumerate([1, 2, 3, 4, 5]):
            n = cell(L, I)
            row.append(str(n) if n else "")
            band = engine.band(L * I)
            extra.append(("BACKGROUND", (ci + 1, ri), (ci + 1, ri), BAND_FILL[band]))
        rows.append(row)
    rows.append([""] + [f"L={L}" for L in (1, 2, 3, 4, 5)])
    t = Table(rows, colWidths=[14 * mm] + [16 * mm] * 5, rowHeights=[9 * mm] * 5 + [6 * mm])
    t.setStyle(TableStyle([("FONT", (0, 0), (-1, -1), "Helvetica-Bold", 9), ("ALIGN", (1, 0), (-1, -1), "CENTER"), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                           ("TEXTCOLOR", (0, 0), (0, -1), MUTED), ("TEXTCOLOR", (1, -1), (-1, -1), MUTED), ("GRID", (1, 0), (-1, -2), 0.5, colors.white)] + extra))
    return t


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


def _render(data: dict, digest: str, signature: str) -> bytes:
    o, org = data["overview"], data["overview"]["org"]
    risks, comp, road = data["risks"], data["compliance"], data["roadmap"]
    ss = getSampleStyleSheet()
    h1 = ParagraphStyle("h1", parent=ss["Heading1"], fontName="Helvetica-Bold", fontSize=18, textColor=INK, spaceAfter=6)
    h2 = ParagraphStyle("h2", parent=ss["Heading2"], fontName="Helvetica-Bold", fontSize=12, textColor=BRAND, spaceBefore=12, spaceAfter=5)
    body = ParagraphStyle("b", parent=ss["BodyText"], fontName="Helvetica", fontSize=9, textColor=INK, leading=13)
    small = ParagraphStyle("s", parent=body, fontSize=7.5, textColor=MUTED, leading=10)
    cell = ParagraphStyle("c", parent=body, fontSize=8, leading=10)

    def P(text, style=cell):
        return Paragraph(str(text).replace("&", "&amp;").replace("<", "&lt;"), style)

    story = [Paragraph("Security &amp; Privacy Framework Report", h1), P(f"{org['name']} - {kb.PROFILES[org['kind']]['label']}", body),
             P(f"Generated {data['generated_at'][:16].replace('T', ' ')} by {data['author']}", small), Spacer(1, 8)]
    story.append(_table([["Posture score", "Maturity level", "Residual risk", "Controls assessed", "Legal: met/partial/gap"],
                         [f"{o['posture']} / 100", f"{o['maturity']['level']} - {o['maturity']['name']}", f"{o['residual_index']} %", f"{o['assessed']} of {o['controls_total']}",
                          f"{o['compliance']['met']} / {o['compliance']['partial']} / {o['compliance']['gap']}"]], [30 * mm, 42 * mm, 28 * mm, 34 * mm, 40 * mm]))
    if o.get("capped") or o.get("stale"):
        story.append(Spacer(1, 4))
        story.append(P(f"Scoring integrity: {o['capped']} claims of Managed or better have no evidence or sign-off and were counted as Defined; {o['stale']} answers are older than 180 days.", small))
    story.append(Paragraph("1. Maturity by domain", h2))
    story.append(_domain_chart(o["domains"]))
    story.append(Paragraph("2. Risk heatmap (likelihood x impact)", h2))
    story.append(KeepTogether([_heatmap(risks), P(f"{len(risks)} risks apply. Colours show the inherent rating band.", small)]))
    story.append(Paragraph("3. Risk register (top 15 by live score)", h2))
    rows = [["ID", "Risk", "L x I", "Residual", "Live", "Rating"]] + [[r["id"], P(r["title"]), f"{r['L']}x{r['I']}", r["residual"], r["live"], r["band"].upper()] for r in risks[:15]]
    story.append(_table(rows, [24 * mm, 80 * mm, 14 * mm, 18 * mm, 14 * mm, 18 * mm], extra=[("TEXTCOLOR", (5, i + 1), (5, i + 1), BAND[r["band"]]) for i, r in enumerate(risks[:15])]))
    story.append(CondPageBreak(70 * mm))
    story.append(Paragraph("4. Risk detail (top 8)", h2))
    ctl = {c["id"]: c for c in data["controls"]}
    for r in risks[:8]:
        lines = [P(f"<b>{r['id']}</b>  {r['title']}  -  {r['band'].upper()} (live {r['live']}, residual {r['residual']})", body), P(r["desc"], cell)]
        lines.append(P("Controls: " + "; ".join(f"{c} {kb.CONTROL_INDEX[c]['title']} (level {ctl.get(c, {}).get('effective', '-')})" for c in r["controls"]), small))
        if r["laws"]:
            lines.append(P("Legal: " + "; ".join(f"{kb.LAW_INDEX[x]['law']} {kb.LAW_INDEX[x]['ref']}" for x in r["laws"] if x in kb.LAW_INDEX), small))
        if r["observed"]:
            lines.append(P(f"{r['observed']} SIEM alert(s) in the last 24 hours raised this risk's likelihood.", small))
        story.append(KeepTogether(lines + [Spacer(1, 6)]))
    story.append(Paragraph("5. Legal and regulatory status", h2))
    rows = [["Law", "Reference", "Obligation", "Status"]] + [[P(x["law"]), P(x["ref"]), P(x["obligation"]), x["status"].upper()] for x in comp]
    story.append(_table(rows, [42 * mm, 24 * mm, 84 * mm, 16 * mm], extra=[("TEXTCOLOR", (3, i + 1), (3, i + 1), STATUS[x["status"]]) for i, x in enumerate(comp)]))
    lm = data["legal_content"]
    story.append(P(f"Legal content version {lm['version']}, last reviewed {lm['last_reviewed']}: {lm['reviewed_by']}. Educational summary, not legal advice. Confirm items marked 'verify' in the application.", small))
    story.append(Paragraph("6. Prioritised roadmap (first 15 actions)", h2))
    rows = [["Phase", "Control", "Now", "Effort", "Why"]] + [[x["phase"], P(f"{x['control_id']} {x['title']}"), f"{x['current']}->{x['target']}", x["effort"], P(f"{len(x['risks'])} risks, {len(x['laws'])} laws")] for x in road[:15]]
    story.append(_table(rows, [22 * mm, 80 * mm, 16 * mm, 14 * mm, 38 * mm]))
    story.append(CondPageBreak(60 * mm))
    story.append(Paragraph("7. SIEM summary", h2))
    alerts = data["alerts"][:12]
    if alerts:
        story.append(_table([["Time", "Alert", "Tactic", "ATT&CK", "Sev", "Data"]] + [[time.strftime("%d %b %H:%M", time.localtime(a["ts"])), P(a["title"]), P(a["tactic"]), a["technique"], a["severity"], "simulated" if a["sim"] else "real"] for a in alerts],
                            [24 * mm, 66 * mm, 28 * mm, 14 * mm, 10 * mm, 22 * mm]))
    else:
        story.append(P("No alerts recorded.", body))
    if data["incidents"]:
        story.append(Paragraph("Incidents", h2))
        story.append(_table([["#", "Title", "Status", "CERT-In 6 h", "DPDP 72 h"]] + [[i["id"], P(i["title"]), i["status"], "reported" if i["certin_reported"] else ("due" if i["certin_deadline"] else "n/a"),
                                                                                  "reported" if i["dpdp_reported"] else ("due" if i["dpdp_deadline"] else "n/a")] for i in data["incidents"][:8]],
                            [10 * mm, 82 * mm, 22 * mm, 26 * mm, 24 * mm]))
    story.append(Paragraph("8. Integrity", h2))
    a = data["audit"]
    story.append(P(f"Audit chain: {'intact' if a['ok'] else 'BROKEN'} ({a['entries']} entries, full verification).", body))
    story.append(P(f"SHA-256 of the complete report data (report-data.json): {digest}", body))
    story.append(P(f"Ed25519 signature over that digest: {signature}", small))
    story.append(P(f"Signing key fingerprint: {data['key_fingerprint']}. The package download contains the data, signature and public key for offline verification.", small))

    buf = io.BytesIO()

    def footer(canvas, doc):
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(MUTED)
        canvas.drawString(18 * mm, 10 * mm, f"Aegis - {org['name']} - confidential - data digest {digest[:16]}")
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")

    SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
                      title="Aegis Security Report", author=data["author"]).build(story, onFirstPage=footer, onLaterPages=footer)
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
