"""Briefings: pages an administrator builds for one audience (a registrar, a board, a customer, an auditor).

Two steps keep the public side honest:
  raw(conn)        every figure the app can stand behind, computed once, never sent to anyone outside;
  shape(raw, cfg)  only the sections the administrator switched on, each at the level of detail they chose.
What is not chosen is not in the response at all (it is left out here, not hidden in the browser), and a figure shown "rounded" or
"as a band" has already been rounded or replaced here. A saved point in time (a snapshot) stores `raw`, so two moments can be compared later
and each can be shown to different people at a different level of detail.
"""
import json
import re
import time

from . import audit, db, engine, frameworks, kb, metrics, selfcheck, vulns

DAY = 86400
DETAILS = ("exact", "rounded", "band")

# id, title, what the reader gets, what the page shows at each level
SECTIONS = [
    {"id": "headline", "title": "Overall position", "about": "Posture score, maturity level and how much has been assessed.", "icon": "gauge"},
    {"id": "domains", "title": "Strength by area", "about": "Score for each security area, such as access, network and e-mail.", "icon": "radar"},
    {"id": "trend", "title": "Progress over time", "about": "Posture across recent weeks, with an optional target line.", "icon": "trend"},
    {"id": "risk", "title": "Risk reduction", "about": "How much of the starting risk the controls remove, and where the rest sits.", "icon": "risk"},
    {"id": "legal", "title": "Legal obligations", "about": "How well each applicable law is met. Names the laws, never the people.", "icon": "scale"},
    {"id": "frameworks", "title": "Standards coverage", "about": "Maturity against NIST CSF 2.0, ISO/IEC 27001 Annex A themes and CIS Controls v8.", "icon": "layers"},
    {"id": "incidents", "title": "Incident response", "about": "Time to close incidents and reporting to CERT-In on time. No incident titles.", "icon": "siren"},
    {"id": "people", "title": "People and awareness", "about": "Two-step sign-in adoption, phishing test results and training completion.", "icon": "users"},
    {"id": "vulnerabilities", "title": "Known vulnerabilities", "about": "Open known weaknesses in the software the organisation runs, as high, medium and low, with a breakdown by system.", "icon": "bug"},
    {"id": "resilience", "title": "Recovery readiness", "about": "Share of systems with a tested recovery plan and a recent backup.", "icon": "life"},
    {"id": "vendors", "title": "Suppliers", "about": "Share of suppliers reviewed in the last year and bound by a breach-notice clause.", "icon": "truck"},
    {"id": "delivery", "title": "Improvement plan", "about": "How much of the remediation plan is finished and how much is late.", "icon": "check"},
    {"id": "assurance", "title": "Assurance", "about": "Automatic self-checks, tamper-evident activity log, approved and acknowledged policies.", "icon": "shield"},
]
SECTION_IDS = [s["id"] for s in SECTIONS]

# How each section can be drawn. The figures are the same whatever is chosen; the first view is the default.
VIEWS = {
    "headline": [("ring", "Ring", "A ring filling to the score"), ("gauge", "Gauge", "A half-circle dial with the bands marked"), ("bullet", "Bullet", "A bar against the target and the bands")],
    "domains": [("meters", "Bars", "A bar for each area"), ("bullets", "Bullets", "Each bar on top of the red, amber and green bands, with the target"), ("heat", "Heat grid", "A coloured tile per area, readable at a glance"),
                ("tiles", "Cards", "A card per area with the figure and its change"), ("mix", "Status pie", "How many areas are strong, moderate or need work. Click a slice to list them"), ("radar", "Radar", "The shape of strengths and gaps. Harder to read exactly than bars"), ("table", "Table", "Plain rows")],
    "trend": [("line", "Line", "The posture over time"), ("area", "Area", "The same, filled underneath"), ("spark", "Headline and sparkline", "The latest figure, its change and a small line"), ("table", "Table", "Plain rows")],
    "risk": [("overview", "Overview", "Risk removed, what remains by level, and where it sits"), ("donut", "Donut", "What remains by level as a ring"), ("pie", "Pie", "What remains by level as an interactive pie"), ("compact", "Compact", "Only how much risk the controls remove")],
    "legal": [("tiles", "Law by law", "A tile for each law with its status"), ("list", "List", "A plain list with status"), ("pie", "Pie", "Met, partly met and gaps as an interactive pie. Click a slice to list the laws"), ("summary", "Summary", "One bar: how many laws are met")],
    "frameworks": [("meters", "Bars", "A bar for each part of each standard"), ("heat", "Heat grid", "A coloured tile per part"), ("mix", "Status pie", "How many parts are strong, moderate or need work"), ("radar", "Radar", "The NIST functions as a shape"), ("table", "Table", "Plain rows")],
    "incidents": [("tiles", "Figures", "Four figures side by side")],
    "vulnerabilities": [("pie", "Pie", "An interactive pie of high, medium and low. Click a slice to filter the systems"), ("donut", "Donut", "The same as a ring, with the total in the middle"),
                        ("bars", "Bars by system", "A stacked bar for each system, with hover detail and a level filter"), ("heat", "System by level", "A grid of systems against high, medium and low"), ("table", "Table", "Plain rows")],
    "people": [("meters", "Bars", "A bar for each measure"), ("tiles", "Cards", "A card per measure"), ("bullets", "Bullets", "Bars on the red, amber and green bands"), ("heat", "Heat grid", "A coloured tile per measure"), ("mix", "Status pie", "How many measures are strong, moderate or need work")],
}
for _k in ("resilience", "vendors", "delivery", "assurance"):
    VIEWS[_k] = VIEWS["people"]
LAYOUTS = [
    {"id": "report", "label": "Report", "about": "One long page, section after section. Best for reading and for printing."},
    {"id": "scorecard", "label": "Scorecard", "about": "Sections side by side in two columns, compact. Best for a single glance."},
    {"id": "slides", "label": "Slides", "about": "One section at a time with next and back, arrow keys and large type. Best for presenting on a screen."},
]
COMPONENTS = [
    {"id": "summary", "label": "At a glance", "about": "Up to five plain sentences drawn from the figures on the page."},
    {"id": "steps", "label": "Decisions and next steps", "about": "Your own list: what you are asking for, and what happens next and when."},
    {"id": "attest", "label": "Assurance and certifications", "about": "Standards and audits you hold or are working towards, with status and dates. No documents are attached."},
    {"id": "faq", "label": "Questions and answers", "about": "Your answers to what readers usually ask."},
    {"id": "method", "label": "How to read this page", "about": "What the scores mean, where the bands fall, how fresh the figures are and what they cannot tell you."},
    {"id": "contact", "label": "Contact and review", "about": "Who to ask, and when the page is next reviewed. The address you enter is public to anyone with the link."},
]
ATTEST_STATUS = ("in_place", "in_progress", "planned")


def _on(*ids, d="rounded", view=None):
    return {i: {"on": True, "detail": d, **({"view": view[i]} if view and i in view else {})} for i in ids}


PRESETS = {
    "registrar": {
        "label": "Registrar and officials", "about": "Short and reassuring: where you stand, how it is improving, and that the law is met. No incident or supplier detail.",
        "title": "Information security summary", "prepared_for": "The Registrar", "target": 75, "layout": "report", "components": ["summary", "steps", "method", "contact"],
        "sections": {**_on("headline", "domains", "trend", "legal", "people", "resilience", "assurance", view={"headline": "gauge", "domains": "bullets"})},
    },
    "board": {
        "label": "Board or leadership", "about": "Trend-first with risk reduction and response performance, figures as they are.",
        "title": "Security and risk review", "prepared_for": "Board of Management", "target": 75, "layout": "scorecard", "components": ["summary", "steps", "method"],
        "sections": {**_on("headline", "domains", "trend", "risk", "legal", "incidents", "delivery", "assurance", d="exact", view={"headline": "bullet", "domains": "bullets", "trend": "spark"}), **_on("frameworks", "people", "resilience", "vulnerabilities")},
    },
    "customer": {
        "label": "Customer or partner", "about": "Reassurance without operational detail: standards, legal position and readiness as bands.",
        "title": "How we protect your data", "prepared_for": "", "target": None, "layout": "report", "components": ["attest", "faq", "method", "contact"],
        "sections": {**_on("headline", "legal", "frameworks", view={"frameworks": "heat"}), **_on("people", "resilience", "assurance", "vulnerabilities", d="band", view={"people": "tiles", "resilience": "tiles", "assurance": "tiles"})},
    },
    "auditor": {
        "label": "Auditor or inspector", "about": "Everything the app can show, exact. Pair it with the signed evidence package for detail.",
        "title": "Security assessment evidence", "prepared_for": "External auditor", "target": None, "layout": "report", "components": ["method", "attest", "contact"],
        "sections": {**_on(*SECTION_IDS, d="exact")},
    },
    "onepage": {
        "label": "One-page summary", "about": "A single reassuring screen: overall position and assurance only, as plain bands.",
        "title": "Security at a glance", "prepared_for": "", "target": None, "layout": "scorecard", "components": ["summary"],
        "sections": {**_on("headline", "assurance", d="band", view={"assurance": "tiles"})},
    },
}


def default_config(preset: str = "registrar") -> dict:
    p = PRESETS.get(preset) or PRESETS["registrar"]
    sections = {s: {"on": False, "detail": "rounded"} for s in SECTION_IDS}
    sections.update(p["sections"])
    return {"title": p["title"], "prepared_for": p["prepared_for"], "message": "", "show_org": True, "target": p["target"], "sections": sections, "points": [], "compare": True,
            "layout": p.get("layout", "report"), "rag": {"strong": 70, "moderate": 40}, "components": {c["id"]: c["id"] in p.get("components", []) for c in COMPONENTS},
            "steps": [], "attest": [], "faq": [], "contact": {"name": "", "email": "", "note": ""}, "next_review": ""}


_EMAIL = re.compile(r"^[^@\s<>\"']{1,64}@[^@\s<>\"']{1,120}\.[A-Za-z]{2,}$")


def _txt(v, n) -> str:
    return " ".join(str(v or "").split())[:n]


def clean_config(cfg: dict) -> dict:
    """Fill gaps and drop anything unknown, so a stored or submitted configuration can never name a section, view or component that does not exist."""
    base = default_config("onepage")
    out = {**base, **{k: v for k, v in (cfg or {}).items() if k in base}}
    secs = {}
    for sid in SECTION_IDS:
        s = (out.get("sections") or {}).get(sid) or {}
        allowed = [v[0] for v in VIEWS.get(sid, [])]
        secs[sid] = {"on": bool(s.get("on")), "detail": s.get("detail") if s.get("detail") in DETAILS else "rounded", "view": s.get("view") if s.get("view") in allowed else (allowed[0] if allowed else "")}
    out["sections"] = secs
    out["points"] = [int(p) for p in (out.get("points") or []) if str(p).isdigit()][:8]
    out["title"] = _txt(out.get("title"), 80)
    out["prepared_for"] = _txt(out.get("prepared_for"), 80)
    out["message"] = str(out.get("message") or "")[:600]
    t = out.get("target")
    out["target"] = int(t) if isinstance(t, (int, float)) and 0 < t <= 100 else None
    out["show_org"] = bool(out.get("show_org"))
    out["compare"] = bool(out.get("compare"))
    out["layout"] = out.get("layout") if out.get("layout") in [x["id"] for x in LAYOUTS] else "report"
    rg = out.get("rag") if isinstance(out.get("rag"), dict) else {}
    strong = rg.get("strong") if isinstance(rg.get("strong"), (int, float)) else 70
    strong = int(min(95, max(30, strong)))
    mod = rg.get("moderate") if isinstance(rg.get("moderate"), (int, float)) else 40
    out["rag"] = {"strong": strong, "moderate": int(min(strong - 5, max(5, mod)))}
    comp = out.get("components") if isinstance(out.get("components"), dict) else {}
    out["components"] = {c["id"]: bool(comp.get(c["id"])) for c in COMPONENTS}
    out["steps"] = [{"text": _txt(x.get("text"), 200), "when": _txt(x.get("when"), 40)} for x in (out.get("steps") or []) if isinstance(x, dict) and _txt(x.get("text"), 200)][:8]
    out["attest"] = [{"name": _txt(x.get("name"), 80), "status": x.get("status") if x.get("status") in ATTEST_STATUS else "in_progress", "date": _txt(x.get("date"), 30), "note": _txt(x.get("note"), 120)}
                     for x in (out.get("attest") or []) if isinstance(x, dict) and _txt(x.get("name"), 80)][:10]
    out["faq"] = [{"q": _txt(x.get("q"), 140), "a": str(x.get("a") or "").strip()[:500]} for x in (out.get("faq") or []) if isinstance(x, dict) and _txt(x.get("q"), 140) and str(x.get("a") or "").strip()][:6]
    ct = out.get("contact") if isinstance(out.get("contact"), dict) else {}
    em = _txt(ct.get("email"), 190)
    out["contact"] = {"name": _txt(ct.get("name"), 80), "email": em if _EMAIL.match(em) else "", "note": _txt(ct.get("note"), 160)}
    out["next_review"] = _txt(out.get("next_review"), 30)
    return out


def meta_of(cfg: dict) -> dict:
    """What is said about the page itself. A component that is switched off sends nothing of its content."""
    on = cfg["components"]
    return {"title": cfg["title"], "prepared_for": cfg["prepared_for"], "message": cfg["message"], "target": cfg["target"], "compare": cfg["compare"], "layout": cfg["layout"], "rag": cfg["rag"],
            "components": [c["id"] for c in COMPONENTS if on.get(c["id"])], "steps": cfg["steps"] if on["steps"] else [], "attest": cfg["attest"] if on["attest"] else [], "faq": cfg["faq"] if on["faq"] else [],
            "contact": cfg["contact"] if on["contact"] else None, "next_review": cfg["next_review"] if on["contact"] else ""}


# ---------------------------------------------------------------- figures
def _pct(n, d):
    return round(100 * n / d) if d else None


def _weekly(rows: list) -> list:
    """One point per week (the last snapshot in it), at most 26 weeks, so the line is readable and the amount of history is not itself a detail."""
    by = {}
    for r in rows:
        by[int(r["ts"] // (7 * DAY))] = r
    return [by[k] for k in sorted(by)][-26:]


def _level(cve: dict) -> str | None:
    """High, medium or low from the CVE's own rating (critical counts as high); an unrated one is left out rather than guessed."""
    sev, sc = str(cve.get("severity") or "").upper(), cve.get("score") or 0
    if sev in ("CRITICAL", "HIGH") or sc >= 7:
        return "high"
    if sev == "MEDIUM" or sc >= 4:
        return "medium"
    if sev == "LOW" or sc > 0:
        return "low"
    return None


def _vulns(conn) -> dict:
    """Open known vulnerabilities by level and by system (the asset the software runs on), from the same findings the Vulnerabilities page shows."""
    status = {(r["software_id"], r["cve_id"]): r["status"] for r in db.rows(conn, "SELECT software_id, cve_id, status FROM vuln_status")}
    sw = db.rows(conn, "SELECT s.id, s.vendor, s.product, s.version, s.label, a.name asset_name FROM software s LEFT JOIN assets a ON a.id = s.asset_id AND a.deleted IS NULL")
    by = {"high": 0, "medium": 0, "low": 0}
    nodes, top, fixed = {}, [], 0
    for s in sw:
        c = conn.execute("SELECT payload FROM cve_cache WHERE key=?", (vulns.cpe(s["vendor"], s["product"], s["version"]),)).fetchone()
        for cve in (json.loads(c["payload"])["cves"] if c else []):
            if status.get((s["id"], cve["id"]), "open") != "open":
                fixed += 1 if status.get((s["id"], cve["id"])) == "fixed" else 0
                continue
            lvl = _level(cve)
            if not lvl:
                continue
            by[lvl] += 1
            n = nodes.setdefault(s["asset_name"] or "Unassigned", {"name": s["asset_name"] or "Unassigned", "high": 0, "medium": 0, "low": 0})
            n[lvl] += 1
            top.append({"id": cve["id"], "level": lvl, "score": cve.get("score"), "node": n["name"], "product": s["label"]})
    order = {"high": 0, "medium": 1, "low": 2}
    top.sort(key=lambda x: (order[x["level"]], -(x["score"] or 0)))
    return {"software": len(sw), "total": sum(by.values()), "by": by, "fixed": fixed,
            "nodes": sorted(nodes.values(), key=lambda n: (-n["high"], -n["medium"], -n["low"], n["name"])), "top": top[:8]}


def raw(conn, upto: float | None = None) -> dict:
    """Everything, unshaped. Never returned to a person outside the organisation."""
    o = engine.overview(conn)
    if not o.get("org"):
        return {}
    now = upto or time.time()
    one = lambda sql, a=(): conn.execute(sql, a).fetchone()[0]
    levels = engine.get_levels(conn)
    applicable = engine.applicable_control_ids(o["org"]["tags"])

    snaps = db.rows(conn, "SELECT ts, posture, residual, legal_met, legal_total FROM snapshots WHERE ts <= ? ORDER BY ts", (now,))
    trend = [{"ts": s["ts"], "posture": s["posture"], "legal": _pct(s["legal_met"], s["legal_total"])} for s in _weekly(snaps)]
    trend.append({"ts": now, "posture": o["posture"], "legal": _pct(o["compliance"]["met"], o["compliance_total"])})

    grid = {}
    for h in o["heatmap"]:
        grid[f'{h["L"]},{h["I"]}'] = grid.get(f'{h["L"]},{h["I"]}', 0) + 1
    laws = {}
    for x in engine.compliance_rows(o["org"]["tags"], levels):
        laws.setdefault(x["law"], []).append(x)
    legal = []
    for name, xs in laws.items():
        cov = sum(x["coverage"] for x in xs) / len(xs) * 100
        legal.append({"name": name, "coverage": round(cov), "status": "met" if cov >= 75 else "partial" if cov >= 40 else "gap", "items": len(xs)})
    legal.sort(key=lambda l: l["name"])

    fw = frameworks.coverage(levels, applicable)
    cis = [c["maturity"] for c in fw["cis"] if c["maturity"] is not None]
    k = metrics.kpis(conn)
    certin = k["certin_reports"]

    users = one("SELECT COUNT(*) FROM users WHERE disabled=0")
    mfa = one("SELECT COUNT(*) FROM users WHERE disabled=0 AND mfa_enabled=1")
    sims = db.rows(conn, "SELECT * FROM awareness WHERE kind='phish_sim' ORDER BY held DESC LIMIT 1")
    trn = db.rows(conn, "SELECT * FROM awareness WHERE kind='training' ORDER BY held DESC LIMIT 1")
    sim, tr = (sims[0] if sims else None), (trn[0] if trn else None)

    cont = db.rows(conn, "SELECT rto_h, rpo_h, backup_last, last_test, test_result FROM continuity")
    tested = sum(1 for c in cont if c["last_test"] and now - c["last_test"] < 365 * DAY and c["test_result"] in ("passed", "partial"))
    backed = sum(1 for c in cont if c["backup_last"] and now - c["backup_last"] <= c["rpo_h"] * 3600)

    vend = db.rows(conn, "SELECT personal_data, breach_clause, last_review FROM vendors WHERE deleted IS NULL")
    pd = [v for v in vend if v["personal_data"]]

    tasks = one("SELECT COUNT(*) FROM tasks WHERE deleted IS NULL")
    tdone = one("SELECT COUNT(*) FROM tasks WHERE deleted IS NULL AND status='done'")
    tlate = one("SELECT COUNT(*) FROM tasks WHERE deleted IS NULL AND status!='done' AND due < ?", (now,))

    pol = db.rows(conn, "SELECT key, version, status FROM policies")
    appr = [p for p in pol if p["status"] == "approved"]
    acks = sum(one("SELECT COUNT(*) FROM policy_acks a JOIN users u ON u.id=a.user_id WHERE a.policy_key=? AND a.version=? AND u.disabled=0", (p["key"], p["version"])) for p in appr)
    checks = selfcheck.report(conn)["counts"]
    open_inc = one("SELECT COUNT(*) FROM incidents WHERE deleted IS NULL AND status != 'closed'")
    chain = audit.verify_chain(conn, full=False)["ok"]

    vul = _vulns(conn)
    return {
        "ts": now, "org": o["org"]["name"], "vulnerabilities": vul,
        "headline": {"posture": o["posture"], "maturity": o["maturity"], "assessed_pct": _pct(o["assessed"], o["controls_total"]), "maturity_scale": 5},
        "domains": [{"name": d["name"], "score": d["score"]} for d in o["domains"]],
        "trend": trend,
        "risk": {"counts": o["risk_counts"], "total": o["risks_total"], "residual_index": o["residual_index"], "grid": grid},
        "legal": legal,
        "frameworks": {"csf": [{"name": f["name"], "score": f["maturity"]} for f in fw["csf"]], "iso": [{"name": f"{f['name']} (A.{f['key'][2:]})", "score": f["maturity"]} for f in fw["iso"]],
                       "cis": round(sum(cis) / len(cis)) if cis else None},
        "incidents": {"open": open_inc, "closed": k["closed_incidents"], "mean_hours": k["mean_hours_to_close"], "certin_due": certin["due"], "certin_on_time": certin["on_time"]},
        "people": {"users": users, "mfa_pct": _pct(mfa, users), "click_rate": sim["clicked"] / max(sim["audience"], 1) * 100 if sim else None,
                   "report_rate": sim["reported"] / max(sim["audience"], 1) * 100 if sim else None, "training_pct": tr["completed"] / max(tr["audience"], 1) * 100 if tr else None},
        "resilience": {"systems": len(cont), "tested_pct": _pct(tested, len(cont)), "backup_pct": _pct(backed, len(cont))},
        "vendors": {"count": len(vend), "reviewed_pct": _pct(sum(1 for v in vend if v["last_review"] and now - v["last_review"] < 365 * DAY), len(vend)),
                    "breach_clause_pct": _pct(sum(1 for v in pd if v["breach_clause"]), len(pd))},
        "delivery": {"total": tasks, "done_pct": _pct(tdone, tasks), "late_pct": _pct(tlate, tasks)},
        "assurance": {"state": "incident" if open_inc else "attention" if checks["fail"] or not chain else "clear", "audit_intact": chain,
                      "checks_pass_pct": _pct(checks["pass"], sum(checks.values())), "policies_approved_pct": _pct(len(appr), len(pol)), "policy_ack_pct": _pct(acks, users * len(appr))},
    }


# ---------------------------------------------------------------- shaping
RAG = {"strong": 70, "moderate": 40}


def band(v, lower_better=False, rag=RAG):
    if v is None:
        return None
    s = 100 - v if lower_better else v
    return "strong" if s >= rag["strong"] else "moderate" if s >= rag["moderate"] else "needs work"


def P(v, d, lower=False, rag=RAG) -> dict:
    """A percentage at the chosen level: exact, to the nearest 5, or only its band. The band uses the thresholds the page's author set."""
    if v is None:
        return {"v": None, "band": None}
    b = band(v, lower, rag)
    if d == "band":
        return {"v": None, "band": b}
    return {"v": int(round(v / 5.0) * 5) if d == "rounded" else int(round(v)), "band": b}


def bucket(n: int) -> str:
    return "none" if n == 0 else "1 to 2" if n <= 2 else "3 to 5" if n <= 5 else "6 to 10" if n <= 10 else "more than 10"


def N(n, d) -> dict:
    return {"n": n if d == "exact" else None, "label": str(n) if d == "exact" else bucket(n)}


def _items(rows, d, key="score", lower=False, rag=RAG):
    return [{"name": r["name"], **P(r[key], d, lower, rag)} for r in rows]


def shape(r: dict, cfg: dict) -> dict:
    """Only the switched-on sections, each at its chosen detail. `r` is `raw(...)` of now or of a saved point."""
    if not r:
        return {"sections": {}, "details": {}, "views": {}}
    cfg = clean_config(cfg)
    rag = cfg["rag"]
    p = lambda v, d_, lower=False: P(v, d_, lower, rag)  # noqa: E731
    out = {}
    for sid in SECTION_IDS:
        s = cfg["sections"][sid]
        if not s["on"]:
            continue
        d, x = s["detail"], r.get(sid)
        if x is None:
            continue
        if sid == "headline":
            m = x["maturity"]
            out[sid] = {"posture": p(x["posture"], d), "maturity": {"level": m["level"] if d != "band" else None, "name": m["name"], "scale": x["maturity_scale"]}, "assessed": p(x["assessed_pct"], d)}
        elif sid == "domains":
            out[sid] = {"items": _items(x, d, rag=rag)}
        elif sid == "trend":
            pts = [{"ts": t["ts"], "posture": p(t["posture"], d)["v"]} for t in x] if d != "band" else []
            first, last = x[0]["posture"], x[-1]["posture"]
            diff = last - first
            out[sid] = {"points": pts, "direction": "up" if diff >= 3 else "down" if diff <= -3 else "steady", "target": cfg["target"],
                        "change": (None if d == "band" else (round(diff / 5) * 5 if d == "rounded" else diff)), "weeks": len(x)}
        elif sid == "risk":
            c, tot = x["counts"], max(x["total"], 1)
            reduction = 100 - x["residual_index"]
            sec = {"reduction": p(reduction, d)}
            if d != "band":
                sec["bands"] = [{"band": b, **({"n": c[b]} if d == "exact" else {}), "share": p(100 * c[b] / tot, "rounded")["v"]} for b in ("critical", "high", "medium", "low")]
                mx = max(x["grid"].values() or [1])
                sec["grid"] = [{"l": int(k.split(",")[0]), "i": int(k.split(",")[1]), **({"n": n} if d == "exact" else {}), "level": 1 + int(2 * (n - 1) / max(mx - 1, 1)) if n else 0} for k, n in x["grid"].items()]
            out[sid] = sec
        elif sid == "legal":
            m = sum(1 for l in x if l["status"] == "met")
            sec = {"met": p(100 * m / max(len(x), 1), d), "total": len(x) if d == "exact" else None}
            if d != "band":
                sec["laws"] = [{"name": l["name"], "status": l["status"], **({"coverage": l["coverage"]} if d == "exact" else {})} for l in x]
            out[sid] = sec
        elif sid == "frameworks":
            out[sid] = {"csf": _items(x["csf"], d, rag=rag), "iso": _items(x["iso"], d, rag=rag), "cis": p(x["cis"], d)}
        elif sid == "incidents":
            ot = _pct(x["certin_on_time"], x["certin_due"])
            hrs = x["mean_hours"]
            out[sid] = {"closed": N(x["closed"], d), "open": N(x["open"], d), "on_time": p(ot, d),
                        "mean_hours": {"v": None if hrs is None or d == "band" else (round(hrs, 1) if d == "exact" else round(hrs)), "band": None if hrs is None else "strong" if hrs <= 24 else "moderate" if hrs <= 72 else "needs work"}}
        elif sid == "people":
            out[sid] = {"mfa": p(x["mfa_pct"], d), "click": p(x["click_rate"], d, True), "report": p(x["report_rate"], d), "training": p(x["training_pct"], d)}
        elif sid == "vulnerabilities":
            tot = x["total"]
            band_ = None if not x["software"] else "needs work" if x["by"]["high"] else "moderate" if x["by"]["medium"] or x["by"]["low"] else "strong"
            sec = {"inventory": bool(x["software"]), "band": band_, "total": N(tot, d), "fixed": N(x["fixed"], d) if d == "exact" else None}
            if d != "band" and tot:
                share = lambda n: int(round(100 * n / tot / (5.0 if d == "rounded" else 1.0)) * (5 if d == "rounded" else 1))  # noqa: E731
                sec["unit"] = "count" if d == "exact" else "percent"
                sec["levels"] = [{"level": k, "v": x["by"][k] if d == "exact" else share(x["by"][k]), "share": share(x["by"][k])} for k in ("high", "medium", "low")]
                sec["nodes"] = [{"name": n["name"] if d == "exact" else f"System {i + 1}", **{k: (n[k] if d == "exact" else share(n[k])) for k in ("high", "medium", "low")}} for i, n in enumerate(x["nodes"])]
            if d == "exact":
                sec["top"] = x["top"]
            out[sid] = sec
        elif sid == "resilience":
            out[sid] = {"tested": p(x["tested_pct"], d), "backup": p(x["backup_pct"], d)}
        elif sid == "vendors":
            out[sid] = {"reviewed": p(x["reviewed_pct"], d), "clause": p(x["breach_clause_pct"], d)}
        elif sid == "delivery":
            out[sid] = {"done": p(x["done_pct"], d), "late": p(x["late_pct"], d, True)}
        elif sid == "assurance":
            out[sid] = {"state": x["state"], "audit_intact": x["audit_intact"], "checks": p(x["checks_pass_pct"], d), "policies": p(x["policies_approved_pct"], d), "acknowledged": p(x["policy_ack_pct"], d)}
    return {"sections": out, "details": {sid: cfg["sections"][sid]["detail"] for sid in out}, "views": {sid: cfg["sections"][sid]["view"] for sid in out}, "asof": r["ts"], "organisation": r["org"] if cfg["show_org"] else None}
