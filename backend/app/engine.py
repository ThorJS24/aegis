"""Framework engine: risk register, control coverage, maturity, compliance status and roadmap."""
import json
import math
import time

from . import config, db, kb

TARGET_LEVEL = 3
MITIGATION = 0.85  # a perfectly implemented control set removes 85 % of inherent risk


def get_org(conn):
    row = db.one(conn, "SELECT * FROM org WHERE id=1")
    if row:
        row["tags"] = json.loads(row["tags"])
    return row


def answer_flags(conn) -> dict:
    """Per control: raw level plus whether it is capped (no evidence / no sign-off for level >= 3) or stale."""
    now, out = time.time(), {}
    for r in conn.execute("SELECT control_id, level, evidence, reviewed_by, updated FROM answers"):
        needs = r["level"] >= config.EVIDENCE_REQUIRED_FROM_LEVEL and not (r["evidence"].strip() or r["reviewed_by"])
        stale = now - r["updated"] > config.STALE_DAYS * 86400
        eff = min(r["level"], config.UNVERIFIED_CAP) if (needs or stale) and r["level"] > config.UNVERIFIED_CAP else r["level"]
        out[r["control_id"]] = {"raw": r["level"], "effective": eff, "capped": eff < r["level"], "no_evidence": needs, "stale": stale}
    return out


def get_levels(conn) -> dict:
    """Levels used for scoring. Unevidenced or stale claims of Managed / Optimised count as Defined."""
    return {k: v["effective"] for k, v in answer_flags(conn).items()}


ASSET_KINDS = {"server": "Server / network device", "cloud": "Cloud service", "iot": "IoT device group", "app": "Application", "data": "Data store"}
DOMAIN_ASSETS = {"cloud": ["cloud"], "iot": ["iot"], "ecommerce": ["app"], "privacy": ["data"], "network": ["server"], "access": ["server", "app"],
                 "intrusion": ["server"], "email": ["app"]}


def asset_pressure(conn) -> dict:
    """Highest criticality of registered assets per risk domain: critical assets raise impact."""
    crit = {}
    for a in conn.execute("SELECT kind, MAX(criticality) c FROM assets WHERE deleted IS NULL GROUP BY kind"):
        crit[a["kind"]] = a["c"]
    return {d: max((crit.get(k, 0) for k in kinds), default=0) for d, kinds in DOMAIN_ASSETS.items()}


def band(score: float) -> str:
    return "critical" if score >= 16 else "high" if score >= 10 else "medium" if score >= 5 else "low"


def _applies(when, tags) -> bool:
    return not when or bool(set(when) & set(tags))


def applicable_risks(tags):
    return [r for r in kb.RISKS if _applies(r["when"], tags)]


def applicable_laws(tags):
    return [x for x in kb.LAWS if _applies(x["when"], tags)]


def applicable_control_ids(tags) -> set:
    ids = {c["id"] for c in kb.CONTROLS if c["domain"] == "governance"}
    for r in applicable_risks(tags):
        ids.update(r["controls"])
    for x in applicable_laws(tags):
        ids.update(x["controls"])
    return ids


def _eff(levels, control_ids) -> float:
    total = sum(kb.CONTROL_INDEX[c]["weight"] for c in control_ids)
    if not total:
        return 0.0
    return sum(levels.get(c, 0) / 4 * kb.CONTROL_INDEX[c]["weight"] for c in control_ids) / total


def alert_counts(conn) -> dict:
    since = time.time() - 24 * 3600
    return {r["risk_id"]: r["n"] for r in conn.execute(
        "SELECT risk_id, COUNT(*) n FROM alerts WHERE ts > ? AND status != 'false_positive' AND risk_id IS NOT NULL "
        "GROUP BY risk_id", (since,))}


def risk_rows(conn, tags, levels) -> list:
    overrides = {r["risk_id"]: r for r in db.rows(conn, "SELECT * FROM risk_overrides")}
    observed = alert_counts(conn)
    pressure = asset_pressure(conn)
    out = []
    for r in applicable_risks(tags):
        ov = overrides.get(r["id"], {})
        L = ov.get("likelihood") or r["L"]
        bump_i = 1 if pressure.get(r["domain"], 0) >= 4 and not ov.get("impact") else 0  # a critical asset in this domain raises impact
        I = min(5, (ov.get("impact") or r["I"]) + bump_i)
        eff = _eff(levels, r["controls"])
        inherent = L * I
        seen = observed.get(r["id"], 0)
        bump = 0 if not seen else 1 if seen < 5 else 2
        residual = inherent * (1 - MITIGATION * eff)
        live = min(5, L + bump) * I * (1 - MITIGATION * eff)
        out.append({
            "id": r["id"], "domain": r["domain"], "title": r["title"], "desc": r["desc"], "L": L, "I": I,
            "inherent": inherent, "asset_bump": bump_i, "effectiveness": round(eff, 3), "residual": round(residual, 1),
            "live": round(live, 1), "bump": bump, "observed": seen, "band": band(live),
            "inherent_band": band(inherent), "status": ov.get("status", "open"), "owner": ov.get("owner", ""),
            "note": ov.get("note", ""), "controls": r["controls"], "laws": r["laws"], "attack": r["attack"],
        })
    return out


def domain_scores(levels, control_ids) -> list:
    out = []
    for key, meta in kb.DOMAINS.items():
        ids = [c for c in control_ids if kb.CONTROL_INDEX[c]["domain"] == key]
        if not ids:
            continue
        answered = sum(1 for c in ids if c in levels)
        out.append({"key": key, "name": meta["name"], "chapter": meta["chapter"], "score": round(_eff(levels, ids) * 100),
                    "controls": len(ids), "answered": answered})
    return out


def maturity_level(score: float) -> dict:
    lvl = 1 if score < 20 else 2 if score < 40 else 3 if score < 60 else 4 if score < 80 else 5
    return {"level": lvl, "name": kb.MATURITY[lvl - 1]}


def compliance_rows(tags, levels) -> list:
    out = []
    for x in applicable_laws(tags):
        eff = _eff(levels, x["controls"])
        status = "met" if eff >= 0.75 else "partial" if eff >= 0.4 else "gap"
        out.append({**x, "coverage": round(eff, 3), "status": status})
    return out


def roadmap(risks, tags, levels) -> list:
    laws = applicable_laws(tags)
    items = []
    for cid in applicable_control_ids(tags):
        c = kb.CONTROL_INDEX[cid]
        lvl = levels.get(cid, 0)
        if lvl >= TARGET_LEVEL:
            continue
        linked = [r for r in risks if cid in r["controls"]]
        benefit = sum(r["inherent"] / max(1, len(r["controls"])) for r in linked)
        linked_laws = [x["id"] for x in laws if cid in x["controls"]]
        benefit += 2 * len(linked_laws)
        gap = TARGET_LEVEL - lvl
        items.append({
            "control_id": cid, "title": c["title"], "domain": c["domain"], "type": c["type"], "current": lvl,
            "target": TARGET_LEVEL, "effort": c["effort"], "guide": c["guide"], "risks": [r["id"] for r in linked],
            "laws": linked_laws, "priority": round(benefit * gap / c["effort"], 1), "quick_win": c["effort"] <= 2,
            "_benefit": benefit, "_linked": linked, "_law_rows": [x for x in laws if x["id"] in linked_laws],
        })
    items.sort(key=lambda i: -i["priority"])
    n = len(items)
    for idx, item in enumerate(items):
        item["phase"] = "0-30 days" if idx < math.ceil(0.3 * n) else "31-60 days" if idx < math.ceil(0.65 * n) else "61-90 days"
        item["rank"] = idx + 1
        item["why"] = _why(item, n)
        for k in ("_benefit", "_linked", "_law_rows"):
            item.pop(k)
    return items


def _why(item: dict, total: int) -> dict:
    """Plain-language reasons behind a roadmap position, built from the same numbers that produced the score."""
    linked = sorted(item["_linked"], key=lambda r: -r["inherent"])
    laws = item["_law_rows"]
    parts = []
    if linked:
        top = linked[0]
        parts.append(f"it reduces {len(linked)} risk{'s' if len(linked) != 1 else ''}, the most serious being \"{top['title']}\" (inherent score {top['inherent']}, {top['inherent_band']})")
    if laws:
        names = ", ".join(sorted({x["law"] for x in laws}))
        parts.append(f"it supports {len(laws)} legal obligation{'s' if len(laws) != 1 else ''} ({names})")
    if not parts:
        parts.append("it is a foundation control that other controls rely on")
    gap = item["target"] - item["current"]
    cost = "a quick win" if item["quick_win"] else "a larger project" if item["effort"] >= 4 else "moderate effort"
    when = {"0-30 days": "first", "31-60 days": "second", "61-90 days": "third"}[item["phase"]]
    sentence = f"Ranked {item['rank']} of {total} and placed in the {when} phase because " + " and ".join(parts) + f". It closes {gap} level{'s' if gap != 1 else ''} (now {item['current']}, target {item['target']}) for effort {item['effort']} of 5, which makes it {cost}."
    return {"sentence": sentence, "risk_titles": [r["title"] for r in linked[:3]], "law_names": sorted({x["law"] for x in laws}),
            "benefit": round(item["_benefit"], 1), "gap": gap, "effort": item["effort"],
            "formula": f"({round(item['_benefit'], 1)} benefit x {gap} level gap) / {item['effort']} effort = {item['priority']}"}


def overview(conn) -> dict:
    org = get_org(conn)
    if not org:
        return {"org": None}
    tags, levels = org["tags"], get_levels(conn)
    ctrl_ids = applicable_control_ids(tags)
    risks = risk_rows(conn, tags, levels)
    domains = domain_scores(levels, ctrl_ids)
    total_w = sum(kb.CONTROL_INDEX[c]["weight"] for c in ctrl_ids)
    posture = round(sum(levels.get(c, 0) / 4 * kb.CONTROL_INDEX[c]["weight"] for c in ctrl_ids) / total_w * 100) if total_w else 0
    comp = compliance_rows(tags, levels)
    inherent_sum = sum(r["inherent"] for r in risks) or 1
    road = roadmap(risks, tags, levels)
    flags = answer_flags(conn)
    counts = {b: sum(1 for r in risks if r["band"] == b) for b in ("critical", "high", "medium", "low")}
    return {
        "org": org, "posture": posture, "maturity": maturity_level(posture), "domains": domains,
        "assessed": sum(1 for c in ctrl_ids if c in levels), "controls_total": len(ctrl_ids),
        "capped": sum(1 for f in flags.values() if f["capped"] and f["no_evidence"]), "stale": sum(1 for f in flags.values() if f["stale"]),
        "residual_index": round(sum(r["residual"] for r in risks) / inherent_sum * 100),
        "live_index": round(sum(r["live"] for r in risks) / inherent_sum * 100),
        "risk_counts": counts, "risks_total": len(risks),
        "top_risks": sorted(risks, key=lambda r: -r["live"])[:6],
        "compliance": {s: sum(1 for x in comp if x["status"] == s) for s in ("met", "partial", "gap")},
        "compliance_total": len(comp), "roadmap_preview": road[:5],
        "heatmap": [{"id": r["id"], "title": r["title"], "L": r["L"], "I": r["I"], "band": r["band"]} for r in risks],
    }
