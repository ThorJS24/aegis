"""Framework crosswalk: every control in the knowledge base mapped to ISO/IEC 27001:2022 Annex A, NIST CSF 2.0 and CIS Controls v8.

The ISO references come from the controls' own `iso` field. The CSF categories and CIS controls were assigned by this project as an
*indicative* mapping (the same idea as the mapping explorers in open-source GRC tools). For audit use, confirm against NIST's OLIR
catalog and the CIS "Controls v8 mapping to NIST CSF 2.0" white paper. Coverage here means "controls in this tool that address the item",
not a certification claim.
"""
import re

from . import kb

# ---- NIST CSF 2.0: 6 functions, 22 categories
CSF = {
    "GV": ("Govern", {"OC": "Organizational Context", "RM": "Risk Management Strategy", "RR": "Roles, Responsibilities and Authorities", "PO": "Policy", "OV": "Oversight", "SC": "Cybersecurity Supply Chain Risk Management"}),
    "ID": ("Identify", {"AM": "Asset Management", "RA": "Risk Assessment", "IM": "Improvement"}),
    "PR": ("Protect", {"AA": "Identity Management, Authentication and Access Control", "AT": "Awareness and Training", "DS": "Data Security", "PS": "Platform Security", "IR": "Technology Infrastructure Resilience"}),
    "DE": ("Detect", {"CM": "Continuous Monitoring", "AE": "Adverse Event Analysis"}),
    "RS": ("Respond", {"MA": "Incident Management", "AN": "Incident Analysis", "CO": "Incident Response Reporting and Communication", "MI": "Incident Mitigation"}),
    "RC": ("Recover", {"RP": "Incident Recovery Plan Execution", "CO": "Incident Recovery Communication"}),
}

# ---- CIS Controls v8: 18 controls
CIS = {
    1: "Inventory and Control of Enterprise Assets", 2: "Inventory and Control of Software Assets", 3: "Data Protection", 4: "Secure Configuration of Enterprise Assets and Software",
    5: "Account Management", 6: "Access Control Management", 7: "Continuous Vulnerability Management", 8: "Audit Log Management", 9: "Email and Web Browser Protections",
    10: "Malware Defenses", 11: "Data Recovery", 12: "Network Infrastructure Management", 13: "Network Monitoring and Defense", 14: "Security Awareness and Skills Training",
    15: "Service Provider Management", 16: "Application Software Security", 17: "Incident Response Management", 18: "Penetration Testing",
}

# control id -> (CSF categories, CIS controls)
MAP = {
    "GOV-01": (["GV.PO"], []), "GOV-02": (["ID.AM"], [1, 2, 3]), "GOV-03": (["GV.RM", "ID.RA"], []), "GOV-04": (["PR.AT"], [14]), "GOV-05": (["GV.RR"], []), "GOV-06": (["GV.OV", "ID.IM"], []),
    "ACC-01": (["PR.AA"], [6]), "ACC-02": (["PR.AA"], [5, 6]), "ACC-03": (["PR.AA"], [5]), "ACC-04": (["PR.AA"], [5, 6]), "ACC-05": (["PR.AA"], [5, 6]), "ACC-06": (["PR.PS"], [4, 7, 10]),
    "NET-01": (["PR.IR"], [12]), "NET-02": (["PR.IR"], [4, 12, 13]), "NET-03": (["PR.IR", "PR.AA"], [12, 13]), "NET-04": (["PR.IR"], [12]), "NET-05": (["PR.IR"], [12, 13]),
    "DET-01": (["DE.CM", "PR.PS"], [8]), "DET-02": (["DE.CM"], [13]), "DET-03": (["DE.AE"], [8, 13]), "DET-04": (["RS.MA"], [17]), "DET-05": (["ID.RA"], [7, 18]), "DET-06": (["RS.CO"], [17]),
    "CLD-01": (["GV.SC"], [15]), "CLD-02": (["PR.DS"], [3]), "CLD-03": (["PR.PS", "PR.AA"], [3, 4, 5]), "CLD-04": (["PR.DS", "RC.RP"], [11]), "CLD-05": (["GV.SC"], [15]),
    "IOT-01": (["ID.AM", "PR.AA"], [1, 4, 5]), "IOT-02": (["PR.PS"], [2, 7]), "IOT-03": (["PR.IR"], [12]), "IOT-04": (["PR.DS"], [3, 13]), "IOT-05": (["PR.PS", "ID.AM"], [1, 4]),
    "EML-01": (["PR.IR"], [9]), "EML-02": (["PR.PS", "DE.CM"], [9, 10]), "EML-03": (["PR.AT", "DE.AE"], [14]), "EML-04": (["PR.DS"], [3, 9]),
    "ECO-01": (["PR.DS"], [3]), "ECO-02": (["PR.DS"], [3, 16]), "ECO-03": (["PR.PS"], [16]), "ECO-04": (["DE.AE"], [13]), "ECO-05": (["PR.DS"], [16]),
    "PRV-01": (["ID.AM", "GV.OC"], [3]), "PRV-02": (["GV.OC"], [3]), "PRV-03": (["GV.OC"], [3]), "PRV-04": (["PR.DS"], [3]), "PRV-05": (["GV.OC"], [3]), "PRV-06": (["RS.CO"], [17]),
    "PRV-07": (["PR.DS"], [3, 16]), "PRV-08": (["GV.RR"], []),
    "PHY-01": (["PR.AA"], []), "PHY-02": (["PR.IR"], []), "PHY-03": (["PR.DS"], [3]), "HR-01": (["GV.RR"], []), "HR-02": (["PR.AT"], [14]),
}

# ---- ISO/IEC 27001:2022 Annex A: 93 controls in four themes
ISO_THEMES = {"A.5": ("Organizational", 37), "A.6": ("People", 8), "A.7": ("Physical", 14), "A.8": ("Technological", 34)}
_REF = re.compile(r"A\.(\d+)\.(\d+)(?:\s*-\s*A\.(\d+)\.(\d+))?")


def iso_refs(text: str) -> list:
    """'A.5.15, A.5.18' or 'A.5.24-A.5.26' -> ['A.5.15', ...]. Management-system clauses (6.1.2, 9.2) are not Annex A controls and are skipped."""
    out = []
    for m in _REF.finditer(text or ""):
        a, b, c, d = m.groups()
        if c:
            out += [f"A.{a}.{n}" for n in range(int(b), int(d) + 1)]
        else:
            out.append(f"A.{a}.{b}")
    return out


def _avg(levels, ids):
    got = [levels[i] for i in ids if i in levels]
    return round(sum(got) / len(got) / 4 * 100) if got else None  # None = nothing assessed yet


def coverage(levels: dict, applicable: set) -> dict:
    """Per framework element: which of this tool's controls address it and how mature they are (0-100)."""
    mapped = [cid for cid in MAP if cid in applicable]
    # ISO
    iso_ctrl: dict = {}
    for c in kb.CONTROLS:
        if c["id"] in applicable:
            for ref in iso_refs(c["iso"]):
                iso_ctrl.setdefault(ref, []).append(c["id"])
    iso = []
    for key, (name, total) in ISO_THEMES.items():
        refs = sorted((r for r in iso_ctrl if r.startswith(key + ".")), key=lambda r: int(r.split(".")[2]))
        ids = sorted({cid for r in refs for cid in iso_ctrl[r]})
        iso.append({"key": key, "name": name, "total": total, "referenced": len(refs), "refs": refs, "controls": ids, "maturity": _avg(levels, ids)})
    # CSF
    csf = []
    for fkey, (fname, cats) in CSF.items():
        items = []
        for ckey, cname in cats.items():
            ids = [cid for cid in mapped if f"{fkey}.{ckey}" in MAP[cid][0]]
            items.append({"id": f"{fkey}.{ckey}", "name": cname, "controls": ids, "maturity": _avg(levels, ids)})
        scored = [i["maturity"] for i in items if i["maturity"] is not None]
        csf.append({"key": fkey, "name": fname, "categories": items, "maturity": round(sum(scored) / len(scored)) if scored else None,
                    "covered": sum(1 for i in items if i["controls"]), "total": len(items)})
    # CIS
    cis = []
    for n, name in CIS.items():
        ids = [cid for cid in mapped if n in MAP[cid][1]]
        cis.append({"id": n, "name": name, "controls": ids, "maturity": _avg(levels, ids)})
    return {"iso": iso, "csf": csf, "cis": cis, "controls_mapped": len(mapped),
            "note": "Indicative mapping authored for this tool. Confirm against NIST OLIR and the CIS v8 to CSF 2.0 mapping before using it as audit evidence."}
