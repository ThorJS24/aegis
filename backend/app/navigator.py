"""Export an incident's attack path as an ATT&CK Navigator layer (layer file format 4.5), so it can be opened in MITRE's Navigator
and shared with other tools. Built only from the alerts already attached to the incident: nothing is looked up or guessed."""
import re
from datetime import datetime, timezone

TECHNIQUE = re.compile(r"^T\d{4}(?:\.\d{3})?$")
SEV_NAME = {1: "low", 2: "low", 3: "medium", 4: "high", 5: "critical"}


def shortname(tactic: str) -> str:
    """'Command and Control' -> 'command-and-control', the identifier Navigator uses for a tactic column."""
    return re.sub(r"[^a-z0-9]+", "-", tactic.lower()).strip("-")


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="seconds")


def layer(incident: dict, alerts: list[dict], org: str = "") -> dict:
    """`incident` needs id, title, ts_open; each alert needs ts, title, severity, tactic, technique (and optionally sim)."""
    merged: dict[tuple[str, str], dict] = {}
    for a in sorted(alerts, key=lambda x: x["ts"]):
        tech = (a.get("technique") or "").strip().split(" ")[0]
        if not TECHNIQUE.match(tech):
            continue  # an alert without a real technique id has nothing to show on the matrix
        tac = shortname(a.get("tactic") or "")
        m = merged.setdefault((tech, tac), {"first": a["ts"], "titles": [], "sev": 0, "n": 0})
        m["n"] += 1
        m["sev"] = max(m["sev"], int(a.get("severity") or 1))
        if a["title"] not in m["titles"]:
            m["titles"].append(a["title"])
    techniques = []
    for step, ((tech, tac), m) in enumerate(sorted(merged.items(), key=lambda kv: kv[1]["first"]), start=1):
        t = {
            "techniqueID": tech,
            "score": min(5, max(1, m["sev"])),
            "comment": f"Step {step} of the attack path. " + "; ".join(m["titles"]),
            "metadata": [{"name": "step", "value": str(step)}, {"name": "first seen (UTC)", "value": _iso(m["first"])}, {"name": "alerts", "value": str(m["n"])}, {"name": "highest severity", "value": SEV_NAME.get(m["sev"], "low")}],
        }
        if tac:
            t["tactic"] = tac
        techniques.append(t)
    simulated = any(a.get("sim") for a in alerts)
    return {
        "name": f"Aegis incident #{incident['id']}: {incident['title']}"[:120],
        "versions": {"layer": "4.5"},  # the ATT&CK release is left to Navigator's default rather than naming one that was not checked
        "domain": "enterprise-attack",
        "description": (f"Attack path of an incident{' in ' + org if org else ''}, from the {len(alerts)} alert(s) attached to it. Score is the highest alert severity (1 low to 5 critical). "
                        f"Opened {_iso(incident['ts_open'])}." + (" Contains simulated events." if simulated else "")),
        "sorting": 3,
        "layout": {"layout": "side", "showName": True, "showID": True, "expandedSubtechniques": "annotated"},
        "hideDisabled": False,
        "techniques": techniques,
        "gradient": {"colors": ["#ffe766", "#ff6666"], "minValue": 1, "maxValue": 5},
        "legendItems": [{"label": "Seen in this incident, darker is more severe", "color": "#ff6666"}],
        "showTacticRowBackground": False,
        "selectTechniquesAcrossTactics": True,
    }
