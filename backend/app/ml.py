"""Runtime for the models trained on public datasets (see ml/train.py).

The SIEM streams real, labelled, held-out records (NSL-KDD and UNSW-NB15 connections, PhiUSIIL URLs) through the trained models.
Verdicts for the replay pools are computed once in a batch, so scoring adds no per-event latency. Thresholds come from metrics.json:
they were tuned on a validation split, never on the test data. If the model files are missing the SIEM falls back to rules only.
"""
import json
import random
import threading
from pathlib import Path

from . import drift, urlfeat

MODELS = Path(__file__).parent / "models"
STATE = {"ready": False, "error": None}
STATS = {"flows_scored": 0, "flows_flagged": 0, "urls_scored": 0, "urls_flagged": 0, "links_checked": 0}
_flows: dict = {}   # NSL-KDD family -> records
_unsw: dict = {}    # UNSW-NB15 family -> records
_urls: dict = {"phish": [], "legit": []}
_models: dict = {}
_known: set = set()
_lock = threading.Lock()

UNSW_FAMILY = {"DoS": "dos", "Reconnaissance": "probe"}  # everything else maps to "exploit" (Exploits, Fuzzers, Generic, Shellcode, Worms, Analysis, Backdoor)


def metrics() -> dict | None:
    p = MODELS / "metrics.json"
    return json.loads(p.read_text()) if p.exists() else None


def warm() -> None:
    """Load models and score the replay pools. Safe to call more than once."""
    if STATE["ready"]:
        return
    with _lock:
        if STATE["ready"]:
            return
        try:
            import joblib
            import numpy as np
            import pandas as pd

            m = metrics()
            if not m:
                raise FileNotFoundError("models/metrics.json missing: run ml/train.py")
            thr = {k: v["binary"]["threshold"] for k, v in m["models"].items()}
            _models.update(thr=thr, url=joblib.load(MODELS / "url_model.joblib"))
            kd = MODELS / "known_domains.txt"
            _known.update(kd.read_text().split() if kd.exists() else [])

            # --- NSL-KDD
            clf, iso = joblib.load(MODELS / "nsl_classifier.joblib"), joblib.load(MODELS / "nsl_isolation_forest.joblib")
            nov_thr = m["models"]["nsl"]["novelty_detector"]["threshold"]
            df = pd.read_csv(MODELS / "replay_flows.csv.gz")
            cols = [c for c in df.columns if c not in ("label", "family")]
            proba, classes = clf.predict_proba(df[cols]), list(clf.classes_)
            p_att = 1 - proba[:, classes.index("normal")]
            nov = -iso.score_samples(df[cols])
            for i, r in enumerate(df.to_dict("records")):
                nonnormal = {c: proba[i][classes.index(c)] for c in classes if c != "normal"}
                fam = max(nonnormal, key=nonnormal.get)
                flagged = bool(p_att[i] >= thr["nsl"])
                _flows.setdefault(r["family"], []).append({
                    "dataset": "NSL-KDD", "proto": r["protocol_type"], "service": r["service"], "flag": r["flag"], "src_bytes": int(r["src_bytes"]), "dst_bytes": int(r["dst_bytes"]),
                    "truth": r["label"], "truth_family": r["family"], "family": fam if flagged else "normal", "p_attack": round(float(p_att[i]), 3), "attack": flagged,
                    "novelty": round(float(nov[i]), 3), "novel": bool(nov[i] > nov_thr)})

            # --- UNSW-NB15
            uclf = joblib.load(MODELS / "unsw_classifier.joblib")
            du = pd.read_csv(MODELS / "replay_flows_unsw.csv.gz")
            ucols = [c for c in du.columns if c != "attack_cat"]
            uprob, uclasses = uclf.predict_proba(du[ucols]), list(uclf.classes_)
            up = 1 - uprob[:, uclasses.index("Normal")]
            for i, r in enumerate(du.to_dict("records")):
                flagged = bool(up[i] >= thr["unsw"])
                nonnormal = {c: uprob[i][uclasses.index(c)] for c in uclasses if c != "Normal"}
                pred = max(nonnormal, key=nonnormal.get)
                fam = UNSW_FAMILY.get(pred, "exploit") if flagged else "normal"
                truth = "normal" if r["attack_cat"] == "Normal" else UNSW_FAMILY.get(r["attack_cat"], "exploit")
                _unsw.setdefault(truth, []).append({
                    "dataset": "UNSW-NB15", "proto": r["proto"], "service": r["service"], "flag": r["state"], "src_bytes": int(r["sbytes"]), "dst_bytes": int(r["dbytes"]),
                    "truth": r["attack_cat"], "truth_family": truth, "family": fam, "p_attack": round(float(up[i]), 3), "attack": flagged, "novelty": 0.0, "novel": False})

            # --- URLs
            du = pd.read_csv(MODELS / "replay_urls.csv.gz")
            X = np.array([urlfeat.features(u) for u in du["url"]], dtype=float)
            pp = _models["url"].predict_proba(X)[:, 1]
            for i, r in enumerate(du.to_dict("records")):
                truth = bool(r["phish"])
                (_urls["phish"] if truth else _urls["legit"]).append({"url": r["url"][:200], "truth_phishing": truth, "p_phish": round(float(pp[i]), 3), "flagged": bool(pp[i] >= thr["urls"])})
            for model, pool in (("nsl", [r for v in _flows.values() for r in v]), ("unsw", [r for v in _unsw.values() for r in v])):
                drift.set_baseline(model, [r["p_attack"] for r in pool], [r["attack"] for r in pool])
            allu = _urls["phish"] + _urls["legit"]
            for model in ("urls", "urls_user"):
                drift.set_baseline(model, [u["p_phish"] for u in allu], [u["flagged"] for u in allu])
            STATE["ready"] = True
        except Exception as exc:  # the SIEM keeps working without the models
            STATE["error"] = str(exc)


def sample_flow(family: str, rng: random.Random, dataset: str = "nsl") -> dict | None:
    pool = (_flows if dataset == "nsl" else _unsw).get(family)
    if not STATE["ready"] or not pool:
        return None
    STATS["flows_scored"] += 1
    r = dict(rng.choice(pool))
    STATS["flows_flagged"] += r["attack"]
    drift.observe("nsl" if dataset == "nsl" else "unsw", r["p_attack"], r["attack"])
    return r


def sample_flow_flagged(family: str, rng: random.Random, dataset: str = "nsl") -> dict | None:
    """A real record of this attack family that the model *does* flag (used to replay a detectable attack)."""
    pool = [r for r in (_flows if dataset == "nsl" else _unsw).get(family, []) if r["attack"] and r["family"] == family]
    if not STATE["ready"] or not pool:
        return None
    STATS["flows_scored"] += 1
    STATS["flows_flagged"] += 1
    return dict(rng.choice(pool))


def sample_url(phishing: bool, rng: random.Random, confident: bool = False) -> dict | None:
    pool = _urls["phish" if phishing else "legit"]
    if confident:
        pool = [u for u in pool if (u["p_phish"] >= 0.9 if phishing else u["p_phish"] <= 0.05)]
    if not STATE["ready"] or not pool:
        return None
    u = dict(rng.choice(pool))
    STATS["urls_scored"] += 1
    STATS["urls_flagged"] += u["flagged"]
    if not confident:  # a hand-picked "obvious" sample says nothing about the model's behaviour on ordinary input
        drift.observe("urls", u["p_phish"], u["flagged"])
    return u


def _registered(host: str) -> str:
    parts = host[4:].split(".") if host.startswith("www.") else host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def score_url(url: str) -> dict:
    """Live scoring of any link typed into the app. Looks at the hostname only; the page is never fetched.
    A reputation list of the 10,000 most-linked domains overrides the model, because look-alike risk is about unknown hosts."""
    warm()
    if not STATE["ready"]:
        raise RuntimeError(STATE["error"] or "models not loaded")
    import numpy as np

    host, userinfo, _, _ = urlfeat.host_of(url)
    p = float(_models["url"].predict_proba(np.array([urlfeat.features(url)], dtype=float))[0, 1])
    thr = _models["thr"]["urls"]
    STATS["links_checked"] += 1
    drift.observe("urls_user", p, p >= thr)
    reasons = urlfeat.reasons(url)
    known = _registered(host) in _known and not userinfo and not urlfeat.IP_RE.match(host)
    if known:
        verdict, basis = "looks legitimate", "Well-known domain (top 10,000 most-linked sites)"
    else:
        verdict = "phishing" if p >= thr else "suspicious" if p >= thr * 0.6 else "no strong warning"
        basis = "Model score on the hostname"
        f = dict(zip(urlfeat.NAMES, urlfeat.features(url)))
        if verdict == "no strong warning" and (f["has_userinfo"] or f["is_ip"] or f["punycode"]):
            verdict, basis = "suspicious", "Structural red flag (an @ before the host, an IP address, or punycode)"
    return {"url": url[:300], "host": host, "p_phish": round(p, 4), "threshold": round(thr, 4), "verdict": verdict, "basis": basis, "reasons": reasons,
            "caveat": "No warning does not mean safe. The model catches obvious look-alike hosts (about 4 in 10 phishing hosts in unseen test data at under 1 % false alarms)."}


def status() -> dict:
    return {"ready": STATE["ready"], "error": STATE["error"], "stats": dict(STATS), "metrics": metrics(),
            "pools": {"nsl": {k: len(v) for k, v in _flows.items()}, "unsw": {k: len(v) for k, v in _unsw.items()}, "urls": {k: len(v) for k, v in _urls.items()}}}
