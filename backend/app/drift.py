"""Model drift tracking.

Each model's scores on what it has recently seen are compared with its scores on the held-out data it was evaluated on (the baseline), using the
population stability index (PSI) over ten score bins, plus the share of records it flags. A snapshot is stored about every half hour so the
trend is visible. PSI under 0.10 is stable, 0.10 to 0.25 is worth watching, above 0.25 is a real shift.

The limit that matters: the simulator chooses which attack families to replay, so "drift" on the replayed flows mostly measures that choice,
not the world changing. Links typed into the e-mail/link checker are real input, so that series ("urls_user") is the honest one; with real
log sources feeding the models the others would become meaningful too. Counters are per process.
"""
import math
import threading
import time
from collections import deque

from . import db

BINS = 10
WINDOW = 1000
MIN_N = 40
EVERY = 1800
_lock = threading.Lock()
_base: dict = {}      # model -> {"props": [...], "flag_rate": float, "n": int}
_live: dict = {}      # model -> deque[(score, flagged)]
_last = [0.0]
LABEL = {"nsl": "Network flows (NSL-KDD)", "unsw": "Network flows (UNSW-NB15)", "urls": "Link model, replayed URLs", "urls_user": "Link model, links typed in by users"}


def _hist(scores) -> list:
    counts = [0] * BINS
    for s in scores:
        counts[min(BINS - 1, max(0, int(s * BINS)))] += 1
    n = max(1, len(scores))
    return [c / n for c in counts]


def set_baseline(model: str, scores: list, flags: list) -> None:
    if not scores:
        return
    with _lock:
        _base[model] = {"props": _hist(scores), "flag_rate": sum(flags) / len(flags), "n": len(scores)}
        _live.setdefault(model, deque(maxlen=WINDOW))


def observe(model: str, score: float, flagged: bool) -> None:
    with _lock:
        _live.setdefault(model, deque(maxlen=WINDOW)).append((float(score), bool(flagged)))


def psi(base: list, live: list) -> float:
    eps = 1e-4
    return sum((max(l, eps) - max(b, eps)) * math.log(max(l, eps) / max(b, eps)) for b, l in zip(base, live))


def verdict(value: float) -> str:
    return "stable" if value < 0.10 else "watch" if value < 0.25 else "drift"


def measure() -> list:
    out = []
    with _lock:
        for model, base in _base.items():
            window = list(_live.get(model, ()))
            row = {"model": model, "label": LABEL.get(model, model), "n": len(window), "baseline_n": base["n"], "base_flag_rate": round(base["flag_rate"], 4)}
            if len(window) < MIN_N:
                out.append({**row, "psi": None, "flag_rate": None, "mean_score": None, "status": "collecting"})
                continue
            scores = [s for s, _ in window]
            value = psi(base["props"], _hist(scores))
            out.append({**row, "psi": round(value, 4), "flag_rate": round(sum(f for _, f in window) / len(window), 4),
                        "mean_score": round(sum(scores) / len(scores), 4), "status": verdict(value)})
    return out


def snapshot(conn, force: bool = False) -> int:
    """Store the current measurements (at most every EVERY seconds). Returns the number of rows written."""
    now = time.time()
    if not force and now - _last[0] < EVERY:
        return 0
    _last[0] = now
    n = 0
    for m in measure():
        if m["status"] == "collecting":
            continue
        conn.execute("INSERT INTO model_drift (ts, model, n, psi, flag_rate, base_flag_rate, mean_score, status) VALUES (?,?,?,?,?,?,?,?)",
                     (now, m["model"], m["n"], m["psi"], m["flag_rate"], m["base_flag_rate"], m["mean_score"], m["status"]))
        n += 1
    conn.commit()
    return n


def report(conn) -> dict:
    hist = db.rows(conn, "SELECT ts, model, psi, flag_rate, status FROM model_drift WHERE ts > ? ORDER BY ts", (time.time() - 7 * 86400,))
    return {"current": measure(), "history": hist, "thresholds": {"watch": 0.10, "drift": 0.25}, "min_records": MIN_N,
            "caveat": "Replayed network flows are chosen by the simulator, so their drift reflects that choice. Links typed in by users are real input; treat that series as the meaningful one."}
