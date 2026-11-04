"""Train Aegis detection models on public datasets.

  python -I ml/train.py <nsl-kdd dir> <unsw-nb15 dir> <phiusiil csv> <majestic csv> <output dir>

Datasets (download them yourself; not committed):
  * NSL-KDD       KDDTrain+.txt, KDDTest+.txt                              (Canadian Institute for Cybersecurity)
  * UNSW-NB15     official training / testing partitions as CSV            (UNSW Canberra Cyber, Moustafa & Slay)
  * PhiUSIIL      PhiUSIIL_Phishing_URL_Dataset.csv                        (Prasad & Chandra, UCI Machine Learning Repository)
  * Majestic Million  majestic_million.csv  (legitimate domains, CC BY 3.0, majestic.com)

Design rules, so the reported numbers mean something:
  * Every model is scored on data it never saw: the official test partition, or domain-disjoint groups for URLs.
  * The alert threshold is tuned on a *validation* split carved from the training data, never on the test set.
  * Inputs are untrusted downloads, so the script runs in isolated mode (-I). It loads only our own `urlfeat.py` by path.
  * The SHA-256 of every source file is recorded in metrics.json.
"""
import hashlib
import importlib.util
import json
import sys
import time
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.metrics import (accuracy_score, auc, classification_report, confusion_matrix, f1_score, precision_recall_curve, precision_score,
                             recall_score, roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OrdinalEncoder

ROOT = Path(__file__).resolve().parents[1]
TARGET_PRECISION = {"nsl": 0.95, "unsw": 0.95, "urls": 0.99}  # per model: a link checker must raise far fewer false alarms

NSL_COLS = ["duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land", "wrong_fragment", "urgent", "hot", "num_failed_logins",
            "logged_in", "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations", "num_shells", "num_access_files",
            "num_outbound_cmds", "is_host_login", "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
            "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
            "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate", "dst_host_rerror_rate",
            "dst_host_srv_rerror_rate"]
NSL_CAT = ["protocol_type", "service", "flag"]
FAMILY = {}
for fam, names in {"dos": "back land neptune pod smurf teardrop mailbomb apache2 processtable udpstorm worm",
                   "probe": "ipsweep nmap portsweep satan mscan saint",
                   "r2l": "ftp_write guess_passwd imap multihop phf spy warezclient warezmaster sendmail named snmpgetattack snmpguess xlock xsnoop httptunnel",
                   "u2r": "buffer_overflow loadmodule perl rootkit ps sqlattack xterm"}.items():
    for n in names.split():
        FAMILY[n] = fam


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def prep(cat, cols):
    num = [c for c in cols if c not in cat]
    return ColumnTransformer([("cat", OrdinalEncoder(handle_unknown="use_encoded_value", unknown_value=-1), cat), ("num", "passthrough", num)])


def pick_threshold(y_val, p_val, target):
    """Highest recall whose validation precision is at least `target` (falls back to best F1)."""
    p, r, t = precision_recall_curve(y_val, p_val)
    ok = [(r[i], t[i]) for i in range(len(t)) if p[i] >= target]
    if ok:
        return float(max(ok)[1]), f"highest recall at validation precision >= {target:.0%}"
    f1 = 2 * p[:-1] * r[:-1] / np.maximum(p[:-1] + r[:-1], 1e-9)
    return float(t[int(np.argmax(f1))]), "best validation F1 (target precision not reachable)"


def binary_block(y_te, p_te, thr, reason, y_val, p_val):
    pred = (p_te >= thr).astype(int)
    p, r, _ = precision_recall_curve(y_te, p_te)
    idx = np.linspace(0, len(p) - 1, min(40, len(p))).astype(int)
    return {
        "threshold": round(thr, 4), "threshold_rule": reason,
        "at_threshold": {"precision": round(precision_score(y_te, pred, zero_division=0), 4), "recall": round(recall_score(y_te, pred), 4),
                         "f1": round(f1_score(y_te, pred), 4), "false_positive_rate": round(float(((pred == 1) & (y_te == 0)).sum() / max(1, (y_te == 0).sum())), 4)},
        "at_0_5": {"precision": round(precision_score(y_te, (p_te >= .5).astype(int), zero_division=0), 4), "recall": round(recall_score(y_te, (p_te >= .5).astype(int)), 4)},
        "roc_auc": round(roc_auc_score(y_te, p_te), 4), "pr_auc": round(auc(r, p), 4),
        "pr_curve": [{"r": round(float(r[i]), 4), "p": round(float(p[i]), 4)} for i in idx],
        "validation_rows": int(len(y_val)),
    }


def fit_multiclass(X, y, cat, cols, normal_label, seed=7, iters=200):
    X_tr, X_val, y_tr, y_val = train_test_split(X, y, test_size=0.15, stratify=y, random_state=seed)
    clf = Pipeline([("prep", prep(cat, cols)), ("model", HistGradientBoostingClassifier(max_iter=iters, learning_rate=0.08, max_leaf_nodes=31, class_weight="balanced", random_state=seed))])
    clf.fit(X_tr, y_tr)
    classes = list(clf.classes_)
    p_val = 1 - clf.predict_proba(X_val)[:, classes.index(normal_label)]
    return clf, classes, (y_val != normal_label).astype(int).to_numpy(), p_val, len(X_tr)


# ------------------------------------------------------------------------ NSL-KDD
def load_kdd(path):
    df = pd.read_csv(path, header=None, names=NSL_COLS + ["label", "difficulty"])
    assert not (set(df["label"]) - set(FAMILY) - {"normal"})
    df["family"] = df["label"].map(lambda x: "normal" if x == "normal" else FAMILY[x])
    return df


def train_nsl(raw: Path, out: Path):
    train, test = load_kdd(raw / "KDDTrain+.txt"), load_kdd(raw / "KDDTest+.txt")
    print(f"NSL-KDD  train {len(train):,}  test {len(test):,}")
    clf, classes, yv, pv, n_tr = fit_multiclass(train[NSL_COLS], train["family"], NSL_CAT, NSL_COLS, "normal")
    thr, why = pick_threshold(yv, pv, TARGET_PRECISION["nsl"])
    proba = clf.predict_proba(test[NSL_COLS])
    p_te = 1 - proba[:, classes.index("normal")]
    y_te = (test["family"] != "normal").astype(int).to_numpy()
    pred = clf.predict(test[NSL_COLS])
    order = ["normal", "dos", "probe", "r2l", "u2r"]
    rep = classification_report(test["family"], pred, labels=order, output_dict=True, zero_division=0)
    normal = train[train["family"] == "normal"]
    iso = Pipeline([("prep", prep(NSL_CAT, NSL_COLS)), ("model", IsolationForest(n_estimators=200, random_state=7))]).fit(normal[NSL_COLS])
    iso_thr = float(np.quantile(-iso.score_samples(normal[NSL_COLS]), 0.99))
    joblib.dump(clf, out / "nsl_classifier.joblib", compress=3)
    joblib.dump(iso, out / "nsl_isolation_forest.joblib", compress=3)
    pool = pd.concat([test[test["family"] == f].sample(min(n, (test["family"] == f).sum()), random_state=7) for f, n in (("normal", 2500), ("dos", 500), ("probe", 500), ("r2l", 400), ("u2r", 52))])
    pool[NSL_COLS + ["label", "family"]].to_csv(out / "replay_flows.csv.gz", index=False)
    return {
        "name": "Network intrusion classifier", "dataset": "NSL-KDD", "model": "HistGradientBoosting, 5 classes", "split": "official KDDTrain+ / KDDTest+",
        "train_rows": n_tr, "test_rows": len(test), "features": len(NSL_COLS), "test_accuracy": round(accuracy_score(test["family"], pred), 4),
        "binary": binary_block(y_te, p_te, thr, why, yv, pv),
        "per_class": {c: {"precision": round(rep[c]["precision"], 3), "recall": round(rep[c]["recall"], 3), "support": int(rep[c]["support"])} for c in order},
        "novelty_detector": {"model": "IsolationForest (trained on normal traffic only)", "roc_auc": round(roc_auc_score(y_te, -iso.score_samples(test[NSL_COLS])), 4), "threshold": round(iso_thr, 4)},
        "note": "KDDTest+ contains attack types absent from training, so rare classes (R2L, U2R) score low by design. The dataset dates from 1999 traffic.",
    }


# ------------------------------------------------------------------------ UNSW-NB15
def train_unsw(d: Path, out: Path):
    a, b = pd.read_csv(d / "unsw_train.csv", encoding="utf-8-sig"), pd.read_csv(d / "unsw_test.csv", encoding="utf-8-sig")
    train, test = (a, b) if len(a) > len(b) else (b, a)  # official partition: 175,341 training rows, 82,332 testing rows (mirror file names are swapped)
    assert len(train) == 175341 and len(test) == 82332, (len(train), len(test))
    cat = ["proto", "service", "state"]
    cols = [c for c in train.columns if c not in ("id", "attack_cat", "label")]
    for df in (train, test):
        df["attack_cat"] = df["attack_cat"].fillna("Normal").astype(str).str.strip()
    print(f"UNSW-NB15 train {len(train):,}  test {len(test):,}")
    clf, classes, yv, pv, n_tr = fit_multiclass(train[cols], train["attack_cat"], cat, cols, "Normal", iters=120)
    thr, why = pick_threshold(yv, pv, TARGET_PRECISION["unsw"])
    proba = clf.predict_proba(test[cols])
    p_te = 1 - proba[:, classes.index("Normal")]
    y_te = (test["attack_cat"] != "Normal").astype(int).to_numpy()
    pred = clf.predict(test[cols])
    rep = classification_report(test["attack_cat"], pred, labels=classes, output_dict=True, zero_division=0)
    joblib.dump(clf, out / "unsw_classifier.joblib", compress=3)
    parts = [test[test["attack_cat"] == c].sample(min(n, (test["attack_cat"] == c).sum()), random_state=7) for c, n in
             [("Normal", 2500)] + [(c, 300) for c in classes if c != "Normal"]]
    pd.concat(parts)[cols + ["attack_cat"]].to_csv(out / "replay_flows_unsw.csv.gz", index=False)
    return {
        "name": "Modern network classifier", "dataset": "UNSW-NB15", "model": f"HistGradientBoosting, {len(classes)} classes", "split": "official training / testing partitions",
        "train_rows": n_tr, "test_rows": len(test), "features": len(cols), "test_accuracy": round(accuracy_score(test["attack_cat"], pred), 4),
        "binary": binary_block(y_te, p_te, thr, why, yv, pv),
        "per_class": {c: {"precision": round(rep[c]["precision"], 3), "recall": round(rep[c]["recall"], 3), "support": int(rep[c]["support"])} for c in classes},
        "note": "Synthetic-but-realistic 2015 traffic from the Australian Centre for Cyber Security's IXIA lab. Generic and Exploit classes dominate the attacks.",
    }


# ------------------------------------------------------------------------ URLs
PATHS = ["", "/", "/index.html", "/about", "/contact", "/products", "/products/item?id=4521", "/search?q=shoes", "/login", "/account/settings",
         "/blog/2023/05/new-features", "/en/home", "/wp-content/uploads/2022/06/image.png", "/docs/getting-started", "/news/article/world-12345",
         "/user/profile?id=88", "/signin", "/verify", "/secure/update", "/download/file.pdf", "/help/contact-us", "/cart/checkout", "/portal/home"]
SUBS = ["www", "mail", "docs", "support", "login", "accounts", "shop", "blog", "api", "portal", "secure", "app", "m", "en", "help", "cdn", "store"]


def host_of(url):
    from urllib.parse import urlparse
    return (urlparse(url if "://" in url else "http://" + url).hostname or "").lower()


def reg_key(host):
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def synth(host, rng, sub_p):
    """Rebuild a URL around a real hostname with a random scheme, optional subdomain and path, so these cannot predict the label."""
    h = host[4:] if host.startswith("www.") else host
    if rng.random() < sub_p:
        h = f"{rng.choice(SUBS)}.{h}"
    return f"{'https' if rng.random() < 0.85 else 'http'}://{h}{rng.choice(PATHS)}"


def train_urls(csv: Path, majestic: Path, out: Path):
    import random

    spec = importlib.util.spec_from_file_location("urlfeat", ROOT / "backend" / "app" / "urlfeat.py")
    uf = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(uf)
    rng = random.Random(7)
    raw = pd.read_csv(csv, encoding="utf-8-sig", usecols=["URL", "label"]).dropna()
    legit_hosts = [host_of(u) for u in raw.loc[raw["label"] == 1, "URL"]]
    maj = pd.read_csv(majestic, usecols=["GlobalRank", "Domain"]).dropna()
    maj_hosts = list(maj.loc[maj["GlobalRank"] <= 100000, "Domain"]) + list(maj.loc[maj["GlobalRank"] > 100000, "Domain"].sample(60000, random_state=7))
    rows = []
    # In PhiUSIIL every legitimate URL is exactly https://www.<domain> and phishing almost never is: a model trained on the raw strings learns that artefact.
    # So legitimate hosts are rebuilt with random scheme / subdomain / path, and half of the phishing URLs get the same treatment.
    for h in legit_hosts + maj_hosts:
        if h:
            rows.append((synth(h, rng, 0.45), 0, reg_key(h)))  # synthetic subdomains: legitimate sites have them too (mail.google.com)
    for u, lab in zip(raw["URL"], raw["label"]):
        if lab == 0:
            h = host_of(u)
            rows.append((u, 1, reg_key(h)))
    df = pd.DataFrame(rows, columns=["url", "phish", "group"]).drop_duplicates("url")
    legit_df, phish_df = df[df["phish"] == 0], df[df["phish"] == 1]
    df = pd.concat([legit_df.sample(min(len(legit_df), int(len(phish_df) * 1.8)), random_state=7), phish_df])
    print(f"URLs (host-only model) {len(df):,}  (phishing {df['phish'].mean():.1%}, {df['group'].nunique():,} distinct registered domains)")
    tr_idx, te_idx = next(GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=7).split(df, groups=df["group"]))  # no domain in both train and test
    train, test = df.iloc[tr_idx], df.iloc[te_idx]
    X_tr = np.array([uf.features(u) for u in train["url"]], dtype=float)
    X_te = np.array([uf.features(u) for u in test["url"]], dtype=float)
    X_fit, X_val, y_fit, y_val = train_test_split(X_tr, train["phish"].to_numpy(), test_size=0.15, stratify=train["phish"], random_state=7)
    model = HistGradientBoostingClassifier(max_iter=250, learning_rate=0.07, max_leaf_nodes=24, l2_regularization=1.0, random_state=7).fit(X_fit, y_fit)
    pv, p_te = model.predict_proba(X_val)[:, 1], model.predict_proba(X_te)[:, 1]
    thr, why = pick_threshold(y_val, pv, TARGET_PRECISION["urls"])
    y_te = test["phish"].to_numpy()

    ood = json.loads((ROOT / "ml" / "ood_urls.json").read_text(encoding="utf-8"))
    ood_urls = ood["legitimate"] + ood["phishing"]
    ood_y = np.array([0] * len(ood["legitimate"]) + [1] * len(ood["phishing"]))
    ood_p = model.predict_proba(np.array([uf.features(u) for u in ood_urls], dtype=float))[:, 1]
    ood_pred = (ood_p >= thr).astype(int)
    wrong = [{"url": u, "p": round(float(p), 3), "expected": "phishing" if y else "legitimate"} for u, p, y, q in zip(ood_urls, ood_p, ood_y, ood_pred) if q != y]

    joblib.dump(model, out / "url_model.joblib", compress=3)
    (out / "known_domains.txt").write_text("
".join(maj.loc[maj["GlobalRank"] <= 10000, "Domain"].str.lower()))  # reputation allowlist
    pool = pd.concat([test[test["phish"] == 1].sample(1500, random_state=7), test[test["phish"] == 0].sample(1500, random_state=7)])
    pool[["url", "phish"]].to_csv(out / "replay_urls.csv.gz", index=False)
    block = binary_block(y_te, p_te, thr, why, y_val, pv)
    block["out_of_distribution"] = {"urls": len(ood_urls), "accuracy": round(float((ood_pred == ood_y).mean()), 3), "legit_flagged": int(((ood_pred == 1) & (ood_y == 0)).sum()),
                                    "phishing_missed": int(((ood_pred == 0) & (ood_y == 1)).sum()), "errors": wrong}
    return {
        "name": "Phishing link classifier", "dataset": "PhiUSIIL + Majestic Million", "model": f"HistGradientBoosting on {len(uf.NAMES)} hostname features", "split": "domain-disjoint 80/20",
        "train_rows": len(X_fit), "test_rows": len(test), "features": len(uf.NAMES), "test_accuracy": round(accuracy_score(y_te, (p_te >= thr).astype(int)), 4),
        "binary": block, "feature_names": uf.NAMES,
        "note": "Scores the hostname only and never opens the page. Path and query are ignored on purpose: in PhiUSIIL every legitimate URL is exactly https://www.<domain>, "
                "so a model that sees them learns the collection artefact (a first version scored 99.6 % on the hold-out but called ordinary links phishing). "
                "Legitimate hosts come from PhiUSIIL and Majestic Million with synthetic subdomains. The independent hand-written set is a smoke test, not a benchmark.",
    }


def main(nsl, unsw, phi, majestic, out_dir):
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    nsl, unsw, phi, majestic = Path(nsl), Path(unsw), Path(phi), Path(majestic)
    sources = {p.name: sha256(p) for p in (nsl / "KDDTrain+.txt", nsl / "KDDTest+.txt", unsw / "unsw_train.csv", unsw / "unsw_test.csv", phi, majestic)}
    if len(sys.argv) > 6 and sys.argv[6] == "urls-only" and (out / "metrics.json").exists():  # quick re-run while iterating on the URL model
        old = json.loads((out / "metrics.json").read_text())
        models = {**old["models"], "urls": train_urls(phi, majestic, out)}
    else:
        models = {"nsl": train_nsl(nsl, out), "unsw": train_unsw(unsw, out), "urls": train_urls(phi, majestic, out)}
    (out / "metrics.json").write_text(json.dumps({"trained_at": time.strftime("%Y-%m-%d %H:%M:%S"), "sources": sources, "target_precision": TARGET_PRECISION, "models": models}, indent=2))
    for k, m in models.items():
        b = m["binary"]
        print(f"{k:5} acc {m['test_accuracy']:.3f} | at threshold {b['threshold']}: precision {b['at_threshold']['precision']:.3f} recall {b['at_threshold']['recall']:.3f} fpr {b['at_threshold']['false_positive_rate']:.3f} | ROC-AUC {b['roc_auc']} PR-AUC {b['pr_auc']}")
        if "per_class" in m:
            print("      recall:", {c: v["recall"] for c, v in m["per_class"].items()})


if __name__ == "__main__":
    if len(sys.argv) not in (6, 7):
        sys.exit(__doc__)
    main(*sys.argv[1:6])
