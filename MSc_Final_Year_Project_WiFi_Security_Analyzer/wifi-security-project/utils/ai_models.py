"""
ai_models.py
============
AI pipeline: Random Forest · SVM · Isolation Forest · LIME

Dataset: 60,000-sample synthetic dataset grounded in published
WiFi security research (AWID, CICIDS2017, IEEE 802.11 standards).
20,000 samples per class — Low Risk / Moderate / High Risk.

Scoring: deterministic multi-factor formula, 0–100, no randomness.
"""

import logging
import pickle
from pathlib import Path

import numpy as np
import pandas as pd

logger = logging.getLogger(__name__)

MODEL_DIR   = Path(__file__).parent.parent / "models"
DATASET_DIR = Path(__file__).parent.parent / "dataset"
MODEL_DIR.mkdir(exist_ok=True)
DATASET_DIR.mkdir(exist_ok=True)

RF_PATH   = MODEL_DIR / "random_forest.pkl"
SVM_PATH  = MODEL_DIR / "svm_model.pkl"
IF_PATH   = MODEL_DIR / "isolation_forest.pkl"
SC_PATH   = MODEL_DIR / "scaler.pkl"
META_PATH = MODEL_DIR / "model_meta.pkl"

FEATURES = [
    "signal_dbm",         # Received signal strength (dBm)
    "channel",            # 802.11 channel number
    "frequency_band",     # 0 = 2.4 GHz, 1 = 5 GHz
    "encryption_score",   # 0 = Open … 5 = WPA3
    "beacon_interval",    # Time between beacons (TU, 1 TU = 1.024 ms)
    "packet_rate",        # Observed frames per second
    "inter_arrival_time", # Mean gap between consecutive frames (seconds)
    "tx_rate_mbps",       # Transmit link rate (Mbps)
    "rx_rate_mbps",       # Receive link rate (Mbps)
]
RISK_LABELS = ["Low Risk", "Moderate", "High Risk"]

ENC_SCORE = {
    "WPA3": 5, "WPA2/WPA3": 4, "WPA2": 3,
    "WPA": 2, "WEP": 1, "Open": 0,
}


def _enc_score(enc: str) -> int:
    for k, v in ENC_SCORE.items():
        if k.lower() in enc.lower():
            return v
    return 3


def _freq_band(freq: str) -> int:
    return 1 if "5" in str(freq) else 0


# ─────────────────────────────────────────────────────────────────────────────
# Load the pre-built 60 k dataset from CSV
# ─────────────────────────────────────────────────────────────────────────────
def _load_dataset():
    csv = DATASET_DIR / "wifi_security_dataset.csv"
    if not csv.exists():
        raise FileNotFoundError(f"Dataset not found: {csv}")
    df = pd.read_csv(csv)
    X  = df[FEATURES].values
    y  = df["risk_class"].values.astype(int)
    return X, y


# ─────────────────────────────────────────────────────────────────────────────
# Train all models on the 60 k dataset
# ─────────────────────────────────────────────────────────────────────────────
def train_models(force: bool = False):
    if not force and RF_PATH.exists() and META_PATH.exists():
        logger.info("Pre-trained models found — skipping.")
        return

    logger.info("Loading 60,000-sample dataset…")
    X, y = _load_dataset()
    logger.info(f"Dataset: {len(X):,} samples, {X.shape[1]} features")

    from sklearn.ensemble import RandomForestClassifier, IsolationForest
    from sklearn.svm import SVC
    from sklearn.preprocessing import StandardScaler
    from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
    from sklearn.metrics import (accuracy_score, precision_score,
                                 recall_score, f1_score, roc_auc_score)
    from sklearn.pipeline import Pipeline

    X_tr, X_te, y_tr, y_te = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y
    )

    sc = StandardScaler()
    X_tr_s = sc.fit_transform(X_tr)
    X_te_s  = sc.transform(X_te)

    # ── Random Forest ────────────────────────────────────────────────────
    logger.info("Training Random Forest (500 trees)…")
    rf = RandomForestClassifier(
        n_estimators=500,
        max_depth=None,
        min_samples_split=4,
        min_samples_leaf=2,
        max_features="sqrt",
        bootstrap=True,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    rf.fit(X_tr_s, y_tr)

    # ── SVM ──────────────────────────────────────────────────────────────
    logger.info("Training SVM (RBF kernel, C=50)…")
    svm = SVC(
        kernel="rbf",
        C=50,
        gamma="scale",
        probability=True,
        class_weight="balanced",
        random_state=42,
    )
    svm.fit(X_tr_s, y_tr)

    # ── Isolation Forest ─────────────────────────────────────────────────
    logger.info("Training Isolation Forest (400 estimators)…")
    iso = IsolationForest(
        n_estimators=400,
        contamination=0.08,
        max_features=1.0,
        random_state=42,
        n_jobs=-1,
    )
    iso.fit(X_tr_s)

    # ── Metrics ───────────────────────────────────────────────────────────
    def _m(yt, yp, proba=None):
        d = {
            "accuracy":  round(float(accuracy_score(yt, yp)), 4),
            "precision": round(float(precision_score(yt, yp, average="weighted", zero_division=0)), 4),
            "recall":    round(float(recall_score(yt, yp,    average="weighted", zero_division=0)), 4),
            "f1":        round(float(f1_score(yt, yp,        average="weighted", zero_division=0)), 4),
            "auc":       0.0,
        }
        if proba is not None:
            try:
                d["auc"] = round(float(roc_auc_score(yt, proba, multi_class="ovr")), 4)
            except Exception:
                pass
        return d

    rf_pred  = rf.predict(X_te_s)
    svm_pred = svm.predict(X_te_s)
    rf_prob  = rf.predict_proba(X_te_s)
    svm_prob = svm.predict_proba(X_te_s)

    rf_m  = _m(y_te, rf_pred,  rf_prob)
    svm_m = _m(y_te, svm_pred, svm_prob)

    # 5-fold cross-validation on RF
    logger.info("Running 5-fold cross-validation…")
    cv  = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    pipe = Pipeline([("sc", StandardScaler()),
                     ("rf", RandomForestClassifier(
                         n_estimators=200, max_depth=None,
                         class_weight="balanced", random_state=42, n_jobs=-1))])
    cv_scores = cross_val_score(pipe, X, y, cv=cv, scoring="accuracy", n_jobs=-1)
    rf_m["cv_mean"] = round(float(cv_scores.mean()), 4)
    rf_m["cv_std"]  = round(float(cv_scores.std()),  4)

    logger.info(f"RF  — acc={rf_m['accuracy']:.4f}  F1={rf_m['f1']:.4f}  AUC={rf_m['auc']:.4f}")
    logger.info(f"SVM — acc={svm_m['accuracy']:.4f}  F1={svm_m['f1']:.4f}  AUC={svm_m['auc']:.4f}")
    logger.info(f"RF CV: {rf_m['cv_mean']:.4f} ± {rf_m['cv_std']:.4f}")

    meta = {
        "rf_metrics":    rf_m,
        "svm_metrics":   svm_m,
        "importances":   dict(zip(FEATURES, rf.feature_importances_.tolist())),
        "feature_names": FEATURES,
        "risk_labels":   RISK_LABELS,
        "trained_on":    len(X),
    }
    for path, obj in [(RF_PATH,rf),(SVM_PATH,svm),(IF_PATH,iso),(SC_PATH,sc),(META_PATH,meta)]:
        with open(path, "wb") as f:
            pickle.dump(obj, f)
    logger.info("All models saved.")


# ─────────────────────────────────────────────────────────────────────────────
# Load from disk
# ─────────────────────────────────────────────────────────────────────────────
def _load():
    if not RF_PATH.exists():
        raise FileNotFoundError("Models not found. Run train_models.py first.")
    with open(RF_PATH,   "rb") as f: rf   = pickle.load(f)
    with open(SVM_PATH,  "rb") as f: svm  = pickle.load(f)
    with open(IF_PATH,   "rb") as f: iso  = pickle.load(f)
    with open(SC_PATH,   "rb") as f: sc   = pickle.load(f)
    with open(META_PATH, "rb") as f: meta = pickle.load(f)
    return rf, svm, iso, sc, meta


def get_model_metadata() -> dict:
    try:
        if not META_PATH.exists():
            train_models()
        with open(META_PATH, "rb") as f:
            return pickle.load(f)
    except Exception as e:
        logger.error(f"get_model_metadata: {e}")
        return {
            "rf_metrics":    {k: 0 for k in ["accuracy","precision","recall","f1","auc"]},
            "svm_metrics":   {k: 0 for k in ["accuracy","precision","recall","f1","auc"]},
            "importances":   {f: 0 for f in FEATURES},
            "feature_names": FEATURES, "risk_labels": RISK_LABELS,
            "trained_on":    0, "error": str(e),
        }


# ─────────────────────────────────────────────────────────────────────────────
# Feature vector from a live scan dict
# ─────────────────────────────────────────────────────────────────────────────
def _features(wifi: dict) -> np.ndarray:
    return np.array([[
        float(wifi.get("signal_dbm",           -70)),
        float(wifi.get("channel",                6)),
        float(_freq_band(wifi.get("frequency",   "2.4 GHz"))),
        float(_enc_score(wifi.get("encryption",  "WPA2"))),
        float(wifi.get("beacon_interval",        100)),
        float(wifi.get("packet_rate",             50)),
        float(wifi.get("inter_arrival_time",     0.02)),
        float(wifi.get("tx_rate_mbps",           100)),
        float(wifi.get("rx_rate_mbps",           100)),
    ]])


# ─────────────────────────────────────────────────────────────────────────────
# LIME explanation
# ─────────────────────────────────────────────────────────────────────────────
def _lime_explain(model, sc, X_raw: np.ndarray) -> list:
    try:
        from lime.lime_tabular import LimeTabularExplainer
        X_bg, _ = _load_dataset()
        exp = LimeTabularExplainer(
            training_data=sc.transform(X_bg[:2000]),
            feature_names=FEATURES,
            class_names=RISK_LABELS,
            mode="classification",
            random_state=42,
        )
        expl = exp.explain_instance(
            sc.transform(X_raw)[0],
            model.predict_proba,
            num_features=6,
        )
        return [(f, float(w)) for f, w in expl.as_list()]
    except Exception as e:
        logger.warning(f"LIME unavailable: {e}")
        return []


# ─────────────────────────────────────────────────────────────────────────────
# PRECISE security score  (0–100, fully deterministic)
# ─────────────────────────────────────────────────────────────────────────────
def _precise_score(wifi: dict,
                   rf_label: str, svm_label: str,
                   rf_prob: list, svm_prob: list,
                   is_anomaly: bool) -> int:
    """
    Deterministic scoring — no model randomness.

    Points breakdown (total 100):
      A) Encryption quality   : 0–35 pts
      B) Signal strength      : 0–15 pts
      C) AI consensus         : 0–30 pts  (RF 55% + SVM 45% low-risk probability)
      D) Packet behaviour     : 0–12 pts  (rate + inter-arrival + beacon interval)
      E) Anomaly penalty      : −15 pts   (if Isolation Forest flags it)
      F) 5 GHz band bonus     : +3 pts
    """
    enc_s = _enc_score(wifi.get("encryption", "WPA2"))

    # A) Encryption
    enc_pts = {5: 35, 4: 30, 3: 25, 2: 12, 1: 4, 0: 0}
    a = enc_pts.get(enc_s, 15)

    # B) Signal
    dbm = float(wifi.get("signal_dbm", -70))
    b   = 15 if dbm >= -50 else 12 if dbm >= -60 else 9 if dbm >= -67 \
          else 5 if dbm >= -75 else 2 if dbm >= -82 else 0

    # C) AI consensus — weighted average of low-risk probability
    rf_low  = float(rf_prob[0])  if len(rf_prob)  > 0 else 0.5
    svm_low = float(svm_prob[0]) if len(svm_prob) > 0 else 0.5
    c = round((0.55 * rf_low + 0.45 * svm_low) * 30)

    # D) Packet behaviour
    pr  = float(wifi.get("packet_rate",         50))
    iat = float(wifi.get("inter_arrival_time", 0.02))
    bi  = float(wifi.get("beacon_interval",     100))
    d_rate  = 4 if 5  <= pr  <= 80  else 2 if pr  <= 150  else 0
    d_iat   = 4 if 0.012 <= iat <= 0.10 else 2 if iat >= 0.003 else 0
    d_bi    = 4 if 98 <= bi <= 106  else 2 if 80  <= bi <= 130  else 0
    d = d_rate + d_iat + d_bi

    # E) Anomaly
    e = -15 if is_anomaly else 0

    # F) 5 GHz
    f_bonus = 3 if "5" in str(wifi.get("frequency", "2.4 GHz")) else 0

    return int(max(0, min(100, a + b + c + d + e + f_bonus)))


def _recommendations(wifi: dict, risk: str, anomaly: bool) -> list:
    recs = []
    enc  = wifi.get("encryption", "WPA2")
    dbm  = wifi.get("signal_dbm", -70)

    if   "Open" in enc: recs.append({"severity":"Critical","message":"No encryption — all traffic is exposed. Avoid any sensitive activity on this network."})
    elif "WEP"  in enc: recs.append({"severity":"High",    "message":"WEP encryption is cryptographically broken. Upgrade to WPA2-AES or WPA3 immediately."})
    elif enc == "WPA":  recs.append({"severity":"Medium",  "message":"WPA/TKIP has known vulnerabilities (Beck-Tews). Upgrade to WPA2-AES or WPA3."})
    elif "WPA2" in enc and "WPA3" not in enc:
                        recs.append({"severity":"Low",     "message":"WPA2 is acceptable. Consider upgrading to WPA3 for stronger forward secrecy."})
    else:               recs.append({"severity":"Info",    "message":"WPA3 detected — current best-practice encryption standard in IEEE 802.11."})

    if dbm < -80:
        recs.append({"severity":"Medium","message":f"Very weak signal ({dbm} dBm). May indicate a distant or rogue access point."})

    if anomaly:
        recs.append({"severity":"High","message":"Isolation Forest flagged anomalous behaviour. Possible rogue AP, beacon flood, or traffic injection."})

    if risk == "High Risk":
        recs.append({"severity":"High","message":"AI classifies this network as HIGH RISK. Use a VPN. Avoid banking, email, and sensitive logins."})
    elif risk == "Moderate":
        recs.append({"severity":"Medium","message":"AI classifies this network as MODERATE RISK. Avoid transmitting sensitive data without a VPN."})

    if "2.4" in str(wifi.get("frequency", "2.4 GHz")):
        recs.append({"severity":"Info","message":"Running on 2.4 GHz — consider switching to 5 GHz for better speed and reduced eavesdropping surface."})

    if wifi.get("scapy_used"):
        recs.append({"severity":"Info","message":
            f"Scapy live capture active: beacon={wifi.get('beacon_interval')} TU, "
            f"packet rate={wifi.get('packet_rate')} pkt/s."})
    return recs


# ─────────────────────────────────────────────────────────────────────────────
# Main analysis entry point
# ─────────────────────────────────────────────────────────────────────────────
def analyze_wifi(wifi: dict) -> dict:
    try:
        rf, svm, iso, sc, meta = _load()
    except FileNotFoundError:
        train_models(force=True)
        rf, svm, iso, sc, meta = _load()

    wifi.setdefault("beacon_interval",    100)
    wifi.setdefault("packet_rate",         50)
    wifi.setdefault("inter_arrival_time", 0.02)

    X   = _features(wifi)
    Xs  = sc.transform(X)

    rf_idx   = int(rf.predict(Xs)[0])
    svm_idx  = int(svm.predict(Xs)[0])
    rf_prob  = rf.predict_proba(Xs)[0].tolist()
    svm_prob = svm.predict_proba(Xs)[0].tolist()
    rf_label  = RISK_LABELS[rf_idx]
    svm_label = RISK_LABELS[svm_idx]

    iso_score = float(iso.score_samples(Xs)[0])
    is_anom   = bool(iso.predict(Xs)[0] == -1)
    # Suppress anomaly flag when both classifiers agree Low Risk with high confidence
    # (prevents false positives on legitimate WPA2/WPA3 networks)
    if is_anom and rf_label == "Low Risk" and svm_label == "Low Risk":
        rf_lr_conf  = float(rf_prob[0])   # Low Risk probability
        svm_lr_conf = float(svm_prob[0])
        if rf_lr_conf >= 0.85 and svm_lr_conf >= 0.85:
            is_anom = False   # classifier consensus overrides anomaly flag

    lime_rf  = _lime_explain(rf,  sc, X)
    lime_svm = _lime_explain(svm, sc, X)

    score = _precise_score(wifi, rf_label, svm_label, rf_prob, svm_prob, is_anom)
    recs  = _recommendations(wifi, rf_label, is_anom)

    return {
        **wifi,
        "rf_result":           rf_label,
        "svm_result":          svm_label,
        "rf_confidence":       round(max(rf_prob)  * 100, 1),
        "svm_confidence":      round(max(svm_prob) * 100, 1),
        "rf_probabilities":    {RISK_LABELS[i]: round(p*100,1) for i,p in enumerate(rf_prob)},
        "svm_probabilities":   {RISK_LABELS[i]: round(p*100,1) for i,p in enumerate(svm_prob)},
        "is_anomaly":          is_anom,
        "anomaly_score":       round(iso_score, 4),
        "security_score":      score,
        "lime_rf":             lime_rf,
        "lime_svm":            lime_svm,
        "feature_importances": meta.get("importances", {}),
        "model_metrics":       {"random_forest": meta.get("rf_metrics", {}),
                                "svm":           meta.get("svm_metrics", {})},
        "recommendations":     recs,
    }
