"""
db.py
=====
SQLite persistence layer.
The database file lives at:   database/wifi_scans.db
This path is INSIDE the project folder so VS Code's SQLite Viewer
(or DB Browser for SQLite) can open it directly from the file tree.
"""

import json
import logging
import sqlite3
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

# ── DB file lives inside the project so VS Code can open it ──────────────────
DB_PATH = Path(__file__).parent / "wifi_scans.db"


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, detect_types=sqlite3.PARSE_DECLTYPES)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")   # safe concurrent writes
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


# ─────────────────────────────────────────────────────────────────────────────
# Schema
# ─────────────────────────────────────────────────────────────────────────────

def init_db():
    with _connect() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS scans (
            id                  INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_time           TEXT    NOT NULL,
            ssid                TEXT,
            bssid               TEXT,
            signal_dbm          INTEGER,
            signal_percent      INTEGER,
            quality             TEXT,          -- Excellent/Good/Fair/Poor/Very Poor
            channel             INTEGER,
            frequency           TEXT,
            encryption          TEXT,
            authentication      TEXT,
            cipher              TEXT,
            tx_rate_mbps        REAL,
            rx_rate_mbps        REAL,
            band                TEXT,
            interface           TEXT,
            beacon_interval     INTEGER,
            packet_rate         REAL,
            inter_arrival_time  REAL,
            scapy_used          INTEGER DEFAULT 0,
            rf_result           TEXT,
            svm_result          TEXT,
            rf_confidence       REAL,
            svm_confidence      REAL,
            is_anomaly          INTEGER DEFAULT 0,
            anomaly_score       REAL,
            security_score      INTEGER,
            rf_probabilities    TEXT,   -- JSON
            svm_probabilities   TEXT,   -- JSON
            lime_rf             TEXT,   -- JSON
            lime_svm            TEXT,   -- JSON
            feature_importances TEXT,   -- JSON
            recommendations     TEXT,   -- JSON
            platform            TEXT,
            scan_duration_ms    REAL,
            created_at          TEXT    DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id    INTEGER REFERENCES scans(id) ON DELETE CASCADE,
            severity   TEXT,
            message    TEXT,
            created_at TEXT DEFAULT (datetime('now'))
        );

        CREATE INDEX IF NOT EXISTS idx_scan_time  ON scans(scan_time);
        CREATE INDEX IF NOT EXISTS idx_scan_ssid  ON scans(ssid);
        CREATE INDEX IF NOT EXISTS idx_scan_score ON scans(security_score);
        CREATE INDEX IF NOT EXISTS idx_alert_scan ON alerts(scan_id);
        """)
    logger.info(f"Database ready: {DB_PATH}")


# ─────────────────────────────────────────────────────────────────────────────
# Write
# ─────────────────────────────────────────────────────────────────────────────

def save_scan(r: dict) -> int:
    """Insert a full AI-enriched scan. Returns new row id."""
    with _connect() as c:
        cur = c.execute("""
            INSERT INTO scans (
                scan_time, ssid, bssid, signal_dbm, signal_percent,
                quality, channel, frequency, encryption, authentication,
                cipher, tx_rate_mbps, rx_rate_mbps, band, interface,
                beacon_interval, packet_rate, inter_arrival_time, scapy_used,
                rf_result, svm_result, rf_confidence, svm_confidence,
                is_anomaly, anomaly_score, security_score,
                rf_probabilities, svm_probabilities,
                lime_rf, lime_svm, feature_importances,
                recommendations, platform, scan_duration_ms
            ) VALUES (
                :scan_time, :ssid, :bssid, :signal_dbm, :signal_percent,
                :quality, :channel, :frequency, :encryption, :authentication,
                :cipher, :tx_rate_mbps, :rx_rate_mbps, :band, :interface,
                :beacon_interval, :packet_rate, :inter_arrival_time, :scapy_used,
                :rf_result, :svm_result, :rf_confidence, :svm_confidence,
                :is_anomaly, :anomaly_score, :security_score,
                :rf_probabilities, :svm_probabilities,
                :lime_rf, :lime_svm, :feature_importances,
                :recommendations, :platform, :scan_duration_ms
            )
        """, {
            **r,
            "scapy_used":         int(r.get("scapy_used", False)),
            "is_anomaly":         int(r.get("is_anomaly", False)),
            "rf_probabilities":   json.dumps(r.get("rf_probabilities", {})),
            "svm_probabilities":  json.dumps(r.get("svm_probabilities", {})),
            "lime_rf":            json.dumps(r.get("lime_rf", [])),
            "lime_svm":           json.dumps(r.get("lime_svm", [])),
            "feature_importances": json.dumps(r.get("feature_importances", {})),
            "recommendations":    json.dumps(r.get("recommendations", [])),
            "beacon_interval":    int(r.get("beacon_interval", 100)),
            "packet_rate":        float(r.get("packet_rate", 50)),
            "inter_arrival_time": float(r.get("inter_arrival_time", 0.02)),
            "scan_duration_ms":   float(r.get("scan_duration_ms", 0)),
            "interface":          r.get("interface", ""),
        })
        sid = cur.lastrowid

        for rec in r.get("recommendations", []):
            c.execute(
                "INSERT INTO alerts(scan_id, severity, message) VALUES(?,?,?)",
                (sid, rec.get("severity", "Info"), rec.get("message", ""))
            )
    return sid


# ─────────────────────────────────────────────────────────────────────────────
# Read
# ─────────────────────────────────────────────────────────────────────────────

def get_scan_by_id(sid: int) -> dict | None:
    with _connect() as c:
        row = c.execute("SELECT * FROM scans WHERE id=?", (sid,)).fetchone()
    return _to_dict(row) if row else None


def get_all_scans(limit: int = 200) -> list[dict]:
    with _connect() as c:
        rows = c.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [_to_dict(r) for r in rows]


def get_history_page(page: int = 1, per_page: int = 20,
                     search: str = "") -> dict:
    offset = (page - 1) * per_page
    with _connect() as c:
        if search:
            pat = f"%{search}%"
            total = c.execute(
                "SELECT COUNT(*) FROM scans WHERE ssid LIKE ?", (pat,)
            ).fetchone()[0]
            rows = c.execute(
                "SELECT * FROM scans WHERE ssid LIKE ? "
                "ORDER BY id DESC LIMIT ? OFFSET ?",
                (pat, per_page, offset)
            ).fetchall()
        else:
            total = c.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
            rows = c.execute(
                "SELECT * FROM scans ORDER BY id DESC LIMIT ? OFFSET ?",
                (per_page, offset)
            ).fetchall()

    return {
        "scans":    [_to_dict(r) for r in rows],
        "total":    total,
        "page":     page,
        "per_page": per_page,
        "pages":    max(1, -(-total // per_page)),
    }


def get_dashboard_stats() -> dict:
    with _connect() as c:
        total    = c.execute("SELECT COUNT(*) FROM scans").fetchone()[0]
        high     = c.execute("SELECT COUNT(*) FROM scans WHERE rf_result='High Risk'").fetchone()[0]
        moderate = c.execute("SELECT COUNT(*) FROM scans WHERE rf_result='Moderate'").fetchone()[0]
        low      = c.execute("SELECT COUNT(*) FROM scans WHERE rf_result='Low Risk'").fetchone()[0]
        anomalies= c.execute("SELECT COUNT(*) FROM scans WHERE is_anomaly=1").fetchone()[0]
        avg_row  = c.execute("SELECT AVG(security_score) FROM scans").fetchone()[0]
        enc_rows = c.execute(
            "SELECT encryption, COUNT(*) AS cnt FROM scans GROUP BY encryption"
        ).fetchall()
        recent   = c.execute(
            "SELECT * FROM scans ORDER BY id DESC LIMIT 10"
        ).fetchall()

    return {
        "total_scans":      total,
        "high_risk":        high,
        "moderate":         moderate,
        "low_risk":         low,
        "anomalies":        anomalies,
        "avg_score":        round(avg_row, 1) if avg_row else 0,
        "enc_distribution": {r["encryption"]: r["cnt"] for r in enc_rows if r["encryption"]},
        "recent_scans":     [_to_dict(r) for r in recent],
    }


def delete_scan(sid: int) -> bool:
    with _connect() as c:
        cur = c.execute("DELETE FROM scans WHERE id=?", (sid,))
    return cur.rowcount > 0


# ─────────────────────────────────────────────────────────────────────────────
# Internal
# ─────────────────────────────────────────────────────────────────────────────

def _to_dict(row) -> dict:
    if row is None:
        return {}
    d = dict(row)
    for f in ("rf_probabilities", "svm_probabilities",
              "lime_rf", "lime_svm",
              "feature_importances", "recommendations"):
        if d.get(f):
            try:
                d[f] = json.loads(d[f])
            except Exception:
                pass
    d["is_anomaly"]  = bool(d.get("is_anomaly", 0))
    d["scapy_used"]  = bool(d.get("scapy_used", 0))
    # Guarantee quality is always readable
    if not d.get("quality"):
        from utils.wifi_scanner import signal_quality
        d["quality"] = signal_quality(d.get("signal_dbm", -70))
    return d
