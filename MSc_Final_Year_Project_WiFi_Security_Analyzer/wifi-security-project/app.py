"""
app.py — WiFi Security Analyzer
MSc Cyber Security Research Project
Student: Rohit Krishna Munduparampil | B01768865
"""
import csv
import io
import json
import logging
import threading
from pathlib import Path

from flask import (Flask, Response, jsonify, redirect,
                   render_template, request, send_file, url_for)

from database.db import (delete_scan, get_dashboard_stats, get_all_scans,
                         get_history_page, get_scan_by_id, init_db, save_scan)
from utils.ai_models  import analyze_wifi, get_model_metadata, train_models
from utils.wifi_scanner import scan_connected_wifi
from utils.png_export   import scan_to_png, history_to_png

logging.basicConfig(level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s - %(message)s")
logger = logging.getLogger(__name__)

app = Flask(__name__)
app.secret_key = "wifi-analyzer-msc-rohit-2025"

def _startup():
    init_db()
    try:
        meta = get_model_metadata()
        if not meta or meta.get("trained_on", 0) == 0:
            logger.info("Models missing – training now…")
            train_models(force=True)
        else:
            logger.info(f"Models loaded. RF acc={meta['rf_metrics'].get('accuracy',0):.4f}")
    except Exception as e:
        logger.warning(f"Startup: {e}")
    logger.info("Ready at http://localhost:5000")

threading.Thread(target=_startup, daemon=True).start()

# ── Pages ─────────────────────────────────────────────────────────────────────
@app.route("/")
def index(): return redirect(url_for("dashboard"))

@app.route("/dashboard")
def dashboard():
    meta = get_model_metadata()
    meta.setdefault("rf_metrics",  {"accuracy":0,"precision":0,"recall":0,"f1":0,"auc":0})
    meta.setdefault("svm_metrics", {"accuracy":0,"precision":0,"recall":0,"f1":0,"auc":0})
    meta.setdefault("importances", {})
    return render_template("dashboard.html", stats=get_dashboard_stats(),
                           meta=meta, active_page="dashboard")

@app.route("/live-scan")
def live_scan(): return render_template("live_scan.html", active_page="live_scan")

@app.route("/threats")
def threats():
    stats = get_dashboard_stats()
    all_s = get_all_scans(limit=500)
    tlist = [s for s in all_s if s.get("rf_result")=="High Risk" or s.get("is_anomaly")]
    return render_template("threats.html", threats=tlist, stats=stats, active_page="threats")

@app.route("/history")
def history():
    page   = request.args.get("page", 1, type=int)
    search = request.args.get("search", "")
    return render_template("history.html",
                           data=get_history_page(page=page, search=search, per_page=15),
                           search=search, active_page="history")

@app.route("/history/<int:sid>")
def history_detail(sid):
    scan = get_scan_by_id(sid)
    return (render_template("scan_detail.html", scan=scan, active_page="history")
            if scan else redirect(url_for("history")))

@app.route("/model-analytics")
def model_analytics():
    meta = get_model_metadata()
    meta.setdefault("rf_metrics",  {"accuracy":0,"precision":0,"recall":0,"f1":0,"auc":0})
    meta.setdefault("svm_metrics", {"accuracy":0,"precision":0,"recall":0,"f1":0,"auc":0})
    meta.setdefault("importances", {})
    meta.setdefault("trained_on", 0)
    return render_template("model_analytics.html", meta=meta, active_page="model_analytics")

# ── API ───────────────────────────────────────────────────────────────────────
@app.route("/api/scan", methods=["POST"])
def api_scan():
    try:
        wifi = scan_connected_wifi()
    except Exception as e:
        return jsonify({"success":False,"error":f"Scanner: {e}",
                        "hint":"Run as Administrator on Windows."})
    if not wifi:
        return jsonify({"success":False,"error":"No WiFi connection detected.",
                        "hint":"Connect to WiFi first."})
    try:
        result = analyze_wifi(wifi)
    except Exception as e:
        logger.exception("AI error")
        return jsonify({"success":False,"error":f"AI error: {e}"}), 500
    try:
        result["id"] = save_scan(result)
    except Exception as e:
        logger.exception("DB error"); result["id"] = None
    return jsonify({"success":True,"result":result})

@app.route("/api/dashboard-stats")
def api_stats(): return jsonify(get_dashboard_stats())

@app.route("/api/scan/<int:sid>")
def api_scan_detail(sid):
    s = get_scan_by_id(sid)
    return jsonify(s) if s else (jsonify({"error":"Not found"}), 404)

@app.route("/api/scan/<int:sid>", methods=["DELETE"])
def api_delete(sid): return jsonify({"success": delete_scan(sid)})

@app.route("/api/model-meta")
def api_model_meta(): return jsonify(get_model_metadata())

@app.route("/api/retrain", methods=["POST"])
def api_retrain():
    try:
        train_models(force=True)
        return jsonify({"success":True,"message":"Models retrained."})
    except Exception as e:
        return jsonify({"success":False,"error":str(e)}), 500

@app.route("/api/dataset")
def api_dataset():
    p = Path(__file__).parent / "dataset" / "wifi_security_dataset.csv"
    return (send_file(str(p), as_attachment=True,
                      download_name="wifi_security_dataset.csv",
                      mimetype="text/csv")
            if p.exists() else (jsonify({"error":"Not found"}), 404))

# ── Download as PNG ───────────────────────────────────────────────────────────
@app.route("/api/download-scan/<int:sid>.png")
def api_download_scan_png(sid):
    """Download a single scan as a standalone PNG report."""
    scan = get_scan_by_id(sid)
    if not scan:
        return jsonify({"error":"Not found"}), 404
    try:
        png_bytes = scan_to_png(scan)
        return Response(
            png_bytes,
            mimetype="image/png",
            headers={"Content-Disposition": f'attachment; filename="image_wifi_scan_{sid}.png"'}
        )
    except Exception as e:
        logger.exception("PNG export error")
        return jsonify({"error": str(e)}), 500

@app.route("/api/download-history.png")
def api_download_history_png():
    """Download full history as a summary PNG dashboard."""
    scans = get_all_scans(limit=10000)
    try:
        png_bytes = history_to_png(scans)
        return Response(
            png_bytes,
            mimetype="image/png",
            headers={"Content-Disposition": 'attachment; filename="image_wifi_scan_history.png"'}
        )
    except Exception as e:
        logger.exception("History PNG error")
        return jsonify({"error": str(e)}), 500

# ── Download as CSV (kept for compatibility) ──────────────────────────────────
_CSV_FIELDS = [
    "id","scan_time","ssid","bssid","signal_dbm","signal_percent","quality",
    "channel","frequency","encryption","authentication",
    "tx_rate_mbps","rx_rate_mbps","band","interface",
    "beacon_interval","packet_rate","inter_arrival_time","scapy_used",
    "rf_result","svm_result","rf_confidence","svm_confidence",
    "is_anomaly","anomaly_score","security_score","platform","scan_duration_ms",
]

def _scans_to_csv(scans):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=_CSV_FIELDS, extrasaction="ignore")
    w.writeheader()
    for s in scans:
        w.writerow({k: s.get(k, "") for k in _CSV_FIELDS})
    return buf.getvalue()

@app.route("/api/download-history")
def api_download_history_csv():
    scans = get_all_scans(limit=10000)
    return Response(_scans_to_csv(scans), mimetype="text/csv",
                    headers={"Content-Disposition":
                             "attachment; filename=wifi_scan_history.csv"})

@app.route("/api/download-scan/<int:sid>")
def api_download_scan_csv(sid):
    scan = get_scan_by_id(sid)
    if not scan:
        return jsonify({"error":"Not found"}), 404
    return Response(_scans_to_csv([scan]), mimetype="text/csv",
                    headers={"Content-Disposition":
                             f"attachment; filename=wifi_scan_{sid}.csv"})

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000, use_reloader=False)
