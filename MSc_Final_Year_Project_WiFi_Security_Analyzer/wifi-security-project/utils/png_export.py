"""
png_export.py
=============
Generates professional PNG reports for individual scans and full history.
Exported as standalone PNG files, NOT embedded in HTML/CSS.
"""
import io
import math
from datetime import datetime

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import matplotlib.gridspec as gridspec
from matplotlib.patches import FancyBboxPatch
import numpy as np

# ── Theme ─────────────────────────────────────────────────────────────────────
BG      = "#0d1117"
CARD    = "#111827"
BORDER  = "#2a3558"
TEXT    = "#e8eaf6"
MUTED   = "#546e9a"
BLUE    = "#4a9eff"
GREEN   = "#4caf7d"
ORANGE  = "#f59e0b"
RED     = "#ef4444"
PURPLE  = "#8b5cf6"

def _apply_theme(fig, axes=None):
    fig.patch.set_facecolor(BG)
    if axes is None:
        return
    for ax in (axes if hasattr(axes, '__iter__') else [axes]):
        ax.set_facecolor(CARD)
        ax.tick_params(colors=MUTED, labelsize=8)
        ax.spines[:].set_color(BORDER)
        for spine in ax.spines.values():
            spine.set_color(BORDER)
        ax.title.set_color(TEXT)
        ax.xaxis.label.set_color(MUTED)
        ax.yaxis.label.set_color(MUTED)


def _risk_color(risk: str) -> str:
    if risk == "High Risk":  return RED
    if risk == "Moderate":   return ORANGE
    return GREEN


def _score_color(score: int) -> str:
    if score >= 70: return GREEN
    if score >= 40: return ORANGE
    return RED


# ─────────────────────────────────────────────────────────────────────────────
# Single scan PNG
# ─────────────────────────────────────────────────────────────────────────────
def scan_to_png(scan: dict) -> bytes:
    """Render a single scan as a professional A4-style PNG report."""
    fig = plt.figure(figsize=(14, 10), facecolor=BG)
    gs  = gridspec.GridSpec(3, 3, figure=fig,
                            hspace=0.55, wspace=0.4,
                            top=0.88, bottom=0.06, left=0.06, right=0.97)

    # ── Header ───────────────────────────────────────────────────────────────
    fig.text(0.06, 0.94, "WiFi Security Analyzer", fontsize=20,
             fontweight="bold", color=TEXT, va="top")
    fig.text(0.06, 0.905, f"Scan Report  ·  #{scan.get('id','—')}  ·  "
             f"{(scan.get('scan_time') or '')[:19].replace('T',' ')}",
             fontsize=10, color=MUTED, va="top")
    fig.text(0.97, 0.94, f"Score", fontsize=9, color=MUTED, ha="right", va="top")

    score     = scan.get("security_score", 0) or 0
    sc_col    = _score_color(score)
    fig.text(0.97, 0.905, f"{score}/100", fontsize=22, fontweight="bold",
             color=sc_col, ha="right", va="top")

    # Divider
    fig.add_artist(plt.Line2D([0.06, 0.97], [0.895, 0.895],
                              transform=fig.transFigure,
                              color=BORDER, linewidth=1))

    # ── Network info panel (top-left 2 cols) ─────────────────────────────────
    ax_info = fig.add_subplot(gs[0, :2])
    ax_info.set_visible(False)
    info = [
        ("SSID",        scan.get("ssid", "—")),
        ("BSSID / MAC", scan.get("bssid", "—")),
        ("Encryption",  scan.get("encryption", "—")),
        ("Signal",      f"{scan.get('signal_dbm','—')} dBm  ({scan.get('signal_percent','—')}%)"),
        ("Quality",     scan.get("quality", "—")),
        ("Channel",     str(scan.get("channel", "—"))),
        ("Frequency",   scan.get("frequency", "—")),
        ("Band",        scan.get("band", "—")),
        ("TX Rate",     f"{scan.get('tx_rate_mbps','—')} Mbps"),
        ("RX Rate",     f"{scan.get('rx_rate_mbps','—')} Mbps"),
        ("Beacon Interval", f"{scan.get('beacon_interval','—')} TU"),
        ("Packet Rate", f"{scan.get('packet_rate','—')} pkt/s"),
        ("Platform",    scan.get("platform", "—")),
    ]
    ax_nw = fig.add_axes([0.06, 0.605, 0.60, 0.285])
    ax_nw.set_facecolor(CARD)
    ax_nw.set_xlim(0, 10)
    ax_nw.set_ylim(0, len(info))
    ax_nw.axis("off")
    ax_nw.set_title("Network Parameters", color=TEXT, fontsize=10,
                    fontweight="bold", loc="left", pad=6)
    for r, (lbl, val) in enumerate(reversed(info)):
        y = r + 0.4
        ax_nw.text(0.1, y, lbl, color=MUTED, fontsize=8, va="center")
        ax_nw.text(5.0, y, val, color=TEXT,  fontsize=8, va="center", fontweight="600")
        ax_nw.axhline(r, color=BORDER, linewidth=0.4)
    for spine in ax_nw.spines.values():
        spine.set_color(BORDER)

    # ── AI results panel (top-right) ─────────────────────────────────────────
    ax_ai = fig.add_axes([0.695, 0.605, 0.27, 0.285])
    ax_ai.set_facecolor(CARD)
    ax_ai.axis("off")
    ax_ai.set_title("AI Results", color=TEXT, fontsize=10,
                    fontweight="bold", loc="left", pad=6)
    for spine in ax_ai.spines.values():
        spine.set_color(BORDER)

    rf_r  = scan.get("rf_result",  "—")
    svm_r = scan.get("svm_result", "—")
    anom  = scan.get("is_anomaly", False)
    items = [
        ("Random Forest",  rf_r,  _risk_color(rf_r)),
        ("SVM",           svm_r, _risk_color(svm_r)),
        ("Anomaly",       "Yes" if anom else "No", RED if anom else GREEN),
        ("RF Confidence", f"{scan.get('rf_confidence','—')}%",  BLUE),
        ("SVM Confidence",f"{scan.get('svm_confidence','—')}%", BLUE),
    ]
    for i, (lbl, val, col) in enumerate(items):
        y = 0.85 - i * 0.18
        ax_ai.text(0.04, y, lbl, color=MUTED, fontsize=8,
                   transform=ax_ai.transAxes, va="center")
        ax_ai.text(0.96, y, val, color=col, fontsize=9, fontweight="bold",
                   transform=ax_ai.transAxes, va="center", ha="right")

    # ── Score gauge (centre row left) ─────────────────────────────────────────
    ax_gauge = fig.add_subplot(gs[1, 0])
    _apply_theme(fig, ax_gauge)
    ax_gauge.axis("off")
    ax_gauge.set_title("Security Score", color=TEXT, fontsize=9, fontweight="bold")
    theta = np.linspace(np.pi, 0, 200)
    ax_gauge.plot(np.cos(theta), np.sin(theta), color=BORDER, linewidth=8, solid_capstyle="round")
    fill_theta = np.linspace(np.pi, np.pi - (score / 100) * np.pi, 200)
    ax_gauge.plot(np.cos(fill_theta), np.sin(fill_theta),
                  color=sc_col, linewidth=8, solid_capstyle="round")
    ax_gauge.text(0, 0.1, str(score), fontsize=26, fontweight="bold",
                  color=sc_col, ha="center", va="center")
    ax_gauge.text(0, -0.25, "/100", fontsize=11, color=MUTED, ha="center")
    ax_gauge.set_xlim(-1.2, 1.2)
    ax_gauge.set_ylim(-0.5, 1.2)

    # ── RF probabilities bar (centre row middle) ───────────────────────────────
    ax_rf = fig.add_subplot(gs[1, 1])
    _apply_theme(fig, ax_rf)
    rf_probs = scan.get("rf_probabilities") or {}
    labels_p = list(rf_probs.keys())
    vals_p   = list(rf_probs.values())
    colors_p = [_risk_color(l) for l in labels_p]
    ax_rf.barh(labels_p, vals_p, color=colors_p, height=0.5)
    ax_rf.set_xlim(0, 100)
    ax_rf.set_xlabel("Confidence (%)", fontsize=8)
    ax_rf.set_title("RF Probabilities", color=TEXT, fontsize=9, fontweight="bold")
    for i, v in enumerate(vals_p):
        ax_rf.text(v + 1, i, f"{v}%", va="center", color=TEXT, fontsize=8)
    ax_rf.grid(axis="x", color=BORDER, linewidth=0.5)

    # ── SVM probabilities bar (centre row right) ──────────────────────────────
    ax_svm = fig.add_subplot(gs[1, 2])
    _apply_theme(fig, ax_svm)
    svm_probs = scan.get("svm_probabilities") or {}
    vals_s    = list(svm_probs.values())
    ax_svm.barh(list(svm_probs.keys()), vals_s, color=colors_p, height=0.5)
    ax_svm.set_xlim(0, 100)
    ax_svm.set_xlabel("Confidence (%)", fontsize=8)
    ax_svm.set_title("SVM Probabilities", color=TEXT, fontsize=9, fontweight="bold")
    for i, v in enumerate(vals_s):
        ax_svm.text(v + 1, i, f"{v}%", va="center", color=TEXT, fontsize=8)
    ax_svm.grid(axis="x", color=BORDER, linewidth=0.5)

    # ── Recommendations (bottom row) ──────────────────────────────────────────
    ax_rec = fig.add_subplot(gs[2, :])
    ax_rec.set_facecolor(CARD)
    ax_rec.axis("off")
    ax_rec.set_title("Security Recommendations", color=TEXT, fontsize=9,
                     fontweight="bold", loc="left")
    for spine in ax_rec.spines.values():
        spine.set_color(BORDER)

    recs = scan.get("recommendations") or []
    sev_col = {"Critical": RED, "High": RED, "Medium": ORANGE, "Low": BLUE, "Info": MUTED}
    for i, rec in enumerate(recs[:5]):
        sev = rec.get("severity", "Info")
        msg = rec.get("message", "")
        col = sev_col.get(sev, MUTED)
        y = 0.82 - i * 0.175
        ax_rec.text(0.01, y, f"[{sev}]", color=col, fontsize=8,
                    fontweight="bold", transform=ax_rec.transAxes, va="top")
        ax_rec.text(0.08, y, msg, color=TEXT, fontsize=8,
                    transform=ax_rec.transAxes, va="top", wrap=True)

    buf = io.BytesIO()
    plt.savefig(buf, format="png", dpi=150, bbox_inches="tight", facecolor=BG)
    plt.close(fig)
    buf.seek(0)
    return buf.read()


# ─────────────────────────────────────────────────────────────────────────────
# Full history PNG
# ─────────────────────────────────────────────────────────────────────────────
def history_to_png(scans: list) -> bytes:
    """Render full scan history as a summary PNG dashboard."""
    if not scans:
        return b""

    n   = len(scans)
    fig = plt.figure(figsize=(16, 12), facecolor=BG)
    fig.text(0.05, 0.96, "WiFi Security Analyzer — Scan History Report",
             fontsize=18, fontweight="bold", color=TEXT, va="top")
    fig.text(0.05, 0.935,
             f"Total scans: {n}  ·  Generated: {datetime.now().strftime('%Y-%m-%d %H:%M')}",
             fontsize=10, color=MUTED, va="top")
    fig.add_artist(plt.Line2D([0.05, 0.97], [0.925, 0.925],
                              transform=fig.transFigure,
                              color=BORDER, linewidth=1))

    gs = gridspec.GridSpec(3, 3, figure=fig,
                           hspace=0.55, wspace=0.4,
                           top=0.90, bottom=0.06, left=0.06, right=0.97)

    # ── Risk distribution ─────────────────────────────────────────────────────
    ax1 = fig.add_subplot(gs[0, 0])
    _apply_theme(fig, ax1)
    risk_counts = {"High Risk": 0, "Moderate": 0, "Low Risk": 0}
    for s in scans:
        r = s.get("rf_result") or "Low Risk"
        if r in risk_counts:
            risk_counts[r] += 1
    bars = ax1.bar(risk_counts.keys(), risk_counts.values(),
                   color=[RED, ORANGE, GREEN], width=0.5, edgecolor=BORDER)
    ax1.set_title("Risk Distribution", color=TEXT, fontsize=9, fontweight="bold")
    ax1.set_ylabel("Scans", fontsize=8)
    for bar in bars:
        h = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width()/2, h + 0.1, str(int(h)),
                 ha="center", va="bottom", color=TEXT, fontsize=8)
    ax1.grid(axis="y", color=BORDER, linewidth=0.5)

    # ── Score timeline ────────────────────────────────────────────────────────
    ax2 = fig.add_subplot(gs[0, 1:])
    _apply_theme(fig, ax2)
    scores = [s.get("security_score") or 0 for s in reversed(scans[-30:])]
    xs     = list(range(len(scores)))
    ax2.fill_between(xs, scores, alpha=0.15, color=BLUE)
    ax2.plot(xs, scores, color=BLUE, linewidth=2, marker="o",
             markersize=4, markerfacecolor=BLUE)
    # Colour dots by score
    for x, sc_val in enumerate(scores):
        ax2.plot(x, sc_val, "o", markersize=5,
                 color=_score_color(sc_val), zorder=5)
    ax2.set_ylim(0, 105)
    ax2.set_title("Security Score Timeline (last 30 scans)", color=TEXT, fontsize=9, fontweight="bold")
    ax2.set_xlabel("Scan index", fontsize=8)
    ax2.set_ylabel("Score (0–100)", fontsize=8)
    ax2.axhline(70, color=GREEN, linewidth=0.8, linestyle="--", alpha=0.5, label="Low Risk threshold")
    ax2.axhline(40, color=ORANGE, linewidth=0.8, linestyle="--", alpha=0.5, label="Moderate threshold")
    ax2.legend(fontsize=7, facecolor=CARD, labelcolor=MUTED, edgecolor=BORDER)
    ax2.grid(color=BORDER, linewidth=0.5)

    # ── Encryption distribution ───────────────────────────────────────────────
    ax3 = fig.add_subplot(gs[1, 0])
    _apply_theme(fig, ax3)
    enc_counts: dict = {}
    for s in scans:
        e = s.get("encryption") or "Unknown"
        enc_counts[e] = enc_counts.get(e, 0) + 1
    enc_col = {"WPA3":"#4caf7d","WPA2/WPA3":"#22d3ee","WPA2":"#4a9eff",
               "WPA":"#f59e0b","WEP":"#ef4444","Open":"#7c3aed"}
    keys = list(enc_counts.keys())
    vals = list(enc_counts.values())
    bars3 = ax3.bar(keys, vals, color=[enc_col.get(k, BLUE) for k in keys],
                    width=0.5, edgecolor=BORDER)
    ax3.set_title("Encryption Types", color=TEXT, fontsize=9, fontweight="bold")
    ax3.set_ylabel("Scans", fontsize=8)
    for bar in bars3:
        h = bar.get_height()
        ax3.text(bar.get_x() + bar.get_width()/2, h + 0.05, str(int(h)),
                 ha="center", va="bottom", color=TEXT, fontsize=8)
    ax3.grid(axis="y", color=BORDER, linewidth=0.5)

    # ── Signal distribution ───────────────────────────────────────────────────
    ax4 = fig.add_subplot(gs[1, 1])
    _apply_theme(fig, ax4)
    dbm_vals = [s.get("signal_dbm") or -70 for s in scans]
    ax4.hist(dbm_vals, bins=20, color=BLUE, edgecolor=BORDER, alpha=0.8)
    ax4.set_title("Signal Strength Distribution", color=TEXT, fontsize=9, fontweight="bold")
    ax4.set_xlabel("Signal (dBm)", fontsize=8)
    ax4.set_ylabel("Count", fontsize=8)
    ax4.axvline(-70, color=ORANGE, linewidth=1, linestyle="--", label="Fair threshold")
    ax4.axvline(-80, color=RED,    linewidth=1, linestyle="--", label="Poor threshold")
    ax4.legend(fontsize=7, facecolor=CARD, labelcolor=MUTED, edgecolor=BORDER)
    ax4.grid(color=BORDER, linewidth=0.5)

    # ── Frequency band pie ────────────────────────────────────────────────────
    ax5 = fig.add_subplot(gs[1, 2])
    _apply_theme(fig, ax5)
    freq_counts = {"5 GHz": 0, "2.4 GHz": 0, "6 GHz": 0}
    for s in scans:
        f = s.get("frequency") or "2.4 GHz"
        if "5" in f:   freq_counts["5 GHz"]   += 1
        elif "6" in f: freq_counts["6 GHz"]   += 1
        else:          freq_counts["2.4 GHz"] += 1
    freq_counts = {k: v for k, v in freq_counts.items() if v > 0}
    wg, tx, at = ax5.pie(
        freq_counts.values(),
        labels=freq_counts.keys(),
        colors=[PURPLE, BLUE, GREEN][:len(freq_counts)],
        autopct="%1.0f%%",
        pctdistance=0.75,
        startangle=90,
        wedgeprops={"edgecolor": BORDER, "linewidth": 1.2},
        textprops={"color": TEXT, "fontsize": 9},
    )
    for t in tx:
        t.set_color(TEXT)
    ax5.set_title("Frequency Bands", color=TEXT, fontsize=9, fontweight="bold")

    # ── Score distribution ────────────────────────────────────────────────────
    ax6 = fig.add_subplot(gs[2, 0])
    _apply_theme(fig, ax6)
    sc_vals = [s.get("security_score") or 0 for s in scans]
    ax6.hist(sc_vals, bins=20, range=(0, 100),
             color=BLUE, edgecolor=BORDER, alpha=0.85)
    ax6.set_title("Score Distribution", color=TEXT, fontsize=9, fontweight="bold")
    ax6.set_xlabel("Security Score", fontsize=8)
    ax6.set_ylabel("Count", fontsize=8)
    ax6.grid(color=BORDER, linewidth=0.5)

    # ── Summary table ─────────────────────────────────────────────────────────
    ax7 = fig.add_subplot(gs[2, 1:])
    ax7.set_facecolor(CARD)
    ax7.axis("off")
    ax7.set_title("Recent Scans Summary", color=TEXT, fontsize=9,
                  fontweight="bold", loc="left")
    for spine in ax7.spines.values():
        spine.set_color(BORDER)

    cols = ["ID", "SSID", "Encryption", "Signal", "RF Result", "Score"]
    col_x = [0.01, 0.09, 0.33, 0.52, 0.65, 0.85]
    y_header = 0.93
    for cx, cname in zip(col_x, cols):
        ax7.text(cx, y_header, cname, color=MUTED, fontsize=8,
                 fontweight="bold", transform=ax7.transAxes)

    for i, s in enumerate(scans[:10]):
        y = y_header - 0.09 * (i + 1)
        row = [
            str(s.get("id", "—")),
            (s.get("ssid") or "—")[:18],
            s.get("encryption") or "—",
            f"{s.get('signal_dbm','—')} dBm",
            s.get("rf_result") or "—",
            f"{s.get('security_score','—')}/100",
        ]
        for cx, val, col_name in zip(col_x, row, cols):
            col = TEXT
            if col_name == "RF Result":
                col = _risk_color(val)
            elif col_name == "Score":
                try:
                    sc_num = int(val.split("/")[0])
                    col = _score_color(sc_num)
                except Exception:
                    pass
            ax7.text(cx, y, val, color=col, fontsize=8,
                     transform=ax7.transAxes, va="center")
        ax7.axhline(y - 0.03, xmin=0.01, xmax=0.99, color=BORDER, linewidth=0.4)

    buf = io.BytesIO()
    plt.savefig(buf, format="png", dpi=150, bbox_inches="tight", facecolor=BG)
    plt.close(fig)
    buf.seek(0)
    return buf.read()
