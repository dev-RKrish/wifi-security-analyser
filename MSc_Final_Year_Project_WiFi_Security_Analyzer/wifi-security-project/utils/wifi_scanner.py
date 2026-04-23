"""
wifi_scanner.py
===============
Scans ONLY the currently connected Wi-Fi network.
Uses Scapy for packet-level metrics (beacon interval, packet rate,
inter-arrival time) and OS-native commands for interface details
(SSID, BSSID, signal, encryption, channel, rates).

Platforms supported: Windows · Linux · macOS
"""

import logging
import platform
import re
import subprocess
import time
import threading
from datetime import datetime

logger = logging.getLogger(__name__)

# ── Scapy import (graceful if not available) ─────────────────────────────────
try:
    from scapy.all import sniff, Dot11, Dot11Beacon, Dot11Elt, RadioTap
    SCAPY_AVAILABLE = True
except Exception:
    SCAPY_AVAILABLE = False
    logger.warning("Scapy not available or insufficient privileges — "
                   "packet metrics will be estimated from OS data.")


# ═════════════════════════════════════════════════════════════════════════════
# Signal helpers
# ═════════════════════════════════════════════════════════════════════════════

def signal_quality(dbm: int) -> str:
    """Convert dBm to a quality label. Always returns a non-empty string."""
    if   dbm >= -50: return "Excellent"
    elif dbm >= -60: return "Good"
    elif dbm >= -70: return "Fair"
    elif dbm >= -80: return "Poor"
    else:            return "Very Poor"


def dbm_to_percent(dbm: int) -> int:
    """Map dBm (-100 … -50) → 0 … 100 %."""
    if dbm <= -100: return 0
    if dbm >= -50:  return 100
    return 2 * (dbm + 100)


# ═════════════════════════════════════════════════════════════════════════════
# Frequency detection helper — THE CORRECT LOGIC
# ═════════════════════════════════════════════════════════════════════════════

# 5 GHz 802.11 channels: 36–177 (plus 6 GHz starts at 1 again but labelled differently)
_5GHZ_CHANNELS = set(range(36, 178))   # 36,40,44,...,165 all fall here

def _channel_to_freq(channel: int) -> str:
    """
    Convert a Wi-Fi channel number to the correct frequency band string.
    
    2.4 GHz: channels 1–14
    5 GHz:   channels 36–177 (36,40,44,48,52,56,60,64,100,104,108,112,
                               116,120,124,128,132,136,140,144,149,153,
                               157,161,165,169,173,177)
    6 GHz:   channels 1–233 (but reported differently by OS — handled below)
    """
    if 1 <= channel <= 14:
        return "2.4 GHz"
    elif channel in _5GHZ_CHANNELS or 36 <= channel <= 177:
        return "5 GHz"
    elif channel > 177:
        return "6 GHz"
    # fallback — should not normally happen
    return "2.4 GHz"


def _mhz_to_freq_str(mhz: float) -> str:
    """Convert raw MHz value to a human-readable band string."""
    if mhz >= 5925:
        return "6 GHz"
    elif mhz >= 4900:
        return "5 GHz"
    elif mhz >= 2400:
        return "2.4 GHz"
    return "2.4 GHz"


def _band_from_radio_type(radio: str) -> str:
    """Try to infer band from radio type string (Windows netsh output)."""
    r = radio.lower()
    if "802.11a" in r or "802.11n" in r and "5" in r:
        return "5 GHz"
    return ""


# ═════════════════════════════════════════════════════════════════════════════
# Scapy packet capture — beacon & traffic metrics
# ═════════════════════════════════════════════════════════════════════════════

class _ScapyCapture:
    """
    Captures 802.11 frames for ~2 s on the target BSSID and extracts:
      - beacon_interval  (ms, from Beacon frame)
      - packet_rate      (frames/s)
      - inter_arrival_time (s, mean gap between frames)
    """

    def __init__(self, bssid: str, iface: str | None, timeout: float = 2.0):
        self.bssid   = bssid.lower() if bssid else ""
        self.iface   = iface
        self.timeout = timeout
        self.packets: list = []
        self.beacon_interval: int  = 100
        self.packet_rate: float    = 50.0
        self.inter_arrival: float  = 0.02

    def _process(self, pkt):
        if pkt.haslayer(Dot11):
            addr = (pkt[Dot11].addr2 or "").lower()
            if not self.bssid or addr == self.bssid:
                self.packets.append(time.time())

            if pkt.haslayer(Dot11Beacon) and (not self.bssid or addr == self.bssid):
                try:
                    bi = pkt[Dot11Beacon].fields.get("beacon_interval", 100)
                    if 50 <= bi <= 1000:
                        self.beacon_interval = int(bi)
                except Exception:
                    pass

    def capture(self):
        if not SCAPY_AVAILABLE:
            return
        try:
            kwargs = dict(prn=self._process, timeout=self.timeout, store=False)
            if self.iface:
                kwargs["iface"] = self.iface
            sniff(**kwargs)
        except Exception as e:
            logger.debug(f"Scapy capture error: {e}")

    def compute_metrics(self):
        if len(self.packets) >= 2:
            duration = self.packets[-1] - self.packets[0]
            if duration > 0:
                self.packet_rate    = round(len(self.packets) / duration, 2)
                gaps = [self.packets[i+1] - self.packets[i]
                        for i in range(len(self.packets) - 1)]
                self.inter_arrival = round(sum(gaps) / len(gaps), 5)
        return {
            "beacon_interval":    self.beacon_interval,
            "packet_rate":        self.packet_rate,
            "inter_arrival_time": self.inter_arrival,
        }


def _scapy_metrics(bssid: str, iface: str | None) -> dict:
    """Run Scapy capture in a thread and return packet metrics."""
    if not SCAPY_AVAILABLE:
        return {"beacon_interval": 100, "packet_rate": 50.0,
                "inter_arrival_time": 0.02, "scapy_used": False}

    cap = _ScapyCapture(bssid=bssid, iface=iface, timeout=2.0)
    t   = threading.Thread(target=cap.capture, daemon=True)
    t.start()
    t.join(timeout=4)
    metrics = cap.compute_metrics()
    metrics["scapy_used"] = True
    return metrics


# ═════════════════════════════════════════════════════════════════════════════
# OS-level scanners (connected network details)
# ═════════════════════════════════════════════════════════════════════════════

def _rx(pattern: str, text: str, default: str = "Unknown") -> str:
    m = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
    return m.group(1).strip() if m else default


# ── Windows ──────────────────────────────────────────────────────────────────

def _windows_scan() -> dict | None:
    try:
        out = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True, text=True, timeout=12
        ).stdout

        if "There is no wireless interface" in out or "SSID" not in out:
            return None

        state = _rx(r"^\s+State\s*:\s*(.+)$", out)
        if "connected" not in state.lower():
            return None

        ssid    = _rx(r"^\s+SSID\s*:\s*(.+)$", out)
        bssid   = _rx(r"BSSID\s*:\s*([0-9A-Fa-f:]{17})", out)
        sig_str = _rx(r"Signal\s*:\s*(\d+)\s*%", out)
        channel = _rx(r"Channel\s*:\s*(\d+)", out)
        auth    = _rx(r"Authentication\s*:\s*(.+)", out)
        cipher  = _rx(r"Cipher\s*:\s*(.+)", out)
        rx_rate = _rx(r"Receive rate \(Mbps\)\s*:\s*([\d.]+)", out)
        tx_rate = _rx(r"Transmit rate \(Mbps\)\s*:\s*([\d.]+)", out)
        radio   = _rx(r"Radio type\s*:\s*(.+)", out)
        iface   = _rx(r"Name\s*:\s*(.+)", out)

        # ── FREQUENCY DETECTION (Windows) ─────────────────────────────────
        # Strategy 1: direct MHz from netsh (most accurate)
        freq_mhz_raw = _rx(r"(?:Frequency|Channel frequency)\s*:\s*([\d.]+)\s*(?:MHz|GHz)?", out)
        freq = "2.4 GHz"  # safe default

        if freq_mhz_raw != "Unknown":
            try:
                mhz_val = float(freq_mhz_raw)
                # netsh may report in MHz (e.g. 5180) or GHz (e.g. 5.18)
                if mhz_val > 100:      # it's in MHz
                    freq = _mhz_to_freq_str(mhz_val)
                else:                  # it's in GHz
                    freq = _mhz_to_freq_str(mhz_val * 1000)
            except ValueError:
                pass

        # Strategy 2: from channel number (reliable — 2.4 GHz = ch1-14, 5 GHz = ch36+)
        if freq == "2.4 GHz":
            ch_val = int(channel) if channel.isdigit() else 6
            freq = _channel_to_freq(ch_val)

        # Strategy 3: cross-check with radio type string
        if freq == "2.4 GHz" and radio != "Unknown":
            r_lower = radio.lower()
            if "802.11a" in r_lower:
                freq = "5 GHz"
            elif "802.11ac" in r_lower or "802.11ax" in r_lower or "802.11n" in r_lower:
                # 802.11ac is always 5 GHz; 802.11n can be either
                # But if channel says 5 GHz range, trust that
                ch_val = int(channel) if channel.isdigit() else 6
                if ch_val >= 36:
                    freq = "5 GHz"

        sig_pct = int(sig_str) if sig_str.isdigit() else 60
        sig_dbm = (sig_pct // 2) - 100
        ch      = int(channel) if channel.isdigit() else 6
        enc     = _enc_from_auth(auth, cipher)
        qual    = signal_quality(sig_dbm)

        return dict(
            ssid=ssid, bssid=bssid.upper(),
            signal_dbm=sig_dbm, signal_percent=sig_pct,
            quality=qual,
            channel=ch, frequency=freq,
            encryption=enc, authentication=auth, cipher=cipher,
            tx_rate_mbps=float(tx_rate) if tx_rate != "Unknown" else 0.0,
            rx_rate_mbps=float(rx_rate) if rx_rate != "Unknown" else 0.0,
            band=radio, interface=iface,
            scan_time=datetime.now().isoformat(),
            platform="Windows",
        )
    except Exception as e:
        logger.error(f"Windows scan error: {e}")
        return None


# ── Linux ─────────────────────────────────────────────────────────────────────

def _linux_scan() -> dict | None:
    # Try nmcli first — it reports frequency directly
    try:
        active = subprocess.run(
            ["nmcli", "-t", "-f",
             "ACTIVE,SSID,BSSID,SIGNAL,CHAN,FREQ,SECURITY,RATE,MODE",
             "dev", "wifi"],
            capture_output=True, text=True, timeout=12
        ).stdout

        for line in active.splitlines():
            parts = line.split(":")
            if parts and parts[0].lower() == "yes" and len(parts) >= 6:
                ssid     = parts[1]
                # BSSID re-join (may contain colons)
                bssid_parts = []
                i = 2
                while i < len(parts) and len(bssid_parts) < 6:
                    bssid_parts.append(parts[i])
                    i += 1
                bssid    = ":".join(bssid_parts)
                sig_pct  = int(parts[i]) if i < len(parts) and parts[i].isdigit() else 60
                chan_raw  = parts[i+1] if i+1 < len(parts) else "6"
                freq_raw  = parts[i+2] if i+2 < len(parts) else ""
                security  = parts[i+3] if i+3 < len(parts) else "WPA2"
                rate_raw  = parts[i+4] if i+4 < len(parts) else "0"

                sig_dbm  = (sig_pct // 2) - 100
                ch       = int(chan_raw) if chan_raw.isdigit() else 6
                qual     = signal_quality(sig_dbm)
                enc      = security.strip() or "WPA2"
                rate     = float(rate_raw.split()[0]) if rate_raw and rate_raw[0].isdigit() else 0.0

                # ── FREQUENCY DETECTION (Linux/nmcli) ─────────────────────
                # nmcli reports freq like "5180 MHz" or "2412 MHz"
                freq = "2.4 GHz"
                if freq_raw:
                    try:
                        mhz_val = float(re.sub(r"[^\d.]", "", freq_raw))
                        freq = _mhz_to_freq_str(mhz_val)
                    except ValueError:
                        freq = _channel_to_freq(ch)
                else:
                    freq = _channel_to_freq(ch)

                # Interface name
                iface_out = subprocess.run(
                    ["nmcli", "-t", "-f", "DEVICE,TYPE", "dev"],
                    capture_output=True, text=True, timeout=5
                ).stdout
                iface = next((l.split(":")[0] for l in iface_out.splitlines()
                              if "wifi" in l.lower()), "wlan0")

                return dict(
                    ssid=ssid, bssid=bssid.upper(),
                    signal_dbm=sig_dbm, signal_percent=sig_pct,
                    quality=qual,
                    channel=ch, frequency=freq,
                    encryption=enc, authentication=enc + "-Personal",
                    cipher="AES", band="802.11ac",
                    tx_rate_mbps=rate, rx_rate_mbps=rate,
                    interface=iface,
                    scan_time=datetime.now().isoformat(),
                    platform="Linux",
                )
    except FileNotFoundError:
        pass
    except Exception as e:
        logger.debug(f"nmcli error: {e}")

    # Fallback: iw dev
    try:
        iw_out = subprocess.run(
            ["iw", "dev"], capture_output=True, text=True, timeout=10
        ).stdout
        iw_result = _parse_iw_dev(iw_out)
        if iw_result:
            return iw_result
    except Exception:
        pass

    # Fallback: iwconfig
    try:
        out = subprocess.run(
            ["iwconfig"], capture_output=True, text=True, timeout=10
        ).stdout
        return _parse_iwconfig(out)
    except Exception as e:
        logger.error(f"Linux fallback scan error: {e}")
        return None


def _parse_iw_dev(output: str) -> dict | None:
    """Parse 'iw dev' output for frequency — more reliable than iwconfig."""
    try:
        # Find connected interface
        iface_match = re.search(r"Interface\s+(\w+)", output)
        if not iface_match:
            return None
        iface = iface_match.group(1)

        # Get link info
        link_out = subprocess.run(
            ["iw", iface, "link"], capture_output=True, text=True, timeout=8
        ).stdout

        if "Not connected" in link_out:
            return None

        ssid  = _rx(r"SSID:\s*(.+)", link_out)
        bssid = _rx(r"Connected to\s+([0-9a-f:]{17})", link_out)
        freq_raw = _rx(r"freq:\s*(\d+)", link_out)
        sig_raw  = _rx(r"signal:\s*(-?\d+)\s*dBm", link_out)

        if ssid == "Unknown":
            return None

        sig_dbm = int(sig_raw) if sig_raw != "Unknown" else -65
        mhz_val = int(freq_raw) if freq_raw != "Unknown" else 2412
        freq    = _mhz_to_freq_str(mhz_val)
        ch      = _mhz_to_channel(mhz_val)

        # Get rates from iw station dump
        station_out = subprocess.run(
            ["iw", iface, "station", "dump"],
            capture_output=True, text=True, timeout=8
        ).stdout
        tx_rate = _rx(r"tx bitrate:\s*([\d.]+)", station_out)
        rx_rate = _rx(r"rx bitrate:\s*([\d.]+)", station_out)

        return dict(
            ssid=ssid, bssid=bssid.upper(),
            signal_dbm=sig_dbm, signal_percent=dbm_to_percent(sig_dbm),
            quality=signal_quality(sig_dbm),
            channel=ch, frequency=freq,
            encryption="WPA2", authentication="WPA2-Personal",
            cipher="AES", band="802.11ac",
            tx_rate_mbps=float(tx_rate) if tx_rate != "Unknown" else 0.0,
            rx_rate_mbps=float(rx_rate) if rx_rate != "Unknown" else 0.0,
            interface=iface,
            scan_time=datetime.now().isoformat(),
            platform="Linux",
        )
    except Exception:
        return None


def _mhz_to_channel(mhz: int) -> int:
    """Convert MHz center frequency to 802.11 channel number."""
    if 2412 <= mhz <= 2484:
        return (mhz - 2407) // 5
    elif 5170 <= mhz <= 5825:
        return (mhz - 5000) // 5
    elif 5955 <= mhz <= 7115:
        return (mhz - 5950) // 5
    return 6


def _parse_iwconfig(output: str) -> dict | None:
    if 'ESSID' not in output or 'off/any' in output:
        return None
    ssid    = _rx(r'ESSID:"([^"]+)"', output)
    bssid   = _rx(r"Access Point:\s*([0-9A-Fa-f:]{17})", output)
    sig_str = _rx(r"Signal level=(-?\d+)\s*dBm", output)
    freq_raw = _rx(r"Frequency:([\d.]+)\s*GHz", output)
    rate    = _rx(r"Bit Rate=([\d.]+)", output)
    iface   = re.search(r"^(\w+)\s+IEEE", output, re.MULTILINE)
    iface   = iface.group(1) if iface else "wlan0"

    if ssid == "Unknown":
        return None

    sig_dbm = int(sig_str) if sig_str != "Unknown" else -65
    qual    = signal_quality(sig_dbm)
    sig_pct = dbm_to_percent(sig_dbm)

    # iwconfig reports frequency in GHz directly: e.g. "Frequency:5.180 GHz"
    if freq_raw != "Unknown":
        try:
            ghz_val = float(freq_raw)
            freq = _mhz_to_freq_str(ghz_val * 1000)
            ch   = _mhz_to_channel(int(ghz_val * 1000))
        except ValueError:
            freq = "2.4 GHz"
            ch = 6
    else:
        freq = "2.4 GHz"
        ch = 6

    return dict(
        ssid=ssid, bssid=bssid.upper(),
        signal_dbm=sig_dbm, signal_percent=sig_pct,
        quality=qual,
        channel=ch, frequency=freq,
        encryption="WPA2", authentication="WPA2-Personal",
        cipher="AES", band="802.11",
        tx_rate_mbps=float(rate) if rate != "Unknown" else 0.0,
        rx_rate_mbps=float(rate) if rate != "Unknown" else 0.0,
        interface=iface,
        scan_time=datetime.now().isoformat(),
        platform="Linux",
    )


# ── macOS ─────────────────────────────────────────────────────────────────────

def _macos_scan() -> dict | None:
    airports = [
        "/System/Library/PrivateFrameworks/Apple80211.framework"
        "/Versions/Current/Resources/airport",
        "/usr/local/bin/airport",
    ]
    for ap in airports:
        try:
            out = subprocess.run(
                [ap, "-I"], capture_output=True, text=True, timeout=10
            ).stdout
            if "SSID" not in out:
                continue

            ssid    = _rx(r"\s+SSID:\s*(.+)", out)
            bssid   = _rx(r"\s+BSSID:\s*([0-9a-f:]{17})", out)
            sig_str = _rx(r"\s+agrCtlRSSI:\s*(-\d+)", out)
            channel = _rx(r"\s+channel:\s*(\d+)", out)
            auth    = _rx(r"\s+link auth:\s*(.+)", out)
            rate    = _rx(r"\s+lastTxRate:\s*([\d.]+)", out)
            noise   = _rx(r"\s+agrCtlNoise:\s*(-\d+)", out)
            iface   = "en0"

            if ssid == "Unknown":
                continue

            sig_dbm = int(sig_str) if sig_str != "Unknown" else -65
            qual    = signal_quality(sig_dbm)
            sig_pct = dbm_to_percent(sig_dbm)
            ch      = int(channel) if channel.isdigit() else 6

            # ── FREQUENCY DETECTION (macOS) ────────────────────────────────
            # 'airport -I' reports channel as plain number; use our correct mapping
            freq = _channel_to_freq(ch)

            # Also try: 'system_profiler SPAirPortDataType' for MHz
            try:
                sp_out = subprocess.run(
                    ["system_profiler", "SPAirPortDataType"],
                    capture_output=True, text=True, timeout=8
                ).stdout
                freq_mhz = _rx(r"Channel:\s*\d+\s*\((\d+)\s*MHz\)", sp_out)
                if freq_mhz != "Unknown":
                    freq = _mhz_to_freq_str(float(freq_mhz))
            except Exception:
                pass

            enc = _enc_from_auth(auth, "AES")

            return dict(
                ssid=ssid, bssid=bssid.upper(),
                signal_dbm=sig_dbm, signal_percent=sig_pct,
                quality=qual,
                channel=ch, frequency=freq,
                encryption=enc, authentication=auth,
                cipher="AES", band="802.11ac",
                tx_rate_mbps=float(rate) if rate != "Unknown" else 0.0,
                rx_rate_mbps=float(rate) if rate != "Unknown" else 0.0,
                noise_dbm=int(noise) if noise != "Unknown" else None,
                interface=iface,
                scan_time=datetime.now().isoformat(),
                platform="macOS",
            )
        except Exception:
            continue
    return None


# ═════════════════════════════════════════════════════════════════════════════
# Encryption helper
# ═════════════════════════════════════════════════════════════════════════════

def _enc_from_auth(auth: str, cipher: str) -> str:
    a = auth.lower()
    if "wpa3" in a and "wpa2" in a: return "WPA2/WPA3"
    if "wpa3" in a:                 return "WPA3"
    if "wpa2" in a:                 return "WPA2"
    if "wpa"  in a:                 return "WPA"
    if "wep"  in a:                 return "WEP"
    if a in ("", "open", "none", "unknown"): return "Open"
    return "WPA2"


# ═════════════════════════════════════════════════════════════════════════════
# Public API
# ═════════════════════════════════════════════════════════════════════════════

def scan_connected_wifi() -> dict | None:
    """
    Scan the currently connected Wi-Fi network.
    Returns a dict with all network parameters + Scapy packet metrics,
    or None if not connected.
    """
    t0 = time.time()

    system = platform.system()
    if   system == "Windows": base = _windows_scan()
    elif system == "Darwin":  base = _macos_scan()
    elif system == "Linux":   base = _linux_scan()
    else:
        logger.error(f"Unsupported platform: {system}")
        return None

    if base is None:
        return None

    # ── Scapy packet metrics ──────────────────────────────────────────────
    bssid = base.get("bssid", "")
    iface = base.get("interface")
    pkt   = _scapy_metrics(bssid, iface)
    base.update(pkt)

    # ── Guarantee quality is always a real string ─────────────────────────
    dbm = base.get("signal_dbm", -70)
    if not base.get("quality") or base["quality"] in ("", "Unknown", "?", None):
        base["quality"] = signal_quality(dbm)

    base["scan_duration_ms"] = round((time.time() - t0) * 1000, 1)
    return base
