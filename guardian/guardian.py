#!/usr/bin/env python3
"""
Warden Guardian — Real-time Network Security Monitor
Continuous polling, anomaly detection, instant alerts.

Run: python3 guardian.py
Stop: kill $(cat guardian.pid)
"""
import os
import sys
import time
import json
import signal
from datetime import datetime
from pathlib import Path

# Add guardian dir to path
BASE_DIR = Path(__file__).parent
sys.path.insert(0, str(BASE_DIR))

from detector import parse_log_line, detect_all
from monitor import fetch_logs, fetch_dhcp_leases, fetch_arp_table
from notifier import notify
import db

# ── Config ──────────────────────────────────────────────────────────────────

POLL_INTERVAL  = int(os.environ.get("WARDEN_POLL_INTERVAL", 10))   # seconds
LOG_LINES      = int(os.environ.get("WARDEN_LOG_LINES", 200))
PID_FILE       = BASE_DIR / "guardian.pid"
STATE_FILE     = BASE_DIR / "guardian_state.json"
COOLDOWN_FILE  = BASE_DIR / "guardian_cooldown.json"  # alert cooldown tracker
LOG_FILE       = BASE_DIR / "guardian.log"

# ── Logging ─────────────────────────────────────────────────────────────────

def log(msg: str):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")

# ── State ───────────────────────────────────────────────────────────────────

def load_state():
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except Exception:
            pass
    return {"known_macs": {}, "last_alert_ts": {}, "arp_table": {}}

def save_state(state):
    STATE_FILE.write_text(json.dumps(state, indent=2))

def load_cooldown():
    if COOLDOWN_FILE.exists():
        try:
            return json.loads(COOLDOWN_FILE.read_text())
        except Exception:
            pass
    return {}

def save_cooldown(cooldown):
    COOLDOWN_FILE.write_text(json.dumps(cooldown, indent=2))

# ── Alert Cooldown ───────────────────────────────────────────────────────────

COOLDOWN_SECS = {
    "new_device":    3600,   # 1 hr — don't spam for same device
    "brute_ssh":     1800,   # 30 min
    "port_scan":     3600,
    "dns_rebind":    86400,  # 24 hr
    "ufw_block":     300,    # 5 min
    "smb_beacon":    3600,
    "dhcp_anomaly":  7200,
    "default":       1800,
}

def is_cooldown(alert_type: str, cooldown: dict) -> bool:
    last = cooldown.get(alert_type)
    if not last:
        return False
    elapsed = time.time() - last
    return elapsed < COOLDOWN_SECS.get(alert_type, COOLDOWN_SECS["default"])

def set_cooldown(alert_type: str, cooldown: dict):
    cooldown[alert_type] = time.time()
    save_cooldown(cooldown)

# ── Device Tracker ───────────────────────────────────────────────────────────

def track_new_devices(leases: dict, state: dict) -> list:
    """Detect new DHCP devices not in known_macs."""
    new_alerts = []
    known = state.get("known_macs", {})

    for ip, info in (leases or {}).items():
        mac = info.get("mac", "").upper()
        hostname = info.get("hostname", "?")
        if mac and mac not in known:
            new_alerts.append({
                "type": "new_device",
                "severity": "alert",
                "message": f"🆕 新设备 {ip} ({hostname}) [{mac}]",
                "source_ip": ip,
                "mac": mac,
                "hostname": hostname,
            })
            known[mac] = {"ip": ip, "hostname": hostname, "first_seen": datetime.now().isoformat()}

    if new_alerts:
        state["known_macs"] = known
    return new_alerts

def track_arp_anomalies(arp: dict, state: dict) -> list:
    """Detect unknown MACs in ARP table not in known_macs."""
    alerts = []
    known = state.get("known_macs", {})
    prev_arp = state.get("arp_table", {})

    for ip, mac in arp.items():
        mac_upper = mac.upper()
        # New MAC at any IP
        if mac_upper not in known and mac_upper not in prev_arp.values():
            alerts.append({
                "type": "arp_anomaly",
                "severity": "warn",
                "message": f"⚠️ 未知MAC {mac_upper} 出现在 {ip}",
                "source_ip": ip,
                "mac": mac_upper,
            })

    state["arp_table"] = arp
    return alerts

# ── Core Loop ───────────────────────────────────────────────────────────────

def poll():
    state = load_state()
    cooldown = load_cooldown()
    all_alerts = []

    # 1. Fetch logs
    raw_logs = fetch_logs(n=LOG_LINES)
    entries = []
    for line in raw_logs.split("\n"):
        line = line.strip()
        if not line:
            continue
        e = parse_log_line(line)
        if e:
            entries.append(e)

    # 2. Detect anomalies in logs
    log_alerts = detect_all(entries)
    for a in log_alerts:
        if not is_cooldown(a["type"], cooldown):
            all_alerts.append(a)
            set_cooldown(a["type"], cooldown)

    # 3. Check DHCP for new devices
    leases = fetch_dhcp_leases()
    new_dev_alerts = track_new_devices(leases or {}, state)
    for a in new_dev_alerts:
        if not is_cooldown(a["type"], cooldown):
            all_alerts.append(a)
            set_cooldown(a["type"], cooldown)

    # 4. Check ARP for unknown MACs
    arp = fetch_arp_table()
    arp_alerts = track_arp_anomalies(arp, state)
    for a in arp_alerts:
        if not is_cooldown(a["type"], cooldown):
            all_alerts.append(a)
            set_cooldown(a["type"], cooldown)

    # 5. Save state
    save_state(state)

    # 6. Store in DB
    for a in all_alerts:
        db.insert_event(a)
        log(f"⚠️  {a['message']}")

    # 7. Send notifications
    if all_alerts:
        lines = "\n".join(f"• {a['message']}" for a in all_alerts)
        notify(f"🛡️ Warden 告警 ({len(all_alerts)}条)\n{lines}", severity="alert")

    return len(all_alerts), len(entries)

# ── Main ────────────────────────────────────────────────────────────────────

def main():
    log(f"Warden Guardian starting (poll={POLL_INTERVAL}s)")
    PID_FILE.write_text(str(os.getpid()))

    db.init_db()

    # Handle stop signals
    def stop(signum, frame):
        log("Guardian stopped.")
        sys.exit(0)
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    log_count = 0
    alert_count = 0

    while True:
        try:
            n_alerts, n_entries = poll()
            log_count += n_entries
            alert_count += n_alerts

            status = "✅" if n_alerts == 0 else f"⚠️ {n_alerts} alert(s)"
            log(f"  {status} | logs={log_count} | alerts={alert_count} | uptime={datetime.now().strftime('%H:%M:%S')}")

        except Exception as e:
            log(f"ERROR: {e}")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
