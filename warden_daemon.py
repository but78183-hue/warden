#!/usr/bin/env python3
"""
Warden Daemon — Continuous network security monitoring
Run: python3 warden_daemon.py (launchd managed)
"""
import os
import sys
import time
import json
import subprocess
import hashlib
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).parent
STATE_FILE = BASE_DIR / "state.json"
LOG_FILE = BASE_DIR / "logs" / "warden.log"
PID_FILE = BASE_DIR / "warden.pid"

# Patrol interval in seconds (default: 1 hour)
PATROL_INTERVAL = int(os.environ.get("WARDEN_INTERVAL", 3600))


def log(msg: str):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line)
    LOG_FILE.parent.mkdir(exist_ok=True)
    with open(LOG_FILE, "a") as f:
        f.write(line + "\n")


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def load_state():
    if STATE_FILE.exists():
        try:
            return json.loads(STATE_FILE.read_text())
        except Exception:
            pass
    return {"last_devices": {}, "last_alerts": [], "last_patrol": None}


def save_state(state):
    STATE_FILE.write_text(json.dumps(state, indent=2))


def get_router_dhcp_leases():
    """Fetch active DHCP leases from GL-MT3000 router."""
    cmd = [
        "/usr/bin/ssh", "-i", "/Users/kite/.ssh/aegis_key",
        "-p", "22222", "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=10",
        "root@192.168.8.1",
        "cat /tmp/dhcp.leases 2>/dev/null; echo 'EXIT:$?'"
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        # dhcp.leases format: timestamp MAC IP hostname client-id
        # field indices:              0      1    2      3         4
        raw = r.stdout.strip()
        valid_lines = [l for l in raw.split("\n") if len(l.split()) >= 4]
        if not valid_lines:
            return None
        leases = {}
        for line in valid_lines:
            parts = line.split()
            # parts[2] is the IP address
            ip = parts[2] if len(parts) >= 3 else None
            if ip and ip.count(".") == 3:
                leases[ip] = {"mac": parts[1], "hostname": parts[3] if len(parts) > 3 else "?"}
        return leases
    except Exception as e:
        log(f"DHCP fetch error: {e}")
        return None


def get_router_log_lines(n=100):
    """Fetch recent logread lines from router."""
    cmd = [
        "ssh", "-i", "/Users/kite/.ssh/aegis_key",
        "-p", "22222", "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=10",
        "root@192.168.8.1",
        f"logread | tail -{n}"
    ]
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
        return r.stdout.strip()
    except Exception as e:
        log(f"Log fetch error: {e}")
        return ""


def check_suspicious_connections(log_text: str) -> list:
    """Detect suspicious patterns in router logs."""
    alerts = []
    keywords = [
        ("BREAK-IN", "疑似入侵尝试"),
        ("reassemble", "分片攻击"),
    ]
    for kw, desc in keywords:
        if kw in log_text:
            count = log_text.count(kw)
            alerts.append(f"{desc}: {count}次")
    return alerts


def check_new_devices(old_state: dict, new_leases: dict) -> list:
    """Detect new DHCP devices."""
    if new_leases is None:
        return []
    old = old_state.get("last_devices", {})
    new_devices = []
    for ip, info in new_leases.items():
        if ip not in old:
            new_devices.append({"ip": ip, "mac": info["mac"], "hostname": info["hostname"]})
    return new_devices


def run_patrol(is_first=False):
    log("=== Warden patrol started ===")
    state = load_state()
    alerts = []

    # 1. DHCP leases — new device detection
    leases = get_router_dhcp_leases()
    if leases:
        new_devs = check_new_devices(state, leases)
        for d in new_devs:
            msg = f"🆕 新设备: {d['ip']} ({d['mac']}, {d['hostname']})"
            log(msg)
            alerts.append(msg)
        state["last_devices"] = leases
    else:
        log("⚠️ 无法获取DHCP租约")

    # 2. Log analysis
    logs = get_router_log_lines(200)
    if logs:
        suspicious = check_suspicious_connections(logs)
        for s in suspicious:
            log(f"⚠️ {s}")
            alerts.append(s)

    # 3. Check Warden daemon is still alive (skip on first run, launchd may not have registered yet)
    if not is_first:
        try:
            r = subprocess.run(["launchctl", "list", "com.kite.warden"],
                              capture_output=True, text=True, timeout=5)
            if r.returncode != 0 or "1" in r.stdout or "2" in r.stdout:
                log("⚠️ Warden daemon not running")
                alerts.append("Warden daemon未运行")
        except Exception:
            pass

    state["last_patrol"] = datetime.now().isoformat()
    state["last_alerts"] = alerts
    save_state(state)

    if alerts:
        log(f"=== Warden patrol done: {len(alerts)} alert(s) ===")
    else:
        log("=== Warden patrol done: 无异常 ===")

    return len(alerts) > 0


def main():
    log(f"Warden Daemon starting, interval={PATROL_INTERVAL}s")
    PID_FILE.write_text(str(os.getpid()))

    # First patrol immediately
    run_patrol(is_first=True)

    # Then loop
    while True:
        time.sleep(PATROL_INTERVAL)
        run_patrol()


if __name__ == "__main__":
    main()
