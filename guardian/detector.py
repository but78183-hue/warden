"""
Warden Guardian — Detection Rules
Reuses log analysis from harness, adds real-time anomaly detection.
"""
import re
from typing import Optional


# ── Log Parsing ──────────────────────────────────────────────────────────────

LOG_ENTRY_RE = re.compile(
    r"^(?:(?:\w{3})\s+)?"               # optional: day-of-week
    r"(\w+\s+\d+\s+\d{2}:\d{2}:\d{2}\s+\d{4})\s*"  # timestamp
    r"(?:\S+\.\S+\s+)?"           # optional: facility.severity
    r"(\S+?)\s*:\s*(.*)$"          # program[pid]: message
)

FACILITY_SEVERITY = {
    "kern":   "alert",
    "auth":   "alert",
    "authpriv": "alert",
    "daemon": "warn",
    "ftp":    "alert",
    "news":   "error",
    "syslog": "info",
    "user":   "info",
    "mail":   "warn",
    "local0": "info",
    "local1": "info",
    "local2": "info",
    "local3": "info",
    "local4": "info",
    "local5": "info",
    "local6": "info",
    "local7": "info",
    "ftp":    "alert",
    "ntp":    "warn",
    "dropbear": "info",
    "hostapd": "warn",
    "dnsmasq": "info",
    "uhttpd": "warn",
}


def parse_log_line(line: str) -> Optional[dict]:
    """Parse a single logread line into a structured dict."""
    # Try main pattern first
    m = LOG_ENTRY_RE.match(line)
    if not m:
        # Fallback: strip leading facility.severity and retry (kernel lines)
        stripped = re.sub(r"^\S+\.\S+\s+", "", line, count=1)
        m = re.match(r"^(?:(?:\w{3})\s+)?(\S.*?)\s*:\s*(.*)$", stripped)
        if m:
            return {
                "raw": line,
                "timestamp": stripped[:25],
                "host": "router",
                "facility": "kernel",
                "severity": "alert",
                "program": m.group(1),
                "message": m.group(2),
            }
        return None

    ts = m.group(1)
    rest = m.group(2)
    message = m.group(3)
    host = "router"

    # facility.severity from rest (e.g. "auth.info dropbear[123]:")
    facility_match = re.match(r"^(\S+)\.(\S+)", rest)
    if facility_match:
        facility, severity = facility_match.group(1), facility_match.group(2)
        if severity not in ("emerg", "alert", "crit", "error", "warn", "notice", "info", "debug"):
            severity = FACILITY_SEVERITY.get(facility, "info")
    else:
        facility, severity = "unknown", "info"

    # Extract program and pid
    prog_match = re.match(r"^(\S+?)\[(\d+)\]$", rest)
    if prog_match:
        program, pid = prog_match.group(1), prog_match.group(2)
    else:
        program, pid = rest, ""

    return {
        "raw": line,
        "timestamp": ts,
        "host": host,
        "facility": facility,
        "severity": severity,
        "program": program,
        "message": message,
    }


# ── Detection Rules ──────────────────────────────────────────────────────────

def detect_all(log_entries: list[dict]) -> list[dict]:
    """Run all detection rules on parsed log entries. Returns list of alerts."""
    alerts = []
    alerts += rule_dns_rebind(log_entries)
    alerts += rule_ufw_block(log_entries)
    alerts += rule_new_device(log_entries)
    alerts += rule_brute_ssh(log_entries)
    alerts += rule_port_scan(log_entries)
    alerts += rule_smb_beacon(log_entries)
    alerts += rule_dhcp_anomaly(log_entries)
    return alerts


def rule_dns_rebind(entries: list[dict]) -> list[dict]:
    """DNS rebind attack detected by dnsmasq."""
    alerts = []
    for e in entries:
        if "dns rebind" in e["message"].lower() or "domain myrouter.local" in e["message"].lower():
            alerts.append({
                "type": "dns_rebind",
                "severity": "alert",
                "message": f"[DNS Rebind] {e['message']}",
                "source": e["program"],
                "raw": e["raw"],
            })
    return alerts


def rule_ufw_block(entries: list[dict]) -> list[dict]:
    """UFW blocked traffic."""
    alerts = []
    for e in entries:
        if "[UFW BLOCK]" in e["message"]:
            # Extract direction and interface
            m = re.search(r"\[UFW BLOCK\]\s+(IN|OUT)=(\S+)", e["message"])
            direction = m.group(1) if m else "?"
            iface = m.group(2) if m else "?"
            alerts.append({
                "type": "ufw_block",
                "severity": "alert",
                "message": f"[UFW {direction}] {e['message'][:80]}",
                "source": e["program"],
                "iface": iface,
                "direction": direction,
                "raw": e["raw"],
            })
    return alerts


def rule_brute_ssh(entries: list[dict]) -> list[dict]:
    """SSH brute-force: multiple failed logins from same source."""
    failures = {}
    for e in entries:
        msg = e["message"].lower()
        if "failed auth" in msg or "auth fail" in msg or "invalid user" in msg:
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", e["raw"])
            if m:
                ip = m.group(1)
                failures[ip] = failures.get(ip, 0) + 1

    alerts = []
    for ip, count in failures.items():
        if count >= 3:
            alerts.append({
                "type": "brute_ssh",
                "severity": "alert",
                "message": f"[SSH暴力破解] {ip} 失败 {count} 次",
                "source_ip": ip,
                "count": count,
            })
    return alerts


def rule_port_scan(entries: list[dict]) -> list[dict]:
    """Detect port scan patterns."""
    alerts = []
    scan_ips = {}
    for e in entries:
        msg = e["message"].lower()
        if "portscan" in msg or "scan" in msg or "ufw block" in msg:
            m = re.search(r"(\d+\.\d+\.\d+\.\d+)", e["raw"])
            if m:
                ip = m.group(1)
                scan_ips[ip] = scan_ips.get(ip, 0) + 1

    for ip, count in scan_ips.items():
        if count >= 5:
            alerts.append({
                "type": "port_scan",
                "severity": "alert",
                "message": f"[端口扫描] {ip} 检测到 {count} 次可疑连接",
                "source_ip": ip,
                "count": count,
            })
    return alerts


def rule_smb_beacon(entries: list[dict]) -> list[dict]:
    """SMB beacon detected."""
    alerts = []
    for e in entries:
        if "smb beacon" in e["message"].lower() or "smb_scan" in e["message"].lower():
            alerts.append({
                "type": "smb_beacon",
                "severity": "alert",
                "message": f"[SMB信标] {e['message']}",
                "source": e["program"],
                "raw": e["raw"],
            })
    return alerts


def rule_new_device(entries: list[dict]) -> list[dict]:
    """New DHCP device appeared. Detected via dhcp.leases changes (caller provides)."""
    # This rule is handled by monitor.py via device tracker
    return []


def rule_dhcp_anomaly(entries: list[dict]) -> list[dict]:
    """Malicious DHCP server or DHCP exhaustion."""
    alerts = []
    for e in entries:
        msg = e["message"].lower()
        if "dhcp nak" in msg or "dhcp exhaustion" in msg or "no dhcp" in msg:
            alerts.append({
                "type": "dhcp_anomaly",
                "severity": "alert",
                "message": f"[DHCP异常] {e['message']}",
                "raw": e["raw"],
            })
    return alerts
