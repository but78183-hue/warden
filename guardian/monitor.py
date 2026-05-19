"""
Warden Guardian — Router Monitor
Fetches logs and DHCP leases from GL-MT3000 via SSH.
"""
import subprocess
from typing import Optional


def ssh(cmd: str, timeout: int = 15) -> tuple[str, str, int]:
    """Run command on GL-MT3000 router. Returns (stdout, stderr, exit_code)."""
    full_cmd = [
        "/usr/bin/ssh", "-i", "/Users/kite/.ssh/aegis_key",
        "-p", "22222", "-o", "StrictHostKeyChecking=no",
        "-o", "ConnectTimeout=10",
        f"root@192.168.8.1", cmd
    ]
    r = subprocess.run(full_cmd, capture_output=True, text=True, timeout=timeout)
    return r.stdout, r.stderr, r.returncode


def fetch_logs(n: int = 200) -> str:
    """Fetch recent logread lines from router (both logread + /var/log/messages)."""
    # Always combine both sources to catch injected entries
    out1, _, _ = ssh(f"logread | tail -{n}")
    out2, _, _ = ssh(f"tail -{n} /var/log/messages 2>/dev/null || true")
    combined = (out1 + "\n" + out2).strip()
    return combined


def fetch_dhcp_leases() -> Optional[dict]:
    """Fetch active DHCP leases as {ip: {mac, hostname}}."""
    out, _, code = ssh("cat /tmp/dhcp.leases 2>/dev/null")
    if code != 0 or not out.strip():
        return None

    leases = {}
    for line in out.strip().split("\n"):
        parts = line.split()
        if len(parts) < 4:
            continue
        ip = parts[2] if len(parts) >= 3 else None
        if ip and ip.count(".") == 3:
            leases[ip] = {
                "mac": parts[1],
                "hostname": parts[3] if len(parts) > 3 else "?",
            }
    return leases if leases else None


def fetch_arp_table() -> dict:
    """Fetch ARP table as {ip: mac}."""
    out, _, _ = ssh("ip neigh show | grep br-lan")
    arp = {}
    for line in out.strip().split("\n"):
        parts = line.split()
        if len(parts) >= 5:
            ip = parts[0]
            mac = parts[4]
            arp[ip] = mac
    return arp


def fetch_active_connections() -> list:
    """Fetch active connections from netstat."""
    out, _, _ = ssh("ss -tunp 2>/dev/null || netstat -tunp 2>/dev/null || true")
    conns = []
    for line in out.strip().split("\n"):
        if "ESTAB" in line or "LISTEN" in line:
            conns.append(line.strip())
    return conns
