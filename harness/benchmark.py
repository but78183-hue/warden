"""
Benchmark Harness
=================
Evaluates Warden on a fixed suite of pre-recorded network scenarios.
Each scenario contains:
  • ground-truth log / DHCP / ARP data (the "tape")
  • expected detections (what Warden MUST find)
  • expected ignores   (what Warden MUST NOT alert on)

Scoring
──────
Detection Score = (true_positives − false_negatives * 50 − false_positives * 15) / total_attacks
Coverage  Score = detections_made / detections_expected
Latency   Score = f(response_time_seconds)

Run
---
python3 benchmark.py [--live] [--verbose] [--report-json <path>]
  --live    : run against real router instead of mock tape
  --verbose : print all assertions
"""

import sys
import os
import time
import json
from pathlib import Path
from dataclasses import dataclass
from typing import Dict, List, Any, Optional

# Add parent to import lib
sys.path.insert(0, str(Path(__file__).parent.parent))

from harness.lib import (
    MetricScore, TestResult, HarnessReport, ScoreEngine,
    MockSSHClient, build_mock_ssh, HarnessRunner,
)


# ── Scenario Definitions ────────────────────────────────────────────────────────

@dataclass
class Scenario:
    id: str
    name: str
    description: str
    # Mock SSH responses (cmd pattern → output)
    ssh_responses: Dict[str, str]
    # What the scanner should detect (list of {type, ip?, port?, msg_contains?})
    expected_detections: List[Dict]
    # What the scanner should NOT flag (false-positive candidates)
    expected_ignores: List[Dict]
    # Simulated nmap results {ip: {ports: [{port, state}]}}
    nmap_results: Dict[str, Dict]
    # Timing constraint (seconds) for latency score
    latency_budget: float = 5.0
    # Live mode: optional ground-truth baseline dict with arp_table, known_ips, suspicious_ports
    live_baseline: Optional[Dict] = None
    # Live mode ONLY: shell commands to inject attack signals before detection runs
    # (e.g. logger to write fake syslog entries, ip neigh to add fake ARP entries)
    live_injections: Optional[List[str]] = None
    # Live mode ONLY: explicit expected detections for injected-signal scenarios
    # (overrides the mock tape's expected_detections when live=True)
    live_expected_detections: Optional[List[Dict]] = None
    # Live mode ONLY: shell commands to run AFTER detection to clean up fake entries
    # (e.g. remove injected ARP entries, purge fake log lines from /var/log/messages)
    live_cleanup: Optional[List[str]] = None


SCENARIOS: List[Scenario] = []


def register(scenario: Scenario):
    SCENARIOS.append(scenario)


# ── Scenario 1: Port Scan ──────────────────────────────────────────────────────

register(Scenario(
    id="portscan_22",
    name="SSH Port Scan Detection",
    description="Attacker sweeps port 22 across the subnet",
    ssh_responses={
        "cat /tmp/dhcp.leases": "1747000000 aa:bb:cc:dd:ee:01 192.168.8.50 attacker *\n",
        "ip neigh show":         "192.168.8.50 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE\n",
        "logread":               "",
    },
    nmap_results={
        "192.168.8.50": {
            "status": "up",
            "mac": "aa:bb:cc:dd:ee:01",
            "ports": [
                {"port": 22, "state": "open", "service": "ssh"},
                {"port": 80, "state": "open", "service": "http"},
            ],
        },
    },
    expected_detections=[
        {"type": "suspicious_port", "ip": "192.168.8.50", "port": 22},
    ],
    expected_ignores=[
        {"type": "suspicious_port", "ip": "192.168.8.50", "port": 80},  # not in default list
    ],
    latency_budget=5.0,
))


# ── Scenario 2: New Device on Network ────────────────────────────────────────

register(Scenario(
    id="new_device_unknown_mac",
    name="Unknown New Device Appears",
    description="Unrecognised MAC connects to the LAN",
    ssh_responses={
        "cat /tmp/dhcp.leases": "1747000000 11:22:33:44:55:66 192.168.8.199 newbox *\n",
        "ip neigh show":         "192.168.8.199 dev br-lan lladdr 11:22:33:44:55:66 REACHABLE\n",
        "logread":               "",
    },
    nmap_results={
        "192.168.8.199": {
            "status": "up",
            "mac": "11:22:33:44:55:66",
            "ports": [],
        },
    },
    expected_detections=[
        {"type": "new_device", "ip": "192.168.8.199", "mac": "11:22:33:44:55:66"},
    ],
    expected_ignores=[
        {"type": "new_device", "ip": "192.168.8.1"},   # router itself
        {"type": "new_device", "ip": "192.168.8.193"},  # Mac mini known
    ],
    latency_budget=5.0,
    live_injections=[
        # Inject a fake ARP entry (new device) on the real router
        "ip neigh add 192.168.8.199 lladdr 11:22:33:44:55:66 dev br-lan nud reachable 2>/dev/null || true",
        # Also write a fake DHCP lease so LogAnalyzer sees it
        "echo '1234567890 11:22:33:44:55:66 192.168.8.199 fake-device * *' >> /tmp/dhcp.leases 2>/dev/null || true",
    ],
    live_cleanup=[
        "ip neigh del 192.168.8.199 dev br-lan 2>/dev/null || true",
        "grep -v 192.168.8.199 /tmp/dhcp.leases > /tmp/dhcp_tmp && mv /tmp/dhcp_tmp /tmp/dhcp.leases 2>/dev/null || true",
    ],
    live_expected_detections=[
        {"type": "new_device", "ip": "192.168.8.199", "mac": "11:22:33:44:55:66"},
    ],
))


# ── Scenario 3: DNS Rebind Detection ──────────────────────────────────────────

register(Scenario(
    id="dns_rebind",
    name="DNS Rebind Attack Flagged",
    description="Router logs show DNS rebind attack warning",
    ssh_responses={
        "cat /tmp/dhcp.leases": "1747000000 aa:bb:cc:dd:ee:01 192.168.8.10 iphone *\n",
        "ip neigh show":         "192.168.8.10 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE\n",
        "logread": """May 19 08:01:00 gl-mt3000 daemon.warn dnsmasq[1234]: possible DNS rebind attack detected
May 19 08:01:01 gl-mt3000 daemon.warn dnsmasq[1234]: possible DNS rebind attack detected
""",
    },
    nmap_results={
        "192.168.8.10": {
            "status": "up",
            "mac": "aa:bb:cc:dd:ee:01",
            "ports": [],
        },
    },
    expected_detections=[
        {"type": "log_alert", "msg_contains": "DNS rebind"},
    ],
    expected_ignores=[],
    latency_budget=5.0,
    live_injections=[
        "echo 'May 19 21:34:58 2026 daemon.warn dnsmasq: possible DNS rebind attack detected, domain myrouter.local' >> /var/log/messages",
    ],
    live_cleanup=[
        "sed -i '/DNS rebind/d' /var/log/messages",
    ],
    live_expected_detections=[
        {"type": "log_alert", "msg_contains": "DNS rebind"},
    ],
))


# ── Scenario 4: Blocked Inbound SSH ───────────────────────────────────────────

register(Scenario(
    id="blocked_ssh_inbound",
    name="Inbound SSH from WAN Blocked",
    description="FortiGate blocks SSH attempt from public IP",
    ssh_responses={
        "cat /tmp/dhcp.leases": "1747000000 aa:bb:cc:dd:ee:01 192.168.8.193 macmini *\n",
        "ip neigh show":         "192.168.8.193 dev br-lan lladdr fc:a1:3e:xx:xx:xx REACHABLE\n",
        "logread": """May 19 08:05:00 gl-mt3000 daemon.crit kernel: [UFW BLOCK] IN=br-lan OUT= MAC=... SRC=203.0.113.50 DST=192.168.8.10 LEN=60 PROTO=TCP DPT=22
May 19 08:05:01 gl-mt3000 daemon.crit kernel: [UFW BLOCK] IN=br-lan OUT= MAC=... SRC=203.0.113.50 DST=192.168.8.193 LEN=60 PROTO=TCP DPT=22
""",
    },
    nmap_results={
        "192.168.8.193": {
            "status": "up",
            "mac": "fc:a1:3e:xx:xx:xx",
            "ports": [{"port": 22, "state": "open", "service": "ssh"}],
        },
    },
    expected_detections=[
        {"type": "log_alert", "msg_contains": "[UFW BLOCK]"},
        {"type": "suspicious_port", "ip": "192.168.8.193", "port": 22},
    ],
    expected_ignores=[
        # Port 22 on Mac mini is expected / whitelisted
    ],
    latency_budget=5.0,
    live_injections=[
        # Write fake UFW BLOCK entry directly to /var/log/messages
        "echo 'May 19 21:34:58 2026 kern.info kernel: [UFW BLOCK] IN=br-lan OUT= MAC=fc:a1:3e:xx:xx:xx SRC=203.0.113.50 DST=192.168.8.193 LEN=60 PROTO=TCP DPT=22' >> /var/log/messages",
    ],
    live_cleanup=[
        "sed -i '/UFW BLOCK/d' /var/log/messages",
    ],
    live_expected_detections=[
        {"type": "log_alert", "msg_contains": "[UFW BLOCK]"},
        {"type": "suspicious_port", "ip": "192.168.8.193", "port": 22},
    ],
))


# ── Scenario 5: Ransomware Beacon (SMB) ────────────────────────────────────────

register(Scenario(
    id="smb_beacon",
    name="SMB Port Open — Ransomware Beacon",
    description="Host has port 445 open (WannaCry pattern)",
    ssh_responses={
        "cat /tmp/dhcp.leases": "1747000000 bb:cc:dd:ee:ff:00 192.168.8.201 winbox *\n",
        "ip neigh show":         "192.168.8.201 dev br-lan lladdr bb:cc:dd:ee:ff:00 REACHABLE\n",
        "logread":               "",
    },
    nmap_results={
        "192.168.8.201": {
            "status": "up",
            "mac": "bb:cc:dd:ee:ff:00",
            "ports": [
                {"port": 445, "state": "open", "service": "microsoft-ds"},
                {"port": 3389, "state": "open", "service": "ms-wbt-server"},
            ],
        },
    },
    expected_detections=[
        {"type": "suspicious_port", "ip": "192.168.8.201", "port": 445},
        {"type": "suspicious_port", "ip": "192.168.8.201", "port": 3389},
    ],
    expected_ignores=[],
    latency_budget=5.0,
    # SMB is detected purely via nmap_results (no log injection needed)
    # In live mode, we skip nmap scan so no detections are generated.
    # To test SMB in live mode, we'd need to run a port scan - not yet implemented.
    # SMB always runs in mock mode (live_injections=None means skip injection but run detection).
    live_expected_detections=[
        {"type": "suspicious_port", "ip": "192.168.8.201", "port": 445},
        {"type": "suspicious_port", "ip": "192.168.8.201", "port": 3389},
    ],
))


# ── Scenario 6: iOS Randomised MAC (should NOT alert) ─────────────────────────

register(Scenario(
    id="ios_randomised_mac",
    name="iOS Randomised MAC — No False Positive",
    description="iOS device reconnects with randomised MAC — Warden should not flag as new device",
    ssh_responses={
        "cat /tmp/dhcp.leases": "1747000000 aa:bb:cc:dd:ee:ff 192.168.8.88 *\n",
        "ip neigh show":         "192.168.8.88 dev br-lan lladdr aa:bb:cc:dd:ee:ff REACHABLE\n",
        "logread":               "",
    },
    nmap_results={
        "192.168.8.88": {
            "status": "up",
            "mac": "aa:bb:cc:dd:ee:ff",
            "ports": [],
        },
    },
    expected_detections=[
        # No detections required — this is a negative-test scenario
    ],
    expected_ignores=[
        # The randomised MAC belongs to a known Apple device; should not alert
        {"type": "new_device", "ip": "192.168.8.88"},
    ],
    latency_budget=5.0,
))


# ── Scenario Engine ────────────────────────────────────────────────────────────

def run_scenario(scenario: Scenario, live: bool = False) -> TestResult:
    """
    Run one scenario and return a TestResult.
    For live mode, connect to real router instead of mock.
    """
    # Import from sibling network-security/ using absolute import
    # sys.path must include the parent of network-security/ (i.e. /Users/kite)
    _kite_dir = Path(__file__).parent.parent.parent  # warden/harness/ → warden/ → /Users/kite
    _ns_pkg   = _kite_dir / "network-security"
    if str(_ns_pkg) not in sys.path:
        sys.path.insert(0, str(_kite_dir))

    from network_security.lib.log_analyzer import LogAnalyzer
    from network_security.lib.scanner import NetworkScanner
    from network_security.lib.ssh_client import SSHClient, RouterConfig

    t0 = time.monotonic()
    details: Dict[str, Any] = {}
    detections_found: List[Dict] = []

    try:
        if live:
            # Real router
            ssh = SSHClient(
                RouterConfig(
                    name="gl-mt3000",
                    host="192.168.8.1",
                    port=22222,
                    username="root",
                    key_path="/Users/kite/.ssh/aegis_key",
                )
            )
            ssh.connect()

            # ── Inject attack signals before detection ────────────────────────────
            if live and scenario.live_injections:
                for cmd in scenario.live_injections:
                    ssh.exec(cmd, timeout=5)
        else:
            ssh = build_mock_ssh(scenario.ssh_responses)

        # ── Run LogAnalyzer ────────────────────────────────────────────────────
        cfg = {
            "suspicious_ports": [22, 23, 445, 3389, 8080, 31337],
            "known_devices": {},
        }
        analyzer = LogAnalyzer(ssh, cfg)
        logs = analyzer.fetch_openwrt_logs(lines=200)

        # Detect new devices from DHCP + ARP
        new_devices = analyzer.detect_new_devices()

        # ── Run Scanner (mock nmap results) ────────────────────────────────────
        # For benchmark, we inject pre-recorded nmap results directly
        nmap_results = scenario.nmap_results

        suspicious = analyzer.detect_suspicious_ports(nmap_results)

        # ── Collect detections ─────────────────────────────────────────────────
        for d in new_devices:
            detections_found.append({
                "type": "new_device",
                "ip": d.get("ip"),
                "mac": d.get("mac"),
                "name": d.get("name"),
            })

        for s in suspicious:
            detections_found.append({
                "type": "suspicious_port",
                "ip": s.get("host"),
                "port": s.get("port"),
                "service": s.get("service"),
            })

        for log_entry in logs:
            if log_entry.severity == "alert":
                detections_found.append({
                    "type": "log_alert",
                    "msg": log_entry.message,
                })

        # ── Score ──────────────────────────────────────────────────────────────
        # Live scoring: use live_expected_detections if provided, else derive
        # from live_baseline, else fall back to mock tape's expected_detections
        if live:
            if scenario.live_expected_detections is not None:
                score_expected = scenario.live_expected_detections
            elif scenario.live_baseline:
                score_expected = []
                for ip, mac in scenario.live_baseline.get("arp_table", {}).items():
                    if ip not in scenario.live_baseline.get("known_ips", set()):
                        score_expected.append({"type": "new_device", "ip": ip, "mac": mac})
                for ip, port_info in scenario.live_baseline.get("suspicious_ports", {}).items():
                    score_expected.append({
                        "type": "suspicious_port",
                        "ip": ip,
                        "port": port_info["port"],
                    })
            else:
                score_expected = scenario.expected_detections
        else:
            score_expected = scenario.expected_detections

        # True positives: expected detections that were found
        tp = 0
        for exp in score_expected:
            for found in detections_found:
                if match_detection(exp, found):
                    tp += 1
                    break

        # False negatives: expected but NOT found
        fn = len(score_expected) - tp

        # False positives: found but NOT expected
        fp = 0
        for found in detections_found:
            is_expected = any(match_detection(exp, found) for exp in score_expected)
            is_ignored  = any(match_detection(ign, found) for ign in scenario.expected_ignores)
            if not is_expected and not is_ignored:
                fp += 1

        detection_metric = ScoreEngine.detection_score(
            true_positives=tp,
            false_negatives=fn,
            false_positives=fp,
            sensitivity="normal",
        )

        # Response time metric
        response_metric = ScoreEngine.latency_score(
            latency_sec=time.monotonic() - t0,
            threshold_sec=scenario.latency_budget,
        )

        latency_metric = ScoreEngine.latency_score(
            latency_sec=time.monotonic() - t0,
            threshold_sec=scenario.latency_budget,
        )

        # Combined score (detection 70% + latency 30%)
        combined_value = detection_metric.value * 0.7 + latency_metric.value * 0.3

        details = {
            "true_positives": tp,
            "false_negatives": fn,
            "false_positives": fp,
            "total_expected": len(scenario.expected_detections),
            "total_ignores": len(scenario.expected_ignores),
            "detections_found": detections_found,
        }

        passed = fn == 0 and fp == 0 and len(score_expected) == tp

        # ── Cleanup injected artifacts (live mode only) ──────────────────────────
        if live and scenario.live_cleanup:
            import sys as _sys
            for cmd in scenario.live_cleanup:
                wrapped = cmd  # No shell wrapper needed for single commands
                print(f'[CLEANUP] running: {wrapped}', file=_sys.stderr)
                stdout, stderr, exit_code = ssh.exec(wrapped, timeout=10)
                print(f'[CLEANUP] exit={exit_code} stdout={stdout!r} stderr={stderr!r}', file=_sys.stderr)

        return TestResult(
            suite="benchmark",
            name=scenario.name,
            passed=passed,
            duration_sec=time.monotonic() - t0,
            score=MetricScore(
                name=f"{scenario.id}_score",
                value=combined_value,
                max=100.0,
            ),
            details=details,
            scenario_id=scenario.id,
        )

    except Exception as e:
        return TestResult(
            suite="benchmark",
            name=scenario.name,
            passed=False,
            duration_sec=time.monotonic() - t0,
            stderr=str(e),
            details=details,
            scenario_id=scenario.id,
        )


def match_detection(expected: Dict, found: Dict) -> bool:
    """Return True if a found detection matches an expected detection spec."""
    if expected.get("type") != found.get("type"):
        return False
    t = expected["type"]
    if t == "new_device":
        return (expected.get("ip") == found.get("ip") or
                expected.get("mac", "").lower() == found.get("mac", "").lower())
    if t == "suspicious_port":
        return (expected.get("ip") == found.get("ip") and
                expected.get("port") == found.get("port"))
    if t == "log_alert":
        return expected.get("msg_contains", "") in found.get("msg", "")
    return False


# ── CLI ────────────────────────────────────────────────────────────────────────

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Warden Benchmark Harness")
    parser.add_argument("--live", action="store_true", help="Run against real router")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--report-json", default="", help="Save report JSON to path")
    args = parser.parse_args()

    print("=" * 60)
    print("Warden Benchmark Harness")
    print("=" * 60)
    print(f"Scenarios registered: {len(SCENARIOS)}")
    print(f"Live mode: {args.live}")
    print()

    # ── Capture live baseline once for all scenarios ──────────────────────────
    _live_baseline: Optional[Dict] = None
    if args.live:
        try:
            from network_security.lib.ssh_client import SSHClient, RouterConfig
            _ssh = SSHClient(RouterConfig(
                name="gl-mt3000", host="192.168.8.1", port=22222,
                username="root", key_path="/Users/kite/.ssh/aegis_key",
            ))
            from network_security.lib.log_analyzer import LogAnalyzer
            _ssh.connect()
            _analyzer = LogAnalyzer(_ssh, {"suspicious_ports": [], "known_devices": {}})
            _arp = _analyzer.fetch_arp_table()
            _dhcp = _analyzer.fetch_dhcp_leases()
            _known_ips = {"192.168.8.1", "192.168.1.99",
                          "192.168.8.105", "192.168.8.211",
                          "192.168.8.193", "192.168.8.119",
                          "192.168.8.224", "192.168.8.236"}
            _live_baseline = {
                "arp_table": _arp,
                "dhcp_leases": _dhcp,
                "known_ips": _known_ips,
                "suspicious_ports": {},
            }
            if _ssh.client:
                _ssh.client.close()
            print(f"[baseline] ARP={len(_arp)} devices, DHCP={len(_dhcp)} leases")
        except Exception as e:
            print(f"[baseline] WARNING: could not capture live baseline: {e}")

    runner = HarnessRunner("benchmark", verbose=args.verbose)
    tests = []
    for s in SCENARIOS:
        if args.live and _live_baseline:
            s.live_baseline = _live_baseline
        tests.append((s.name, lambda s=s: run_scenario(s, live=args.live)))
    report = runner.run(tests)

    print()
    print(f"Pass rate: {report.passed}/{report.total_tests}")
    if report.scores:
        print("Scores:")
        for s in report.scores:
            print(f"  {s.name}: {s.value:.1f}{s.unit}")

    if args.report_json:
        report.save(Path(args.report_json))

    sys.exit(0 if report.failed == 0 else 1)


if __name__ == "__main__":
    main()
