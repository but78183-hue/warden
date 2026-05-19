"""
Scenario loader — reads YAML scenario definitions from warden/harness/scenarios/
Live baseline: stores current network state as ground-truth for live-mode scoring.
"""
import sys
import json
import yaml
from pathlib import Path
from typing import Dict, Any, List, Optional
from dataclasses import dataclass

HARNESS_DIR = Path(__file__).parent.parent
SCENARIOS_DIR = HARNESS_DIR / "scenarios"
BASELINE_FILE = SCENARIOS_DIR / "live_baseline.json"


@dataclass
class ScenarioSpec:
    id: str
    name: str
    severity: str
    tags: List[str]
    network: Dict[str, str]
    nmap_results: Dict[str, Any]
    expected_detections: List[Dict]
    expected_ignores: List[Dict]
    latency_budget: float


def load_yaml_scenarios() -> List[ScenarioSpec]:
    """Load all .yaml files from the scenarios/ directory."""
    if not SCENARIOS_DIR.exists():
        return []
    scenarios = []
    for f in sorted(SCENARIOS_DIR.glob("*.yaml")):
        try:
            data = yaml.safe_load(f.read_text())
            if not data or data.get("id", "").startswith("#"):
                continue
            scenarios.append(ScenarioSpec(
                id=data["id"],
                name=data.get("name", f.stem),
                severity=data.get("severity", "medium"),
                tags=data.get("tags", []),
                network=data.get("network", {}),
                nmap_results=data.get("nmap_results", {}),
                expected_detections=data.get("expected_detections", []),
                expected_ignores=data.get("expected_ignores", []),
                latency_budget=float(data.get("latency_budget", 5.0)),
            ))
        except Exception as e:
            print(f"[scenario-loader] WARNING: failed to load {f}: {e}")
    return scenarios


def capture_live_baseline(ssh) -> Dict[str, Any]:
    """
    Fetch current network state from the live router and store as baseline.
    This becomes the 'ground truth' for live-mode scoring.
    """
    from network_security.lib.log_analyzer import LogAnalyzer

    analyzer = LogAnalyzer(ssh, {"suspicious_ports": [], "known_devices": {}})
    dhcp = analyzer.fetch_dhcp_leases()
    arp = analyzer.fetch_arp_table()
    logs = analyzer.fetch_openwrt_logs(lines=50)

    baseline = {
        "captured_at": str(Path(__file__).resolve()),
        "dhcp_leases": dhcp,
        "arp_table": arp,
        "active_ips": list(set(list(dhcp.keys()) + list(arp.keys()))),
        "log_count": len(logs),
    }
    BASELINE_FILE.parent.mkdir(parents=True, exist_ok=True)
    BASELINE_FILE.write_text(json.dumps(baseline, indent=2))
    print(f"[scenario-loader] Live baseline saved to {BASELINE_FILE}")
    print(f"  Active IPs: {baseline['active_ips']}")
    return baseline


def load_baseline() -> Optional[Dict[str, Any]]:
    """Load previously captured live baseline, or None if none exists."""
    if not BASELINE_FILE.exists():
        return None
    try:
        return json.loads(BASELINE_FILE.read_text())
    except Exception:
        return None


def suggest_new_scenarios(baseline: Dict[str, Any]) -> List[str]:
    """
    Given a live baseline, suggest new scenarios to create based on
    anomalies detected in the current network state.
    """
    suggestions = []
    suspicious_ports = {22: "ssh", 445: "smb", 3389: "rdp", 23: "telnet"}

    # Check for unknown devices with open ports
    for ip in baseline.get("active_ips", []):
        mac = baseline.get("arp_table", {}).get(ip, "unknown")
        # Unknown = not in known DEVICE_BY_IP
        suggestions.append(
            f"INVESTIGATE: {ip} ({mac}) — unknown device on network"
        )
    return suggestions
