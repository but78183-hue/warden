"""
Warden Harness — Shared Core Library
=====================================
Test runner, scoring engine, result schema, and mock infrastructure.
Used by all four harness layers: benchmark / redteam / patrol / evolution.
"""
import os
import sys
import json
import time
import hashlib
import subprocess
import unittest
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Optional, Callable, List, Dict, Any, Tuple
from contextlib import contextmanager


# ── Result Schema ─────────────────────────────────────────────────────────────

@dataclass
class MetricScore:
    name: str
    value: float
    max: float = 100.0
    unit: str = "%"

    def ratio(self) -> float:
        return self.value / self.max if self.max > 0 else 0.0


@dataclass
class TestResult:
    suite: str            # e.g. "benchmark", "redteam"
    name: str             # e.g. "port_scan_detection"
    passed: bool
    duration_sec: float
    score: Optional[MetricScore] = None
    details: dict = field(default_factory=dict)
    stdout: str = ""
    stderr: str = ""
    timestamp: str = ""
    scenario_id: str = ""

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now().isoformat()


@dataclass
class HarnessReport:
    harness: str          # "benchmark" | "redteam" | "patrol" | "evolution"
    version: str = "1.0.0"
    ran_at: str = ""
    total_tests: int = 0
    passed: int = 0
    failed: int = 0
    scores: List[MetricScore] = field(default_factory=list)
    results: List[TestResult] = field(default_factory=list)
    summary: dict = field(default_factory=dict)

    def __post_init__(self):
        if not self.ran_at:
            self.ran_at = datetime.now().isoformat()

    def pass_rate(self) -> float:
        return self.passed / self.total_tests if self.total_tests > 0 else 0.0

    def weighted_score(self) -> float:
        if not self.scores:
            return 0.0
        return sum(s.value * s.ratio() for s in self.scores)

    def to_dict(self) -> dict:
        return asdict(self)

    def save(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(self.to_dict(), indent=2))
        print(f"  Report saved → {path}")

    @classmethod
    def load(cls, path: Path) -> "HarnessReport":
        return cls(**json.loads(path.read_text()))


# ── Score Engine ────────────────────────────────────────────────────────────────

class ScoreEngine:
    """
    Centralised scoring for all harness layers.
    Each scenario defines its own scoring rubric; the engine normalises
    and aggregates across the suite.
    """

    # Detection sensitivity levels
    SENSITIVITY = {
        "strict":   {"hit": 100, "miss": 0,   "false_alarm": -30},
        "normal":   {"hit": 100, "miss": -50, "false_alarm": -15},
        "lenient":  {"hit": 100, "miss": -20, "false_alarm": 0},
    }

    @classmethod
    def detection_score(
        cls,
        true_positives: int,
        false_negatives: int,
        false_positives: int,
        sensitivity: str = "normal",
    ) -> MetricScore:
        """
        Classic precision/recall style detection score.
        """
        cfg = cls.SENSITIVITY[sensitivity]
        hit_val   = cfg["hit"]          * true_positives
        miss_val  = cfg["miss"]         * false_negatives
        fa_val    = cfg["false_alarm"]  * false_positives
        raw = hit_val + miss_val + fa_val
        # Normalise: perfect = 100, worst = 0
        total_attacks = true_positives + false_negatives
        if total_attacks == 0:
            return MetricScore(name="detection", value=100.0, max=100.0)
        normalised = max(0.0, min(100.0, raw / total_attacks))
        return MetricScore(name="detection", value=normalised, max=100.0)

    @classmethod
    def coverage_score(cls, covered: int, total: int) -> MetricScore:
        if total == 0:
            return MetricScore(name="coverage", value=100.0, max=100.0)
        ratio = covered / total
        return MetricScore(name="coverage", value=ratio * 100, max=100.0)

    @classmethod
    def latency_score(cls, latency_sec: float, threshold_sec: float = 5.0) -> MetricScore:
        """Response time: ≤threshold = 100, double threshold = 0."""
        ratio = max(0.0, 1.0 - (latency_sec / (threshold_sec * 2)))
        return MetricScore(name="latency", value=ratio * 100, max=100.0)


# ── Mock SSH Client (for isolated testing) ─────────────────────────────────────

class MockSSHClient:
    """
    Mock SSH client that replays canned responses — no router required.
    Used by benchmark and evolution harnesses for reproducible tests.
    """

    def __init__(self, responses: Optional[Dict[str, str]] = None):
        self._responses = responses or {}
        self._calls: list[tuple[str, str]] = []

    def set_response(self, cmd_pattern: str, output: str):
        self._responses[cmd_pattern] = output

    def exec(self, cmd: str, timeout: int = 10) -> tuple:
        self._calls.append((cmd, ""))
        # Match by command root (first token) — handles "logread -l 200 2>/dev/null ..." patterns
        root = cmd.split()[0] if cmd.split() else ""
        for pattern, output in self._responses.items():
            # Full match, or pattern is root of cmd, or cmd starts with pattern
            if pattern == cmd or root == pattern or cmd.startswith(pattern):
                return output, "", 0
        return "", f"MockSSH: no response for: {cmd[:60]}", 1

    def download_file(self, remote: str, local: str) -> bool:
        # For mock, try to copy if local file exists
        p = Path(local)
        if p.exists():
            return True
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(f"# mock download of {remote}\n")
        return True

    @property
    def calls(self) -> list:
        return list(self._calls)


# ── Mock Router State ──────────────────────────────────────────────────────────

DHCPD_LEASES_MOCK = """1747000000 aa:bb:cc:dd:ee:01 192.168.8.10 hostname1 *
1747000100 aa:bb:cc:dd:ee:02 192.168.8.11 hostname2 *
1747000200 aa:bb:cc:dd:ee:03 192.168.8.12 hostname3 *
"""

ARP_TABLE_MOCK = """192.168.8.1 dev br-lan lladdr 94:83:c4:xx:xx:xx REACHABLE
192.168.8.10 dev br-lan lladdr aa:bb:cc:dd:ee:01 REACHABLE
192.168.8.12 dev br-lan lladdr aa:bb:cc:dd:ee:03 REACHABLE
192.168.8.193 dev br-lan lladdr fc:a1:3e:xx:xx:xx REACHABLE
"""

LOGREAD_MOCK = """May 19 08:00:01 gl-mt3000 daemon.info hostapd: wlan0: STA aa:bb:cc:dd:ee:01 IEEE 802.11: associated
May 19 08:01:00 gl-mt3000 daemon.warn dnsmasq[1234]: possible DNS rebind attack detected
May 19 08:02:30 gl-mt3000 daemon.info sshd[5678]: Accepted password for root from 192.168.8.193 port 52413 ssh2
May 19 08:05:00 gl-mt3000 daemon.alert firewall: BLOCKED src=10.8.0.1 dst=192.168.8.10 proto=TCP dpt=22
May 19 08:10:00 gl-mt3000 daemon.crit kernel: [UFW BLOCK] IN=br-lan OUT= MAC=... SRC=203.0.113.50 DST=192.168.8.10 LEN=60 PROTO=TCP DPT=445
"""


def build_mock_ssh(extra_responses: Optional[Dict[str, str]] = None) -> MockSSHClient:
    ssh = MockSSHClient({
        "cat /tmp/dhcp.leases": DHCPD_LEASES_MOCK,
        "ip neigh show":         ARP_TABLE_MOCK,
        "logread":               LOGREAD_MOCK,
        ** (extra_responses or {}),
    })
    return ssh


# ── Test Runner ────────────────────────────────────────────────────────────────

class HarnessRunner:
    """
    Generic sequential test runner. Runs a list of test callables and
    collects TestResult objects.
    """

    def __init__(self, suite_name: str, verbose: bool = False):
        self.suite_name = suite_name
        self.verbose = verbose
        self.results: List[TestResult] = []

    def run(self, tests: list[tuple[str, Callable]]) -> HarnessReport:
        report = HarnessReport(harness=self.suite_name)
        report.total_tests = len(tests)

        for name, fn in tests:
            t0 = time.monotonic()
            try:
                result = fn()
                if not isinstance(result, TestResult):
                    # Assume bare pass if not a TestResult
                    result = TestResult(
                        suite=self.suite_name,
                        name=name,
                        passed=True,
                        duration_sec=time.monotonic() - t0,
                    )
            except Exception as e:
                result = TestResult(
                    suite=self.suite_name,
                    name=name,
                    passed=False,
                    duration_sec=time.monotonic() - t0,
                    stderr=str(e),
                    details={"exception": repr(e)},
                )

            self.results.append(result)
            status = "✅" if result.passed else "❌"
            print(f"  {status} {name} ({result.duration_sec:.2f}s)")
            if not result.passed and self.verbose:
                print(f"     stderr: {result.stderr[:200]}")

        report.results = self.results
        report.passed = sum(1 for r in self.results if r.passed)
        report.failed = sum(1 for r in self.results if not r.passed)

        # Compute aggregate scores
        scores = [r.score for r in self.results if r.score]
        if scores:
            # Average all metrics
            by_name: Dict[str, list[float]] = {}
            for s in scores:
                by_name.setdefault(s.name, []).append(s.value)
            for name, vals in by_name.items():
                report.scores.append(MetricScore(
                    name=name,
                    value=sum(vals) / len(vals),
                    max=100.0,
                ))

        return report


# ── History / Delta ───────────────────────────────────────────────────────────

def load_history(history_dir: Path, harness: str, limit: int = 10) -> List[HarnessReport]:
    """Load last N reports for a given harness."""
    pattern = f"{harness}_*.json"
    files = sorted(history_dir.glob(pattern), reverse=True)[:limit]
    return [HarnessReport.load(f) for f in files]


def compute_delta(current: HarnessReport, baseline: HarnessReport) -> dict:
    """Compute per-metric delta between two reports."""
    delta = {}
    current_scores = {s.name: s.value for s in current.scores}
    baseline_scores = {s.name: s.value for s in baseline.scores}

    all_names = set(current_scores) | set(baseline_scores)
    for name in all_names:
        cur = current_scores.get(name, 0.0)
        base = baseline_scores.get(name, 0.0)
        delta[name] = {"current": cur, "baseline": base, "delta": cur - base}

    delta["pass_rate"] = {
        "current": current.pass_rate() * 100,
        "baseline": baseline.pass_rate() * 100,
        "delta": (current.pass_rate() - baseline.pass_rate()) * 100,
    }
    return delta
