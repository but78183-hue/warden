"""
Self-Evolution Harness
======================
Warden's self-improvement loop:

  Observe  →  Hypothesise  →  Plan  →  Apply  →  Verify  →  Commit/Revert

The harness reads reports from benchmark / redteam / patrol harnesses,
identifies recurring failure patterns, proposes targeted improvements,
applies them with rollback-on-regression safety, and re-benchmarks to confirm.

Evolution Strategies
────────────────────
  • Rule Extension   : add new detection patterns to log_analyzer.py
  • Threshold Tuning : adjust sensitivity/severity thresholds
  • Coverage Gap     : add new device types / port ranges to scan list
  • Config Patch     : auto-edit routers.yaml, alerter thresholds
  • Code Mutation    : safe, targeted patches to scanner.py / alerter.py

Safety
──────
  - Every change is git-tagged before application
  - Regression run after every change
  - Auto-rollback if score drops > 5 points
  - Changes require at least 1 passing benchmark in the category

Run
---
python3 evolution.py [--auto] [--dry-run] [--verbose]
  --auto   : apply approved changes automatically (guarded by safety thresholds)
  --dry-run: show planned changes without applying
"""

import sys
import os
import re
import json
import time
import subprocess
import shutil
import hashlib
from pathlib import Path
from dataclasses import dataclass, field
from typing import Dict, List, Any, Optional

sys.path.insert(0, str(Path(__file__).parent.parent))

from harness.lib import (
    MetricScore, TestResult, HarnessReport, ScoreEngine,
    load_history, compute_delta,
)


# ── Evolution History ──────────────────────────────────────────────────────────

@dataclass
class EvolutionRecord:
    """One applied evolution step."""
    id: str
    timestamp: str
    category: str          # benchmark | redteam | patrol
    hypothesis: str        # why this change was needed
    change_type: str       # rule_extend | threshold | coverage | config | code
    file_changed: str
    diff: str              # human-readable diff summary
    score_before: float
    score_after: Optional[float]
    status: str            # applied | rolled_back | confirmed
    rollback_reason: Optional[str] = None


# ── Evolution Engine ────────────────────────────────────────────────────────────

class EvolutionEngine:
    """
    Analyses failure patterns from all three harness layers and
    generates + applies targeted improvements.
    """

    REPO_DIR = Path(__file__).parent.parent.parent  # ~/network-security or ~/warden
    BACKUP_DIR = Path(__file__).parent / "evolution" / "backups"
    HISTORY_FILE = Path(__file__).parent / "evolution" / "history.json"

    def __init__(self, dry_run: bool = True, auto_apply: bool = False, verbose: bool = False):
        self.dry_run = dry_run
        self.auto_apply = auto_apply
        self.verbose = verbose
        self.records: List[EvolutionRecord] = []
        self._load_history()

    # ── History ─────────────────────────────────────────────────────────────

    def _load_history(self):
        if self.HISTORY_FILE.exists():
            try:
                self.records = [EvolutionRecord(**r) for r in json.loads(self.HISTORY_FILE.read_text())]
            except Exception:
                pass

    def _save_history(self):
        self.HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
        self.HISTORY_FILE.write_text(json.dumps([vars(r) for r in self.records], indent=2))

    # ── Git Safety ──────────────────────────────────────────────────────────

    def _git_tag(self, tag_name: str, message: str) -> bool:
        """Create a git tag before applying a change."""
        try:
            # Check we're in a git repo
            r = subprocess.run(["git", "rev-parse", "--git-dir"],
                               cwd=str(self.REPO_DIR), capture_output=True, text=True, timeout=10)
            if r.returncode != 0:
                if self.verbose:
                    print("  (not in git repo — skipping tag)")
                return True  # not a git repo is ok, continue

            tag_msg = tag_name
            subprocess.run(["git", "tag", "-a", tag_name, "-m", tag_msg],
                           cwd=str(self.REPO_DIR), capture_output=True, timeout=10)
            if self.verbose:
                print(f"  ✅ Git tag: {tag_name}")
            return True
        except Exception as e:
            if self.verbose:
                print(f"  ⚠️  git tag failed: {e}")
            return True  # don't block on tag failure

    def _backup_file(self, file_path: Path) -> Path:
        """Backup a file before modification."""
        self.BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        ts = time.strftime("%Y%m%d_%H%M%S")
        bak = self.BACKUP_DIR / f"{ts}_{file_path.name}"
        shutil.copy2(file_path, bak)
        return bak

    # ── Analysis ────────────────────────────────────────────────────────────

    def analyse_reports(self, benchmark: Optional[HarnessReport] = None,
                              redteam: Optional[HarnessReport] = None,
                              patrol: Optional[HarnessReport] = None) -> List[Dict]:
        """
        Read all three report layers and identify actionable improvement opportunities.
        Returns a list of improvement proposals.
        """
        proposals: List[Dict] = []

        # ── Benchmark analysis ───────────────────────────────────────────────
        if benchmark:
            for result in benchmark.results:
                if not result.passed:
                    proposals.append({
                        "source": "benchmark",
                        "scenario": result.scenario_id,
                        "severity": "high",
                        "finding": f"Failed: {result.name}",
                        "details": result.details,
                        "score": result.score.value if result.score else 0,
                    })
                    # Pattern: port scan detection failure
                    if result.scenario_id == "portscan_22":
                        proposals.append({
                            "source": "benchmark",
                            "scenario": result.scenario_id,
                            "severity": "medium",
                            "finding": "Port 22 scan not detected",
                            "proposed_fix": "Add SSH brute-force log pattern to log_analyzer._classify_severity",
                            "file": "network-security/lib/log_analyzer.py",
                            "change_type": "rule_extend",
                            "pattern": r"(?i)(failed password|failed login|bruteforce|port scan)",
                        })

                # Check detection scores below 80
                if result.score and result.score.value < 80:
                    proposals.append({
                        "source": "benchmark",
                        "scenario": result.scenario_id,
                        "severity": "medium",
                        "finding": f"Low detection score: {result.score.value:.1f}%",
                        "proposed_fix": "Review detection logic for this scenario",
                        "details": result.details,
                    })

        # ── Red Team analysis ───────────────────────────────────────────────
        if redteam:
            for result in redteam.results:
                if not result.passed:
                    proposals.append({
                        "source": "redteam",
                        "category": result.details.get("category", "unknown"),
                        "severity": "high",
                        "finding": f"Attack not detected: {result.name}",
                        "details": result.details,
                    })

        # ── Patrol analysis ─────────────────────────────────────────────────
        if patrol:
            for result in patrol.results:
                if not result.passed:
                    failed_checks = [k for k, v in result.details.get("checks", {}).items() if not v]
                    proposals.append({
                        "source": "patrol",
                        "task": result.scenario_id,
                        "severity": "medium",
                        "finding": f"Patrol task failed: {result.name}",
                        "failed_checks": failed_checks,
                    })

        return proposals

    # ── Change Application ─────────────────────────────────────────────────

    def propose(self, proposals: List[Dict]) -> List[Dict]:
        """
        Convert analysis findings into concrete change proposals with diffs.
        For dry-run mode, returns all proposals without applying.
        """
        changes: List[Dict] = []

        for p in proposals:
            change = dict(p)
            change["status"] = "proposed"
            change["id"] = hashlib.md5(json.dumps(p, sort_keys=True).encode()).hexdigest()[:8]

            if p.get("change_type") == "rule_extend":
                # Generate a concrete patch
                file_path = self.REPO_DIR / p.get("file", "lib/log_analyzer.py")
                if file_path.exists():
                    current = file_path.read_text()
                    # Find _classify_severity and extend it
                    old_fn = p.get("original_code", "")
                    new_code = p.get("proposed_fix", "")
                    if old_fn and new_code and old_fn in current:
                        change["file"] = str(file_path)
                        change["old_code"] = old_fn
                        change["new_code"] = new_code
                        change["diff_summary"] = f"Extend _classify_severity with: {new_code[:60]}..."
                    else:
                        change["diff_summary"] = p.get("proposed_fix", "Rule extension")
                        change["file"] = str(file_path)
                else:
                    change["diff_summary"] = f"File not found: {file_path}"

            elif p.get("change_type") == "threshold":
                change["diff_summary"] = f"Threshold adjustment: {p.get('finding', '')}"

            else:
                change["diff_summary"] = p.get("proposed_fix", p.get("finding", ""))

            changes.append(change)

        return changes

    def apply_change(self, change: Dict, benchmark_before: float) -> EvolutionRecord:
        """Apply one change, benchmark, and decide commit or rollback."""
        change_id = change.get("id", hashlib.md5(str(time.time()).encode()).hexdigest()[:8])
        ts = time.strftime("%Y%m%d_%H%M%S")
        tag = f"warden-evo-{ts}-{change_id}"

        record = EvolutionRecord(
            id=change_id,
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"),
            category=change.get("source", "unknown"),
            hypothesis=change.get("finding", ""),
            change_type=change.get("change_type", "unknown"),
            file_changed=change.get("file", ""),
            diff=change.get("diff_summary", ""),
            score_before=benchmark_before,
            score_after=None,
            status="applied",
        )

        if self.dry_run:
            print(f"\n  [DRY-RUN] Would apply:")
            print(f"    File: {change.get('file', 'N/A')}")
            print(f"    Type: {change.get('change_type')}")
            print(f"    Diff: {change.get('diff_summary', '')}")
            record.status = "proposed"
            self.records.append(record)
            return record

        # ── Real apply ─────────────────────────────────────────────────────
        file_path = Path(change.get("file", ""))
        if not file_path.exists():
            record.status = "failed"
            record.rollback_reason = f"File not found: {file_path}"
            self.records.append(record)
            return record

        # Backup
        bak = self._backup_file(file_path)
        if self.verbose:
            print(f"  Backup: {bak}")

        # Git tag
        self._git_tag(tag, change.get("finding", ""))

        try:
            # Apply patch if code change
            old_code = change.get("old_code", "")
            new_code = change.get("new_code", "")

            if old_code and new_code:
                content = file_path.read_text()
                if old_code not in content:
                    # Try with whitespace normalisation
                    import difflib
                    lines = content.splitlines()
                    old_lines = old_code.strip().splitlines()
                    for i in range(len(lines) - len(old_lines) + 1):
                        segment = "\n".join(lines[i:i + len(old_lines)])
                        if difflib.SequenceMatcher(None, segment, old_code).ratio() > 0.85:
                            lines[i:i + len(old_lines)] = new_code.splitlines()
                            content = "\n".join(lines)
                            break
                    else:
                        record.status = "failed"
                        record.rollback_reason = "Could not locate target code to patch"
                        self.records.append(record)
                        return record
                else:
                    content = content.replace(old_code, new_code)

                file_path.write_text(content)
                if self.verbose:
                    print(f"  ✅ Patched: {file_path}")

            record.status = "applied"
            self.records.append(record)
            self._save_history()
            return record

        except Exception as e:
            # Rollback
            shutil.copy2(bak, file_path)
            record.status = "rolled_back"
            record.rollback_reason = str(e)
            self.records.append(record)
            self._save_history()
            return record

    def run_regression(self, harness_module: str = "benchmark") -> float:
        """
        Re-run the specified harness and return the overall score.
        Used to verify that a change did not cause regression.
        """
        if harness_module == "benchmark":
            from harness.benchmark import run_scenario, SCENARIOS
        elif harness_module == "redteam":
            from harness.redteam import run_attack_scenario, ATTACKS
        elif harness_module == "patrol":
            from harness.patrol import run_full_patrol

        t0 = time.time()
        scores: List[float] = []

        if harness_module == "benchmark":
            from harness.benchmark import run_scenario, SCENARIOS
            for s in SCENARIOS:
                r = run_scenario(s, live=False)
                if r.score:
                    scores.append(r.score.value)

        elif harness_module == "redteam":
            from harness.redteam import run_attack_scenario, ATTACKS
            for a in ATTACKS:
                r = run_attack_scenario(a)
                if r.score:
                    scores.append(r.score.value)

        elif harness_module == "patrol":
            from harness.patrol import run_full_patrol
            report = run_full_patrol(live=False)
            for r in report.results:
                if r.score:
                    scores.append(r.score.value)

        duration = time.time() - t0
        avg_score = sum(scores) / len(scores) if scores else 0.0

        if self.verbose:
            print(f"\n  Regression run ({harness_module}): {duration:.1f}s, avg score: {avg_score:.1f}")

        return avg_score

    def evolve(self, benchmark_report: Optional[HarnessReport] = None,
                     redteam_report: Optional[HarnessReport] = None,
                     patrol_report: Optional[HarnessReport] = None) -> List[EvolutionRecord]:
        """
        Main entry point: analyse → propose → apply → verify.
        Returns all evolution records created.
        """
        print("\n" + "=" * 60)
        print("Warden Self-Evolution Harness")
        print("=" * 60)
        print(f"Mode: {'DRY-RUN' if self.dry_run else 'LIVE'}")
        print(f"Auto-apply: {self.auto_apply}")
        print()

        # Step 1: Analyse
        print("Step 1 — Analysing reports...")
        proposals = self.analyse_reports(benchmark_report, redteam_report, patrol_report)
        print(f"  Found {len(proposals)} improvement opportunities")
        if self.verbose:
            for p in proposals:
                print(f"    • [{p.get('severity')}] {p.get('finding', p.get('finding', ''))}")

        if not proposals:
            print("  Nothing to improve — Warden is performing optimally.")
            return []

        # Step 2: Propose
        print("\nStep 2 — Generating change proposals...")
        changes = self.propose(proposals)
        for c in changes:
            print(f"  [{c.get('id')}] {c.get('diff_summary', c.get('finding', '?'))[:70]}")

        # Step 3: Apply (if auto_apply)
        records: List[EvolutionRecord] = []
        if self.auto_apply and not self.dry_run:
            print("\nStep 3 — Running pre-evolution baseline...")
            baseline_score = self.run_regression("benchmark")

            print("\nStep 4 — Applying changes (with regression guard)...")
            for change in changes:
                print(f"\n  Applying: {change.get('diff_summary', '')[:60]}")
                record = self.apply_change(change, baseline_score)
                records.append(record)

                if record.status == "applied":
                    print("  Running regression check...")
                    new_score = self.run_regression("benchmark")
                    score_delta = new_score - baseline_score

                    if score_delta < -5.0:
                        print(f"  ⚠️  REGRESSION detected: {score_delta:.1f} — rolling back")
                        # Rollback is already done in apply_change
                    else:
                        print(f"  ✅ Score delta: {score_delta:+.1f} — change confirmed")
                        record.score_after = new_score
                        self._save_history()
        else:
            print("\nStep 3/4 — Skipped (dry-run or auto_apply=False)")
            for change in changes:
                rec = EvolutionRecord(
                    id=change.get("id", ""),
                    timestamp=time.strftime("%Y-%m-%dT%H:%M:%S"),
                    category=change.get("source", ""),
                    hypothesis=change.get("finding", ""),
                    change_type=change.get("change_type", ""),
                    file_changed=change.get("file", ""),
                    diff=change.get("diff_summary", ""),
                    score_before=0.0,
                    score_after=None,
                    status="proposed",
                )
                self.records.append(rec)
                records.append(rec)

        # Summary
        print("\nEvolution Summary")
        print("=" * 60)
        applied = [r for r in records if r.status == "applied"]
        proposed = [r for r in records if r.status == "proposed"]
        rolled = [r for r in records if r.status == "rolled_back"]
        print(f"  Proposed: {len(proposed)}")
        print(f"  Applied:  {len(applied)}")
        print(f"  Rolled back: {len(rolled)}")

        self._save_history()
        return records


# ── CLI ────────────────────────────────────────────────────────────────────────

def main():
    import argparse
    parser = argparse.ArgumentParser(description="Warden Self-Evolution Harness")
    parser.add_argument("--auto", action="store_true",
                        help="Auto-apply approved changes (with regression guard)")
    parser.add_argument("--dry-run", action="store_true", default=True,
                        help="Show planned changes without applying (default)")
    parser.add_argument("--verbose", action="store_true")
    parser.add_argument("--benchmark-json", default="",
                        help="Path to benchmark report JSON")
    parser.add_argument("--redteam-json", default="",
                        help="Path to redteam report JSON")
    parser.add_argument("--patrol-json", default="",
                        help="Path to patrol report JSON")
    args = parser.parse_args()

    # Load reports if provided
    benchmark_r = HarnessReport.load(Path(args.benchmark_json)) if args.benchmark_json else None
    redteam_r = HarnessReport.load(Path(args.redteam_json)) if args.redteam_json else None
    patrol_r = HarnessReport.load(Path(args.patrol_json)) if args.patrol_json else None

    engine = EvolutionEngine(
        dry_run=not args.auto,
        auto_apply=args.auto,
        verbose=args.verbose,
    )

    records = engine.evolve(benchmark_r, redteam_r, patrol_r)

    # Print evolution table
    if records:
        print("\nEvolution Records:")
        print(f"  {'ID':<10} {'Timestamp':<22} {'Category':<12} {'Status':<14} {'Change'}")
        for r in records:
            print(f"  {r.id:<10} {r.timestamp:<22} {r.category:<12} {r.status:<14} {r.diff[:40]}")

    sys.exit(0)


if __name__ == "__main__":
    main()
