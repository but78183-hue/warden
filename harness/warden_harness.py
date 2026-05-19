#!/usr/bin/env python3
"""
Warden Harness — Unified Entry Point
=====================================

Runs any or all of the four Warden testing harnesses from one CLI:

  $ python3 warden_harness.py --all
  $ python3 warden_harness.py --benchmark --redteam
  $ python3 warden_harness.py --benchmark --live
  $ python3 warden_harness.py --evolution --auto --benchmark-json /path/to/report.json
  $ python3 warden_harness.py --patrol --sla-minutes 3

Output
──────
  • Console summary (always)
  • JSON report per harness (optional)
  • Delta report vs previous run (optional)

Directory layout created:
  warden/harness/
    benchmark.py   — benchmark harness (regression suite)
    redteam.py     — red team harness (adversarial simulation)
    patrol.py      — patrol coverage harness (task completeness)
    evolution.py   — self-evolution harness (auto-improvement)
    lib/
      core.py      — shared: result schema, scoring engine, mock SSH
      __init__.py
    scenarios/     — scenario definitions (JSON/YAML)
    reports/       — saved JSON reports (gitignored)
"""

import sys
import os
import time
import json
import argparse
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Optional

# Add harness lib to path
HARNESS_DIR = Path(__file__).parent
sys.path.insert(0, str(HARNESS_DIR))


# ── Report Output ───────────────────────────────────────────────────────────────

REPORTS_DIR = HARNESS_DIR / "reports"
REPORTS_DIR.mkdir(exist_ok=True)
_reports_dir: Path = REPORTS_DIR  # overridable via _set_reports_dir

def _set_reports_dir(path: Path):
    global _reports_dir
    _reports_dir = path

def _get_reports_dir() -> Path:
    return _reports_dir


def tsuffix() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def save_report(name: str, report_data: dict) -> Path:
    path = _get_reports_dir() / f"{name}_{tsuffix()}.json"
    path.write_text(json.dumps(report_data, indent=2))
    return path


# ── HTML Summary Generator ─────────────────────────────────────────────────────

def generate_html_summary(reports: Dict[str, dict]) -> str:
    """Generate a self-contained HTML summary of all harness runs."""
    rows = []
    for harness, data in reports.items():
        results = data.get("results", [])
        scores = data.get("scores", [])
        passed = data.get("passed", 0)
        total = data.get("total_tests", 0)
        rate = data.get("pass_rate", 0.0)

        row_color = "#1a3a1a" if rate >= 0.8 else "#3a2a1a" if rate >= 0.5 else "#3a1a1a"

        rows.append(f"""
        <tr style="background:{row_color}">
          <td><strong>{harness.upper()}</strong></td>
          <td>{passed}/{total}</td>
          <td>{rate*100:.0f}%</td>
          <td>{data.get('scores', [])[0]['value']:.1f}%</td>
          <td>{data.get('ran_at', '')[:19]}</td>
        </tr>""")

    score_rows = ""
    for harness, data in reports.items():
        for sc in data.get("scores", []):
            score_rows += f"<li><strong>{harness}.{sc['name']}</strong>: {sc['value']:.1f}{sc.get('unit','%')}</li>"

    html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Warden Harness Report</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
         background:#0d1117; color:#e6edf3; margin:2rem; }}
  h1 {{ color:#58a6ff; }}
  table {{ border-collapse:collapse; width:100%; max-width:900px; }}
  th {{ background:#161b22; color:#58a6ff; padding:10px; text-align:left; }}
  td {{ padding:10px; border-bottom:1px solid #21262d; }}
  tr:hover {{ background:#1c2128; }}
  .score-list {{ background:#161b22; border-radius:8px; padding:1rem; max-width:900px; }}
  .badge {{ display:inline-block; padding:2px 8px; border-radius:12px;
            font-size:0.75rem; font-weight:bold; }}
  .ok {{ background:#1a3a1a; color:#3fb950; }}
  .warn {{ background:#3a2a1a; color:#d29922; }}
  .fail {{ background:#3a1a1a; color:#f85149; }}
  .timestamp {{ color:#484f58; font-size:0.8rem; }}
</style>
</head>
<body>
<h1>🛡️ Warden Harness Report</h1>
<p class="timestamp">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>

<h2>Summary</h2>
<table>
  <tr><th>Harness</th><th>Tests</th><th>Pass Rate</th><th>Score</th><th>Run At</th></tr>
  {chr(10).join(rows)}
</table>

<h2>Metric Scores</h2>
<ul class="score-list">
  {score_rows or '<li>No scores available</li>'}
</ul>

<h2>Quick Start</h2>
<pre style="background:#161b22;padding:1rem;border-radius:8px;max-width:900px">
# Run all harnesses
python3 warden_harness.py --all

# Run benchmark only
python3 warden_harness.py --benchmark

# Run with real router
python3 warden_harness.py --benchmark --redteam --live

# Run evolution with auto-apply
python3 warden_harness.py --evolution --auto --benchmark-json reports/benchmark_*.json

# Dry-run evolution
python3 warden_harness.py --evolution --dry-run --verbose
</pre>
</body>
</html>"""
    return html


# ── Delta Report ────────────────────────────────────────────────────────────────

def load_latest_report(harness: str) -> Optional[dict]:
    """Load most recent report JSON for a given harness."""
    candidates = sorted(_get_reports_dir().glob(f"{harness}_*.json"), reverse=True)
    if candidates:
        return json.loads(candidates[0].read_text())
    return None


def compute_delta(current: dict, previous: dict) -> dict:
    """Compute per-harness delta between two reports."""
    delta = {}
    cur_scores = {s["name"]: s["value"] for s in current.get("scores", [])}
    prev_scores = {s["name"]: s["value"] for s in previous.get("scores", [])}

    all_names = set(cur_scores) | set(prev_scores)
    for name in all_names:
        cur = cur_scores.get(name, 0.0)
        prev = prev_scores.get(name, 0.0)
        delta[name] = {"current": cur, "previous": prev, "delta": cur - prev}

    cur_rate = current.get("pass_rate", 0.0)
    prev_rate = previous.get("pass_rate", 0.0)
    delta["pass_rate"] = {"current": cur_rate, "previous": prev_rate, "delta": cur_rate - prev_rate}
    return delta


# ── Harness Runners ────────────────────────────────────────────────────────────

def run_benchmark(live: bool, verbose: bool) -> dict:
    print("\n" + "=" * 60)
    print("Running: Benchmark Harness")
    print("=" * 60)
    sys.path.insert(0, str(HARNESS_DIR))
    from benchmark import run_scenario, SCENARIOS, HarnessRunner

    runner = HarnessRunner("benchmark", verbose=verbose)
    tests = [(s.name, lambda s=s: run_scenario(s, live=live)) for s in SCENARIOS]
    report = runner.run(tests)

    print(f"\nPass rate: {report.passed}/{report.total_tests}")
    for s in report.scores:
        print(f"  {s.name}: {s.value:.1f}{s.unit}")

    data = report.to_dict()
    if REPORTS_DIR:
        path = save_report("benchmark", data)
        print(f"\nReport saved: {path}")
    return data


def run_redteam(suite: str, verbose: bool) -> dict:
    print("\n" + "=" * 60)
    print("Running: Red Team Harness")
    print("=" * 60)
    sys.path.insert(0, str(HARNESS_DIR))
    from redteam import run_attack_scenario, ATTACKS, HarnessRunner

    attacks = [a for a in ATTACKS if suite == "all" or a.category.lower() == suite]
    runner = HarnessRunner("redteam", verbose=verbose)
    tests = [(a.name, lambda a=a: run_attack_scenario(a)) for a in attacks]
    report = runner.run(tests)

    print(f"\nPass rate: {report.passed}/{report.total_tests}")
    for s in report.scores:
        print(f"  {s.name}: {s.value:.1f}{s.unit}")

    data = report.to_dict()
    if REPORTS_DIR:
        path = save_report("redteam", data)
        print(f"\nReport saved: {path}")
    return data


def run_patrol(live: bool, sla_minutes: float, verbose: bool) -> dict:
    print("\n" + "=" * 60)
    print("Running: Patrol Coverage Harness")
    print("=" * 60)
    sys.path.insert(0, str(HARNESS_DIR))
    from patrol import run_full_patrol

    report = run_full_patrol(live=live, sla_minutes=sla_minutes)

    print(f"\nPass rate: {report.passed}/{report.total_tests}")
    print(f"Total time: {report.summary.get('total_duration_sec', 0):.2f}s  SLA: {report.summary.get('sla_met', False)}")

    data = report.to_dict()
    if REPORTS_DIR:
        path = save_report("patrol", data)
        print(f"\nReport saved: {path}")
    return data


def run_evolution(benchmark_json: str, dry_run: bool, auto_apply: bool, verbose: bool) -> dict:
    print("\n" + "=" * 60)
    print("Running: Self-Evolution Harness")
    print("=" * 60)
    sys.path.insert(0, str(HARNESS_DIR))
    from evolution import EvolutionEngine
    from harness.lib import HarnessReport

    benchmark_r = None
    if benchmark_json:
        benchmark_r = HarnessReport.load(Path(benchmark_json))

    engine = EvolutionEngine(dry_run=dry_run, auto_apply=auto_apply, verbose=verbose)
    records = engine.evolve(benchmark_report=benchmark_r)

    # Save evolution history
    evo_data = {
        "timestamp": datetime.now().isoformat(),
        "records": [vars(r) for r in records],
    }
    path = save_report("evolution", evo_data)
    print(f"\nEvolution log saved: {path}")
    return evo_data


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Warden Harness — Unified test runner for all four harness layers",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 warden_harness.py --all
  python3 warden_harness.py --benchmark --redteam
  python3 warden_harness.py --benchmark --live
  python3 warden_harness.py --patrol --sla-minutes 3
  python3 warden_harness.py --evolution --dry-run --verbose
  python3 warden_harness.py --all --html-report
        """
    )

    group = parser.add_argument_group("harness selection")
    group.add_argument("--all", action="store_true",
                       help="Run all harnesses (benchmark, redteam, patrol)")
    group.add_argument("--benchmark", action="store_true", help="Run benchmark harness")
    group.add_argument("--redteam", action="store_true", help="Run red team harness")
    group.add_argument("--patrol", action="store_true", help="Run patrol coverage harness")
    group.add_argument("--evolution", action="store_true", help="Run self-evolution harness")

    parser.add_argument("--live", action="store_true",
                        help="Run against real router (default: mock/simulation)")
    parser.add_argument("--verbose", action="store_true", help="Verbose output")
    parser.add_argument("--html-report", action="store_true",
                        help="Generate self-contained HTML summary")
    parser.add_argument("--report-dir", default=str(REPORTS_DIR),
                        help=f"Directory for JSON reports (default: {REPORTS_DIR})")

    # Benchmark
    parser.add_argument("--bench-live", dest="bench_live", action="store_true",
                        help="Benchmark: use live router")
    parser.add_argument("--bench-verbose", dest="bench_verbose", action="store_true",
                        help="Benchmark: verbose")

    # Red Team
    parser.add_argument("--rt-suite", default="all",
                        choices=["all", "recon", "exploit", "lateral", "exfil", "evasion"],
                        help="Red Team: attack category subset")

    # Patrol
    parser.add_argument("--sla-minutes", type=float, default=5.0,
                        help="Patrol: SLA window in minutes (default: 5.0)")

    # Evolution
    parser.add_argument("--auto", action="store_true",
                        help="Evolution: auto-apply approved changes (default: dry-run)")
    parser.add_argument("--dry-run", action="store_true", default=True,
                        help="Evolution: dry-run mode (default)")
    parser.add_argument("--benchmark-json", default="",
                        help="Evolution: path to benchmark report for delta analysis")
    parser.add_argument("--redteam-json", default="",
                        help="Evolution: path to redteam report for delta analysis")
    parser.add_argument("--patrol-json", default="",
                        help="Evolution: path to patrol report for delta analysis")

    args = parser.parse_args()

    # If no harness specified, show help
    if not (args.all or args.benchmark or args.redteam or args.patrol or args.evolution):
        parser.print_help()
        print("\n⚠️  No harness specified. Try --all or --benchmark")
        sys.exit(0)

    # Resolve reports directory
    reports_dir = Path(args.report_dir)
    reports_dir.mkdir(exist_ok=True, parents=True)
    # Make it accessible to helper functions
    _set_reports_dir(reports_dir)

    run_all = args.all
    reports: Dict[str, dict] = {}

    t0 = time.time()

    # ── Benchmark ────────────────────────────────────────────────────────────
    if run_all or args.benchmark:
        r = run_benchmark(live=args.live or args.bench_live, verbose=args.verbose or args.bench_verbose)
        reports["benchmark"] = r

        # Delta vs previous
        prev = load_latest_report("benchmark")
        if prev and prev != r:
            delta = compute_delta(r, prev)
            print("\nDelta vs previous run:")
            for k, v in delta.items():
                if isinstance(v, dict):
                    print(f"  {k}: {v.get('current', 0):.1f}  (prev: {v.get('previous', 0):.1f}  {v.get('delta', 0):+.1f})")

    # ── Red Team ─────────────────────────────────────────────────────────────
    if run_all or args.redteam:
        r = run_redteam(suite=args.rt_suite, verbose=args.verbose)
        reports["redteam"] = r

    # ── Patrol ───────────────────────────────────────────────────────────────
    if run_all or args.patrol:
        r = run_patrol(live=args.live or args.bench_live, sla_minutes=args.sla_minutes, verbose=args.verbose)
        reports["patrol"] = r

    # ── Evolution ─────────────────────────────────────────────────────────────
    if run_all or args.evolution:
        # In --all mode, evolution runs last with all other reports as context
        bench_json = args.benchmark_json
        if run_all and "benchmark" in reports:
            bench_json = ""  # Already have it in memory, pass empty to use report from reports/
        r = run_evolution(
            benchmark_json=bench_json,
            dry_run=not args.auto,
            auto_apply=args.auto,
            verbose=args.verbose,
        )
        reports["evolution"] = r

    # ── Total time ────────────────────────────────────────────────────────────
    elapsed = time.time() - t0
    print("\n" + "=" * 60)
    print(f"Total harness time: {elapsed:.1f}s")
    print("=" * 60)

    # ── HTML Report ───────────────────────────────────────────────────────────
    if args.html_report and reports:
        html = generate_html_summary(reports)
        html_path = _get_reports_dir() / f"warden_harness_{tsuffix()}.html"
        html_path.write_text(html)
        print(f"HTML report: {html_path}")

    print(f"\nReports saved to: {REPORTS_DIR}")
    print("Done.")

    # Exit code: 0 if all harnesses passed, 1 if any failed
    benchmark_pass = reports.get("benchmark", {}).get("failed", 1) == 0
    sys.exit(0 if benchmark_pass else 1)


if __name__ == "__main__":
    main()
