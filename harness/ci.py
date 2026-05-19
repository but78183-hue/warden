#!/usr/bin/env python3
"""
Warden CI — Regression Tracker
===============================
Runs the live benchmark, saves results to guardian.db, compares with the
previous run, and posts a summary to GitHub (PR comment or commit status).

Usage
-----
  python3 ci.py                              # local dry-run (no GitHub)
  GITHUB_TOKEN=xxx python3 ci.py --push      # commit status (push)
  GITHUB_TOKEN=xxx python3 ci.py --pr       # PR comment

Environment
-----------
  GITHUB_TOKEN        GitHub personal-access token
  GITHUB_REPO         owner/repo (default: auto-detect from git remote)
  GITHUB_RUN_ID       CI-run ID (passed by GitHub Actions)
  ROUTER_HOST         router IP   (default: 192.168.8.1)
  ROUTER_PORT         router SSH port (default: 22222)
  WARDEN_SSH_KEY      path to SSH key (default: ~/.ssh/aegis_key)
"""

import sys
import os
import json
import time
import subprocess
import argparse
from datetime import datetime
from pathlib import Path
from typing import Optional

# ── Paths ───────────────────────────────────────────────────────────────────────

WARDEN_DIR = Path(__file__).parent.parent
BENCHMARK_SCRIPT = WARDEN_DIR / "harness" / "benchmark.py"
REPORT_PATH = Path("/tmp/warden_ci_report.json")
DB_PATH = WARDEN_DIR / "guardian" / "guardian.db"

# ── Helpers ────────────────────────────────────────────────────────────────────

def run_cmd(cmd: list, capture=True, timeout=120) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        capture_output=capture,
        text=True,
        timeout=timeout,
        cwd=str(WARDEN_DIR),
    )


def gh_api(method: str, path: str, data: Optional[dict] = None) -> dict:
    """Make a GitHub API call via curl."""
    token = os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPO", "")
    if not token or not repo:
        return {}

    hdrs = ["-H", f"Authorization: Bearer {token}", "-H", "Accept: application/vnd.github+json"]
    if method == "POST" and data:
        hdrs += ["-H", "Content-Type: application/json"]
        body = json.dumps(data)
        proc = subprocess.run(
            ["curl", "-s", "-X", method, f"https://api.github.com/{path.format(repo=repo)}"]
            + hdrs + ["-d", body],
            capture_output=True, text=True,
        )
    else:
        proc = subprocess.run(
            ["curl", "-s", "-X", method,
             f"https://api.github.com/{path.format(repo=repo)}"] + hdrs,
            capture_output=True, text=True,
        )
    if proc.stdout:
        try:
            return json.loads(proc.stdout)
        except Exception:
            pass
    return {}


def detect_repo() -> str:
    """Detect owner/repo from git remote."""
    proc = run_cmd(["git", "remote", "get-url", "origin"])
    url = proc.stdout.strip()
    if "github.com" in url:
        # git@github.com:owner/repo.git  or  https://github.com/owner/repo.git
        parts = url.rstrip(".git").split("/")
        return "/".join(parts[-2:])
    return ""


def get_commit_sha() -> str:
    proc = run_cmd(["git", "rev-parse", "HEAD"])
    return proc.stdout.strip()


# ── Core ──────────────────────────────────────────────────────────────────────

def run_benchmark() -> dict:
    """Run the live benchmark and return the parsed report JSON."""
    router_host = os.environ.get("ROUTER_HOST", "192.168.8.1")
    router_port = os.environ.get("ROUTER_PORT", "22222")
    ssh_key = os.environ.get("WARDEN_SSH_KEY", os.path.expanduser("~/.ssh/aegis_key"))

    env = os.environ.copy()
    env["ROUTER_HOST"] = router_host
    env["ROUTER_PORT"] = router_port
    env["WARDEN_SSH_KEY"] = ssh_key

    # Reset router state before benchmark
    print("[CI] Resetting router state...")
    reset_cmds = [
        f"ssh -i {ssh_key} -o StrictHostKeyChecking=no -p {router_port} root@{router_host} "
        "' > /var/log/messages 2>/dev/null; ip neigh flush dev br-lan'",
    ]
    try:
        subprocess.run(reset_cmds[0], shell=True, capture_output=True, timeout=10, env=env)
    except Exception as e:
        print(f"[CI] Reset warning: {e}")

    print("[CI] Running live benchmark...")
    t0 = time.time()
    result = subprocess.run(
        [sys.executable, str(BENCHMARK_SCRIPT), "--live", "--verbose",
         "--report-json", str(REPORT_PATH)],
        capture_output=True,
        text=True,
        timeout=300,
        cwd=str(WARDEN_DIR),
        env=env,
    )
    print(f"[CI] Benchmark done in {time.time()-t0:.1f}s")
    if result.stdout:
        print(result.stdout[-2000:])  # last 2KB
    if result.stderr:
        print(result.stderr[-1000:], file=sys.stderr)

    if REPORT_PATH.exists():
        return json.loads(REPORT_PATH.read_text())
    return {}


def save_to_db(report: dict) -> dict:
    """Save benchmark results to guardian.db and return per-scenario summary."""
    sys.path.insert(0, str(WARDEN_DIR))
    from guardian.db import (
        init_db,
        insert_benchmark_result,
        last_benchmark_run,
        previous_benchmark_run,
    )
    init_db()

    suite = report.get("harness", "benchmark")
    results = report.get("results", [])
    scores = {s["name"]: s["value"] for s in report.get("scores", [])}

    saved = []
    for r in results:
        sid = r.get("scenario_id", r.get("name", "?"))
        s_name = r.get("name", sid)
        passed = 1 if r.get("passed") else 0
        score_raw = r.get("score", {})
        if isinstance(score_raw, dict):
            score = score_raw.get("value", 0.0)
        elif isinstance(score_raw, (int, float)):
            score = float(score_raw)
        else:
            score = scores.get(f"{sid}_score") or 0.0
        insert_benchmark_result(
            suite=suite,
            scenario_id=sid,
            scenario_name=s_name,
            passed=bool(passed),
            score=score,
            duration_sec=r.get("duration_sec", 0),
            details=r.get("details", {}),
        )
        saved.append({"id": sid, "name": s_name, "passed": passed, "score": score})

    # Compute delta vs previous run (use report data directly, not post-insert DB query)
    prev_rows = {r["scenario_id"]: r for r in previous_benchmark_run(suite)}

    deltas = []
    for s in saved:
        sid = s["id"]
        prev = prev_rows.get(sid, {})
        prev_score = prev.get("score") if prev else None
        if prev_score is not None:
            delta_score = s["score"] - prev_score
        else:
            delta_score = None  # first run — no previous data
        deltas.append({
            "scenario_id": sid,
            "score": s["score"],
            "delta": delta_score,
            "passed": s["passed"],
            "prev_passed": prev.get("passed") if prev else None,
        })

    return {
        "saved": saved,
        "deltas": deltas,
        "prev_rows": prev_rows,
    }


def build_summary(report: dict, db_info: dict) -> str:
    lines = [
        "## 🛡️ Warden CI — Benchmark Report",
        "",
        f"**Ran:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  "
        f"**Suite:** `{report.get('harness', 'benchmark')}`",
        "",
    ]

    passed = report.get("passed", 0)
    total = report.get("total_tests", len(report.get("results", [])))
    lines.append(f"**Result:** {passed}/{total} scenarios passed")
    lines.append("")

    # Score table
    lines.append("| Scenario | Score | Delta | Status |")
    lines.append("|----------|-------|-------|--------|")
    for d in db_info["deltas"]:
        badge = "✅" if d["passed"] else "❌"
        delta = d["delta"]
        if delta is None:
            delta_str = "—"  # first run, no previous
        elif delta > 0:
            delta_str = f"+{delta:.1f}"
        elif delta < 0:
            delta_str = f"{delta:.1f}"
        else:
            delta_str = "—"  # no change
        lines.append(f"| `{d['scenario_id']}` | {d['score']:.1f}% | {delta_str} | {badge} |")

    # Overall score
    overall = report.get("scores", [])
    if overall:
        lines.append("")
        lines.append("**Overall Scores:**")
        for s in overall:
            lines.append(f"- **{s['name']}:** {s['value']:.1f}%")

    # Regressions
    regressions = [d for d in db_info["deltas"]
                  if d["delta"] is not None and d["delta"] < -5 and d["passed"] == 0]
    if regressions:
        lines.append("")
        lines.append("⚠️ **Regressions detected:**")
        for r in regressions:
            lines.append(f"- `{r['scenario_id']}`: was passing, now {r['score']:.1f}%")

    return "\n".join(lines)


def post_pr_comment(body: str, repo: str, pr_number: int):
    """Post a comment to the PR."""
    data = {"body": body}
    gh_api("POST", "repos/{repo}/issues/{pr_number}/comments", data)


def post_commit_status(repo: str, sha: str, state: str, description: str, url: str = ""):
    """
    Post a commit status: 'success' | 'failure' | 'error' | 'pending'.
    """
    data = {
        "state": state,
        "description": description[:140],
        "context": "warden/benchmark",
    }
    if url:
        data["target_url"] = url
    gh_api("POST", "repos/{repo}/statuses/{sha}", data)


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Warden CI Regression Tracker")
    parser.add_argument("--push", action="store_true", help="Post commit status on push")
    parser.add_argument("--pr", action="store_true", help="Post PR comment (for pull_request events)")
    parser.add_argument("--dry-run", action="store_true", help="Skip GitHub, print results locally")
    args = parser.parse_args()

    # Auto-detect mode from CI env vars
    ci_event = os.environ.get("GITHUB_EVENT_NAME", "")
    if not args.push and not args.pr:
        if ci_event == "pull_request":
            args.pr = True
        elif ci_event in ("push", "workflow_dispatch"):
            args.push = True

    repo = os.environ.get("GITHUB_REPO", detect_repo())
    sha = os.environ.get("GITHUB_SHA", get_commit_sha())
    run_id = os.environ.get("GITHUB_RUN_ID", "")

    print("[CI] Warden CI starting")
    print(f"[CI]  mode     : {'PR comment' if args.pr else 'commit status'}")
    print(f"[CI]  repo     : {repo or '(local-only)'}")
    print(f"[CI]  sha      : {sha}")
    print(f"[CI]  dry-run  : {args.dry_run}")

    # 1. Run benchmark
    report = run_benchmark()
    if not report:
        print("[CI] ERROR: benchmark produced no report", file=sys.stderr)
        if args.push and not args.dry_run and repo:
            post_commit_status(repo, sha, "error", "Benchmark failed to produce results")
        sys.exit(1)

    # 2. Save to DB
    db_info = save_to_db(report)
    print(f"[CI] Saved {len(db_info['saved'])} results to DB")
    for d in db_info["deltas"]:
        delta_str = f"{d['delta']:+.1f}" if d["delta"] is not None else "—"
        print(f"       {d['scenario_id']}: {d['score']:.1f}% (delta {delta_str})")

    # 3. Build summary
    summary = build_summary(report, db_info)

    # 4. Post to GitHub
    regressions = [d for d in db_info["deltas"]
                  if d["delta"] is not None and d["delta"] < -5 and d["passed"] == 0]

    if args.push and not args.dry_run and repo:
        state = "success" if (report.get("failed", 0) == 0 and not regressions) else "failure"
        desc = f"Benchmark: {report['passed']}/{report['total_tests']} passed"
        if regressions:
            desc += f", {len(regressions)} regression(s)"
        post_commit_status(repo, sha, state, desc)
        print(f"[CI] Commit status posted: {state}")

    elif args.pr and not args.dry_run and repo:
        pr_num = os.environ.get("PR_NUMBER", os.environ.get("GITHUB_REF_NAME", ""))
        if pr_num:
            try:
                post_pr_comment(summary, repo, int(pr_num))
                print(f"[CI] PR comment posted to #{pr_num}")
            except Exception as e:
                print(f"[CI] PR comment failed: {e}")

    # Print summary
    print()
    print(summary)


if __name__ == "__main__":
    main()
