"""
Warden Guardian — SQLite Event Store
"""
import sqlite3
import json
from datetime import datetime
from pathlib import Path
from typing import Optional

BASE_DIR = Path(__file__).parent.parent
DB_FILE = BASE_DIR / "guardian.db"


def get_db():
    conn = sqlite3.connect(DB_FILE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ts          TEXT    NOT NULL,
            type        TEXT    NOT NULL,
            severity    TEXT    NOT NULL,
            message     TEXT    NOT NULL,
            source_ip   TEXT,
            raw         TEXT,
            meta        TEXT,
            resolved    INTEGER DEFAULT 0
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            first_seen  TEXT    NOT NULL,
            last_seen   TEXT    NOT NULL,
            ip          TEXT    UNIQUE NOT NULL,
            mac         TEXT,
            hostname    TEXT,
            vendor      TEXT,
            known       INTEGER DEFAULT 0
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS snapshots (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            ts          TEXT    NOT NULL,
            devices_json TEXT   NOT NULL,
            alerts_json  TEXT   NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS benchmark_results (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            ts              TEXT    NOT NULL,
            suite           TEXT    NOT NULL,
            scenario_id     TEXT,
            scenario_name   TEXT,
            passed          INTEGER NOT NULL,
            score           REAL,
            duration_sec    REAL,
            details         TEXT
        )
    """)
    conn.commit()
    conn.close()


def insert_event(alert: dict):
    conn = get_db()
    conn.execute(
        "INSERT INTO events (ts, type, severity, message, source_ip, raw, meta) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            datetime.now().isoformat(),
            alert.get("type", "unknown"),
            alert.get("severity", "info"),
            alert.get("message", ""),
            alert.get("source_ip") or "",
            alert.get("raw") or "",
            json.dumps(alert.get("meta", {})),
        )
    )
    conn.commit()
    conn.close()


def insert_device(ip: str, mac: str = None, hostname: str = None):
    now = datetime.now().isoformat()
    conn = get_db()
    conn.execute(
        "INSERT INTO devices (first_seen, last_seen, ip, mac, hostname) "
        "VALUES (?, ?, ?, ?, ?) "
        "ON CONFLICT(ip) DO UPDATE SET last_seen=excluded.last_seen",
        (now, now, ip, mac, hostname),
    )
    conn.commit()
    conn.close()


def insert_snapshot(devices: list, alerts: list):
    conn = get_db()
    conn.execute(
        "INSERT INTO snapshots (ts, devices_json, alerts_json) VALUES (?, ?, ?)",
        (datetime.now().isoformat(), json.dumps(devices), json.dumps(alerts)),
    )
    conn.commit()
    conn.close()


def recent_events(limit: int = 50) -> list:
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def recent_devices(limit: int = 50) -> list:
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM devices ORDER BY last_seen DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def resolve_event(event_id: int):
    conn = get_db()
    conn.execute("UPDATE events SET resolved=1 WHERE id=?", (event_id,))
    conn.commit()
    conn.close()


def insert_benchmark_result(
    suite: str,
    scenario_id: str,
    scenario_name: str,
    passed: bool,
    score: float,
    duration_sec: float,
    details: dict = None,
):
    """Save a single scenario's benchmark result to DB."""
    conn = get_db()
    conn.execute(
        "INSERT INTO benchmark_results "
        "(ts, suite, scenario_id, scenario_name, passed, score, duration_sec, details) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            datetime.now().isoformat(),
            suite,
            scenario_id,
            scenario_name,
            1 if passed else 0,
            score,
            duration_sec,
            json.dumps(details or {}),
        ),
    )
    conn.commit()
    conn.close()


def recent_benchmark_results(suite: str = "benchmark", limit: int = 10) -> list:
    """Return the most recent benchmark results, one row per scenario run."""
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM benchmark_results WHERE suite=? "
        "ORDER BY id DESC LIMIT ?",
        (suite, limit),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def last_benchmark_run(suite: str = "benchmark") -> list:
    """Return all scenario rows from the most recent benchmark run."""
    conn = get_db()
    row = conn.execute(
        "SELECT ts FROM benchmark_results WHERE suite=? "
        "ORDER BY id DESC LIMIT 1",
        (suite,),
    ).fetchone()
    if not row:
        conn.close()
        return []
    rows = conn.execute(
        "SELECT * FROM benchmark_results WHERE suite=? AND ts=?",
        (suite, row["ts"]),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def previous_benchmark_run(suite: str = "benchmark") -> list:
    """Return all scenario rows from the run before the most recent."""
    conn = get_db()
    rows = conn.execute(
        "SELECT DISTINCT ts FROM benchmark_results WHERE suite=? ORDER BY id DESC LIMIT 2",
        (suite,),
    ).fetchall()
    if len(rows) < 2:
        conn.close()
        return []
    prev_ts = rows[1]["ts"]
    prev_rows = conn.execute(
        "SELECT * FROM benchmark_results WHERE suite=? AND ts=?",
        (suite, prev_ts),
    ).fetchall()
    conn.close()
    return [dict(r) for r in prev_rows]
