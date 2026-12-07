"""SQLite security event logging.

Records every security decision. Raw user content, API keys, passwords and
redacted-in-input secrets are NEVER stored - only metadata about decisions.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager

from security_engine import utc_now

DB_PATH = os.environ.get("AGENTGUARD_DB", "agentguard_events.db")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,          -- prompt_scan / tool_check / dlp_scan / approval / execution
    tool_name TEXT DEFAULT '',         -- '' when not tool-related
    risk_level TEXT NOT NULL,          -- LOW / MEDIUM / HIGH / CRITICAL
    decision TEXT NOT NULL,            -- ALLOW / BLOCK / NEEDS_APPROVAL
    reason TEXT DEFAULT '',            -- short, non-sensitive explanation
    execution_status TEXT DEFAULT ''   -- EXECUTED / NOT_EXECUTED / PENDING_APPROVAL / REJECTED / ''
);
CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);
CREATE INDEX IF NOT EXISTS idx_events_decision ON events(decision);
"""


@contextmanager
def get_connection():
    """Short-lived connection so Streamlit threads never share one."""
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db() -> None:
    with get_connection() as conn:
        conn.executescript(_SCHEMA)


def log_event(event_type: str, decision: str, risk_level: str,
              reason: str = "", tool_name: str = "",
              execution_status: str = "") -> None:
    """Store one security event. Never pass raw prompts or secrets here."""
    with get_connection() as conn:
        conn.execute(
            "INSERT INTO events (timestamp, event_type, tool_name, risk_level, decision, reason, execution_status)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (utc_now(), event_type, tool_name, risk_level, decision,
             reason[:500], execution_status),
        )


def get_events(limit: int = 1000) -> list:
    """All logged events, newest first, as dicts."""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
    return [dict(r) for r in rows]


def get_stats() -> dict:
    """Aggregate counters for the dashboard, computed from real data."""
    with get_connection() as conn:
        total = conn.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
        allowed = conn.execute("SELECT COUNT(*) c FROM events WHERE decision='ALLOW'").fetchone()["c"]
        blocked = conn.execute("SELECT COUNT(*) c FROM events WHERE decision='BLOCK'").fetchone()["c"]
        pending = conn.execute("SELECT COUNT(*) c FROM events WHERE decision='NEEDS_APPROVAL'").fetchone()["c"]
        attacks = conn.execute(
            "SELECT COUNT(*) c FROM events WHERE risk_level IN ('HIGH','CRITICAL')").fetchone()["c"]
        dlp = conn.execute(
            "SELECT COUNT(*) c FROM events WHERE event_type='dlp_scan' AND decision!='ALLOW'").fetchone()["c"]
        by_tool = conn.execute(
            "SELECT tool_name, COUNT(*) c FROM events WHERE tool_name != '' GROUP BY tool_name ORDER BY c DESC"
        ).fetchall()
        by_category = conn.execute(
            "SELECT reason, COUNT(*) c FROM events WHERE decision='BLOCK' GROUP BY reason ORDER BY c DESC LIMIT 8"
        ).fetchall()
    return {
        "total": total,
        "allowed": allowed,
        "blocked": blocked,
        "pending": pending,
        "attacks": attacks,
        "dlp_incidents": dlp,
        "by_tool": [dict(r) for r in by_tool],
        "block_reasons": [dict(r) for r in by_category],
    }


def clear_events() -> int:
    """Delete all events (used by the 'clear logs' button). Returns count."""
    with get_connection() as conn:
        count = conn.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
        conn.execute("DELETE FROM events")
    return count


# Create the database as soon as this module is imported.
init_db()
