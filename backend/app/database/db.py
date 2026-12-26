"""
Minimal SQLite persistence layer — development/demo storage only.
"""

import json
import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).parent / "trustshield.db"


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    conn = get_connection()
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            report_json TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS drift_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
            drift_score INTEGER NOT NULL,
            training_samples INTEGER NOT NULL
        )
        """
    )
    conn.commit()
    conn.close()


def save_report(domain: str, report: dict) -> int:
    conn = get_connection()
    cur = conn.execute(
        "INSERT INTO reports (domain, report_json) VALUES (?, ?)",
        (domain, json.dumps(report)),
    )
    conn.commit()
    report_id = cur.lastrowid
    conn.close()
    return report_id


def log_drift_request(domain: str, drift_score: int, training_samples: int) -> None:
    conn = get_connection()
    conn.execute(
        "INSERT INTO drift_requests (domain, drift_score, training_samples) VALUES (?, ?, ?)",
        (domain, drift_score, training_samples),
    )
    conn.commit()
    conn.close()


def list_reports(domain: str | None = None) -> list[dict]:
    conn = get_connection()
    if domain:
        rows = conn.execute(
            "SELECT * FROM reports WHERE domain = ? ORDER BY created_at DESC", (domain,)
        ).fetchall()
    else:
        rows = conn.execute("SELECT * FROM reports ORDER BY created_at DESC").fetchall()
    conn.close()
    return [
        {"id": r["id"], "domain": r["domain"], "created_at": r["created_at"], "report": json.loads(r["report_json"])}
        for r in rows
    ]
