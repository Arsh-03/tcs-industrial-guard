"""SQLite persistence for Control Gateway Security Audit Log, HITL queue, and maintenance logs."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from contracts import GatewayResponse

DEFAULT_GATEWAY_DB_PATH = Path(__file__).resolve().parent / "gateway.db"

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT UNIQUE NOT NULL,
    created_at TEXT NOT NULL,
    role TEXT NOT NULL,
    decision TEXT NOT NULL,
    raw_ticket TEXT,
    response_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hitl_queue (
    request_id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending', 'approved', 'rejected')),
    decided_by TEXT,
    decided_at TEXT,
    response_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS maintenance_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    payload_json TEXT NOT NULL
);
"""


def _connect(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def init_gateway_db(db_path: Path = DEFAULT_GATEWAY_DB_PATH) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with _connect(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.commit()


def save_audit_entry(
    response: GatewayResponse,
    raw_ticket: Optional[str] = None,
    db_path: Path = DEFAULT_GATEWAY_DB_PATH,
) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO audit_log (request_id, created_at, role, decision, raw_ticket, response_json)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(request_id) DO UPDATE SET
                decision = excluded.decision,
                response_json = excluded.response_json
            """,
            (
                response.request_id,
                now,
                response.role,
                response.decision,
                raw_ticket,
                response.model_dump_json(),
            ),
        )
        conn.commit()


def list_audit_entries(db_path: Path = DEFAULT_GATEWAY_DB_PATH) -> List[Dict[str, Any]]:
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT request_id, created_at, role, decision, raw_ticket, response_json FROM audit_log ORDER BY id ASC"
        ).fetchall()
    return [
        {
            "request_id": r["request_id"],
            "created_at": r["created_at"],
            "role": r["role"],
            "decision": r["decision"],
            "raw_ticket": r["raw_ticket"],
            "response": json.loads(r["response_json"]),
        }
        for r in rows
    ]


def enqueue_hitl(
    response: GatewayResponse,
    db_path: Path = DEFAULT_GATEWAY_DB_PATH,
) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO hitl_queue (request_id, created_at, status, response_json)
            VALUES (?, ?, 'pending', ?)
            """,
            (response.request_id, now, response.model_dump_json()),
        )
        conn.commit()


def list_pending_hitl(db_path: Path = DEFAULT_GATEWAY_DB_PATH) -> List[Dict[str, Any]]:
    with _connect(db_path) as conn:
        rows = conn.execute(
            "SELECT request_id, created_at, status, response_json FROM hitl_queue WHERE status = 'pending' ORDER BY created_at ASC"
        ).fetchall()
    return [
        {
            "request_id": r["request_id"],
            "created_at": r["created_at"],
            "status": r["status"],
            "response": json.loads(r["response_json"]),
        }
        for r in rows
    ]


def get_hitl_item(
    request_id: str, db_path: Path = DEFAULT_GATEWAY_DB_PATH
) -> Optional[Dict[str, Any]]:
    with _connect(db_path) as conn:
        row = conn.execute(
            "SELECT request_id, created_at, status, decided_by, decided_at, response_json FROM hitl_queue WHERE request_id = ?",
            (request_id,),
        ).fetchone()
    if row is None:
        return None
    return {
        "request_id": row["request_id"],
        "created_at": row["created_at"],
        "status": row["status"],
        "decided_by": row["decided_by"],
        "decided_at": row["decided_at"],
        "response": json.loads(row["response_json"]),
    }


def resolve_hitl_item(
    request_id: str,
    status: str,
    decided_by: str,
    updated_response: GatewayResponse,
    db_path: Path = DEFAULT_GATEWAY_DB_PATH,
) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        conn.execute(
            """
            UPDATE hitl_queue
            SET status = ?, decided_by = ?, decided_at = ?, response_json = ?
            WHERE request_id = ?
            """,
            (status, decided_by, now, updated_response.model_dump_json(), request_id),
        )
        conn.commit()


def append_maintenance_record(
    request_id: str,
    asset_id: str,
    payload: Dict[str, Any],
    db_path: Path = DEFAULT_GATEWAY_DB_PATH,
) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with _connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO maintenance_logs (request_id, created_at, asset_id, payload_json)
            VALUES (?, ?, ?, ?)
            """,
            (request_id, now, asset_id, json.dumps(payload)),
        )
        conn.commit()
