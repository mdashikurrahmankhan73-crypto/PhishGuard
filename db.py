"""Database layer supporting Cloud PostgreSQL (via DATABASE_URL) with local SQLite fallback."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

DB_PATH = Path(__file__).resolve().parent / "phishguard.db"


def get_backend_name() -> str:
    url = os.environ.get("DATABASE_URL", "").strip()
    if url.startswith(("postgres://", "postgresql://")):
        return "postgres"
    return "sqlite"


def _get_pg_conn():
    import psycopg  # type: ignore
    from psycopg.rows import dict_row  # type: ignore

    url = os.environ["DATABASE_URL"].strip()
    if url.startswith("postgres://"):
        url = "postgresql://" + url[len("postgres://"):]
    return psycopg.connect(url, row_factory=dict_row)


def _get_sqlite_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scan_records (
                        id SERIAL PRIMARY KEY,
                        url TEXT NOT NULL,
                        score INTEGER NOT NULL,
                        verdict TEXT NOT NULL,
                        risk_level TEXT NOT NULL,
                        note TEXT NOT NULL DEFAULT '',
                        signals_json TEXT NOT NULL DEFAULT '[]',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    )
                    """
                )
            conn.commit()
    else:
        with _get_sqlite_conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    url TEXT NOT NULL,
                    score INTEGER NOT NULL,
                    verdict TEXT NOT NULL,
                    risk_level TEXT NOT NULL,
                    note TEXT NOT NULL DEFAULT '',
                    signals_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.commit()


def _row_to_dict(row: Any) -> dict[str, Any]:
    d = dict(row)
    try:
        d["signals"] = json.loads(d.pop("signals_json", "[]") or "[]")
    except Exception:
        d["signals"] = []
    return d


def create_record(
    url: str,
    score: int,
    verdict: str,
    risk_level: str,
    signals: list[dict[str, Any]],
    note: str = "",
) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    signals_str = json.dumps(signals, ensure_ascii=False)

    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO scan_records (url, score, verdict, risk_level, note, signals_json, created_at, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING *
                    """,
                    (url, score, verdict, risk_level, note, signals_str, now, now),
                )
                row = cur.fetchone()
            conn.commit()
            return _row_to_dict(row)
    else:
        with _get_sqlite_conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO scan_records (url, score, verdict, risk_level, note, signals_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (url, score, verdict, risk_level, note, signals_str, now, now),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM scan_records WHERE id = ?", (cur.lastrowid,)).fetchone()
            return _row_to_dict(row)


def list_records(query: str = "", limit: int = 100) -> list[dict[str, Any]]:
    q = f"%{query.strip()}%"
    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                if query.strip():
                    cur.execute(
                        """
                        SELECT * FROM scan_records
                        WHERE url ILIKE %s OR verdict ILIKE %s OR note ILIKE %s
                        ORDER BY id DESC LIMIT %s
                        """,
                        (q, q, q, limit),
                    )
                else:
                    cur.execute("SELECT * FROM scan_records ORDER BY id DESC LIMIT %s", (limit,))
                return [_row_to_dict(r) for r in cur.fetchall()]
    else:
        with _get_sqlite_conn() as conn:
            if query.strip():
                rows = conn.execute(
                    """
                    SELECT * FROM scan_records
                    WHERE url LIKE ? OR verdict LIKE ? OR note LIKE ?
                    ORDER BY id DESC LIMIT ?
                    """,
                    (q, q, q, limit),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM scan_records ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [_row_to_dict(r) for r in rows]


def get_record(record_id: int) -> dict[str, Any] | None:
    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM scan_records WHERE id = %s", (record_id,))
                row = cur.fetchone()
                return _row_to_dict(row) if row else None
    else:
        with _get_sqlite_conn() as conn:
            row = conn.execute("SELECT * FROM scan_records WHERE id = ?", (record_id,)).fetchone()
            return _row_to_dict(row) if row else None


def update_record(
    record_id: int,
    *,
    url: str | None = None,
    score: int | None = None,
    verdict: str | None = None,
    risk_level: str | None = None,
    signals: list[dict[str, Any]] | None = None,
    note: str | None = None,
) -> dict[str, Any] | None:
    existing = get_record(record_id)
    if not existing:
        return None

    new_url = url if url is not None else existing["url"]
    new_score = score if score is not None else existing["score"]
    new_verdict = verdict if verdict is not None else existing["verdict"]
    new_risk = risk_level if risk_level is not None else existing["risk_level"]
    new_note = note if note is not None else existing["note"]
    new_signals = json.dumps(signals if signals is not None else existing["signals"], ensure_ascii=False)
    now = datetime.now(timezone.utc).isoformat()

    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE scan_records
                    SET url = %s, score = %s, verdict = %s, risk_level = %s, note = %s, signals_json = %s, updated_at = %s
                    WHERE id = %s
                    RETURNING *
                    """,
                    (new_url, new_score, new_verdict, new_risk, new_note, new_signals, now, record_id),
                )
                row = cur.fetchone()
            conn.commit()
            return _row_to_dict(row) if row else None
    else:
        with _get_sqlite_conn() as conn:
            conn.execute(
                """
                UPDATE scan_records
                SET url = ?, score = ?, verdict = ?, risk_level = ?, note = ?, signals_json = ?, updated_at = ?
                WHERE id = ?
                """,
                (new_url, new_score, new_verdict, new_risk, new_note, new_signals, now, record_id),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM scan_records WHERE id = ?", (record_id,)).fetchone()
            return _row_to_dict(row) if row else None


def delete_record(record_id: int) -> bool:
    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM scan_records WHERE id = %s", (record_id,))
                deleted = cur.rowcount > 0
            conn.commit()
            return deleted
    else:
        with _get_sqlite_conn() as conn:
            cur = conn.execute("DELETE FROM scan_records WHERE id = ?", (record_id,))
            conn.commit()
            return cur.rowcount > 0
