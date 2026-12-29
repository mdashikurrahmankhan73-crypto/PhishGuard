"""Database layer supporting Cloud PostgreSQL (via DATABASE_URL) with local SQLite fallback."""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from auth import generate_api_key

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
                    CREATE TABLE IF NOT EXISTS users (
                        id SERIAL PRIMARY KEY,
                        name TEXT NOT NULL,
                        email TEXT NOT NULL UNIQUE,
                        password_hash TEXT NOT NULL,
                        plan TEXT NOT NULL DEFAULT 'free',
                        api_key TEXT NOT NULL UNIQUE,
                        created_at TEXT NOT NULL
                    )
                    """
                )
                cur.execute(
                    """
                    CREATE TABLE IF NOT EXISTS scan_records (
                        id SERIAL PRIMARY KEY,
                        user_id INTEGER,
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
                cur.execute("ALTER TABLE scan_records ADD COLUMN IF NOT EXISTS user_id INTEGER")
            conn.commit()
    else:
        with _get_sqlite_conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    plan TEXT NOT NULL DEFAULT 'free',
                    api_key TEXT NOT NULL UNIQUE,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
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
            cols = {row["name"] for row in conn.execute("PRAGMA table_info(scan_records)").fetchall()}
            if "user_id" not in cols:
                conn.execute("ALTER TABLE scan_records ADD COLUMN user_id INTEGER")
            conn.commit()


def _row_to_dict(row: Any) -> dict[str, Any]:
    d = dict(row)
    try:
        d["signals"] = json.loads(d.pop("signals_json", "[]") or "[]")
    except Exception:
        d["signals"] = []
    return d


def _public_user(row: Any) -> dict[str, Any]:
    d = dict(row)
    d.pop("password_hash", None)
    return d


def create_user(name: str, email: str, password_hash: str, plan: str = "free") -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    api_key = generate_api_key()
    clean_email = email.strip().lower()

    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO users (name, email, password_hash, plan, api_key, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    RETURNING *
                    """,
                    (name.strip(), clean_email, password_hash, plan, api_key, now),
                )
                row = cur.fetchone()
            conn.commit()
            return _public_user(row)
    else:
        with _get_sqlite_conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO users (name, email, password_hash, plan, api_key, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (name.strip(), clean_email, password_hash, plan, api_key, now),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
            return _public_user(row)


def get_user_by_email(email: str) -> dict[str, Any] | None:
    clean_email = email.strip().lower()
    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM users WHERE email = %s", (clean_email,))
                row = cur.fetchone()
                return dict(row) if row else None
    else:
        with _get_sqlite_conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (clean_email,)).fetchone()
            return dict(row) if row else None


def get_user_by_id(user_id: int) -> dict[str, Any] | None:
    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM users WHERE id = %s", (user_id,))
                row = cur.fetchone()
                return _public_user(row) if row else None
    else:
        with _get_sqlite_conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            return _public_user(row) if row else None


def get_user_by_api_key(api_key: str) -> dict[str, Any] | None:
    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM users WHERE api_key = %s", (api_key.strip(),))
                row = cur.fetchone()
                return _public_user(row) if row else None
    else:
        with _get_sqlite_conn() as conn:
            row = conn.execute("SELECT * FROM users WHERE api_key = ?", (api_key.strip(),)).fetchone()
            return _public_user(row) if row else None


def count_user_records(user_id: int) -> int:
    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT COUNT(*) AS cnt FROM scan_records WHERE user_id = %s", (user_id,))
                row = cur.fetchone()
                return int(row["cnt"]) if row else 0
    else:
        with _get_sqlite_conn() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM scan_records WHERE user_id = ?", (user_id,)).fetchone()
            return int(row["cnt"]) if row else 0


def create_record(
    url: str,
    score: int,
    verdict: str,
    risk_level: str,
    signals: list[dict[str, Any]],
    note: str = "",
    user_id: int | None = None,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc).isoformat()
    signals_str = json.dumps(signals, ensure_ascii=False)

    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO scan_records (user_id, url, score, verdict, risk_level, note, signals_json, created_at, updated_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    RETURNING *
                    """,
                    (user_id, url, score, verdict, risk_level, note, signals_str, now, now),
                )
                row = cur.fetchone()
            conn.commit()
            return _row_to_dict(row)
    else:
        with _get_sqlite_conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO scan_records (user_id, url, score, verdict, risk_level, note, signals_json, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (user_id, url, score, verdict, risk_level, note, signals_str, now, now),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM scan_records WHERE id = ?", (cur.lastrowid,)).fetchone()
            return _row_to_dict(row)


def list_records(user_id: int, query: str = "", limit: int = 100) -> list[dict[str, Any]]:
    q = f"%{query.strip()}%"
    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                if query.strip():
                    cur.execute(
                        """
                        SELECT * FROM scan_records
                        WHERE user_id = %s AND (url ILIKE %s OR verdict ILIKE %s OR note ILIKE %s)
                        ORDER BY id DESC LIMIT %s
                        """,
                        (user_id, q, q, q, limit),
                    )
                else:
                    cur.execute(
                        "SELECT * FROM scan_records WHERE user_id = %s ORDER BY id DESC LIMIT %s",
                        (user_id, limit),
                    )
                return [_row_to_dict(r) for r in cur.fetchall()]
    else:
        with _get_sqlite_conn() as conn:
            if query.strip():
                rows = conn.execute(
                    """
                    SELECT * FROM scan_records
                    WHERE user_id = ? AND (url LIKE ? OR verdict LIKE ? OR note LIKE ?)
                    ORDER BY id DESC LIMIT ?
                    """,
                    (user_id, q, q, q, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM scan_records WHERE user_id = ? ORDER BY id DESC LIMIT ?",
                    (user_id, limit),
                ).fetchall()
            return [_row_to_dict(r) for r in rows]


def get_record(record_id: int, user_id: int) -> dict[str, Any] | None:
    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT * FROM scan_records WHERE id = %s AND user_id = %s", (record_id, user_id))
                row = cur.fetchone()
                return _row_to_dict(row) if row else None
    else:
        with _get_sqlite_conn() as conn:
            row = conn.execute(
                "SELECT * FROM scan_records WHERE id = ? AND user_id = ?",
                (record_id, user_id),
            ).fetchone()
            return _row_to_dict(row) if row else None


def update_record(
    record_id: int,
    user_id: int,
    *,
    url: str | None = None,
    score: int | None = None,
    verdict: str | None = None,
    risk_level: str | None = None,
    signals: list[dict[str, Any]] | None = None,
    note: str | None = None,
) -> dict[str, Any] | None:
    existing = get_record(record_id, user_id)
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
                    WHERE id = %s AND user_id = %s
                    RETURNING *
                    """,
                    (new_url, new_score, new_verdict, new_risk, new_note, new_signals, now, record_id, user_id),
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
                WHERE id = ? AND user_id = ?
                """,
                (new_url, new_score, new_verdict, new_risk, new_note, new_signals, now, record_id, user_id),
            )
            conn.commit()
            row = conn.execute(
                "SELECT * FROM scan_records WHERE id = ? AND user_id = ?",
                (record_id, user_id),
            ).fetchone()
            return _row_to_dict(row) if row else None


def delete_record(record_id: int, user_id: int) -> bool:
    if get_backend_name() == "postgres":
        with _get_pg_conn() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM scan_records WHERE id = %s AND user_id = %s", (record_id, user_id))
                deleted = cur.rowcount > 0
            conn.commit()
            return deleted
    else:
        with _get_sqlite_conn() as conn:
            cur = conn.execute("DELETE FROM scan_records WHERE id = ? AND user_id = ?", (record_id, user_id))
            conn.commit()
            return cur.rowcount > 0
