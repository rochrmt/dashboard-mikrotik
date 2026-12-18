import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from .config import settings, ensure_directories


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class ClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type, exc_value, traceback):
        try:
            return super().__exit__(exc_type, exc_value, traceback)
        finally:
            self.close()


def connect() -> sqlite3.Connection:
    ensure_directories()
    conn = sqlite3.connect(settings.database_path, timeout=15, factory=ClosingConnection)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db() -> None:
    with connect() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                display_name TEXT NOT NULL DEFAULT '',
                must_change_password INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                ip TEXT NOT NULL DEFAULT '',
                user_agent TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS routers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL UNIQUE COLLATE NOCASE,
                vpn_ip TEXT NOT NULL UNIQUE,
                ssh_username TEXT NOT NULL DEFAULT 'central-automation',
                ssh_port INTEGER NOT NULL DEFAULT 22,
                model TEXT NOT NULL DEFAULT '',
                routeros_version TEXT NOT NULL DEFAULT '',
                site TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT '',
                zabbix_hostid TEXT NOT NULL DEFAULT '',
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS temp_networks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                router_id INTEGER NOT NULL REFERENCES routers(id) ON DELETE CASCADE,
                iface TEXT NOT NULL,
                ssid TEXT NOT NULL,
                passphrase TEXT NOT NULL,
                subnet TEXT NOT NULL,
                enforcement TEXT NOT NULL DEFAULT 'console',
                created_by TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expire_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                actor TEXT NOT NULL,
                router_id INTEGER,
                router_name TEXT NOT NULL DEFAULT '',
                action TEXT NOT NULL,
                status TEXT NOT NULL,
                detail TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS client_bans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                router_id INTEGER NOT NULL REFERENCES routers(id) ON DELETE CASCADE,
                mac_address TEXT NOT NULL,
                hostname TEXT NOT NULL DEFAULT '',
                note TEXT NOT NULL DEFAULT '',
                active INTEGER NOT NULL DEFAULT 1,
                banned_by TEXT NOT NULL,
                banned_at TEXT NOT NULL,
                unbanned_at TEXT NOT NULL DEFAULT '',
                UNIQUE (router_id, mac_address)
            );

            CREATE INDEX IF NOT EXISTS idx_temp_networks_expiry ON temp_networks(expire_at);
            CREATE INDEX IF NOT EXISTS idx_client_bans_router ON client_bans(router_id, active);
            CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);
            CREATE INDEX IF NOT EXISTS idx_audit_router ON audit_log(router_id, ts DESC);
            CREATE INDEX IF NOT EXISTS idx_sessions_expiry ON sessions(expires_at);
            """
        )
        conn.commit()


def row_to_dict(row: sqlite3.Row | None) -> dict[str, Any] | None:
    if row is None:
        return None
    return {key: row[key] for key in row.keys()}


def rows_to_dicts(rows: Iterable[sqlite3.Row]) -> list[dict[str, Any]]:
    return [row_to_dict(row) for row in rows]  # type: ignore[list-item]


def audit(
    actor: str,
    action: str,
    status: str,
    router_id: int | None = None,
    router_name: str = "",
    detail: str = "",
) -> None:
    safe_detail = detail[:1800]
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO audit_log (ts, actor, router_id, router_name, action, status, detail)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (utcnow(), actor, router_id, router_name, action, status, safe_detail),
        )
        conn.commit()


def json_dumps_compact(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
