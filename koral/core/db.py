import json
import sqlite3
from contextlib import contextmanager
from .config import DB_PATH, ensure_home

SCHEMA_VERSION = 2

def _migrate(conn):
    """Apply additive migrations; preserve existing v0.2 tables and records."""
    current = conn.execute("PRAGMA user_version").fetchone()[0]
    if current > SCHEMA_VERSION:
        raise RuntimeError(
            f"Database schema {current} is newer than this KORAL build ({SCHEMA_VERSION})"
        )
    if current < 1:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    source TEXT NOT NULL,
                    message TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS iocs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    kind TEXT NOT NULL,
                    value TEXT NOT NULL,
                    label TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                    UNIQUE(kind, value)
                )
            """)
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type)")
            conn.execute("PRAGMA user_version = 1")
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    if current < 2:
        conn.execute("BEGIN IMMEDIATE")
        try:
            conn.execute("""CREATE TABLE IF NOT EXISTS enterprise_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('viewer','analyst','admin')),
                active INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS managed_devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                platform TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'enrolled' CHECK(status IN ('enrolled','active','revoked')),
                last_seen TEXT,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS approval_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                requester TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                reason TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved','rejected')),
                reviewer TEXT,
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
                reviewed_at TEXT
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL DEFAULT '',
                outcome TEXT NOT NULL,
                details_json TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
            )""")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_created_at ON audit_logs(created_at)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_devices_status ON managed_devices(status)")
            conn.execute("PRAGMA user_version = 2")
            conn.commit()
        except Exception:
            conn.rollback()
            raise

@contextmanager
def connect():
    ensure_home()
    conn = sqlite3.connect(str(DB_PATH), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    try:
        _migrate(conn)
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

def add_event(event_type, severity, source, message, details=None):
    if severity not in {"info", "low", "medium", "high", "critical"}:
        raise ValueError("Unsupported event severity")
    if not all(isinstance(v, str) and v.strip() for v in (event_type, source, message)):
        raise ValueError("event_type, source and message must be non-empty strings")
    if details is not None and not isinstance(details, dict):
        raise ValueError("details must be a JSON object")
    try:
        details_json = json.dumps(details or {}, ensure_ascii=False, sort_keys=True, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"details must contain valid JSON values: {exc}") from exc
    with connect() as db:
        cur = db.execute(
            "INSERT INTO events(event_type,severity,source,message,details_json) VALUES(?,?,?,?,?)",
            (event_type.strip(), severity, source.strip(), message.strip(), details_json)
        )
        return cur.lastrowid

def recent_events(limit=50):
    with connect() as db:
        return [dict(x) for x in db.execute(
            "SELECT * FROM events ORDER BY id DESC LIMIT ?", (max(1, min(int(limit), 500)),)
        )]

def add_ioc(kind, value, label=""):
    if not isinstance(kind, str) or not kind.strip():
        raise ValueError("IOC kind must be a non-empty string")
    if not isinstance(value, str) or not value.strip() or len(value) > 253:
        raise ValueError("IOC value must be a non-empty string of at most 253 characters")
    if not isinstance(label, str):
        raise ValueError("IOC label must be a string")
    with connect() as db:
        db.execute("INSERT OR IGNORE INTO iocs(kind,value,label) VALUES(?,?,?)",
                   (kind.strip().lower(), value.strip().lower(), label.strip()))
    return True

def find_ioc(kind, value):
    with connect() as db:
        row = db.execute("SELECT * FROM iocs WHERE kind=? AND value=?",
                         (kind.lower(), value.strip().lower())).fetchone()
        return dict(row) if row else None

def schema_version():
    with connect() as db:
        return db.execute("PRAGMA user_version").fetchone()[0]
