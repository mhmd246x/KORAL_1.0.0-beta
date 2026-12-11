"""PostgreSQL persistence for the KORAL Central Server."""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import uuid
from contextlib import contextmanager


def _dsn() -> str:
    value = os.environ.get("KORAL_DATABASE_URL", "").strip()
    if not value:
        raise RuntimeError("KORAL_DATABASE_URL is required")
    return value


@contextmanager
def connection():
    try:
        import psycopg
    except ImportError as exc:
        raise RuntimeError("PostgreSQL driver missing; install koral-defense[enterprise]") from exc
    with psycopg.connect(_dsn(), connect_timeout=5) as conn:
        yield conn


def initialize() -> None:
    statements = [
        """CREATE TABLE IF NOT EXISTS koral_devices (
            device_id UUID PRIMARY KEY, name TEXT NOT NULL, platform TEXT NOT NULL,
            token_hash TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'active'
              CHECK (status IN ('active','revoked')),
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(), last_seen TIMESTAMPTZ
        )""",
        """CREATE TABLE IF NOT EXISTS koral_events (
            event_id UUID PRIMARY KEY, device_id UUID NOT NULL REFERENCES koral_devices(device_id),
            event_type TEXT NOT NULL, severity TEXT NOT NULL,
            payload JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
            UNIQUE(device_id, event_id)
        )""",
        """CREATE TABLE IF NOT EXISTS koral_audit (
            id BIGSERIAL PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL,
            target TEXT NOT NULL DEFAULT '', outcome TEXT NOT NULL,
            details JSONB NOT NULL DEFAULT '{}'::jsonb,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        )""",
        "CREATE INDEX IF NOT EXISTS idx_koral_events_device_time ON koral_events(device_id, created_at DESC)",
        "CREATE INDEX IF NOT EXISTS idx_koral_audit_time ON koral_audit(created_at DESC)",
    ]
    with connection() as conn:
        with conn.cursor() as cur:
            for statement in statements:
                cur.execute(statement)


def _audit(cur, actor: str, action: str, target: str = "", outcome: str = "success", details=None):
    cur.execute(
        "INSERT INTO koral_audit(actor,action,target,outcome,details) VALUES(%s,%s,%s,%s,%s::jsonb)",
        (actor, action, target, outcome, json.dumps(details or {}, sort_keys=True)),
    )


def enroll(name: str, platform: str, actor: str):
    device_id = uuid.uuid4()
    token = secrets.token_urlsafe(40)
    digest = hashlib.sha256(token.encode("ascii")).hexdigest()
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO koral_devices(device_id,name,platform,token_hash) VALUES(%s,%s,%s,%s)",
                (device_id, name, platform, digest),
            )
            _audit(cur, actor, "device.enroll", str(device_id), details={"name": name, "platform": platform})
    return {"device_id": str(device_id), "device_token": token}


def authenticate_device(device_id: str, token: str) -> bool:
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT token_hash,status FROM koral_devices WHERE device_id=%s", (device_id,))
            row = cur.fetchone()
            if not row or row[1] != "active" or not secrets.compare_digest(row[0], digest):
                return False
            cur.execute("UPDATE koral_devices SET last_seen=now() WHERE device_id=%s", (device_id,))
            _audit(cur, device_id, "device.heartbeat", device_id)
            return True


def add_event(device_id: str, event_id: str, event_type: str, severity: str, payload: dict):
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "INSERT INTO koral_events(event_id,device_id,event_type,severity,payload) VALUES(%s,%s,%s,%s,%s::jsonb) ON CONFLICT DO NOTHING RETURNING event_id",
                (event_id, device_id, event_type, severity, json.dumps(payload, sort_keys=True)),
            )
            inserted = cur.fetchone() is not None
            _audit(cur, device_id, "event.ingest", event_id, details={"inserted": inserted})
            return inserted


def list_devices():
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT device_id::text,name,platform,status,created_at,last_seen FROM koral_devices ORDER BY created_at DESC")
            cols = [d.name for d in cur.description]
            return [dict(zip(cols, row)) for row in cur.fetchall()]


def revoke(device_id: str, actor: str) -> bool:
    with connection() as conn:
        with conn.cursor() as cur:
            cur.execute("UPDATE koral_devices SET status='revoked' WHERE device_id=%s AND status='active'", (device_id,))
            changed = cur.rowcount == 1
            _audit(cur, actor, "device.revoke", device_id, "success" if changed else "not_found_or_revoked")
            return changed
