"""Validated SQLite backup and restore helpers."""
import os
import sqlite3
import tempfile
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from .config import APP_DIR, DB_PATH, ensure_home
from .db import schema_version, SCHEMA_VERSION

REQUIRED_TABLES = {"events", "iocs"}

def _validate_database(path):
    with closing(sqlite3.connect(f"file:{Path(path).resolve()}?mode=ro", uri=True)) as candidate:
        integrity = candidate.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok": raise ValueError(f"Database integrity check failed: {integrity}")
        tables = {row[0] for row in candidate.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not REQUIRED_TABLES.issubset(tables): raise ValueError("Database does not contain the required KORAL tables")
        version = candidate.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION: raise ValueError(f"Backup schema {version} is newer than this KORAL build")
    return integrity

def create_backup(destination):
    ensure_home(); schema_version()
    target = Path(destination).expanduser(); target.parent.mkdir(parents=True, exist_ok=True)
    if target.resolve() == DB_PATH.resolve(): raise ValueError("Backup destination cannot be the live database")
    fd, temp_name = tempfile.mkstemp(prefix="koral-backup-", suffix=".db", dir=str(target.parent)); os.close(fd)
    try:
        with closing(sqlite3.connect(str(DB_PATH))) as source, closing(sqlite3.connect(temp_name)) as backup:
            source.backup(backup)
            backup.commit()
        _validate_database(temp_name)
        try: os.chmod(temp_name, 0o600)
        except OSError: pass
        os.replace(temp_name, target)
    finally:
        if os.path.exists(temp_name): os.unlink(temp_name)
    return {"backup": str(target.resolve()), "integrity": "ok", "size_bytes": target.stat().st_size}

def restore_backup(source_path):
    """Validate and stage a backup before atomically replacing the live database."""
    ensure_home(); source = Path(source_path).expanduser()
    if not source.is_file(): raise ValueError(f"Backup file does not exist: {source}")
    if source.resolve() == DB_PATH.resolve(): raise ValueError("Restore source cannot be the active database")
    _validate_database(source)
    fd, temp_name = tempfile.mkstemp(prefix="koral-restore-", suffix=".db", dir=str(DB_PATH.parent)); os.close(fd)
    try:
        with closing(sqlite3.connect(f"file:{source.resolve()}?mode=ro", uri=True)) as src, closing(sqlite3.connect(temp_name)) as dst:
            src.backup(dst)
            dst.commit()
        _validate_database(temp_name)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
        safety_backup = APP_DIR / "backups" / f"pre-restore-{stamp}.db"
        create_backup(safety_backup)
        try: os.chmod(temp_name, 0o600)
        except OSError: pass
        os.replace(temp_name, DB_PATH)
    finally:
        if os.path.exists(temp_name): os.unlink(temp_name)
    return {"restored_from": str(source.resolve()), "integrity": "ok", "safety_backup": str(safety_backup.resolve())}
