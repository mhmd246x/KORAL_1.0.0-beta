"""Local Enterprise identity, device registry, approvals, and audit primitives.

This module deliberately does not expose a network listener. Remote device
transport requires a separately configured TLS deployment and is not implied
by local enrollment records.
"""
import hashlib
import hmac
import json
import re
import secrets
from .db import connect

_ROLES = {"viewer", "analyst", "admin"}
_ITERATIONS = 310_000


def _audit(db, actor, action, target="", outcome="success", details=None):
    payload = json.dumps(details or {}, ensure_ascii=False, sort_keys=True, allow_nan=False)
    db.execute("INSERT INTO audit_logs(actor,action,target,outcome,details_json) VALUES(?,?,?,?,?)",
               (actor, action, target, outcome, payload))


def _password_hash(password, salt=None):
    if not isinstance(password, str) or len(password) < 12 or len(password) > 1024:
        raise ValueError("Password must contain 12 to 1024 characters")
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _ITERATIONS)
    return "pbkdf2_sha256${}${}${}".format(_ITERATIONS, salt.hex(), digest.hex())


def _verify_password(password, encoded):
    try:
        algorithm, rounds, salt_hex, expected = encoded.split("$")
        if algorithm != "pbkdf2_sha256" or int(rounds) != _ITERATIONS:
            return False
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                     bytes.fromhex(salt_hex), int(rounds)).hex()
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError, AttributeError):
        return False


def create_user(username, password, role="viewer", actor="bootstrap"):
    if actor != "bootstrap":
        require_role(actor, "admin")
    if not isinstance(username, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{3,64}", username):
        raise ValueError("Username must be 3-64 characters: letters, numbers, dot, underscore or hyphen")
    if role not in _ROLES:
        raise ValueError("Unsupported role")
    encoded = _password_hash(password)
    with connect() as db:
        if actor == "bootstrap" and db.execute("SELECT COUNT(*) FROM enterprise_users").fetchone()[0] != 0:
            raise PermissionError("Bootstrap is closed after the first user; an admin must create additional users")
        cur = db.execute("INSERT INTO enterprise_users(username,password_hash,role) VALUES(?,?,?)",
                         (username, encoded, role))
        actor_name = "bootstrap" if actor == "bootstrap" else actor["username"]
        _audit(db, actor_name, "user.create", username, details={"role": role})
        return {"user_id": cur.lastrowid, "username": username, "role": role}


def has_users():
    with connect() as db:
        return db.execute("SELECT 1 FROM enterprise_users LIMIT 1").fetchone() is not None


def list_users(actor):
    require_role(actor, "admin")
    with connect() as db:
        rows = db.execute("SELECT id,username,role,active,created_at FROM enterprise_users ORDER BY id").fetchall()
        _audit(db, actor["username"], "user.list")
        return [dict(row) for row in rows]


def authenticate(username, password):
    with connect() as db:
        row = db.execute("SELECT username,password_hash,role,active FROM enterprise_users WHERE username=?",
                         (username,)).fetchone()
        ok = bool(row and row["active"] and isinstance(password, str)
                  and _verify_password(password, row["password_hash"]))
        _audit(db, username if isinstance(username, str) else "unknown", "auth.login",
               outcome="success" if ok else "failure")
        if not ok:
            return None
        return {"username": row["username"], "role": row["role"]}


def require_role(user, minimum="viewer"):
    order = {"viewer": 0, "analyst": 1, "admin": 2}
    if not isinstance(user, dict) or user.get("role") not in order or minimum not in order:
        raise PermissionError("A valid authenticated user and role are required")
    if order[user["role"]] < order[minimum]:
        raise PermissionError("Insufficient role")
    return True


def enroll_device(name, platform, actor):
    require_role(actor, "admin")
    if not isinstance(name, str) or not name.strip() or len(name) > 128:
        raise ValueError("Device name must be 1-128 characters")
    if not isinstance(platform, str) or not platform.strip() or len(platform) > 64:
        raise ValueError("Platform must be 1-64 characters")
    device_id = secrets.token_hex(16)
    token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
    with connect() as db:
        db.execute("INSERT INTO managed_devices(device_id,name,platform,token_hash) VALUES(?,?,?,?)",
                   (device_id, name.strip(), platform.strip(), token_hash))
        _audit(db, actor["username"], "device.enroll", device_id,
               details={"name": name.strip(), "platform": platform.strip()})
    return {"device_id": device_id, "enrollment_token": token,
            "warning": "Store this token securely; it is shown only once. Remote transport is not configured."}


def device_heartbeat(device_id, token):
    if not isinstance(device_id, str) or not isinstance(token, str):
        return False
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with connect() as db:
        row = db.execute("SELECT token_hash,status FROM managed_devices WHERE device_id=?",
                         (device_id,)).fetchone()
        if not row or row["status"] == "revoked" or not hmac.compare_digest(row["token_hash"], token_hash):
            return False
        db.execute("UPDATE managed_devices SET status='active',last_seen=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE device_id=?",
                   (device_id,))
        _audit(db, device_id, "device.heartbeat")
        return True


def list_devices(actor):
    require_role(actor, "analyst")
    with connect() as db:
        rows = db.execute("SELECT device_id,name,platform,status,last_seen,created_at FROM managed_devices ORDER BY id DESC").fetchall()
        _audit(db, actor["username"], "device.list")
        return [dict(row) for row in rows]


def revoke_device(device_id, actor):
    require_role(actor, "admin")
    with connect() as db:
        cur = db.execute("UPDATE managed_devices SET status='revoked' WHERE device_id=?", (device_id,))
        _audit(db, actor["username"], "device.revoke", device_id,
               outcome="success" if cur.rowcount else "not_found")
        return cur.rowcount == 1


def request_approval(requester, action, target, reason):
    require_role(requester, "analyst")
    if not all(isinstance(v, str) and v.strip() for v in (action, target, reason)):
        raise ValueError("action, target and reason are required")
    if any(len(v) > 512 for v in (action, target, reason)):
        raise ValueError("Approval fields must be at most 512 characters")
    with connect() as db:
        cur = db.execute("INSERT INTO approval_requests(requester,action,target,reason) VALUES(?,?,?,?)",
                         (requester["username"], action, target, reason))
        _audit(db, requester["username"], "approval.request", str(cur.lastrowid), details={"action": action, "target": target})
        return cur.lastrowid


def review_approval(request_id, decision, reviewer):
    require_role(reviewer, "admin")
    if decision not in {"approved", "rejected"}:
        raise ValueError("decision must be approved or rejected")
    with connect() as db:
        cur = db.execute("UPDATE approval_requests SET status=?,reviewer=?,reviewed_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id=? AND status='pending'",
                         (decision, reviewer["username"], int(request_id)))
        _audit(db, reviewer["username"], "approval.review", str(request_id),
               outcome=decision if cur.rowcount else "not_pending_or_missing")
        return cur.rowcount == 1


def audit_events(actor, limit=100):
    require_role(actor, "admin")
    limit = max(1, min(int(limit), 1000))
    with connect() as db:
        rows = db.execute("SELECT id,actor,action,target,outcome,details_json,created_at FROM audit_logs ORDER BY id DESC LIMIT ?",
                          (limit,)).fetchall()
        return [dict(row) for row in rows]
