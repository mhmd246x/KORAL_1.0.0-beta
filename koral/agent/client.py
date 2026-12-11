"""Minimal outbound-only Agent client with TLS verification and mTLS."""
from __future__ import annotations

import json
import os
import platform
import secrets
import stat
import uuid
from pathlib import Path
import httpx


def _config_path() -> Path:
    root = Path(os.environ.get("KORAL_HOME", Path.home() / ".koral"))
    root.mkdir(parents=True, exist_ok=True)
    return root / "agent.json"


def save_config(data: dict) -> Path:
    path = _config_path()
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
    try:
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    tmp.replace(path)
    return path


def load_config() -> dict:
    path = _config_path()
    if not path.exists():
        raise RuntimeError("Agent is not enrolled; run koral-agent enroll first")
    if os.name != "nt" and path.stat().st_mode & 0o077:
        raise PermissionError("Agent configuration permissions are too broad; require mode 0600")
    return json.loads(path.read_text(encoding="utf-8"))


def _client(cfg: dict, timeout: float = 10.0):
    from urllib.parse import urlsplit
    raw_url = cfg.get("server_url")
    parsed = urlsplit(raw_url) if isinstance(raw_url, str) else None
    if (not parsed or parsed.scheme != "https" or not parsed.hostname
            or parsed.username or parsed.password or parsed.fragment):
        raise ValueError("KORAL Agent requires a valid https:// server URL without embedded credentials")
    return httpx.Client(
        base_url=cfg["server_url"].rstrip("/"),
        verify=cfg["ca_file"], cert=(cfg["client_cert"], cfg["client_key"]),
        timeout=timeout, follow_redirects=False,
    )


def enroll(server_url: str, admin_token: str, name: str, platform_name: str,
           ca_file: str, client_cert: str, client_key: str):
    # Enrollment itself is administrator-authorized; mTLS is still required by server.
    bootstrap_cfg = {"server_url": server_url, "ca_file": ca_file,
                     "client_cert": client_cert, "client_key": client_key}
    with _client(bootstrap_cfg) as client:
        response = client.post("/api/v1/devices/enroll", json={"name": name, "platform": platform_name},
                               headers={"Authorization": f"Bearer {admin_token}"})
        response.raise_for_status()
        result = response.json()
    cfg = {**bootstrap_cfg, "device_id": result["device_id"], "device_token": result["device_token"]}
    path = save_config(cfg)
    return {"device_id": cfg["device_id"], "config_path": str(path),
            "note": "Device token is stored locally with restrictive file permissions."}


def heartbeat():
    cfg = load_config()
    with _client(cfg) as client:
        response = client.post(f"/api/v1/devices/{cfg['device_id']}/heartbeat",
                               headers={"Authorization": f"Bearer {cfg['device_token']}"})
        response.raise_for_status()
        return response.json()


MAX_QUEUE_EVENTS = 1000
MAX_QUEUE_BYTES = 5 * 1024 * 1024


def _queue_path() -> Path:
    return _config_path().with_name("event-queue.json")


def _read_queue() -> list[dict]:
    path = _queue_path()
    if not path.exists():
        return []
    if path.stat().st_size > MAX_QUEUE_BYTES:
        raise RuntimeError("Offline queue exceeds its safety size limit; inspect it before continuing")
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list) or len(data) > MAX_QUEUE_EVENTS:
        raise RuntimeError("Offline queue format or size is invalid")
    return data


def _write_queue(items: list[dict]) -> None:
    if len(items) > MAX_QUEUE_EVENTS:
        raise RuntimeError("Offline queue is full; no queued events were discarded")
    encoded = json.dumps(items, ensure_ascii=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > MAX_QUEUE_BYTES:
        raise RuntimeError("Offline queue byte limit reached; no queued events were discarded")
    path = _queue_path()
    tmp = path.with_suffix(".tmp")
    tmp.write_text(encoded, encoding="utf-8")
    try:
        os.chmod(tmp, stat.S_IRUSR | stat.S_IWUSR)
    except OSError:
        pass
    tmp.replace(path)


def _post_event(cfg: dict, body: dict):
    with _client(cfg) as client:
        response = client.post(f"/api/v1/devices/{cfg['device_id']}/events", json=body,
                               headers={"Authorization": f"Bearer {cfg['device_token']}"})
        response.raise_for_status()
        return response.json()


def send_event(event_type: str, severity: str, payload: dict | None = None):
    cfg = load_config()
    body = {"event_id": str(uuid.uuid4()), "event_type": event_type,
            "severity": severity, "payload": payload or {}}
    try:
        result = _post_event(cfg, body)
        return {**result, "queued": False}
    except (httpx.TransportError, httpx.TimeoutException, httpx.HTTPStatusError) as exc:
        # Queue only transient transport/server failures. Client errors (4xx) are
        # surfaced so invalid credentials or payloads are not hidden as offline.
        if isinstance(exc, httpx.HTTPStatusError) and exc.response.status_code < 500:
            raise
        queue = _read_queue()
        queue.append(body)
        _write_queue(queue)
        return {"accepted": False, "queued": True, "queue_size": len(queue),
                "event_id": body["event_id"]}


def flush_queue(max_events: int = 100):
    if not 1 <= max_events <= MAX_QUEUE_EVENTS:
        raise ValueError("max_events must be between 1 and 1000")
    cfg = load_config()
    queue = _read_queue()
    delivered = 0
    # Stable event IDs make retries safe with the server's unique event constraint.
    while queue and delivered < max_events:
        try:
            _post_event(cfg, queue[0])
        except (httpx.TransportError, httpx.TimeoutException, httpx.HTTPStatusError):
            break
        queue.pop(0)
        delivered += 1
        _write_queue(queue)
    return {"delivered": delivered, "remaining": len(queue)}
