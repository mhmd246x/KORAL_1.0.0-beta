import os
import uuid
from fastapi.testclient import TestClient
from koral.server import app as server_app


def test_central_api_auth_and_device_flow(monkeypatch):
    os.environ["KORAL_SERVER_ADMIN_TOKEN"] = "T" * 48
    monkeypatch.setattr(server_app.store, "initialize", lambda: None)
    enrolled = {"device_id": str(uuid.uuid4()), "device_token": "D" * 54}
    monkeypatch.setattr(server_app.store, "enroll", lambda name, platform, actor: enrolled)
    monkeypatch.setattr(server_app.store, "authenticate_device", lambda device_id, token: token == enrolled["device_token"])
    monkeypatch.setattr(server_app.store, "add_event", lambda *args: True)
    monkeypatch.setattr(server_app.store, "list_devices", lambda: [])
    monkeypatch.setattr(server_app.store, "revoke", lambda *args: True)

    with TestClient(server_app.app) as client:
        denied = client.post("/api/v1/devices/enroll", json={"name": "host-a", "platform": "Linux"})
        assert denied.status_code == 401
        auth = {"Authorization": "Bearer " + os.environ["KORAL_SERVER_ADMIN_TOKEN"]}
        response = client.post("/api/v1/devices/enroll", json={"name": "host-a", "platform": "Linux"}, headers=auth)
        assert response.status_code == 200
        device_id = response.json()["device_id"]
        bad = client.post(f"/api/v1/devices/{device_id}/heartbeat", headers={"Authorization": "Bearer wrong"})
        assert bad.status_code == 401
        good = client.post(f"/api/v1/devices/{device_id}/heartbeat", headers={"Authorization": "Bearer " + enrolled["device_token"]})
        assert good.status_code == 200
        event = client.post(f"/api/v1/devices/{device_id}/events", headers={"Authorization": "Bearer " + enrolled["device_token"]},
                            json={"event_id": str(uuid.uuid4()), "event_type": "health", "severity": "info", "payload": {}})
        assert event.status_code == 200
        assert event.json()["inserted"] is True


def test_agent_rejects_plain_http():
    from koral.agent.client import _client
    import pytest
    with pytest.raises(ValueError, match="https://"):
        _client({"server_url": "http://example.invalid", "ca_file": "ca",
                 "client_cert": "cert", "client_key": "key"})


def test_agent_offline_queue_and_flush(monkeypatch, tmp_path):
    import httpx
    from koral.agent import client

    monkeypatch.setenv("KORAL_HOME", str(tmp_path))
    cfg = {
        "server_url": "https://koral.example",
        "ca_file": "ca.pem",
        "client_cert": "agent.crt",
        "client_key": "agent.key",
        "device_id": str(uuid.uuid4()),
        "device_token": "D" * 54,
    }
    monkeypatch.setattr(client, "load_config", lambda: cfg)
    def unavailable(_cfg, _body):
        raise httpx.ConnectError("offline")
    monkeypatch.setattr(client, "_post_event", unavailable)
    queued = client.send_event("health", "info", {"ok": True})
    assert queued["queued"] is True
    assert queued["queue_size"] == 1
    assert client._queue_path().exists()

    sent = []
    monkeypatch.setattr(client, "_post_event", lambda _cfg, body: sent.append(body) or {"accepted": True})
    flushed = client.flush_queue()
    assert flushed == {"delivered": 1, "remaining": 0}
    assert len(sent) == 1
    assert client._read_queue() == []


def test_agent_rejects_embedded_credentials_and_http():
    from koral.agent.client import _client
    import pytest
    base = {"ca_file": "ca", "client_cert": "cert", "client_key": "key"}
    for url in ("http://example.invalid", "https://user:pass@example.invalid", "https:///missing-host"):
        with pytest.raises(ValueError):
            _client({**base, "server_url": url})
