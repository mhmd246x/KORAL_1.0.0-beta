"""HTTP API for KORAL Central Server. TLS is enforced by the launcher."""
from __future__ import annotations

import hmac
import os
import uuid
from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field
from koral.server import store

@asynccontextmanager
async def lifespan(_app):
    store.initialize()
    yield


app = FastAPI(title="KORAL Central Server", version="1.0.0b4", docs_url=None, redoc_url=None, lifespan=lifespan)


class EnrollRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    platform: str = Field(min_length=1, max_length=64)


class EventRequest(BaseModel):
    event_id: uuid.UUID
    event_type: str = Field(min_length=1, max_length=128)
    severity: str = Field(pattern="^(info|low|medium|high|critical)$")
    payload: dict = Field(default_factory=dict)


def require_admin(authorization: str | None = Header(default=None)) -> str:
    expected = os.environ.get("KORAL_SERVER_ADMIN_TOKEN", "")
    supplied = authorization[7:] if authorization and authorization.startswith("Bearer ") else ""
    if len(expected) < 32 or not hmac.compare_digest(supplied, expected):
        raise HTTPException(status_code=401, detail="Administrator authentication required")
    return "server-admin"


def require_device(device_id: str, authorization: str | None):
    supplied = authorization[7:] if authorization and authorization.startswith("Bearer ") else ""
    if not supplied or not store.authenticate_device(device_id, supplied):
        raise HTTPException(status_code=401, detail="Invalid or revoked device credentials")


@app.get("/health")
def health():
    return {"service": "koral-central", "status": "ok"}


@app.post("/api/v1/devices/enroll")
def enroll(body: EnrollRequest, actor: str = Depends(require_admin)):
    return store.enroll(body.name.strip(), body.platform.strip(), actor)


@app.get("/api/v1/devices")
def devices(actor: str = Depends(require_admin)):
    return {"devices": store.list_devices()}


@app.post("/api/v1/devices/{device_id}/revoke")
def revoke(device_id: uuid.UUID, actor: str = Depends(require_admin)):
    return {"revoked": store.revoke(str(device_id), actor)}


@app.post("/api/v1/devices/{device_id}/heartbeat")
def heartbeat(device_id: uuid.UUID, authorization: str | None = Header(default=None)):
    require_device(str(device_id), authorization)
    return {"accepted": True}


@app.post("/api/v1/devices/{device_id}/events")
def ingest_event(device_id: uuid.UUID, body: EventRequest, authorization: str | None = Header(default=None)):
    require_device(str(device_id), authorization)
    try:
        inserted = store.add_event(str(device_id), str(body.event_id), body.event_type, body.severity, body.payload)
    except Exception as exc:
        if "foreign key" in str(exc).lower():
            raise HTTPException(status_code=401, detail="Unknown device") from exc
        raise
    return {"accepted": True, "inserted": inserted, "event_id": str(body.event_id)}
