"""SIEM endpoints with tenant isolation, machine API key scopes, and RBAC."""
from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from app import config, db, logging_utils
from app.auth import deps as auth_deps
from app.siem import service

ingest_router = APIRouter(prefix="/api/siem")
admin_router = APIRouter(prefix="/api/siem")

_READ_ROLES = auth_deps.require_roles("ADMIN", "SOC_ANALYST", "VIEWER")
_ANALYST_ROLES = auth_deps.require_roles("ADMIN", "SOC_ANALYST")
_ADMIN_ONLY = auth_deps.require_roles("ADMIN")


@ingest_router.post("/wazuh/alerts")
async def ingest_wazuh(
    request: Request,
    principal: auth_deps.Principal = Depends(auth_deps.get_siem_ingest_principal),
):
    body = await request.body()
    if len(body) > config.SIEM_MAX_BODY_BYTES:
        raise HTTPException(413, "payload too large")
    try:
        payload = json.loads(body)
    except ValueError:
        raise HTTPException(422, "body is not valid JSON")
    items = payload if isinstance(payload, list) else [payload]
    if not items or len(items) > config.SIEM_MAX_BATCH:
        raise HTTPException(422, f"send 1..{config.SIEM_MAX_BATCH} alerts per request")
    corr = logging_utils.get_correlation_id()
    results = await run_in_threadpool(
        service.ingest_many,
        items,
        False,
        principal.actor_label,
        org_id=principal.org_id,
        actor_id=principal.actor_id,
        actor_type=principal.kind,
        correlation_id=corr,
    )
    if not isinstance(payload, list) and results[0]["status"] == "rejected":
        raise HTTPException(422, results[0]["error"])
    summary = {
        "accepted": sum(r["status"] in ("accepted", "stored_low_risk") for r in results),
        "duplicates": sum(r["status"] == "duplicate" for r in results),
        "rejected": sum(r["status"] == "rejected" for r in results),
        "incidents": sum(bool(r.get("incident_id")) and r["status"] == "accepted" for r in results),
    }
    return {"results": results, "summary": summary}


@admin_router.get("/alerts")
def list_alerts(
    status: str | None = None,
    limit: int = 200,
    principal: auth_deps.Principal = Depends(_READ_ROLES),
):
    rows = db.list_siem_alerts(status, min(limit, 500), org_id=principal.org_id)
    inc = {i["id"]: i["status"] for i in db.list_incidents(500, org_id=principal.org_id)}
    return [{**r, "incident_status": inc.get(r["incident_id"])} for r in rows]


@admin_router.get("/alerts/{siem_id}")
def get_alert(siem_id: int, principal: auth_deps.Principal = Depends(_READ_ROLES)):
    a = db.get_siem_alert(siem_id, org_id=principal.org_id)
    if not a:
        raise HTTPException(404, "siem alert not found")
    inc = db.get_incident(a["incident_id"], org_id=principal.org_id) if a["incident_id"] else None
    trail = db.list_audit(100, "siem_alert", siem_id, org_id=principal.org_id)
    if inc:
        trail += db.list_audit(100, "incident", inc["id"], org_id=principal.org_id)
    trail.sort(key=lambda r: r["id"])
    return {"alert": a, "incident": inc, "audit": trail}


@admin_router.post("/alerts/{siem_id}/investigate")
def investigate(siem_id: int, principal: auth_deps.Principal = Depends(_ANALYST_ROLES)):
    if not db.get_siem_alert(siem_id, org_id=principal.org_id):
        raise HTTPException(404, "siem alert not found")
    iid = service.open_incident(siem_id, org_id=principal.org_id)
    db.audit(
        principal.actor_label,
        "manual_investigation",
        "siem_alert",
        siem_id,
        {"incident_id": iid},
        org_id=principal.org_id,
        actor_id=principal.actor_id,
        actor_type=principal.kind,
    )
    return {"incident_id": iid}


@admin_router.post("/demo/load")
def load_demo(fresh: bool = True, principal: auth_deps.Principal = Depends(_ADMIN_ONLY)):
    """SYNTHETIC demo alerts ko wahi pipeline se guzaro jo real Wazuh alerts ke liye hai."""
    res = service.load_demo(
        fresh=fresh,
        org_id=principal.org_id,
        actor=principal.actor_label,
        actor_id=principal.actor_id,
        actor_type=principal.kind,
    )
    db.audit(
        principal.actor_label,
        "siem_demo_loaded",
        "siem",
        None,
        {"count": len(res)},
        org_id=principal.org_id,
        actor_id=principal.actor_id,
        actor_type=principal.kind,
    )
    return {"label": "SYNTHETIC demo alerts", "results": res}
