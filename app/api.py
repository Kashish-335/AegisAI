"""Dashboard / SOC admin API (/api/*) with JWT/RBAC and tenant isolation."""
from __future__ import annotations

import statistics
import time
from collections import Counter, defaultdict

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import case, func, select

from app import anomaly, database, db, risk
from app.agent import actions, analyst
from app.auth import deps as auth_deps
from app.models_db import RequestLog

router = APIRouter(prefix="/api")

_READ_ROLES = auth_deps.require_roles("ADMIN", "SOC_ANALYST", "VIEWER")
_ANALYST_ROLES = auth_deps.require_roles("ADMIN", "SOC_ANALYST")
_ADMIN_ONLY = auth_deps.require_roles("ADMIN")


@router.get("/stats")
def stats(hours: int = 24, principal: auth_deps.Principal = Depends(_READ_ROLES)):
    hours = max(1, min(hours, 24 * 30))
    now = time.time()
    since = now - hours * 3600
    with database.session_scope() as s:
        rows = (
            s.execute(
                select(
                    RequestLog.ts,
                    RequestLog.action,
                    RequestLog.rules,
                    RequestLog.response_rules,
                    RequestLog.latency_ms,
                    RequestLog.client_id,
                )
                .where(RequestLog.org_id == principal.org_id, RequestLog.ts >= since)
                .order_by(RequestLog.ts.asc())
            )
            .mappings()
            .all()
        )
    bucket = max(60, int(hours * 3600 / 48))
    series = defaultdict(lambda: {"allow": 0, "block": 0, "redact": 0, "throttle": 0})
    rules, lat = Counter(), []
    for r in rows:
        b = int(r["ts"] // bucket) * bucket
        series[b][r["action"] if r["action"] in series[b] else "allow"] += 1
        for x in ((r["rules"] or "") + "," + (r["response_rules"] or "")).split(","):
            if x and x not in ("client_blocklisted", "rate_limited", "client_risk_throttle"):
                rules["ml" if x.startswith("ml:") else x] += 1
        if r["latency_ms"] is not None and r["action"] != "throttle":
            lat.append(r["latency_ms"])
    lat.sort()
    acts = Counter(r["action"] for r in rows)
    return {
        "hours": hours,
        "totals": {
            "requests": len(rows),
            "blocked": acts["block"],
            "redacted": acts["redact"],
            "throttled": acts["throttle"],
            "clients": len({r["client_id"] for r in rows}),
            "p50_ms": round(statistics.median(lat), 2) if lat else 0,
            "p95_ms": round(lat[int(0.95 * (len(lat) - 1))], 2) if lat else 0,
            "open_alerts": len(db.list_alerts("new", org_id=principal.org_id))
            + len(db.list_alerts("investigated", org_id=principal.org_id)),
            "pending_incidents": sum(
                i["status"] == "pending_approval" for i in db.list_incidents(org_id=principal.org_id)
            ),
        },
        "series": [{"t": t, **v} for t, v in sorted(series.items())],
        "top_rules": [{"rule": k, "count": v} for k, v in rules.most_common(8)],
    }


@router.get("/logs")
def logs(limit: int = 100, principal: auth_deps.Principal = Depends(_READ_ROLES)):
    return db.recent(min(limit, 500), org_id=principal.org_id)


@router.get("/clients")
def clients(hours: int = 24, principal: auth_deps.Principal = Depends(_READ_ROLES)):
    since = time.time() - hours * 3600
    blocks_expr = func.sum(case((RequestLog.action == "block", 1), else_=0)).label("blocks")
    n_expr = func.count(RequestLog.id).label("n")
    with database.session_scope() as s:
        rows = (
            s.execute(
                select(RequestLog.client_id, n_expr, blocks_expr)
                .where(RequestLog.org_id == principal.org_id, RequestLog.ts >= since)
                .group_by(RequestLog.client_id)
                .order_by(blocks_expr.desc(), n_expr.desc())
                .limit(50)
            )
            .mappings()
            .all()
        )
    return [
        {
            "client_id": r["client_id"],
            "n": int(r["n"] or 0),
            "blocks": int(r["blocks"] or 0),
            "risk": risk.client_risk(r["client_id"], org_id=principal.org_id)["score"],
        }
        for r in rows
    ]


@router.get("/alerts")
def list_alerts(status: str | None = None, principal: auth_deps.Principal = Depends(_READ_ROLES)):
    return db.list_alerts(status, org_id=principal.org_id)


@router.post("/alerts/{alert_id}/investigate")
def investigate(alert_id: int, principal: auth_deps.Principal = Depends(_ANALYST_ROLES)):
    iid = analyst.investigate_alert(alert_id, org_id=principal.org_id)
    if iid is None:
        raise HTTPException(404, "alert not found")
    return {"incident_id": iid}


@router.get("/incidents")
def incidents(principal: auth_deps.Principal = Depends(_READ_ROLES)):
    return db.list_incidents(org_id=principal.org_id)


@router.get("/incidents/{incident_id}")
def incident(incident_id: int, principal: auth_deps.Principal = Depends(_READ_ROLES)):
    inc = db.get_incident(incident_id, org_id=principal.org_id)
    if not inc:
        raise HTTPException(404, "incident not found")
    return inc


@router.get("/incidents/{incident_id}/approvals")
def incident_approvals(incident_id: int, principal: auth_deps.Principal = Depends(_READ_ROLES)):
    inc = db.get_incident(incident_id, org_id=principal.org_id)
    if not inc:
        raise HTTPException(404, "incident not found")
    return db.list_approvals(principal.org_id, incident_id=incident_id)


@router.post("/incidents/{incident_id}/approve")
def approve(
    incident_id: int,
    body: dict | None = None,
    principal: auth_deps.Principal = Depends(_ANALYST_ROLES),
):
    approver = principal.email if principal.kind == "user" else ((body or {}).get("approver") or principal.actor_label)
    try:
        return actions.execute_incident(
            incident_id,
            approver,
            org_id=principal.org_id,
            approver_user_id=principal.user_id,
            actor_id=principal.actor_id,
            actor_type=principal.kind,
        )
    except KeyError:
        raise HTTPException(404, "incident not found")
    except ValueError as e:
        raise HTTPException(409, str(e))


@router.post("/incidents/{incident_id}/reject")
def reject(
    incident_id: int,
    body: dict | None = None,
    principal: auth_deps.Principal = Depends(_ANALYST_ROLES),
):
    approver = principal.email if principal.kind == "user" else ((body or {}).get("approver") or principal.actor_label)
    try:
        actions.reject_incident(
            incident_id,
            approver,
            org_id=principal.org_id,
            approver_user_id=principal.user_id,
            actor_id=principal.actor_id,
            actor_type=principal.kind,
        )
    except KeyError:
        raise HTTPException(404, "incident not found")
    except ValueError as e:
        raise HTTPException(409, str(e))
    return {"status": "rejected"}


@router.post("/anomaly/run")
def run_anomaly(
    min_history: int = 30,
    contamination: float = 0.01,
    principal: auth_deps.Principal = Depends(_ANALYST_ROLES),
):
    res = anomaly.run_and_alert(org_id=principal.org_id, min_history=min_history, contamination=contamination)
    db.audit(
        principal.actor_label,
        "anomaly_scan_run",
        "anomaly",
        None,
        {"windows": res["windows"], "flagged": len(res["flagged"]), "new_alerts": len(res["new_alerts"])},
        org_id=principal.org_id,
        actor_id=principal.actor_id,
        actor_type=principal.kind,
    )
    return {
        "status": res["status"],
        "windows": res["windows"],
        "flagged": len(res["flagged"]),
        "new_alerts": res["new_alerts"],
    }


@router.get("/blocklist")
def blocklist(principal: auth_deps.Principal = Depends(_READ_ROLES)):
    return db.list_blocks(org_id=principal.org_id)


@router.get("/audit")
def audit_log(
    limit: int = 200,
    ref_type: str | None = None,
    ref_id: str | None = None,
    principal: auth_deps.Principal = Depends(_READ_ROLES),
):
    return db.list_audit(min(limit, 1000), ref_type, ref_id, org_id=principal.org_id)


@router.delete("/blocklist/{client_id}")
def unblock(client_id: str, principal: auth_deps.Principal = Depends(_ADMIN_ONLY)):
    db.remove_block(client_id, org_id=principal.org_id)
    db.audit(
        principal.actor_label,
        "blocklist_removed",
        "client",
        client_id,
        {},
        org_id=principal.org_id,
        actor_id=principal.actor_id,
        actor_type=principal.kind,
    )
    return {"status": "removed"}
