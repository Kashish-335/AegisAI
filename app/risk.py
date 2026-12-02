"""Per-client rolling risk score (0-1). Gateway aur tool-policy dono isse dynamic restrictions lagate hain."""
from __future__ import annotations

import time

from sqlalchemy import select

from app import config, database, db
from app.models_db import RequestLog


def client_risk(client_id: str, window_sec: int | None = None, org_id: int = db.DEFAULT_ORG_ID) -> dict:
    since = time.time() - (window_sec or config.RISK_WINDOW_SEC)
    with database.session_scope() as s:
        rows = s.execute(
            select(RequestLog.risk_score, RequestLog.action)
            .where(
                RequestLog.org_id == org_id,
                RequestLog.client_id == client_id,
                RequestLog.ts >= since,
                RequestLog.action != "throttle",
            )
            .order_by(RequestLog.ts.asc())
            .limit(100)
        ).all()
    if not rows:
        return {"score": 0.0, "requests": 0, "blocks": 0}
    ewma = rows[0][0] or 0.0
    for risk_val, _ in rows[1:]:
        ewma = 0.5 * ewma + 0.5 * (risk_val or 0.0)     # recent requests zyada weight
    blocks = sum(1 for _, act in rows if act == "block")
    score = min(1.0, 0.5 * ewma + 0.5 * min(1.0, blocks / 3))
    return {"score": round(score, 3), "requests": len(rows), "blocks": blocks}
