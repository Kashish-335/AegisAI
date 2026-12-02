"""Week 4: alert generation. Dedupe: same client + same type 10 min mein dobara alert nahi."""
from __future__ import annotations

import time

from sqlalchemy import func, select

from app import database, db
from app.models_db import Alert, RequestLog


def raise_alert(
    client_id,
    type_,
    severity,
    title,
    evidence,
    score=None,
    dedupe_sec=600,
    org_id: int = db.DEFAULT_ORG_ID,
    correlation_id: str | None = None,
):
    since = time.time() - dedupe_sec
    with database.session_scope() as s:
        dup = s.execute(
            select(Alert.id)
            .where(
                Alert.org_id == org_id,
                Alert.client_id == client_id,
                Alert.type == type_,
                Alert.ts >= since,
            )
            .limit(1)
        ).scalar_one_or_none()
    if dup is not None:
        return None
    return db.add_alert(client_id, type_, severity, title, evidence, score, org_id=org_id, correlation_id=correlation_id)


def on_events(
    client_id: str,
    request_id: int,
    verdict,
    resp_events: list[dict],
    org_id: int = db.DEFAULT_ORG_ID,
    correlation_id: str | None = None,
) -> list[int]:
    """Har request ke baad call hota hai. Naye alert ids return karta hai."""
    new = []
    if verdict.action == "block":
        since = time.time() - 600
        with database.session_scope() as s:
            n = int(
                s.execute(
                    select(func.count(RequestLog.id)).where(
                        RequestLog.org_id == org_id,
                        RequestLog.client_id == client_id,
                        RequestLog.action == "block",
                        RequestLog.ts >= since,
                    )
                ).scalar_one()
                or 0
            )
        if n >= 3:
            a = raise_alert(
                client_id,
                "repeated_attack_attempts",
                "high",
                f"{n} blocked attack attempts in 10 min",
                {"blocks_10min": n, "rules": verdict.rules, "request_id": request_id},
                score=verdict.risk_score,
                org_id=org_id,
                correlation_id=correlation_id,
            )
            new.append(a)
    for ev in resp_events:
        if ev["type"] == "sensitive_data_in_output":
            leak = "out:system_prompt_leak" in ev["rules"]
            a = raise_alert(
                client_id,
                "sensitive_data_in_output",
                "critical" if leak else "high",
                "System prompt leaked in model output" if leak else "Secrets/PII found in model output",
                {"rules": ev["rules"], "request_id": request_id},
                org_id=org_id,
                correlation_id=correlation_id,
            )
            new.append(a)
        elif ev["type"] == "tool_policy_violation":
            sev = "high" if ev["rule"] in ("risk_tier", "secret_in_args") or ev["sensitivity"] == "high" else "medium"
            a = raise_alert(
                client_id,
                "tool_policy_violation",
                sev,
                f"Tool call denied: {ev['tool']} ({ev['rule']})",
                {
                    "tool": ev["tool"],
                    "rule": ev["rule"],
                    "reason": ev["reason"],
                    "request_id": request_id,
                    "rules": [f"tool_denied:{ev['tool']}:{ev['rule']}"],
                },
                org_id=org_id,
                correlation_id=correlation_id,
            )
            new.append(a)
    return [a for a in new if a]
