"""SIEM ingestion pipeline:
raw alert -> parse/normalize -> dedupe -> IOC enrichment -> risk/severity -> store -> (risk >= threshold) alert + incident."""
from __future__ import annotations

import copy
import inspect
import json
import pathlib
import time
import uuid
from datetime import datetime, timezone

from app import config, db, logging_utils
from app.siem import enrichment, normalizer, wazuh
from app.siem.models import SecurityAlert, SiemValidationError

FIXTURE_PATH = pathlib.Path(__file__).parent / "fixtures" / "wazuh_demo_alerts.json"


def process_alert(
    alert: SecurityAlert,
    actor: str = "siem-ingest",
    *,
    org_id: int = db.DEFAULT_ORG_ID,
    actor_id: str | None = None,
    actor_type: str = "api_key",
    correlation_id: str | None = None,
) -> dict:
    corr = correlation_id or logging_utils.get_correlation_id()
    dup = db.find_siem_duplicate(alert.fingerprint, alert.dedupe_key, config.SIEM_DEDUPE_SEC, org_id=org_id)
    if dup:
        n = db.bump_siem_occurrence(dup["id"], org_id=org_id)
        db.audit(
            actor,
            "siem_alert_duplicate",
            "siem_alert",
            dup["id"],
            {"occurrences": n},
            org_id=org_id,
            actor_id=actor_id,
            actor_type=actor_type,
            correlation_id=corr,
        )
        return {"status": "duplicate", "siem_alert_id": dup["id"], "occurrences": n, "incident_id": dup["incident_id"]}

    alert.iocs = enrichment.enrich_iocs(alert.iocs, org_id=org_id)
    base = alert.risk_score
    ioc_boost = enrichment.risk_boost(alert.iocs)
    freq_boost = 0.05 if (alert.metadata.get("firedtimes") or 0) >= 5 else 0.0
    alert.risk_score = round(min(1.0, base + ioc_boost + freq_boost), 3)
    alert.severity = normalizer.severity_from_risk(alert.risk_score)
    alert.metadata["risk_breakdown"] = {
        "wazuh_level_risk": base,
        "enrichment_boost": ioc_boost,
        "frequency_boost": freq_boost,
    }
    sid = db.add_siem_alert(alert.model_dump(), "new", org_id=org_id, correlation_id=corr)
    db.audit(
        actor,
        "siem_alert_ingested",
        "siem_alert",
        sid,
        {
            "source": alert.source,
            "rule_id": alert.metadata.get("rule_id"),
            "severity": alert.severity,
            "risk_score": alert.risk_score,
            "synthetic": alert.metadata.get("synthetic", False),
        },
        org_id=org_id,
        actor_id=actor_id,
        actor_type=actor_type,
        correlation_id=corr,
    )

    result = {
        "status": "accepted",
        "siem_alert_id": sid,
        "severity": alert.severity,
        "risk_score": alert.risk_score,
        "incident_id": None,
    }
    if alert.risk_score >= config.SIEM_INCIDENT_THRESHOLD:
        result["incident_id"] = open_incident(sid, org_id=org_id, correlation_id=corr)
    else:
        db.update_siem_alert(sid, org_id=org_id, status="low_risk")
        result["status"] = "stored_low_risk"
    return result


def open_incident(siem_id: int, org_id: int | None = None, correlation_id: str | None = None) -> int | None:
    """SIEM alert ke liye AegisAI alert + agentic triage incident banao (idempotent)."""
    from app.agent import analyst

    s = db.get_siem_alert(siem_id, org_id=org_id)
    if not s:
        return None
    eff_org = s["org_id"]
    if s["incident_id"]:
        return s["incident_id"]
    corr = correlation_id or s.get("correlation_id") or logging_utils.get_correlation_id()
    aid = s["alert_id"] or db.add_alert(
        s["host"] or s["source_ip"] or "unknown-host",
        "siem_alert",
        s["severity"],
        s["title"],
        {"siem_alert_id": siem_id, "source": s["source"], "rules": [f"siem:{s['event_type']}"]},
        s["risk_score"],
        org_id=eff_org,
        correlation_id=corr,
    )
    iid = analyst.investigate_alert(aid, org_id=eff_org, correlation_id=corr)
    db.update_siem_alert(siem_id, org_id=eff_org, alert_id=aid, incident_id=iid, status="incident_open")
    return iid


def ingest_wazuh(
    raw,
    demo: bool = False,
    actor: str = "wazuh-ingest",
    *,
    org_id: int = db.DEFAULT_ORG_ID,
    actor_id: str | None = None,
    actor_type: str = "api_key",
    correlation_id: str | None = None,
) -> dict:
    corr = correlation_id or logging_utils.get_correlation_id()
    try:
        alert = wazuh.parse_wazuh_alert(raw, demo=demo)
    except SiemValidationError as e:
        db.audit(
            actor,
            "siem_alert_rejected",
            None,
            None,
            {"error": str(e)},
            org_id=org_id,
            actor_id=actor_id,
            actor_type=actor_type,
            result="rejected",
            correlation_id=corr,
        )
        return {"status": "rejected", "error": str(e)}
    if "org_id" in inspect.signature(process_alert).parameters:
        return process_alert(
            alert,
            actor,
            org_id=org_id,
            actor_id=actor_id,
            actor_type=actor_type,
            correlation_id=corr,
        )
    return process_alert(alert, actor)


def ingest_many(
    items: list,
    demo: bool = False,
    actor: str = "wazuh-ingest",
    *,
    org_id: int = db.DEFAULT_ORG_ID,
    actor_id: str | None = None,
    actor_type: str = "api_key",
    correlation_id: str | None = None,
) -> list[dict]:
    return [
        ingest_wazuh(
            it,
            demo,
            actor,
            org_id=org_id,
            actor_id=actor_id,
            actor_type=actor_type,
            correlation_id=correlation_id,
        )
        for it in items
    ]


# ---------------- demo fixtures ----------------
def load_fixtures() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))["scenarios"]


def fresh_copy(raw: dict) -> dict:
    """Fixture ko naya id + abhi ka timestamp do, taaki baar-baar inject karne par 'duplicate' na ho (id ke hisaab se)."""
    r = copy.deepcopy(raw)
    r["id"] = f"{int(time.time())}.{uuid.uuid4().hex[:8]}"
    r["timestamp"] = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000+0000")
    return r


def load_demo(
    fresh: bool = True,
    scenarios: list[str] | None = None,
    *,
    org_id: int = db.DEFAULT_ORG_ID,
    actor: str = "demo-loader",
    actor_id: str | None = None,
    actor_type: str = "user",
) -> list[dict]:
    """Demo alerts wahi pipeline se guzarte hain jo real Wazuh alerts ke liye hai (demo=True sirf label lagata hai)."""
    fx = load_fixtures()
    out = []
    for name, raw in fx.items():
        if scenarios and name not in scenarios:
            continue
        res = ingest_wazuh(
            fresh_copy(raw) if fresh else raw,
            demo=True,
            actor=actor,
            org_id=org_id,
            actor_id=actor_id,
            actor_type=actor_type,
        )
        out.append({"scenario": name, **res})
    return out
