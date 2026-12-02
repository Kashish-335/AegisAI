"""Human approval ke baad hi remediation execute hota hai. Sirf safe, allowlisted actions chalte hain."""
from __future__ import annotations

import ipaddress

from app import db

BLOCK_TTL = 24 * 3600
RATE_TTL = 3600
# Defense-in-depth: incident data mein koi action 'executable' mark ho, tab bhi yahi allowlist chalti hai.
# host isolation / account disable / firewall change jaise actions yahan NAHI hain (recommendation-only).
EXECUTABLE_ACTIONS = {"block_client", "rate_limit_client"}


def _safe_client_id(cid) -> bool:
    if not isinstance(cid, str) or not cid or len(cid) > 64:
        return False
    try:
        ip = ipaddress.ip_address(cid)
        return not (ip.is_loopback or ip.is_unspecified or ip.is_multicast)
    except ValueError:
        return True                      # non-IP client id (e.g. X-User-Id)


def execute_incident(
    incident_id: int,
    approver: str = "analyst",
    *,
    org_id: int | None = None,
    approver_user_id: int | None = None,
    actor_id: str | None = None,
    actor_type: str = "user",
) -> dict:
    inc = db.get_incident(incident_id, org_id=org_id)
    if not inc:
        raise KeyError("incident not found")
    eff_org = inc["org_id"]
    if inc["status"] != "pending_approval":
        raise ValueError(f"incident already {inc['status']}")
    done, acknowledged, skipped = [], [], []
    for a in inc["actions"]:
        name = a.get("action")
        if name in EXECUTABLE_ACTIONS and a.get("executable") is True:
            cid = (a.get("params") or {}).get("client_id")
            if not _safe_client_id(cid):
                skipped.append(name)
                db.audit(
                    approver, "action_skipped_unsafe_target", "incident", incident_id,
                    {"action": name}, org_id=eff_org, actor_id=actor_id, actor_type=actor_type,
                    result="skipped",
                )
                continue
            if name == "block_client":
                db.add_block(cid, "block", f"incident #{incident_id}", BLOCK_TTL, org_id=eff_org)
            else:
                db.add_block(cid, "rate_limit", f"incident #{incident_id}", RATE_TTL, org_id=eff_org)
            done.append(name)
            db.audit(
                approver, "action_executed", "incident", incident_id,
                {"action": name, "client_id": cid}, org_id=eff_org, actor_id=actor_id, actor_type=actor_type,
            )
        else:
            acknowledged.append(name)
            db.audit(
                approver, "recommendation_acknowledged", "incident", incident_id,
                {"action": name, "executed": False, "note": "recommendation only; AegisAI did not execute it"},
                org_id=eff_org, actor_id=actor_id, actor_type=actor_type,
            )
    db.set_incident_status(incident_id, "executed", approver, org_id=eff_org)
    db.record_approval(
        eff_org, incident_id, "approved", approver,
        approver_user_id=approver_user_id,
        executed_actions=done,
        recommendation_only=acknowledged,
        skipped_actions=skipped,
    )
    db.audit(
        approver, "incident_approved", "incident", incident_id,
        {"executed": done, "recommendation_only": acknowledged},
        org_id=eff_org, actor_id=actor_id, actor_type=actor_type,
    )
    return {"executed": done, "recommendation_only": acknowledged, "skipped": skipped}


def reject_incident(
    incident_id: int,
    approver: str = "analyst",
    *,
    org_id: int | None = None,
    approver_user_id: int | None = None,
    actor_id: str | None = None,
    actor_type: str = "user",
) -> None:
    inc = db.get_incident(incident_id, org_id=org_id)
    if not inc:
        raise KeyError("incident not found")
    eff_org = inc["org_id"]
    if inc["status"] != "pending_approval":
        raise ValueError(f"incident already {inc['status']}")
    db.set_incident_status(incident_id, "rejected", approver, org_id=eff_org)
    db.record_approval(eff_org, incident_id, "rejected", approver, approver_user_id=approver_user_id)
    db.audit(
        approver, "incident_rejected", "incident", incident_id, {},
        org_id=eff_org, actor_id=actor_id, actor_type=actor_type,
    )
