"""SQLAlchemy 2.x multi-tenant repository layer (PostgreSQL + SQLite compatible)."""
from __future__ import annotations

import json
import re
import time
from typing import Any

from sqlalchemy import delete, func, or_, select, text, update

from app import cache as cache_mod
from app import config, database, logging_utils
from app.models_db import (
    Alert,
    ApiKey,
    AuditLog,
    Base,
    BlocklistEntry,
    Incident,
    IncidentApproval,
    IocEnrichmentHistory,
    Organization,
    RefreshToken,
    RequestLog,
    SiemAlert,
    User,
)

DEFAULT_ORG_ID = 1
DEFAULT_ORG_SLUG = "default"
DEFAULT_ORG_NAME = "Default Organization"


def _bind_positional_sql(sql: str, params: tuple | list) -> tuple[str, dict[str, Any]]:
    """Translate legacy SQLite '?' positional placeholders to SQLAlchemy ':pN' named binds."""
    if not params:
        return sql, {}
    out: list[str] = []
    idx = 0
    in_single = False
    i = 0
    while i < len(sql):
        ch = sql[i]
        if ch == "'":
            if in_single and i + 1 < len(sql) and sql[i + 1] == "'":
                out.append("''")
                i += 2
                continue
            in_single = not in_single
            out.append(ch)
        elif ch == "?" and not in_single and idx < len(params):
            out.append(f":p{idx}")
            idx += 1
        else:
            out.append(ch)
        i += 1
    binds = {f"p{k}": v for k, v in enumerate(params)}
    return "".join(out), binds


def ensure_default_organization(session=None) -> int:
    def _ensure(s) -> int:
        org = s.execute(select(Organization).where(Organization.slug == DEFAULT_ORG_SLUG)).scalar_one_or_none()
        if org is None:
            org = Organization(name=DEFAULT_ORG_NAME, slug=DEFAULT_ORG_SLUG, is_active=True, created_at=time.time())
            s.add(org)
            s.flush()
        return int(org.id)

    if session is not None:
        return _ensure(session)
    with database.session_scope() as s:
        return _ensure(s)


def init_db() -> None:
    """Initialize schema in dev/test and ensure default organization exists."""
    eng = database.get_engine()
    if config.should_auto_create_tables():
        Base.metadata.create_all(eng)
        if eng.dialect.name == "sqlite":
            # Backfill columns if opening a pre-Phase-1 SQLite DB file
            _sqlite_upgrade_existing(eng)
    try:
        ensure_default_organization()
    except Exception:
        # In production before `alembic upgrade head`, tables may not exist yet.
        if config.should_auto_create_tables():
            raise


def _sqlite_upgrade_existing(eng) -> None:
    alters = [
        ("requests", "org_id INTEGER NOT NULL DEFAULT 1"),
        ("requests", "response_action TEXT"),
        ("requests", "response_rules TEXT"),
        ("requests", "correlation_id VARCHAR(64)"),
        ("alerts", "org_id INTEGER NOT NULL DEFAULT 1"),
        ("alerts", "correlation_id VARCHAR(64)"),
        ("incidents", "org_id INTEGER NOT NULL DEFAULT 1"),
        ("incidents", "source TEXT DEFAULT 'llm'"),
        ("incidents", "details TEXT"),
        ("incidents", "correlation_id VARCHAR(64)"),
        ("siem_alerts", "org_id INTEGER NOT NULL DEFAULT 1"),
        ("siem_alerts", "correlation_id VARCHAR(64)"),
        ("audit_log", "org_id INTEGER DEFAULT 1"),
        ("audit_log", "actor_id VARCHAR(64)"),
        ("audit_log", "actor_type VARCHAR(32)"),
        ("audit_log", "action VARCHAR(64)"),
        ("audit_log", "resource_type VARCHAR(64)"),
        ("audit_log", "resource_id VARCHAR(64)"),
        ("audit_log", "result VARCHAR(32)"),
        ("audit_log", "correlation_id VARCHAR(64)"),
    ]
    with eng.begin() as conn:
        for table, col_def in alters:
            col_name = col_def.split()[0]
            cols = {r[1] for r in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()}
            if cols and col_name not in cols:
                conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col_def}"))


def fetch(sql: str, params=()) -> list[dict]:
    bound_sql, binds = _bind_positional_sql(sql, tuple(params))
    with database.session_scope() as s:
        res = s.execute(text(bound_sql), binds)
        return [dict(r) for r in res.mappings().all()]


def run(sql: str, params=()) -> int:
    bound_sql, binds = _bind_positional_sql(sql, tuple(params))
    with database.session_scope() as s:
        res = s.execute(text(bound_sql), binds)
        return int(res.lastrowid or 0)


def reset() -> None:
    """Testing helper: clear all tables and re-seed default organization."""
    with database.session_scope() as s:
        for model in (
            IncidentApproval,
            SiemAlert,
            Incident,
            Alert,
            RequestLog,
            BlocklistEntry,
            AuditLog,
            RefreshToken,
            ApiKey,
            User,
            Organization,
        ):
            s.execute(delete(model))
        s.flush()
        # Reset SQLite autoincrement sequences so IDs remain predictable across tests
        if database.get_engine().dialect.name == "sqlite":
            try:
                s.execute(text("DELETE FROM sqlite_sequence"))
            except Exception:
                pass
    ensure_default_organization()
    cache_mod.cache.reset()


# ---- organizations ----
def create_organization(name: str, slug: str) -> dict:
    slug_clean = re.sub(r"[^a-z0-9\-]", "-", slug.strip().lower()).strip("-")
    if not slug_clean:
        raise ValueError("Invalid organization slug")
    with database.session_scope() as s:
        org = Organization(name=name.strip(), slug=slug_clean, is_active=True, created_at=time.time())
        s.add(org)
        s.flush()
        return {"id": org.id, "name": org.name, "slug": org.slug, "is_active": org.is_active, "created_at": org.created_at}


def get_organization(org_id: int) -> dict | None:
    with database.session_scope() as s:
        org = s.get(Organization, org_id)
        if not org:
            return None
        return {"id": org.id, "name": org.name, "slug": org.slug, "is_active": org.is_active, "created_at": org.created_at}


def get_organization_by_slug(slug: str) -> dict | None:
    with database.session_scope() as s:
        org = s.execute(select(Organization).where(Organization.slug == slug.strip().lower())).scalar_one_or_none()
        if not org:
            return None
        return {"id": org.id, "name": org.name, "slug": org.slug, "is_active": org.is_active, "created_at": org.created_at}


def list_organizations() -> list[dict]:
    with database.session_scope() as s:
        rows = s.execute(select(Organization).order_by(Organization.id.asc())).scalars().all()
        return [{"id": o.id, "name": o.name, "slug": o.slug, "is_active": o.is_active, "created_at": o.created_at} for o in rows]


# ---- users & refresh tokens ----
def _user_dict(u: User, *, include_hash: bool = False) -> dict:
    d = {
        "id": u.id,
        "org_id": u.org_id,
        "email": u.email,
        "full_name": u.full_name,
        "role": u.role,
        "is_active": u.is_active,
        "created_at": u.created_at,
        "last_login_at": u.last_login_at,
    }
    if include_hash:
        d["password_hash"] = u.password_hash
    return d


def create_user(
    org_id: int,
    email: str,
    password_hash: str,
    role: str = "VIEWER",
    full_name: str = "",
    is_active: bool = True,
) -> dict:
    with database.session_scope() as s:
        u = User(
            org_id=org_id,
            email=email.strip().lower(),
            full_name=full_name.strip(),
            password_hash=password_hash,
            role=role,
            is_active=is_active,
            created_at=time.time(),
        )
        s.add(u)
        s.flush()
        return _user_dict(u)


def get_user(user_id: int, org_id: int | None = None, *, include_hash: bool = False) -> dict | None:
    with database.session_scope() as s:
        stmt = select(User).where(User.id == user_id)
        if org_id is not None:
            stmt = stmt.where(User.org_id == org_id)
        u = s.execute(stmt).scalar_one_or_none()
        return _user_dict(u, include_hash=include_hash) if u else None


def find_users_by_email(email: str, org_slug: str | None = None) -> list[dict]:
    norm = email.strip().lower()
    with database.session_scope() as s:
        stmt = (
            select(User, Organization)
            .join(Organization, User.org_id == Organization.id)
            .where(User.email == norm)
        )
        if org_slug:
            stmt = stmt.where(Organization.slug == org_slug.strip().lower())
        rows = s.execute(stmt).all()
        out = []
        for u, org in rows:
            d = _user_dict(u, include_hash=True)
            d["org_slug"] = org.slug
            d["org_name"] = org.name
            d["org_active"] = org.is_active
            out.append(d)
        return out


def list_users(org_id: int) -> list[dict]:
    with database.session_scope() as s:
        rows = s.execute(select(User).where(User.org_id == org_id).order_by(User.id.asc())).scalars().all()
        return [_user_dict(u) for u in rows]


def update_user_role(org_id: int, user_id: int, role: str | None = None, is_active: bool | None = None) -> dict | None:
    with database.session_scope() as s:
        u = s.execute(select(User).where(User.id == user_id, User.org_id == org_id)).scalar_one_or_none()
        if not u:
            return None
        if role is not None:
            u.role = role
        if is_active is not None:
            u.is_active = is_active
        s.flush()
        return _user_dict(u)


def touch_user_login(user_id: int) -> None:
    with database.session_scope() as s:
        s.execute(update(User).where(User.id == user_id).values(last_login_at=time.time()))


def store_refresh_token(org_id: int, user_id: int, token_hash: str, expires_at: float) -> int:
    with database.session_scope() as s:
        rt = RefreshToken(
            org_id=org_id,
            user_id=user_id,
            token_hash=token_hash,
            expires_at=expires_at,
            created_at=time.time(),
        )
        s.add(rt)
        s.flush()
        return int(rt.id)


def get_refresh_token(token_hash: str) -> dict | None:
    with database.session_scope() as s:
        rt = s.execute(select(RefreshToken).where(RefreshToken.token_hash == token_hash)).scalar_one_or_none()
        if not rt:
            return None
        return {
            "id": rt.id,
            "org_id": rt.org_id,
            "user_id": rt.user_id,
            "expires_at": rt.expires_at,
            "revoked_at": rt.revoked_at,
        }


def revoke_refresh_token(token_hash: str) -> bool:
    with database.session_scope() as s:
        res = s.execute(
            update(RefreshToken)
            .where(RefreshToken.token_hash == token_hash, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=time.time())
        )
        return bool(res.rowcount)


# ---- machine API keys ----
def _api_key_meta(k: ApiKey) -> dict:
    return {
        "id": k.id,
        "org_id": k.org_id,
        "name": k.name,
        "key_prefix": k.key_prefix,
        "scopes": list(k.scopes or []),
        "created_by": k.created_by,
        "created_at": k.created_at,
        "last_used_at": k.last_used_at,
        "expires_at": k.expires_at,
        "revoked_at": k.revoked_at,
        "revoked_by": k.revoked_by,
        "is_active": k.revoked_at is None and (k.expires_at is None or k.expires_at > time.time()),
    }


def create_api_key(
    org_id: int,
    name: str,
    key_prefix: str,
    key_hash: str,
    scopes: list[str],
    created_by: int | None = None,
    expires_at: float | None = None,
) -> dict:
    with database.session_scope() as s:
        row = ApiKey(
            org_id=org_id,
            name=name.strip(),
            key_prefix=key_prefix,
            key_hash=key_hash,
            scopes=sorted(set(scopes)),
            created_by=created_by,
            created_at=time.time(),
            expires_at=expires_at,
        )
        s.add(row)
        s.flush()
        return _api_key_meta(row)


def list_api_keys(org_id: int) -> list[dict]:
    with database.session_scope() as s:
        rows = s.execute(select(ApiKey).where(ApiKey.org_id == org_id).order_by(ApiKey.id.desc())).scalars().all()
        return [_api_key_meta(k) for k in rows]


def get_api_key(org_id: int, key_id: int) -> dict | None:
    with database.session_scope() as s:
        k = s.execute(select(ApiKey).where(ApiKey.id == key_id, ApiKey.org_id == org_id)).scalar_one_or_none()
        return _api_key_meta(k) if k else None


def find_api_key_by_hash(key_hash: str) -> dict | None:
    with database.session_scope() as s:
        row = s.execute(
            select(ApiKey, Organization)
            .join(Organization, ApiKey.org_id == Organization.id)
            .where(ApiKey.key_hash == key_hash)
        ).first()
        if not row:
            return None
        k, org = row
        d = _api_key_meta(k)
        d["key_hash"] = k.key_hash
        d["org_slug"] = org.slug
        d["org_active"] = org.is_active
        return d


def touch_api_key_used(key_id: int) -> None:
    with database.session_scope() as s:
        s.execute(update(ApiKey).where(ApiKey.id == key_id).values(last_used_at=time.time()))


def revoke_api_key(org_id: int, key_id: int, revoked_by: int | None = None) -> dict | None:
    with database.session_scope() as s:
        k = s.execute(select(ApiKey).where(ApiKey.id == key_id, ApiKey.org_id == org_id)).scalar_one_or_none()
        if not k:
            return None
        if k.revoked_at is None:
            k.revoked_at = time.time()
            k.revoked_by = revoked_by
            s.flush()
        return _api_key_meta(k)


# ---- requests ----
def _req_dict(r: RequestLog) -> dict:
    return {
        "id": r.id,
        "org_id": r.org_id,
        "ts": r.ts,
        "client_id": r.client_id,
        "model": r.model,
        "prompt_hash": r.prompt_hash,
        "prompt_chars": r.prompt_chars,
        "risk_score": r.risk_score,
        "action": r.action,
        "rules": r.rules,
        "latency_ms": r.latency_ms,
        "status_code": r.status_code,
        "total_tokens": r.total_tokens,
        "response_action": r.response_action,
        "response_rules": r.response_rules,
        "correlation_id": r.correlation_id,
    }


def log_request(**f) -> int:
    org_id = int(f.get("org_id") or DEFAULT_ORG_ID)
    corr = f.get("correlation_id") or logging_utils.get_correlation_id()
    with database.session_scope() as s:
        row = RequestLog(
            org_id=org_id,
            ts=float(f.get("ts") or time.time()),
            client_id=f.get("client_id"),
            model=f.get("model"),
            prompt_hash=f.get("prompt_hash"),
            prompt_chars=f.get("prompt_chars"),
            risk_score=f.get("risk_score"),
            action=f.get("action"),
            rules=",".join(f.get("rules", [])),
            latency_ms=f.get("latency_ms"),
            status_code=f.get("status_code"),
            total_tokens=f.get("total_tokens"),
            response_action=f.get("response_action"),
            response_rules=",".join(f.get("response_rules", [])),
            correlation_id=corr,
        )
        s.add(row)
        s.flush()
        return int(row.id)


def recent(limit: int = 50, org_id: int = DEFAULT_ORG_ID) -> list[dict]:
    with database.session_scope() as s:
        rows = (
            s.execute(
                select(RequestLog)
                .where(RequestLog.org_id == org_id)
                .order_by(RequestLog.id.desc())
                .limit(limit)
            )
            .scalars()
            .all()
        )
        return [_req_dict(r) for r in rows]


def count_recent(client_id: str, seconds: int, org_id: int = DEFAULT_ORG_ID) -> int:
    since = time.time() - seconds
    with database.session_scope() as s:
        val = s.execute(
            select(func.count(RequestLog.id)).where(
                RequestLog.org_id == org_id,
                RequestLog.client_id == client_id,
                RequestLog.ts >= since,
            )
        ).scalar_one()
        return int(val or 0)


def list_requests_since(since: float, org_id: int = DEFAULT_ORG_ID) -> list[dict]:
    with database.session_scope() as s:
        rows = (
            s.execute(
                select(RequestLog)
                .where(RequestLog.org_id == org_id, RequestLog.ts >= since)
                .order_by(RequestLog.ts.asc())
            )
            .scalars()
            .all()
        )
        return [_req_dict(r) for r in rows]


# ---- alerts ----
def _alert_dict(a: Alert) -> dict:
    return {
        "id": a.id,
        "org_id": a.org_id,
        "ts": a.ts,
        "client_id": a.client_id,
        "type": a.type,
        "severity": a.severity,
        "score": a.score,
        "title": a.title,
        "evidence": json.loads(a.evidence or "{}"),
        "status": a.status,
        "correlation_id": a.correlation_id,
    }


def add_alert(
    client_id,
    type_,
    severity,
    title,
    evidence,
    score=None,
    org_id: int = DEFAULT_ORG_ID,
    correlation_id: str | None = None,
) -> int:
    corr = correlation_id or logging_utils.get_correlation_id()
    with database.session_scope() as s:
        row = Alert(
            org_id=org_id,
            ts=time.time(),
            client_id=client_id,
            type=type_,
            severity=severity,
            score=score,
            title=title,
            evidence=json.dumps(evidence),
            status="new",
            correlation_id=corr,
        )
        s.add(row)
        s.flush()
        return int(row.id)


def get_alert(alert_id: int, org_id: int | None = None) -> dict | None:
    with database.session_scope() as s:
        stmt = select(Alert).where(Alert.id == alert_id)
        if org_id is not None:
            stmt = stmt.where(Alert.org_id == org_id)
        row = s.execute(stmt).scalar_one_or_none()
        return _alert_dict(row) if row else None


def list_alerts(status=None, limit=100, org_id: int = DEFAULT_ORG_ID) -> list[dict]:
    with database.session_scope() as s:
        stmt = select(Alert).where(Alert.org_id == org_id)
        if status:
            stmt = stmt.where(Alert.status == status)
        rows = s.execute(stmt.order_by(Alert.id.desc()).limit(limit)).scalars().all()
        return [_alert_dict(r) for r in rows]


def set_alert_status(alert_id: int, status: str, org_id: int | None = None) -> None:
    with database.session_scope() as s:
        stmt = update(Alert).where(Alert.id == alert_id)
        if org_id is not None:
            stmt = stmt.where(Alert.org_id == org_id)
        s.execute(stmt.values(status=status))


# ---- incidents & approvals ----
def _incident_dict(inc: Incident) -> dict:
    return {
        "id": inc.id,
        "org_id": inc.org_id,
        "ts": inc.ts,
        "alert_id": inc.alert_id,
        "client_id": inc.client_id,
        "severity": inc.severity,
        "title": inc.title,
        "report_md": inc.report_md,
        "mapping": json.loads(inc.mapping or "{}"),
        "actions": json.loads(inc.actions or "[]"),
        "status": inc.status,
        "decided_ts": inc.decided_ts,
        "decided_by": inc.decided_by,
        "source": inc.source or "llm",
        "details": json.loads(inc.details or "{}"),
        "correlation_id": inc.correlation_id,
    }


def add_incident(
    alert_id,
    client_id,
    severity,
    title,
    report_md,
    mapping,
    actions,
    details=None,
    source="llm",
    org_id: int = DEFAULT_ORG_ID,
    correlation_id: str | None = None,
) -> int:
    corr = correlation_id or logging_utils.get_correlation_id()
    with database.session_scope() as s:
        row = Incident(
            org_id=org_id,
            ts=time.time(),
            alert_id=alert_id,
            client_id=client_id,
            severity=severity,
            title=title,
            report_md=report_md,
            mapping=json.dumps(mapping),
            actions=json.dumps(actions),
            status="pending_approval",
            source=source,
            details=json.dumps(details or {}),
            correlation_id=corr,
        )
        s.add(row)
        s.flush()
        return int(row.id)


def get_incident(incident_id: int, org_id: int | None = None) -> dict | None:
    with database.session_scope() as s:
        stmt = select(Incident).where(Incident.id == incident_id)
        if org_id is not None:
            stmt = stmt.where(Incident.org_id == org_id)
        row = s.execute(stmt).scalar_one_or_none()
        return _incident_dict(row) if row else None


def find_incident_by_alert(alert_id: int, org_id: int | None = None) -> dict | None:
    with database.session_scope() as s:
        stmt = select(Incident).where(Incident.alert_id == alert_id)
        if org_id is not None:
            stmt = stmt.where(Incident.org_id == org_id)
        row = s.execute(stmt.limit(1)).scalar_one_or_none()
        return _incident_dict(row) if row else None


def list_incidents(limit=100, org_id: int = DEFAULT_ORG_ID) -> list[dict]:
    with database.session_scope() as s:
        rows = (
            s.execute(select(Incident).where(Incident.org_id == org_id).order_by(Incident.id.desc()).limit(limit))
            .scalars()
            .all()
        )
        return [_incident_dict(r) for r in rows]


def set_incident_status(incident_id: int, status: str, by: str = "analyst", org_id: int | None = None) -> None:
    with database.session_scope() as s:
        stmt = update(Incident).where(Incident.id == incident_id)
        if org_id is not None:
            stmt = stmt.where(Incident.org_id == org_id)
        s.execute(stmt.values(status=status, decided_ts=time.time(), decided_by=by))


def record_approval(
    org_id: int,
    incident_id: int,
    decision: str,
    approver_label: str,
    approver_user_id: int | None = None,
    executed_actions: list[str] | None = None,
    recommendation_only: list[str] | None = None,
    skipped_actions: list[str] | None = None,
    note: str | None = None,
    correlation_id: str | None = None,
) -> int:
    corr = correlation_id or logging_utils.get_correlation_id()
    with database.session_scope() as s:
        row = IncidentApproval(
            org_id=org_id,
            incident_id=incident_id,
            decision=decision,
            approver_user_id=approver_user_id,
            approver_label=approver_label,
            executed_actions=list(executed_actions or []),
            recommendation_only=list(recommendation_only or []),
            skipped_actions=list(skipped_actions or []),
            note=note,
            correlation_id=corr,
            created_at=time.time(),
        )
        s.add(row)
        s.flush()
        return int(row.id)


def list_approvals(org_id: int, incident_id: int | None = None) -> list[dict]:
    with database.session_scope() as s:
        stmt = select(IncidentApproval).where(IncidentApproval.org_id == org_id)
        if incident_id is not None:
            stmt = stmt.where(IncidentApproval.incident_id == incident_id)
        rows = s.execute(stmt.order_by(IncidentApproval.id.desc())).scalars().all()
        return [
            {
                "id": r.id,
                "org_id": r.org_id,
                "incident_id": r.incident_id,
                "decision": r.decision,
                "approver_user_id": r.approver_user_id,
                "approver_label": r.approver_label,
                "executed_actions": list(r.executed_actions or []),
                "recommendation_only": list(r.recommendation_only or []),
                "skipped_actions": list(r.skipped_actions or []),
                "note": r.note,
                "correlation_id": r.correlation_id,
                "created_at": r.created_at,
            }
            for r in rows
        ]


# ---- blocklist ----
def _block_dict(b: BlocklistEntry) -> dict:
    return {
        "org_id": b.org_id,
        "client_id": b.client_id,
        "kind": b.kind,
        "ts": b.ts,
        "until_ts": b.until_ts,
        "reason": b.reason,
    }


def add_block(
    client_id: str,
    kind: str,
    reason: str,
    ttl_sec: int | None = None,
    org_id: int = DEFAULT_ORG_ID,
) -> None:
    now = time.time()
    until = now + ttl_sec if ttl_sec else None
    with database.session_scope() as s:
        row = s.execute(
            select(BlocklistEntry).where(
                BlocklistEntry.org_id == org_id,
                BlocklistEntry.client_id == client_id,
                BlocklistEntry.kind == kind,
            )
        ).scalar_one_or_none()
        if row:
            row.ts = now
            row.until_ts = until
            row.reason = reason
        else:
            s.add(BlocklistEntry(org_id=org_id, client_id=client_id, kind=kind, ts=now, until_ts=until, reason=reason))
    cache_mod.cache.delete(org_id, f"blk:{client_id}")


def remove_block(client_id: str, org_id: int = DEFAULT_ORG_ID) -> None:
    with database.session_scope() as s:
        s.execute(delete(BlocklistEntry).where(BlocklistEntry.org_id == org_id, BlocklistEntry.client_id == client_id))
    cache_mod.cache.delete(org_id, f"blk:{client_id}")


def active_blocks(client_id: str, org_id: int = DEFAULT_ORG_ID) -> dict:
    now = time.time()
    cached = cache_mod.cache.get_json(org_id, f"blk:{client_id}")
    if isinstance(cached, dict):
        return {
            kind: row
            for kind, row in cached.items()
            if row.get("until_ts") is None or row["until_ts"] > now
        }
    with database.session_scope() as s:
        rows = (
            s.execute(
                select(BlocklistEntry).where(
                    BlocklistEntry.org_id == org_id,
                    BlocklistEntry.client_id == client_id,
                    or_(BlocklistEntry.until_ts.is_(None), BlocklistEntry.until_ts > now),
                )
            )
            .scalars()
            .all()
        )
        out = {r.kind: _block_dict(r) for r in rows}
    cache_mod.cache.set_json(org_id, f"blk:{client_id}", out, ttl_sec=15)
    return out


def list_blocks(org_id: int = DEFAULT_ORG_ID) -> list[dict]:
    now = time.time()
    with database.session_scope() as s:
        rows = (
            s.execute(
                select(BlocklistEntry)
                .where(
                    BlocklistEntry.org_id == org_id,
                    or_(BlocklistEntry.until_ts.is_(None), BlocklistEntry.until_ts > now),
                )
                .order_by(BlocklistEntry.ts.desc())
            )
            .scalars()
            .all()
        )
        return [_block_dict(r) for r in rows]


# ---- SIEM alerts ----
def _siem_dict(r: SiemAlert) -> dict:
    return {
        "id": r.id,
        "org_id": r.org_id,
        "ts": r.ts,
        "ingested_ts": r.ingested_ts,
        "last_seen_ts": r.last_seen_ts,
        "source": r.source,
        "external_id": r.external_id,
        "fingerprint": r.fingerprint,
        "dedupe_key": r.dedupe_key,
        "title": r.title,
        "description": r.description,
        "severity": r.severity,
        "risk_score": r.risk_score,
        "host": r.host,
        "source_ip": r.source_ip,
        "destination_ip": r.destination_ip,
        "username": r.username,
        "event_type": r.event_type,
        "mitre": json.loads(r.mitre or "[]"),
        "iocs": json.loads(r.iocs or "[]"),
        "metadata": json.loads(r.metadata_json or "{}"),
        "status": r.status,
        "occurrences": r.occurrences,
        "alert_id": r.alert_id,
        "incident_id": r.incident_id,
        "correlation_id": r.correlation_id,
    }


def add_siem_alert(
    a: dict,
    status: str = "new",
    org_id: int = DEFAULT_ORG_ID,
    correlation_id: str | None = None,
) -> int:
    now = time.time()
    corr = correlation_id or logging_utils.get_correlation_id()
    with database.session_scope() as s:
        row = SiemAlert(
            org_id=org_id,
            ts=a["timestamp"],
            ingested_ts=now,
            last_seen_ts=now,
            source=a["source"],
            external_id=a.get("external_alert_id"),
            fingerprint=a["fingerprint"],
            dedupe_key=a["dedupe_key"],
            title=a["title"],
            description=a["description"],
            severity=a["severity"],
            risk_score=a["risk_score"],
            host=a.get("host"),
            source_ip=a.get("source_ip"),
            destination_ip=a.get("destination_ip"),
            username=a.get("user"),
            event_type=a["event_type"],
            mitre=json.dumps(a["mitre_techniques"]),
            iocs=json.dumps(a["iocs"]),
            metadata_json=json.dumps(a["metadata"]),
            status=status,
            occurrences=1,
            correlation_id=corr,
        )
        s.add(row)
        s.flush()
        return int(row.id)


def get_siem_alert(siem_id: int, org_id: int | None = None) -> dict | None:
    with database.session_scope() as s:
        stmt = select(SiemAlert).where(SiemAlert.id == siem_id)
        if org_id is not None:
            stmt = stmt.where(SiemAlert.org_id == org_id)
        row = s.execute(stmt).scalar_one_or_none()
        return _siem_dict(row) if row else None


def list_siem_alerts(status=None, limit=200, org_id: int = DEFAULT_ORG_ID) -> list[dict]:
    with database.session_scope() as s:
        stmt = select(SiemAlert).where(SiemAlert.org_id == org_id)
        if status:
            stmt = stmt.where(SiemAlert.status == status)
        rows = s.execute(stmt.order_by(SiemAlert.id.desc()).limit(limit)).scalars().all()
        return [_siem_dict(r) for r in rows]


def update_siem_alert(siem_id: int, org_id: int | None = None, **fields) -> None:
    allowed = {"status", "alert_id", "incident_id"}
    bad = set(fields) - allowed
    if bad:
        raise ValueError(f"cannot update {bad}")
    if not fields:
        return
    with database.session_scope() as s:
        stmt = update(SiemAlert).where(SiemAlert.id == siem_id)
        if org_id is not None:
            stmt = stmt.where(SiemAlert.org_id == org_id)
        s.execute(stmt.values(**fields))


def find_siem_duplicate(
    fingerprint: str,
    dedupe_key: str,
    window_sec: int,
    org_id: int = DEFAULT_ORG_ID,
) -> dict | None:
    with database.session_scope() as s:
        row = s.execute(
            select(SiemAlert)
            .where(SiemAlert.org_id == org_id, SiemAlert.fingerprint == fingerprint)
            .limit(1)
        ).scalar_one_or_none()
        if row is None and window_sec > 0:
            row = s.execute(
                select(SiemAlert)
                .where(
                    SiemAlert.org_id == org_id,
                    SiemAlert.dedupe_key == dedupe_key,
                    SiemAlert.last_seen_ts >= time.time() - window_sec,
                )
                .order_by(SiemAlert.id.desc())
                .limit(1)
            ).scalar_one_or_none()
        return _siem_dict(row) if row else None


# ---------------- IOC enrichment history ----------------
def record_ioc_enrichment(
    org_id: int,
    ioc_type: str,
    ioc_value: str,
    provider: str,
    verdict: str | None,
    score: float | None,
    tags: list[str],
    note: str | None,
    enriched_at: float | None = None,
) -> int:
    """Persist one enrichment result to history (append-only, immutable).

    Safe operational data only — no API keys, secrets, or PII.
    """
    ts = enriched_at if enriched_at is not None else time.time()
    with database.session_scope() as s:
        row = IocEnrichmentHistory(
            org_id=org_id,
            ioc_type=ioc_type,
            ioc_value=ioc_value,
            provider=provider,
            verdict=verdict,
            score=score,
            tags=list(tags or []),
            note=note,
            enriched_at=ts,
        )
        s.add(row)
        s.flush()
        return int(row.id)


def list_ioc_enrichment_history(
    org_id: int,
    ioc_type: str | None = None,
    ioc_value: str | None = None,
    provider: str | None = None,
    limit: int = 50,
) -> list[dict]:
    """Query enrichment history for a tenant, optionally filtered by IOC/provider."""
    with database.session_scope() as s:
        stmt = select(IocEnrichmentHistory).where(IocEnrichmentHistory.org_id == org_id)
        if ioc_type:
            stmt = stmt.where(IocEnrichmentHistory.ioc_type == ioc_type)
        if ioc_value:
            stmt = stmt.where(IocEnrichmentHistory.ioc_value == ioc_value)
        if provider:
            stmt = stmt.where(IocEnrichmentHistory.provider == provider)
        stmt = stmt.order_by(IocEnrichmentHistory.enriched_at.desc()).limit(limit)
        rows = s.execute(stmt).scalars().all()
        return [
            {
                "id": r.id,
                "org_id": r.org_id,
                "ioc_type": r.ioc_type,
                "ioc_value": r.ioc_value,
                "provider": r.provider,
                "verdict": r.verdict,
                "score": r.score,
                "tags": list(r.tags or []),
                "note": r.note,
                "enriched_at": r.enriched_at,
            }
            for r in rows
        ]


def bump_siem_occurrence(siem_id: int, org_id: int | None = None) -> int:
    with database.session_scope() as s:
        stmt = update(SiemAlert).where(SiemAlert.id == siem_id)
        if org_id is not None:
            stmt = stmt.where(SiemAlert.org_id == org_id)
        s.execute(stmt.values(occurrences=SiemAlert.occurrences + 1, last_seen_ts=time.time()))
        s.flush()
        row = s.execute(select(SiemAlert.occurrences).where(SiemAlert.id == siem_id)).scalar_one()
        return int(row)


# ---- append-oriented audit trail ----
def audit(
    actor: str,
    event: str,
    ref_type: str | None = None,
    ref_id=None,
    detail: dict | None = None,
    *,
    org_id: int | None = DEFAULT_ORG_ID,
    actor_id: str | None = None,
    actor_type: str | None = None,
    action: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    result: str = "success",
    correlation_id: str | None = None,
) -> int:
    corr = correlation_id or logging_utils.get_correlation_id()
    sanitized_detail = logging_utils.sanitize_data(detail or {})
    res_type = resource_type or ref_type
    res_id = resource_id if resource_id is not None else (None if ref_id is None else str(ref_id))
    with database.session_scope() as s:
        row = AuditLog(
            org_id=org_id,
            ts=time.time(),
            actor=actor,
            actor_id=actor_id,
            actor_type=actor_type,
            event=event,
            action=action or event,
            ref_type=ref_type,
            ref_id=None if ref_id is None else str(ref_id),
            resource_type=res_type,
            resource_id=res_id,
            result=result,
            correlation_id=corr,
            detail=json.dumps(sanitized_detail, default=str),
        )
        s.add(row)
        s.flush()
        return int(row.id)


def list_audit(
    limit: int = 200,
    ref_type: str | None = None,
    ref_id=None,
    org_id: int | None = DEFAULT_ORG_ID,
) -> list[dict]:
    with database.session_scope() as s:
        stmt = select(AuditLog)
        if org_id is not None:
            stmt = stmt.where(AuditLog.org_id == org_id)
        if ref_type:
            stmt = stmt.where(AuditLog.ref_type == ref_type)
        if ref_id is not None:
            stmt = stmt.where(AuditLog.ref_id == str(ref_id))
        rows = s.execute(stmt.order_by(AuditLog.id.desc()).limit(limit)).scalars().all()
        return [
            {
                "id": r.id,
                "org_id": r.org_id,
                "ts": r.ts,
                "actor": r.actor,
                "actor_id": r.actor_id,
                "actor_type": r.actor_type,
                "event": r.event,
                "action": r.action or r.event,
                "ref_type": r.ref_type,
                "ref_id": r.ref_id,
                "resource_type": r.resource_type or r.ref_type,
                "resource_id": r.resource_id or r.ref_id,
                "result": r.result or "success",
                "correlation_id": r.correlation_id,
                "detail": json.loads(r.detail or "{}"),
            }
            for r in rows
        ]
