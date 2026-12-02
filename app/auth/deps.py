"""FastAPI authentication, RBAC, and API-key scope dependencies."""
from __future__ import annotations

import hmac
import time
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException

from app import config, db, logging_utils
from app.auth import security


@dataclass(frozen=True)
class Principal:
    kind: str  # user | api_key | legacy_key | dev_anonymous
    org_id: int
    org_slug: str
    role: str | None = None
    user_id: int | None = None
    email: str | None = None
    api_key_id: int | None = None
    scopes: frozenset[str] = frozenset()
    actor_label: str = "anonymous"
    actor_id: str | None = None


def _extract_bearer(authorization: str | None) -> tuple[bool, str | None]:
    if not authorization:
        return False, None
    parts = authorization.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer" or not parts[1].strip():
        return True, None
    return True, parts[1].strip()


def _authenticate_jwt(token: str) -> Principal:
    try:
        claims = security.decode_jwt(token, expected_type="access")
        user_id = int(claims["sub"])
        org_id = int(claims["org_id"])
    except Exception:
        raise HTTPException(401, "Invalid or expired token")
    user = db.get_user(user_id, org_id=org_id)
    org = db.get_organization(org_id)
    if not user or not user["is_active"] or not org or not org["is_active"]:
        raise HTTPException(401, "Account or organization inactive")
    logging_utils.set_log_org_id(org_id)
    return Principal(
        kind="user",
        org_id=org_id,
        org_slug=org["slug"],
        role=user["role"],
        user_id=user["id"],
        email=user["email"],
        actor_label=user["email"],
        actor_id=str(user["id"]),
    )


def _authenticate_api_key(raw_key: str, required_scope: str) -> Principal:
    key_hash = security.hash_secret_token(raw_key)
    record = db.find_api_key_by_hash(key_hash)
    if not record:
        raise HTTPException(401, "Invalid API key")
    if record["revoked_at"] is not None:
        raise HTTPException(401, "API key has been revoked")
    if record["expires_at"] is not None and record["expires_at"] <= time.time():
        raise HTTPException(401, "API key has expired")
    if not record["org_active"]:
        raise HTTPException(401, "Organization is inactive")
    scopes = frozenset(record["scopes"])
    if required_scope not in scopes:
        raise HTTPException(403, f"API key missing required scope: {required_scope}")
    db.touch_api_key_used(record["id"])
    logging_utils.set_log_org_id(record["org_id"])
    return Principal(
        kind="api_key",
        org_id=record["org_id"],
        org_slug=record["org_slug"],
        api_key_id=record["id"],
        scopes=scopes,
        actor_label=f"api-key:{record['key_prefix']}",
        actor_id=str(record["id"]),
    )


def _dev_principal() -> Principal:
    org_id = db.ensure_default_organization()
    logging_utils.set_log_org_id(org_id)
    return Principal(
        kind="dev_anonymous",
        org_id=org_id,
        org_slug=db.DEFAULT_ORG_SLUG,
        role="ADMIN",
        scopes=frozenset(security.VALID_SCOPES),
        actor_label="dashboard",
    )


def get_current_principal(
    authorization: str | None = Header(default=None),
    x_admin_key: str | None = Header(default=None),
) -> Principal:
    has_auth, bearer = _extract_bearer(authorization)
    if has_auth:
        if not bearer:
            raise HTTPException(401, "Invalid Authorization header")
        return _authenticate_jwt(bearer)

    if config.ADMIN_API_KEY:
        if x_admin_key and hmac.compare_digest(x_admin_key, config.ADMIN_API_KEY):
            org_id = db.ensure_default_organization()
            logging_utils.set_log_org_id(org_id)
            return Principal(
                kind="legacy_key",
                org_id=org_id,
                org_slug=db.DEFAULT_ORG_SLUG,
                role="ADMIN",
                scopes=frozenset(security.VALID_SCOPES),
                actor_label="admin-key",
            )
        raise HTTPException(401, "Invalid admin key")

    if x_admin_key is not None:
        raise HTTPException(401, "Invalid admin key")

    if config.is_auth_enforced():
        raise HTTPException(401, "Authentication required")

    return _dev_principal()


def require_roles(*allowed_roles: str):
    allowed = set(allowed_roles)

    def _dep(principal: Principal = Depends(get_current_principal)) -> Principal:
        if principal.role not in allowed:
            raise HTTPException(403, "Insufficient permissions")
        return principal

    return _dep


def get_gateway_principal(
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
) -> Principal:
    has_auth, bearer = _extract_bearer(authorization)
    if has_auth and not bearer:
        raise HTTPException(401, "Invalid Authorization header")

    raw_key = x_api_key or bearer
    if raw_key:
        if config.GATEWAY_API_KEY and hmac.compare_digest(raw_key, config.GATEWAY_API_KEY):
            org_id = db.ensure_default_organization()
            logging_utils.set_log_org_id(org_id)
            return Principal(
                kind="legacy_key",
                org_id=org_id,
                org_slug=db.DEFAULT_ORG_SLUG,
                scopes=frozenset({"gateway:invoke"}),
                actor_label="gateway-key",
            )
        if raw_key.startswith("agk_"):
            return _authenticate_api_key(raw_key, "gateway:invoke")
        # In case a non-prefixed key was passed when GATEWAY_API_KEY is set or invalid key supplied
        if config.GATEWAY_API_KEY or x_api_key is not None or config.is_auth_enforced():
            return _authenticate_api_key(raw_key, "gateway:invoke")
        raise HTTPException(401, "Invalid gateway key")

    if config.GATEWAY_API_KEY or config.is_auth_enforced():
        raise HTTPException(401, "Invalid gateway key")

    return _dev_principal()


def get_siem_ingest_principal(
    authorization: str | None = Header(default=None),
    x_api_key: str | None = Header(default=None),
    x_siem_key: str | None = Header(default=None),
    x_admin_key: str | None = Header(default=None),
) -> Principal:
    has_auth, bearer = _extract_bearer(authorization)
    if has_auth and not bearer:
        raise HTTPException(401, "Invalid Authorization header")

    if x_api_key:
        return _authenticate_api_key(x_api_key, "siem:ingest")

    if bearer:
        if bearer.startswith("agk_"):
            return _authenticate_api_key(bearer, "siem:ingest")
        p = _authenticate_jwt(bearer)
        if p.role not in ("ADMIN", "SOC_ANALYST"):
            raise HTTPException(403, "Insufficient permissions for SIEM ingest")
        return p

    if config.SIEM_INGEST_KEY or config.ADMIN_API_KEY:
        ok_siem = bool(config.SIEM_INGEST_KEY) and hmac.compare_digest(x_siem_key or "", config.SIEM_INGEST_KEY)
        ok_admin = bool(config.ADMIN_API_KEY) and hmac.compare_digest(x_admin_key or "", config.ADMIN_API_KEY)
        if ok_siem or ok_admin:
            org_id = db.ensure_default_organization()
            logging_utils.set_log_org_id(org_id)
            return Principal(
                kind="legacy_key",
                org_id=org_id,
                org_slug=db.DEFAULT_ORG_SLUG,
                role="ADMIN" if ok_admin else None,
                scopes=frozenset({"siem:ingest"}),
                actor_label="siem-key" if ok_siem else "admin-key",
            )
        raise HTTPException(401, "Invalid SIEM ingest key")

    if x_siem_key is not None or x_admin_key is not None:
        raise HTTPException(401, "Invalid SIEM ingest key")

    if config.is_auth_enforced():
        raise HTTPException(401, "Invalid SIEM ingest key")

    return _dev_principal()
