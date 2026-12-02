"""Authentication, user management, and machine API key routes."""
from __future__ import annotations

import time
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field

from app import db
from app.auth import deps, security

router = APIRouter(prefix="/api")


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=1, max_length=256)
    org_slug: str | None = Field(default=None, max_length=64)


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=10, max_length=4096)


class LogoutRequest(BaseModel):
    refresh_token: str | None = Field(default=None, max_length=4096)


class CreateUserRequest(BaseModel):
    email: str = Field(min_length=3, max_length=255)
    password: str = Field(min_length=8, max_length=256)
    role: Literal["ADMIN", "SOC_ANALYST", "VIEWER"] = "VIEWER"
    full_name: str = Field(default="", max_length=128)


class UpdateUserRoleRequest(BaseModel):
    role: Literal["ADMIN", "SOC_ANALYST", "VIEWER"] | None = None
    is_active: bool | None = None


class CreateApiKeyRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    scopes: list[Literal["gateway:invoke", "siem:ingest"]] = Field(min_length=1)
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


@router.post("/auth/login")
def login(body: LoginRequest):
    matches = db.find_users_by_email(body.email, body.org_slug)
    if len(matches) > 1:
        db.audit(
            body.email.strip().lower(),
            "auth_login_failure",
            "auth",
            None,
            {"reason": "ambiguous_org"},
            org_id=None,
            actor_type="user",
            result="failure",
        )
        raise HTTPException(400, "Multiple organizations match this email; provide org_slug")

    user = matches[0] if matches else None
    if not user:
        security.dummy_verify(body.password)
        db.audit(
            body.email.strip().lower(),
            "auth_login_failure",
            "auth",
            None,
            {"reason": "invalid_credentials"},
            org_id=None,
            actor_type="user",
            result="failure",
        )
        raise HTTPException(401, "Invalid email or password")

    if not security.verify_password(body.password, user["password_hash"]):
        db.audit(
            user["email"],
            "auth_login_failure",
            "user",
            user["id"],
            {"reason": "invalid_credentials"},
            org_id=user["org_id"],
            actor_id=str(user["id"]),
            actor_type="user",
            result="failure",
        )
        raise HTTPException(401, "Invalid email or password")

    if not user["is_active"] or not user["org_active"]:
        db.audit(
            user["email"],
            "auth_login_failure",
            "user",
            user["id"],
            {"reason": "inactive"},
            org_id=user["org_id"],
            actor_id=str(user["id"]),
            actor_type="user",
            result="failure",
        )
        raise HTTPException(401, "Account or organization inactive")

    db.touch_user_login(user["id"])
    access_token, expires_in = security.create_access_token(user, user["org_slug"])
    refresh_token, refresh_hash, refresh_exp = security.create_refresh_token(user, user["org_slug"])
    db.store_refresh_token(user["org_id"], user["id"], refresh_hash, refresh_exp)
    db.audit(
        user["email"],
        "auth_login_success",
        "user",
        user["id"],
        {"role": user["role"], "org_slug": user["org_slug"]},
        org_id=user["org_id"],
        actor_id=str(user["id"]),
        actor_type="user",
        result="success",
    )
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": expires_in,
        "user": {
            "id": user["id"],
            "email": user["email"],
            "full_name": user["full_name"],
            "role": user["role"],
            "org_id": user["org_id"],
            "org_slug": user["org_slug"],
            "org_name": user["org_name"],
        },
    }


@router.post("/auth/refresh")
def refresh(body: RefreshRequest):
    try:
        claims = security.decode_jwt(body.refresh_token, expected_type="refresh")
        user_id = int(claims["sub"])
        org_id = int(claims["org_id"])
    except Exception:
        raise HTTPException(401, "Invalid or expired refresh token")

    token_hash = security.hash_secret_token(body.refresh_token)
    stored = db.get_refresh_token(token_hash)
    if not stored or stored["revoked_at"] is not None or stored["expires_at"] <= time.time():
        db.audit(
            f"user:{user_id}",
            "auth_refresh_failure",
            "user",
            user_id,
            {"reason": "revoked_or_missing"},
            org_id=org_id,
            actor_id=str(user_id),
            actor_type="user",
            result="failure",
        )
        raise HTTPException(401, "Refresh token revoked or expired")

    user = db.get_user(user_id, org_id=org_id)
    org = db.get_organization(org_id)
    if not user or not user["is_active"] or not org or not org["is_active"]:
        raise HTTPException(401, "Account or organization inactive")

    db.revoke_refresh_token(token_hash)
    access_token, expires_in = security.create_access_token(user, org["slug"])
    new_refresh, new_hash, new_exp = security.create_refresh_token(user, org["slug"])
    db.store_refresh_token(org_id, user_id, new_hash, new_exp)
    db.audit(
        user["email"],
        "auth_token_refreshed",
        "user",
        user_id,
        {},
        org_id=org_id,
        actor_id=str(user_id),
        actor_type="user",
        result="success",
    )
    return {
        "access_token": access_token,
        "refresh_token": new_refresh,
        "token_type": "bearer",
        "expires_in": expires_in,
    }


@router.post("/auth/logout")
def logout(body: LogoutRequest | None = None, principal: deps.Principal = Depends(deps.get_current_principal)):
    if body and body.refresh_token:
        db.revoke_refresh_token(security.hash_secret_token(body.refresh_token))
    db.audit(
        principal.actor_label,
        "auth_logout",
        "user",
        principal.user_id,
        {},
        org_id=principal.org_id,
        actor_id=principal.actor_id,
        actor_type=principal.kind,
        result="success",
    )
    return {"status": "logged_out"}


@router.get("/auth/me")
def me(principal: deps.Principal = Depends(deps.get_current_principal)):
    org = db.get_organization(principal.org_id)
    return {
        "kind": principal.kind,
        "user_id": principal.user_id,
        "email": principal.email,
        "role": principal.role,
        "org_id": principal.org_id,
        "org_slug": principal.org_slug,
        "org_name": org["name"] if org else principal.org_slug,
    }


# ---- Tenant User / RBAC Administration (ADMIN only) ----
@router.get("/users")
def list_users(principal: deps.Principal = Depends(deps.require_roles("ADMIN"))):
    return db.list_users(principal.org_id)


@router.post("/users", status_code=201)
def create_user(
    body: CreateUserRequest,
    principal: deps.Principal = Depends(deps.require_roles("ADMIN")),
):
    if db.find_users_by_email(body.email, principal.org_slug):
        raise HTTPException(409, "User with this email already exists in organization")
    try:
        pw_hash = security.hash_password(body.password)
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    created = db.create_user(
        org_id=principal.org_id,
        email=body.email,
        password_hash=pw_hash,
        role=body.role,
        full_name=body.full_name,
    )
    db.audit(
        principal.actor_label,
        "user_created",
        "user",
        created["id"],
        {"email": created["email"], "role": created["role"]},
        org_id=principal.org_id,
        actor_id=principal.actor_id,
        actor_type=principal.kind,
    )
    return created


@router.patch("/users/{user_id}/role")
def update_user_role(
    user_id: int,
    body: UpdateUserRoleRequest,
    principal: deps.Principal = Depends(deps.require_roles("ADMIN")),
):
    existing = db.get_user(user_id, org_id=principal.org_id)
    if not existing:
        raise HTTPException(404, "User not found")
    updated = db.update_user_role(principal.org_id, user_id, role=body.role, is_active=body.is_active)
    db.audit(
        principal.actor_label,
        "user_role_updated",
        "user",
        user_id,
        {
            "old_role": existing["role"],
            "new_role": updated["role"],
            "old_active": existing["is_active"],
            "new_active": updated["is_active"],
        },
        org_id=principal.org_id,
        actor_id=principal.actor_id,
        actor_type=principal.kind,
    )
    return updated


# ---- Machine API Key Lifecycle (ADMIN only) ----
@router.get("/api-keys")
def list_api_keys(principal: deps.Principal = Depends(deps.require_roles("ADMIN"))):
    return db.list_api_keys(principal.org_id)


@router.post("/api-keys", status_code=201)
def create_api_key(
    body: CreateApiKeyRequest,
    principal: deps.Principal = Depends(deps.require_roles("ADMIN")),
):
    plaintext, prefix, key_hash = security.generate_api_key()
    expires_at = time.time() + body.expires_in_days * 86400 if body.expires_in_days else None
    meta = db.create_api_key(
        org_id=principal.org_id,
        name=body.name,
        key_prefix=prefix,
        key_hash=key_hash,
        scopes=list(body.scopes),
        created_by=principal.user_id,
        expires_at=expires_at,
    )
    db.audit(
        principal.actor_label,
        "api_key_created",
        "api_key",
        meta["id"],
        {"name": meta["name"], "key_prefix": meta["key_prefix"], "scopes": meta["scopes"]},
        org_id=principal.org_id,
        actor_id=principal.actor_id,
        actor_type=principal.kind,
    )
    return {**meta, "api_key": plaintext}


@router.post("/api-keys/{key_id}/revoke")
def revoke_api_key(
    key_id: int,
    principal: deps.Principal = Depends(deps.require_roles("ADMIN")),
):
    meta = db.revoke_api_key(principal.org_id, key_id, revoked_by=principal.user_id)
    if not meta:
        raise HTTPException(404, "API key not found")
    db.audit(
        principal.actor_label,
        "api_key_revoked",
        "api_key",
        meta["id"],
        {"key_prefix": meta["key_prefix"]},
        org_id=principal.org_id,
        actor_id=principal.actor_id,
        actor_type=principal.kind,
    )
    return meta


@router.post("/api-keys/{key_id}/rotate")
def rotate_api_key(
    key_id: int,
    principal: deps.Principal = Depends(deps.require_roles("ADMIN")),
):
    old = db.get_api_key(principal.org_id, key_id)
    if not old:
        raise HTTPException(404, "API key not found")
    db.revoke_api_key(principal.org_id, key_id, revoked_by=principal.user_id)
    plaintext, prefix, key_hash = security.generate_api_key()
    new_meta = db.create_api_key(
        org_id=principal.org_id,
        name=old["name"],
        key_prefix=prefix,
        key_hash=key_hash,
        scopes=old["scopes"],
        created_by=principal.user_id,
        expires_at=old["expires_at"],
    )
    db.audit(
        principal.actor_label,
        "api_key_rotated",
        "api_key",
        new_meta["id"],
        {
            "replaced_key_id": old["id"],
            "old_prefix": old["key_prefix"],
            "new_prefix": new_meta["key_prefix"],
            "scopes": new_meta["scopes"],
        },
        org_id=principal.org_id,
        actor_id=principal.actor_id,
        actor_type=principal.kind,
    )
    return {**new_meta, "api_key": plaintext, "replaced_key_id": old["id"]}
