"""Cryptographic primitives: Argon2id password hashing, JWT tokens, and API key hashing."""
from __future__ import annotations

import hashlib
import secrets
import time
import uuid

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app import config

VALID_ROLES = ("ADMIN", "SOC_ANALYST", "VIEWER")
VALID_SCOPES = ("gateway:invoke", "siem:ingest")

_ph = PasswordHasher()
# Precomputed dummy hash for constant-ish timing when user lookup misses
_DUMMY_HASH = _ph.hash("aegis-dummy-timing-guard-value")


def hash_password(password: str) -> str:
    if not password or len(password) < 8:
        raise ValueError("Password must be at least 8 characters long")
    return _ph.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    if not password or not password_hash:
        return False
    try:
        return bool(_ph.verify(password_hash, password))
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def dummy_verify(password: str) -> None:
    try:
        _ph.verify(_DUMMY_HASH, password or "")
    except Exception:
        pass


def hash_secret_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_api_key() -> tuple[str, str, str]:
    """Return (plaintext_once, key_prefix, sha256_hash)."""
    prefix = f"agk_{secrets.token_hex(4)}"
    secret_part = secrets.token_urlsafe(32)
    plaintext = f"{prefix}_{secret_part}"
    return plaintext, prefix, hash_secret_token(plaintext)


def create_access_token(user: dict, org_slug: str) -> tuple[str, int]:
    now = int(time.time())
    ttl = int(config.JWT_ACCESS_TTL_SEC)
    payload = {
        "sub": str(user["id"]),
        "org_id": int(user["org_id"]),
        "org_slug": org_slug,
        "role": user["role"],
        "email": user["email"],
        "type": "access",
        "iat": now,
        "exp": now + ttl,
        "jti": uuid.uuid4().hex,
    }
    token = jwt.encode(payload, config.effective_jwt_secret(), algorithm=config.JWT_ALGORITHM)
    return token, ttl


def create_refresh_token(user: dict, org_slug: str) -> tuple[str, str, float]:
    now = int(time.time())
    exp = float(now + int(config.JWT_REFRESH_TTL_SEC))
    payload = {
        "sub": str(user["id"]),
        "org_id": int(user["org_id"]),
        "org_slug": org_slug,
        "type": "refresh",
        "iat": now,
        "exp": int(exp),
        "jti": uuid.uuid4().hex,
    }
    token = jwt.encode(payload, config.effective_jwt_secret(), algorithm=config.JWT_ALGORITHM)
    return token, hash_secret_token(token), exp


def decode_jwt(token: str, expected_type: str = "access") -> dict:
    try:
        payload = jwt.decode(
            token,
            config.effective_jwt_secret(),
            algorithms=[config.JWT_ALGORITHM],
            options={"require": ["sub", "exp", "type", "org_id"]},
        )
    except jwt.PyJWTError as exc:
        raise ValueError("Invalid or expired token") from exc
    if payload.get("type") != expected_type:
        raise ValueError("Invalid token type")
    return payload
