"""Phase 1 tests: Authentication, Argon2id hashing, JWT lifecycle, RBAC (401/403), and Machine API keys."""
from __future__ import annotations

import time

import jwt
import pytest
from fastapi.testclient import TestClient

pytestmark = pytest.mark.production_auth

from app import config, db, main
from app.auth import bootstrap, security
from app.database import session_scope
from app.models_db import ApiKey, User


def _setup_org_and_users(monkeypatch, slug="acme", name="Acme Corp"):
    monkeypatch.setattr(config, "AUTH_REQUIRED", True)
    monkeypatch.setattr(config, "ENVIRONMENT", "production")
    monkeypatch.setattr(config, "JWT_SECRET_KEY", "test-production-jwt-secret-key-at-least-32-bytes")
    org = db.create_organization(name, slug)
    admin = bootstrap.bootstrap_org_admin(name, slug, f"admin@{slug}.test", "AdminPass#123")["user"]
    analyst = db.create_user(
        org["id"], f"analyst@{slug}.test", security.hash_password("AnalystPass#123"), role="SOC_ANALYST", full_name="Analyst"
    )
    viewer = db.create_user(
        org["id"], f"viewer@{slug}.test", security.hash_password("ViewerPass#123"), role="VIEWER", full_name="Viewer"
    )
    return org, admin, analyst, viewer


def _login(client: TestClient, email: str, password: str, org_slug: str | None = None) -> dict:
    payload = {"email": email, "password": password}
    if org_slug:
        payload["org_slug"] = org_slug
    r = client.post("/api/auth/login", json=payload)
    assert r.status_code == 200, r.text
    return r.json()


def test_password_hashing_argon2id_and_never_plaintext(monkeypatch):
    pw = "SuperSecretPass#2026"
    pw_hash = security.hash_password(pw)
    assert pw_hash.startswith("$argon2id$")
    assert pw not in pw_hash
    assert security.verify_password(pw, pw_hash) is True
    assert security.verify_password("wrong-password", pw_hash) is False

    org, _, _, _ = _setup_org_and_users(monkeypatch)
    with session_scope() as s:
        u = s.query(User).filter(User.org_id == org["id"], User.email == "admin@acme.test").one()
        assert u.password_hash.startswith("$argon2id$")
        assert "AdminPass#123" not in u.password_hash


def test_login_refresh_logout_and_me(monkeypatch):
    _setup_org_and_users(monkeypatch)
    with TestClient(main.app) as c:
        tokens = _login(c, "admin@acme.test", "AdminPass#123")
        assert tokens["token_type"] == "bearer"
        assert tokens["user"]["role"] == "ADMIN"
        assert tokens["user"]["org_slug"] == "acme"
        assert "password" not in str(tokens).lower()

        me = c.get("/api/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
        assert me.status_code == 200
        assert me.json()["email"] == "admin@acme.test"
        assert me.json()["role"] == "ADMIN"

        # Refresh rotates token and invalidates old refresh token
        ref = c.post("/api/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
        assert ref.status_code == 200
        new_tokens = ref.json()
        assert new_tokens["access_token"]
        assert new_tokens["refresh_token"] != tokens["refresh_token"]

        reuse = c.post("/api/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
        assert reuse.status_code == 401

        # Logout revokes current refresh token
        lo = c.post(
            "/api/auth/logout",
            json={"refresh_token": new_tokens["refresh_token"]},
            headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
        )
        assert lo.status_code == 200
        after_lo = c.post("/api/auth/refresh", json={"refresh_token": new_tokens["refresh_token"]})
        assert after_lo.status_code == 401


def test_invalid_login_and_inactive_user(monkeypatch):
    org, admin, _, _ = _setup_org_and_users(monkeypatch)
    with TestClient(main.app) as c:
        assert c.post("/api/auth/login", json={"email": "admin@acme.test", "password": "wrong"}).status_code == 401
        assert c.post("/api/auth/login", json={"email": "nobody@acme.test", "password": "wrong"}).status_code == 401

        # Deactivate analyst and confirm login fails
        adm_tok = _login(c, "admin@acme.test", "AdminPass#123")["access_token"]
        analyst = [u for u in db.list_users(org["id"]) if u["role"] == "SOC_ANALYST"][0]
        r = c.patch(
            f"/api/users/{analyst['id']}/role",
            json={"is_active": False},
            headers={"Authorization": f"Bearer {adm_tok}"},
        )
        assert r.status_code == 200
        assert c.post("/api/auth/login", json={"email": "analyst@acme.test", "password": "AnalystPass#123"}).status_code == 401


def test_invalid_expired_and_wrong_type_tokens(monkeypatch):
    _setup_org_and_users(monkeypatch)
    with TestClient(main.app) as c:
        tokens = _login(c, "admin@acme.test", "AdminPass#123")
        # Unauthenticated in production -> 401
        assert c.get("/api/stats").status_code == 401
        assert c.get("/api/auth/me").status_code == 401
        assert c.post("/v1/chat/completions", json={"messages": [{"role": "user", "content": "hi"}]}).status_code == 401

        # Tampered token -> 401
        assert c.get("/api/stats", headers={"Authorization": "Bearer invalid.jwt.token"}).status_code == 401

        # Refresh token cannot be used as access token -> 401
        assert c.get("/api/stats", headers={"Authorization": f"Bearer {tokens['refresh_token']}"}).status_code == 401

        # Expired token -> 401
        expired = jwt.encode(
            {
                "sub": str(tokens["user"]["id"]),
                "org_id": tokens["user"]["org_id"],
                "role": "ADMIN",
                "type": "access",
                "exp": int(time.time()) - 10,
            },
            config.effective_jwt_secret(),
            algorithm=config.JWT_ALGORITHM,
        )
        assert c.get("/api/stats", headers={"Authorization": f"Bearer {expired}"}).status_code == 401


def test_rbac_authoritative_401_and_403(monkeypatch):
    org, _, _, _ = _setup_org_and_users(monkeypatch)
    aid = db.add_alert("bad-client", "repeated_attack_attempts", "high", "test alert", {"rules": ["instruction_override"]}, org_id=org["id"])
    iid = db.add_incident(
        aid, "bad-client", "high", "test inc", "# report", {"owasp": [], "atlas": []},
        [{"action": "block_client", "executable": True, "params": {"client_id": "bad-client"}, "reason": "test"}],
        org_id=org["id"],
    )
    db.add_block("blocked-user", "block", "test", org_id=org["id"])

    with TestClient(main.app) as c:
        adm_h = {"Authorization": f"Bearer {_login(c, 'admin@acme.test', 'AdminPass#123')['access_token']}"}
        ana_h = {"Authorization": f"Bearer {_login(c, 'analyst@acme.test', 'AnalystPass#123')['access_token']}"}
        viw_h = {"Authorization": f"Bearer {_login(c, 'viewer@acme.test', 'ViewerPass#123')['access_token']}"}

        # Unauthenticated -> 401
        assert c.get("/api/incidents").status_code == 401
        assert c.post(f"/api/incidents/{iid}/approve").status_code == 401

        # VIEWER: read-only allowed, mutations forbidden (403)
        for path in ("/api/stats", "/api/logs", "/api/clients", "/api/alerts", "/api/incidents", f"/api/incidents/{iid}", "/api/blocklist", "/api/audit", "/api/siem/alerts"):
            assert c.get(path, headers=viw_h).status_code == 200, path
        assert c.post(f"/api/alerts/{aid}/investigate", headers=viw_h).status_code == 403
        assert c.post(f"/api/incidents/{iid}/approve", headers=viw_h).status_code == 403
        assert c.post(f"/api/incidents/{iid}/reject", headers=viw_h).status_code == 403
        assert c.post("/api/anomaly/run", headers=viw_h).status_code == 403
        assert c.delete("/api/blocklist/blocked-user", headers=viw_h).status_code == 403
        assert c.get("/api/users", headers=viw_h).status_code == 403
        assert c.get("/api/api-keys", headers=viw_h).status_code == 403
        assert c.post("/api/siem/demo/load", headers=viw_h).status_code == 403

        # SOC_ANALYST: can investigate & approve/reject & run anomaly, but cannot manage users/API keys/unblock/demo
        assert c.post(f"/api/alerts/{aid}/investigate", headers=ana_h).status_code == 200
        assert c.post(f"/api/incidents/{iid}/approve", headers=ana_h).status_code == 200
        assert c.post("/api/anomaly/run", headers=ana_h).status_code == 200
        assert c.get("/api/users", headers=ana_h).status_code == 403
        assert c.post("/api/api-keys", json={"name": "k", "scopes": ["gateway:invoke"]}, headers=ana_h).status_code == 403
        assert c.delete("/api/blocklist/blocked-user", headers=ana_h).status_code == 403
        assert c.post("/api/siem/demo/load", headers=ana_h).status_code == 403

        # ADMIN: full tenant administration
        assert c.get("/api/users", headers=adm_h).status_code == 200
        assert c.delete("/api/blocklist/blocked-user", headers=adm_h).status_code == 200
        u_resp = c.post(
            "/api/users",
            json={"email": "new@acme.test", "password": "NewUserPass#123", "role": "VIEWER"},
            headers=adm_h,
        )
        assert u_resp.status_code == 201


def test_machine_api_keys_hashing_scopes_revoke_and_rotate(monkeypatch):
    org, _, _, _ = _setup_org_and_users(monkeypatch)
    with TestClient(main.app) as c:
        adm_h = {"Authorization": f"Bearer {_login(c, 'admin@acme.test', 'AdminPass#123')['access_token']}"}

        # Create gateway-only key
        gw_create = c.post(
            "/api/api-keys",
            json={"name": "llm-app", "scopes": ["gateway:invoke"]},
            headers=adm_h,
        )
        assert gw_create.status_code == 201
        gw_data = gw_create.json()
        gw_key = gw_data["api_key"]
        assert gw_key.startswith("agk_")

        # Create SIEM-only key
        siem_create = c.post(
            "/api/api-keys",
            json={"name": "wazuh-agent", "scopes": ["siem:ingest"]},
            headers=adm_h,
        )
        assert siem_create.status_code == 201
        siem_key = siem_create.json()["api_key"]

        # DB stores SHA-256 hash only, never plaintext; list endpoint returns metadata only
        with session_scope() as s:
            row = s.query(ApiKey).filter(ApiKey.id == gw_data["id"]).one()
            assert row.key_hash != gw_key
            assert row.key_hash == security.hash_secret_token(gw_key)
        listed = c.get("/api/api-keys", headers=adm_h).json()
        assert len(listed) == 2
        assert all("api_key" not in item and "key_hash" not in item for item in listed)

        # Scope enforcement: gateway key works on /v1/*, denied 403 on /api/siem/wazuh/alerts
        ok_gw = c.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "Hello"}]},
            headers={"Authorization": f"Bearer {gw_key}"},
        )
        assert ok_gw.status_code == 200
        ok_tool = c.post(
            "/v1/tools/authorize",
            json={"tool": "search_web", "arguments": {"q": "docs"}},
            headers={"X-API-Key": gw_key},
        )
        assert ok_tool.status_code == 200

        denied_siem = c.post(
            "/api/siem/wazuh/alerts",
            json={"rule": {"id": "5501", "level": 3, "description": "test"}, "agent": {"name": "h1"}},
            headers={"X-API-Key": gw_key},
        )
        assert denied_siem.status_code == 403

        # SIEM key works on /api/siem/wazuh/alerts, denied 403 on gateway
        ok_siem = c.post(
            "/api/siem/wazuh/alerts",
            json={"rule": {"id": "5501", "level": 3, "description": "test"}, "agent": {"name": "h1"}},
            headers={"X-API-Key": siem_key},
        )
        assert ok_siem.status_code == 200
        assert c.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "Hello"}]},
            headers={"X-API-Key": siem_key},
        ).status_code == 403

        # Rotate gateway key: old key fails 401, new key works 200
        rot = c.post(f"/api/api-keys/{gw_data['id']}/rotate", headers=adm_h)
        assert rot.status_code == 200
        new_gw_key = rot.json()["api_key"]
        assert new_gw_key != gw_key
        assert c.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "Hello"}]},
            headers={"Authorization": f"Bearer {gw_key}"},
        ).status_code == 401
        assert c.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "Hello"}]},
            headers={"Authorization": f"Bearer {new_gw_key}"},
        ).status_code == 200

        # Revoke rotated key -> 401
        rev = c.post(f"/api/api-keys/{rot.json()['id']}/revoke", headers=adm_h)
        assert rev.status_code == 200 and rev.json()["is_active"] is False
        assert c.post(
            "/v1/chat/completions",
            json={"messages": [{"role": "user", "content": "Hello"}]},
            headers={"Authorization": f"Bearer {new_gw_key}"},
        ).status_code == 401
