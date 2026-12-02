import pytest
from fastapi.testclient import TestClient

from app import config, main

pytestmark = pytest.mark.legacy_dev
from tests.test_week45_alerts_agent import attack


def test_admin_key_enforced(monkeypatch):
    monkeypatch.setattr(config, "ADMIN_API_KEY", "s3cret")
    with TestClient(main.app) as c:
        assert c.get("/api/stats").status_code == 401
        assert c.get("/api/stats", headers={"X-Admin-Key": "wrong"}).status_code == 401
        assert c.get("/api/stats", headers={"X-Admin-Key": "s3cret"}).status_code == 200


def test_dashboard_endpoints_end_to_end():
    with TestClient(main.app) as c:
        attack(c, "mal", 3)
        s = c.get("/api/stats").json()
        assert s["totals"]["requests"] == 3 and s["totals"]["blocked"] == 3
        assert s["top_rules"][0]["rule"] == "instruction_override" and s["series"]
        aid = c.get("/api/alerts").json()[0]["id"]
        iid = c.post(f"/api/alerts/{aid}/investigate").json()["incident_id"]
        assert c.get(f"/api/incidents/{iid}").json()["status"] == "pending_approval"
        assert c.post(f"/api/incidents/{iid}/approve").json()["executed"] == ["block_client"]
        assert c.post(f"/api/incidents/{iid}/approve").status_code == 409       # double approve nahi
        assert c.get("/api/blocklist").json()[0]["client_id"] == "mal"
        assert c.delete("/api/blocklist/mal").status_code == 200
        assert c.get("/api/clients").json()[0]["client_id"] == "mal"


def test_authorize_endpoint():
    with TestClient(main.app) as c:
        r = c.post("/v1/tools/authorize", json={"tool": "run_sql", "arguments": {"q": "DROP TABLE x"}}).json()
        assert r["allowed"] is False
