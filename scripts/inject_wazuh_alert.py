"""Synthetic Wazuh alert(s) ko running AegisAI backend mein inject karo (manual testing).

  python scripts/inject_wazuh_alert.py --list
  python scripts/inject_wazuh_alert.py --scenario ssh_brute_force
  python scripts/inject_wazuh_alert.py --scenario all
Options: --url http://localhost:8000  --key <SIEM_INGEST_KEY ya ADMIN_API_KEY>  --keep-ids (duplicate test)
Ye SYNTHETIC alerts hain (app/siem/fixtures/wazuh_demo_alerts.json); real telemetry nahi."""
import argparse
import json
import os
import pathlib
import sys

import httpx

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from app.siem import service  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--scenario", default="ssh_brute_force")
ap.add_argument("--url", default=os.getenv("AEGIS_URL", "http://localhost:8000"))
ap.add_argument("--key", default=os.getenv("AEGIS_SIEM_KEY", ""))
ap.add_argument("--keep-ids", action="store_true", help="fixture ka original id/timestamp use karo")
ap.add_argument("--list", action="store_true")
a = ap.parse_args()

fx = service.load_fixtures()
if a.list:
    print("scenarios:", ", ".join(fx))
    sys.exit(0)
names = list(fx) if a.scenario == "all" else [a.scenario]
if any(n not in fx for n in names):
    sys.exit(f"unknown scenario. choose from: {', '.join(fx)}, all")

headers = {"Content-Type": "application/json"}
if a.key:
    headers["X-SIEM-Key"] = a.key
    headers["X-Admin-Key"] = a.key
for n in names:
    raw = fx[n] if a.keep_ids else service.fresh_copy(fx[n])
    r = httpx.post(f"{a.url}/api/siem/wazuh/alerts", params={}, headers=headers, content=json.dumps(raw), timeout=30)
    print(f"[{n}] HTTP {r.status_code}: {r.text[:400]}")
