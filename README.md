# AegisAI: Secure Gateway + Agentic SOC for LLM Applications

OpenAI-compatible proxy jo LLM apps ke aage baithta hai: attacks block karta hai, data leak roka jaata hai,
agent tool-calls policy se control hote hain, aur ek AI analyst agent har alert ko investigate karke
human-approval ke saath remediation suggest karta hai.

```
 App ──► [ Gateway ] ──► LLM
          │  1. client blocklist / rate-limit / risk throttle
          │  2. prompt-injection + jailbreak detector (rules + ML)  ──► block (403)
          │  3. PII / secrets redaction (Aadhaar, PAN, UPI, keys…)
          │  4. output scan: secrets, system-prompt leak
          │  5. tool-call policy (risk-tier + args + domains)
          ▼
      SQLite log ─► alerts (rule-based + Isolation Forest anomaly)
                      └► Analyst agent (LangGraph) ─► incident report + OWASP/ATLAS mapping
                              └► human approves ─► block / rate-limit client
      React dashboard (Overview · Alerts · Incidents · Live requests)
```

## Quick start (bina API key ke demo)
```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env            # MOCK_UPSTREAM=1 kar do demo ke liye
python scripts/simulate_traffic.py --clients 25 --hours 24    # demo data
uvicorn app.main:app --reload                                  # API: :8000
cd dashboard && npm install && npm run dev                     # UI: :5173
```
Dashboard mein **Alerts → Run anomaly detection → Investigate → Approve & execute** chala ke poora flow dekho.

Real LLM ke liye `.env` mein `UPSTREAM_API_KEY` daalo aur `MOCK_UPSTREAM=0` rakho. Apna app bas base URL badle:
`http://localhost:8000/v1`, aur har end-user ke liye `X-User-Id` header bheje.

Docker: `docker compose up --build` → API `:8000`, dashboard `:8080` (Docker mere sandbox mein test nahi hua, pehli baar run karke dekhna).

## SIEM / Wazuh integration (SOC mode)
Traditional SIEM alerts ko same agentic SOC workflow se analyze karta hai. LLM-security features untouched hain.

```
Wazuh alert JSON ─► POST /api/siem/wazuh/alerts
  validate + sanitize (secrets scrub, full_log store nahi)  ─► normalized SecurityAlert (app/siem/models.py)
  dedupe (external id, ya same rule+host+ip+user in 5 min)
  IOC extraction + offline mock enrichment ─► risk (Wazuh level/15 + enrichment + frequency) ─► severity
  MITRE ATT&CK: Wazuh ke IDs preserve; warna chhota evidence-based fallback (malware-detection akele ko map nahi karte)
  risk >= 0.6 ─► alert + incident via existing analyst (LangGraph) ─► summary, confidence, evidence, IOCs, steps, containment
  human approval ─► sirf block_client (gateway blocklist) execute hota hai; baaki sab recommendation-only
  audit trail (audit_log table) har step ka
```
- Code: `app/siem/` (`models, normalizer, wazuh, mitre, enrichment, service, triage, api`)
- MITRE **ATT&CK** (traditional alerts) aur MITRE **ATLAS** (LLM attacks) alag frameworks hain, mix nahi hote.
- Host isolation, account disable, firewall change kabhi auto-execute nahi hote (allowlist `EXECUTABLE_ACTIONS` actions.py mein).
- Alert text **untrusted data** hai: LLM prompt mein delimiter + escaping, injection-suspected text placeholder se replace,
  LLM output mein instruction-like content ho to discard. Actions/severity LLM se kabhi nahi badalte.
- Ingest auth: `SIEM_INGEST_KEY` (header `X-SIEM-Key`) alag se set karo; admin key Wazuh ko mat do.

Demo (synthetic): `python scripts/inject_wazuh_alert.py --scenario ssh_brute_force` (ya `--scenario all`), ya dashboard
**SIEM / SOC → Load synthetic demo alerts**. Fixtures: `app/siem/fixtures/wazuh_demo_alerts.json`.

Real Wazuh se jodne ke liye Wazuh custom integration (`/var/ossec/integrations/`) se alert JSON is endpoint par POST karo.
Ye integration script is repo mein nahi hai aur real Wazuh manager ke saath test nahi hua.

## Tests & evaluation

Production authentication stays enforced (`AUTH_REQUIRED=1` when `ENVIRONMENT=production`). Tests do not change that. Two pytest profiles pin auth for the current test only, then restore it so `.env` or the shell cannot leak into the next test.

Legacy/dev profile (unauthenticated gateway and SIEM compatibility, including the Redis rate-limit fallback):

```bash
AUTH_REQUIRED=0 python -m pytest -q -m legacy_dev
```

Production-auth security profile (JWT, RBAC, machine API keys, tenant isolation):

```bash
AUTH_REQUIRED=1 python -m pytest -q -m production_auth
```

Frozen security benchmark (offline; writes `results/benchmark_results.json`, `results/benchmark_results.csv`, `results/benchmark_report.md`):

```bash
python evaluation/benchmark.py
```

Docker production verification (stack already defined in `docker-compose.yml`; auth stays on):

```bash
docker compose ps
docker compose exec api python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8000/ready').read().decode())"
```

From the host, the same readiness check is `curl -fsS http://127.0.0.1:8000/ready`.

```bash
python scripts/train_ml.py                 # optional ML layer
python scripts/evaluate_pipeline.py        # detection, output scan, tool policy, anomaly, latency
python scripts/evaluate.py --show-errors   # detector-only report
```

### Abhi ke measured numbers (meri machine, starter data)
| Component | Result | Caveat |
|---|---|---|
| Prompt screening (99 prompts, rules only) | 85% detection, 0% FPR | rules isi set ko dekh ke likhe gaye; optimistic |
| Prompt screening (rules + ML, all splits) | 97.5% detection, 0% FPR | ML ne train split dekha hai; held-out test: 92.3% |
| Gateway latency p50 / p95 (mock upstream, incl. DB write) | ~2 ms / ~3 ms | upstream LLM latency alag hai |
| Output scan / tool policy | 7/7 aur 10/10 cases | chhote hand-made cases |
| Anomaly (Isolation Forest, simulated traffic, 2 seeds) | F1 0.86 / 0.59, 6/6 attacker clients caught | synthetic data; contamination=0.01 |

**Resume mein tabhi likho jab public benchmarks (deepset/prompt-injections, JailbreakBench) par khud measure karo.**
Simulated traffic ke numbers ko "simulated" bolo. "Triage time X% kam" jaisa claim tab hi, jab real timing study karo.

## Endpoints
- `POST /v1/chat/completions` gateway (non-streaming), `POST /v1/tools/authorize` agent pre-check
- `GET /api/stats|logs|clients|alerts|incidents|blocklist`, `POST /api/alerts/{id}/investigate`,
  `POST /api/incidents/{id}/approve|reject`, `POST /api/anomaly/run` (sab `X-Admin-Key` ke peeche, agar set ho)

## Customisation
- **Tool policy:** `policies/default.json` (tools, sensitivity, deny patterns, allowed domains, risk tiers)
- **Detectors:** `app/detectors/rules.py` (rules), `scripts/train_ml.py` (ML)
- **Framework mapping:** `app/agent/mapping.py`. OWASP/ATLAS IDs official sources se verify karo.

## Known limitations (honest list)
- SIEM: sirf Wazuh parser hai; enrichment abhi offline mock (VirusTotal/AbuseIPDB nahi). MITRE fallback chhota heuristic set hai
  aur alert description par depend karta hai (attacker-controlled text), isliye woh `source: fallback` label hota hai.
- SIEM detection/triage ki koi accuracy measure nahi hui (synthetic fixtures par sirf behaviour tests hain).
- Storage **SQLite** hai (dev/test ke liye ab bhi supported); production ke liye **PostgreSQL + Alembic + Redis** Phase 1 mein add ho chuke hain.
- **Streaming** responses supported nahi (output scan full response chahta hai).
- Rules + char-ngram ML adversarial/obfuscated attacks ko miss karenge; ek strong classifier (Llama Guard/DeBERTa) next step hai.
- Prompts raw store nahi hote (sirf hash + rule names), taaki privacy bani rahe.
- Repo public karne se pehle patent decision lo.

## Security hardening (measured, with honest limits)
Detectors, output scanner, secret/PII engine and tool policy were hardened against benchmark findings (details + before/after:
`results/hardening_comparison.md`). Frozen datasets were not changed; but frozen-set scores are development-set numbers.
On post-hoc probes written after hardening, novel prompt attacks are still mostly missed (recall well below the frozen-set figure) and a few tool/secret/output
gaps remain. Treat the keyword/rule layer as defence-in-depth, not a complete defence; prefer a trained classifier + public benchmarks for real assurance.

## Phase 1: Production Foundation

Phase 1 adds multi-tenant production infrastructure while keeping local SQLite + zero-config dev/test mode backward compatible:

- **PostgreSQL + SQLAlchemy 2.x (`app/models_db.py`, `app/database.py`, `app/db.py`):** Persists organizations, users, refresh tokens, machine API keys, gateway request logs, alerts, incidents, incident approvals, SIEM alerts, blocklist entries, and append-oriented audit events. SQLite remains supported for local development and `pytest`.
- **Alembic Migrations (`alembic/`, `alembic.ini`):** Production schema is managed via migrations rather than `create_all()`:
  ```bash
  alembic upgrade head
  ```
- **Multi-Tenancy:** Every tenant-owned resource (`requests`, `alerts`, `incidents`, `incident_approvals`, `siem_alerts`, `blocklist`, `api_keys`, `users`, `audit_log`) is scoped by `org_id` in backend repository/service queries.
- **Human Auth + RBAC (`app/auth/`):** Argon2id password hashing, JWT access/refresh tokens (`POST /api/auth/login`, `POST /api/auth/refresh`, `POST /api/auth/logout`, `GET /api/auth/me`), and authoritative backend RBAC (`ADMIN`, `SOC_ANALYST`, `VIEWER`). Bootstrap an initial org admin explicitly via CLI or `AEGIS_BOOTSTRAP_*` env vars (no hardcoded credentials):
  ```bash
  python -m app.auth.bootstrap --org-name "Acme" --org-slug acme --email admin@acme.example --password "strong-password"
  ```
- **Machine API Keys:** Create, list metadata, revoke, and rotate tenant-scoped keys (`POST /api/api-keys`, `GET /api/api-keys`, `POST /api/api-keys/{id}/revoke`, `POST /api/api-keys/{id}/rotate`) with scopes (`gateway:invoke`, `siem:ingest`). Plaintext keys are shown once and stored as SHA-256 hashes only.
- **Redis (`app/cache.py`):** Tenant-namespaced (`aegis:t:{org_id}:...`) rate-limit and blocklist/security state caching with automatic in-memory fallback when `REDIS_URL` is unset (e.g. `pytest`).
- **Typed Config, Correlation IDs, Audit Trail & Health:** Pydantic Settings in `app/config.py` (`.env.example`), `X-Correlation-ID` propagation across HTTP responses, structured JSON logs (secret-redacted), and audit events, plus `GET /health` and `GET /ready`.
- **Docker Compose & CI:** `docker-compose.yml` runs PostgreSQL 16, Redis 7, the FastAPI backend (`alembic upgrade head`), and the React/Nginx dashboard with health checks and persistent volumes. `.github/workflows/ci.yml` runs `ruff`, secret detection, Alembic up/down verification, the legacy/dev pytest profile (`AUTH_REQUIRED=0`), the production-auth pytest profile (`AUTH_REQUIRED=1`), and the offline deterministic security benchmark. Production auth is not disabled to make tests pass.

## 🌐 Live Deployment

**AegisAI Dashboard:** https://aegis-ai-theta-beige.vercel.app

> The production dashboard is deployed on Vercel, with the AegisAI backend hosted on Railway.
