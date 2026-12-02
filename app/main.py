"""AegisAI FastAPI entrypoint: Gateway + Agentic SOC + SIEM."""
from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import time
from contextlib import asynccontextmanager

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app import (
    alerts,
    anomaly,
    api,
    cache,
    config,
    database,
    db,
    logging_utils,
    pipeline,
    policy,
    response,
    risk,
    upstream,
)
from app.agent import analyst
from app.auth import bootstrap as auth_bootstrap
from app.auth import deps as auth_deps
from app.auth import router as auth_router
from app.siem import api as siem_api

_ID_RE = re.compile(r"^[A-Za-z0-9_.:@\-]{1,64}$")
_logger = logging_utils.get_logger("aegisai.http")


async def _anomaly_loop():
    while True:
        await asyncio.sleep(config.ANOMALY_INTERVAL_SEC)
        try:
            orgs = await asyncio.to_thread(db.list_organizations)
            for org in orgs:
                if org["is_active"]:
                    await asyncio.to_thread(anomaly.run_and_alert, org_id=org["id"])
        except Exception as e:  # background job crash na kare
            logging_utils.log_event(_logger, logging.ERROR, "anomaly job error", error=type(e).__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    db.init_db()
    try:
        auth_bootstrap.bootstrap_from_env()
    except Exception as exc:
        logging_utils.log_event(_logger, logging.ERROR, "bootstrap error", error=type(exc).__name__)
    # Validate enrichment configuration (fail-safe: warnings only, never blocks startup)
    for warn in config.validate_enrichment_config():
        logging_utils.log_event(_logger, logging.WARNING, "enrichment_config", detail=warn)
    task = asyncio.create_task(_anomaly_loop()) if config.ANOMALY_INTERVAL_SEC > 0 else None
    yield
    if task:
        task.cancel()


app = FastAPI(title="AegisAI Gateway", version="1.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["X-Correlation-ID", "X-Aegis-Latency-Ms"],
)


@app.middleware("http")
async def correlation_and_logging_middleware(request: Request, call_next):
    cid = logging_utils.sanitize_correlation_id(request.headers.get("X-Correlation-ID"))
    t0 = time.perf_counter()
    with logging_utils.correlation_context(cid):
        try:
            resp = await call_next(request)
        except Exception as exc:
            logging_utils.log_event(
                _logger,
                logging.ERROR,
                "unhandled_request_error",
                method=request.method,
                path=request.url.path,
                error=type(exc).__name__,
            )
            raise
        resp.headers["X-Correlation-ID"] = cid
        logging_utils.log_event(
            _logger,
            logging.INFO,
            "http_request",
            method=request.method,
            path=request.url.path,
            status_code=resp.status_code,
            latency_ms=round((time.perf_counter() - t0) * 1000, 2),
        )
        return resp


app.include_router(auth_router.router)
app.include_router(api.router)
app.include_router(siem_api.ingest_router)
app.include_router(siem_api.admin_router)


def _flatten(messages: list[dict]) -> str:
    return "\n".join(str(m.get("content", "")) for m in messages)


def _client_id(request: Request, header: str | None) -> str:
    cid = header or (request.client.host if request.client else "unknown")
    # client id attacker-controlled ho sakta hai (logs/LLM prompt mein jaata hai) -> sanitize
    return cid if _ID_RE.match(cid) else "invalid-" + hashlib.sha1(cid.encode()).hexdigest()[:10]


def _reply(status: int, content: dict, bg: BackgroundTasks, start: float):
    headers = {"X-Aegis-Latency-Ms": f"{(time.perf_counter() - start) * 1000:.2f}"}
    cid = logging_utils.get_correlation_id()
    if cid:
        headers["X-Correlation-ID"] = cid
    return JSONResponse(status_code=status, content=content, background=bg, headers=headers)


def _investigate_later(bg: BackgroundTasks, alert_ids: list[int], org_id: int, correlation_id: str | None):
    if config.AUTO_INVESTIGATE:
        for a in alert_ids:
            bg.add_task(analyst.investigate_alert, a, False, org_id, correlation_id)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/ready")
def ready():
    db_ok, db_msg = database.check_database_ready()
    redis_status = cache.cache.ping()
    auth_cfg_ok = (not config.is_production()) or bool(config.JWT_SECRET_KEY)

    # Threat-intel provider health (no secrets exposed)
    vt_enabled = bool(config.VIRUSTOTAL_API_KEY)
    abuseipdb_enabled = bool(config.ABUSEIPDB_API_KEY)
    providers = {
        "virustotal": {
            "enabled": vt_enabled,
            "status": "ok" if vt_enabled else "disabled",
        },
        "abuseipdb": {
            "enabled": abuseipdb_enabled,
            "status": "ok" if abuseipdb_enabled else "disabled",
        },
        "mock-local": {
            "enabled": True,
            "status": "ok",
        },
    }

    checks = {
        "database": {"status": "ok" if db_ok else "error", **({"detail": db_msg} if not db_ok else {})},
        "redis": redis_status,
        "auth_config": {"status": "ok" if auth_cfg_ok else "misconfigured"},
        "enrichment_providers": providers,
    }
    all_ok = db_ok and (not redis_status["enabled"] or redis_status["status"] == "ok") and auth_cfg_ok
    status_code = 200 if all_ok else 503
    return JSONResponse(
        status_code=status_code,
        content={
            "status": "ready" if all_ok else "not_ready",
            "environment": config.ENVIRONMENT,
            "checks": checks,
        },
    )


@app.post("/v1/tools/authorize")
def authorize_tool(
    body: dict,
    request: Request,
    x_user_id: str | None = Header(default=None),
    principal: auth_deps.Principal = Depends(auth_deps.get_gateway_principal),
):
    """Agent tool execute karne se pehle yahan se permission le sakta hai."""
    cid = _client_id(request, x_user_id)
    r = risk.client_risk(cid, org_id=principal.org_id)["score"]
    d = policy.evaluate_tool_call(body.get("tool"), body.get("arguments", {}), r)
    return {"allowed": d.allowed, "reason": d.reason, "rule": d.rule, "client_risk": r}


@app.post("/v1/chat/completions")
async def chat(
    request: Request,
    bg: BackgroundTasks,
    x_user_id: str | None = Header(default=None),
    principal: auth_deps.Principal = Depends(auth_deps.get_gateway_principal),
):
    start = time.perf_counter()
    ms = lambda: (time.perf_counter() - start) * 1000  # noqa: E731
    org_id = principal.org_id
    corr = logging_utils.get_correlation_id()

    body = await request.json()
    messages = body.get("messages")
    if not isinstance(messages, list) or not messages:
        raise HTTPException(400, "'messages' required")
    if body.get("stream"):
        raise HTTPException(400, "Streaming abhi supported nahi hai")

    body.setdefault("model", config.DEFAULT_MODEL)
    text = _flatten(messages)
    client_id = _client_id(request, x_user_id)
    base = dict(
        org_id=org_id,
        client_id=client_id,
        model=body["model"],
        prompt_chars=len(text),
        prompt_hash=hashlib.sha256(text.encode()).hexdigest()[:16],   # raw prompt store nahi karte
        correlation_id=corr,
    )

    # 0) enforcement: blocklist, distributed rate limit, risk throttle
    blk = db.active_blocks(client_id, org_id=org_id)
    if "block" in blk:
        db.log_request(
            **base, risk_score=0, action="block", rules=["client_blocklisted"],
            latency_ms=ms(), status_code=403, total_tokens=0,
        )
        return _reply(403, {"error": {"message": "Client blocked by security team"}}, bg, start)
    if "rate_limit" in blk:
        rl_count = max(
            cache.cache.get_rate_count(org_id, client_id, 60),
            db.count_recent(client_id, 60, org_id=org_id),
        )
        if rl_count >= config.RATE_LIMIT_PER_MIN:
            db.log_request(
                **base, risk_score=0, action="throttle", rules=["rate_limited"],
                latency_ms=ms(), status_code=429, total_tokens=0,
            )
            return _reply(429, {"error": {"message": "Rate limit exceeded"}}, bg, start)
        cache.cache.incr_rate_limit(org_id, client_id, 60)

    crisk = risk.client_risk(client_id, org_id=org_id)
    if crisk["score"] >= config.THROTTLE_RISK:
        db.log_request(
            **base, risk_score=0, action="throttle", rules=["client_risk_throttle"],
            latency_ms=ms(), status_code=429, total_tokens=0,
        )
        return _reply(429, {"error": {"message": "Too many risky requests; try again later"}}, bg, start)

    # 1) inspect request (risky client ke liye threshold dynamically kam hota hai)
    thr = max(0.4, config.BLOCK_THRESHOLD - 0.2 * crisk["score"])
    verdict = pipeline.inspect_request(messages, thr)
    if verdict.action == "block":
        rid = db.log_request(
            **base, risk_score=verdict.risk_score, action="block", rules=verdict.rules,
            latency_ms=ms(), status_code=403, total_tokens=0,
        )
        _investigate_later(
            bg,
            alerts.on_events(client_id, rid, verdict, [], org_id=org_id, correlation_id=corr),
            org_id,
            corr,
        )
        return _reply(403, {"error": {"message": "Blocked by AegisAI policy", "rules": verdict.rules}}, bg, start)
    if verdict.action == "redact" and verdict.messages is not None:
        body["messages"] = verdict.messages

    # 2) forward
    status, data = await upstream.call_upstream(body)

    # 3) inspect response (output scan + tool-call policy)
    sys_texts = [str(m.get("content", "")) for m in messages if m.get("role") == "system"]
    r_action, r_rules, events = ("allow", [], [])
    if status == 200:
        r_action, r_rules, events = response.process_response(data, sys_texts, crisk["score"])

    tokens = (data.get("usage") or {}).get("total_tokens", 0) if isinstance(data, dict) else 0
    rid = db.log_request(
        **base, risk_score=verdict.risk_score, action=verdict.action, rules=verdict.rules,
        latency_ms=ms(), status_code=status, total_tokens=tokens,
        response_action=r_action, response_rules=r_rules,
    )
    _investigate_later(
        bg,
        alerts.on_events(client_id, rid, verdict, events, org_id=org_id, correlation_id=corr),
        org_id,
        corr,
    )
    return _reply(status, data, bg, start)
