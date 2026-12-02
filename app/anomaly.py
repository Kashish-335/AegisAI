"""Week 4: behavioral anomaly detection (Isolation Forest) - per-client, per-time-window features."""
from __future__ import annotations

import time
from collections import defaultdict

from sqlalchemy import select

from app import alerts, config, database, db
from app.models_db import RequestLog

FEATURES = ["n_requests", "block_ratio", "redact_ratio", "mean_risk", "max_risk",
            "mean_chars", "mean_tokens", "distinct_rules"]


def window_features(
    window_sec: int | None = None,
    since: float | None = None,
    org_id: int = db.DEFAULT_ORG_ID,
) -> list[dict]:
    W = window_sec or config.ANOMALY_WINDOW_SEC
    with database.session_scope() as s:
        rows = s.execute(
            select(
                RequestLog.client_id,
                RequestLog.ts,
                RequestLog.risk_score,
                RequestLog.action,
                RequestLog.rules,
                RequestLog.prompt_chars,
                RequestLog.total_tokens,
            )
            .where(RequestLog.org_id == org_id, RequestLog.ts >= (since or 0))
            .order_by(RequestLog.ts.asc())
        ).mappings().all()
    groups = defaultdict(list)
    for r in rows:
        groups[(r["client_id"], int(r["ts"] // W))].append(r)
    out = []
    for (cid, b), rs in groups.items():
        n = len(rs)
        rules = {x for r in rs for x in (r["rules"] or "").split(",") if x and not x.startswith("ml:")}
        out.append({
            "client_id": cid, "bucket": b, "start_ts": b * W,
            "n_requests": n,
            "block_ratio": sum(r["action"] == "block" for r in rs) / n,
            "redact_ratio": sum(r["action"] == "redact" for r in rs) / n,
            "mean_risk": sum(r["risk_score"] or 0 for r in rs) / n,
            "max_risk": max(r["risk_score"] or 0 for r in rs),
            "mean_chars": sum(r["prompt_chars"] or 0 for r in rs) / n,
            "mean_tokens": sum(r["total_tokens"] or 0 for r in rs) / n,
            "distinct_rules": len(rules),
        })
    return out


def score_windows(wins: list[dict], contamination: float = 0.01, min_requests: int = 3) -> list[dict]:
    """Har window ko anomaly_score (zyada = zyada anomalous) aur flagged (bool) deta hai. Explanation bhi."""
    import numpy as np
    from sklearn.ensemble import IsolationForest

    if not wins:
        return []
    X = np.array([[w[f] for f in FEATURES] for w in wins], dtype=float)
    model = IsolationForest(n_estimators=200, contamination=contamination, random_state=42).fit(X)
    scores = -model.score_samples(X)
    pred = model.predict(X)
    med = np.median(X, axis=0)
    mad = np.median(np.abs(X - med), axis=0) * 1.4826
    sd = X.std(axis=0)
    scale = np.where(mad > 1e-9, mad, np.where(sd > 1e-9, sd, 1.0))
    res = []
    for w, x, s, p in zip(wins, X, scores, pred):
        z = (x - med) / scale
        top = sorted(((FEATURES[i], float(z[i]), float(x[i])) for i in range(len(FEATURES)) if z[i] > 0),
                     key=lambda t: -t[1])[:3]
        res.append({**w, "anomaly_score": round(float(s), 4),
                    "flagged": bool(p == -1 and w["n_requests"] >= min_requests),
                    "why": [{"feature": f, "value": round(v, 3), "robust_z": round(z_, 1)} for f, z_, v in top]})
    return res


def detect(
    window_sec: int | None = None,
    min_history: int = 30,
    contamination: float = 0.01,
    now: float | None = None,
    recent_windows: int = 2,
    org_id: int = db.DEFAULT_ORG_ID,
) -> dict:
    W = window_sec or config.ANOMALY_WINDOW_SEC
    wins = window_features(W, org_id=org_id)
    if len(wins) < min_history:
        return {"status": "insufficient_data", "windows": len(wins), "flagged": []}
    cur = int((now or time.time()) // W)
    scored = score_windows(wins, contamination)
    flagged = [w for w in scored if w["flagged"] and w["bucket"] >= cur - recent_windows + 1]
    return {"status": "ok", "windows": len(wins), "flagged": flagged}


def run_and_alert(org_id: int = db.DEFAULT_ORG_ID, **kw) -> dict:
    """Detect -> alert -> (optional) auto-investigate. Background job aur /api/anomaly/run isse chalate hain."""
    res = detect(org_id=org_id, **kw)
    new_ids = []
    for w in res["flagged"]:
        sev = "high" if w["block_ratio"] >= 0.5 else "medium"
        a = alerts.raise_alert(
            w["client_id"], "behavioral_anomaly", sev,
            f"Anomalous behavior: {w['n_requests']} requests, {w['block_ratio']:.0%} blocked",
            {"window_start": w["start_ts"], "features": {f: round(w[f], 3) for f in FEATURES}, "why": w["why"]},
            score=w["anomaly_score"], dedupe_sec=config.ANOMALY_WINDOW_SEC, org_id=org_id)
        if a:
            new_ids.append(a)
    if config.AUTO_INVESTIGATE:
        from app.agent import analyst
        for a in new_ids:
            analyst.investigate_alert(a, org_id=org_id)
    res["new_alerts"] = new_ids
    return res
