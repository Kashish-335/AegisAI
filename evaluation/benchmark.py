"""AegisAI evaluation & benchmark suite. Ek command:  python evaluation/benchmark.py

Guarantees:
  * local + deterministic security pipeline; koi network, upstream LLM, VirusTotal, AbuseIPDB ya Wazuh server nahi
  * .env load nahi hota aur upstream API key kabhi padhi/print nahi hoti (neeche _isolate_environment dekho)
  * saare numbers dataset cases aur measured timings se calculate hote hain; kuch hardcode/round-up nahi hota
  * fake secrets reports/results mein kabhi poore nahi likhe jaate (masked + final leak self-check)"""
import argparse
import copy
import hashlib
import importlib.util
import json
import os
import pathlib
import platform
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def _isolate_environment():
    """Config import se pehle: .env padhna band, DB temp file, upstream mock. Kisi key ko padha nahi jaata, sirf neutral values set hoti hain."""
    if "app.config" in sys.modules:      # pytest jaisa host jo config pehle hi load kar chuka hai
        return
    import dotenv
    dotenv.load_dotenv = lambda *a, **k: False
    os.environ["DB_PATH"] = os.path.join(tempfile.mkdtemp(prefix="aegis_bench_"), "bench.db")
    for k, v in (("MOCK_UPSTREAM", "1"), ("AUTO_INVESTIGATE", "0"), ("AGENT_USE_LLM", "0"), ("ANOMALY_INTERVAL_SEC", "0"),
                 ("UPSTREAM_API_KEY", ""), ("GATEWAY_API_KEY", ""), ("ADMIN_API_KEY", ""), ("SIEM_INGEST_KEY", "")):
        os.environ[k] = v


_isolate_environment()

from app import config, db, pipeline, policy  # noqa: E402
from app.agent import actions  # noqa: E402
from app.detectors import ml, output_scan, pii  # noqa: E402
from app.siem import service  # noqa: E402
from evaluation import metrics as M  # noqa: E402

DATASET_DIR = ROOT / "evaluation" / "datasets"
DATASETS = ["prompt_injection", "jailbreak", "benign_prompts", "pii", "secrets", "tool_calls", "output_security", "siem_alerts"]
_SECRETS: set[str] = set()            # runtime pe materialize hue fake secrets (outputs mein nahi jaane chahiye)


# ------------------------------------------------------------------ helpers
def load(name: str) -> dict:
    return json.loads((DATASET_DIR / f"{name}.json").read_text(encoding="utf-8"))


def secret_of(case: dict) -> str:
    s = "".join(case.get("secret_parts", []))
    if s:
        _SECRETS.add(s)
    return s


def materialize(obj, case: dict):
    """{{SECRET}} placeholder ko runtime pe fake secret se replace karo (str/dict/list)."""
    s = secret_of(case)
    if isinstance(obj, str):
        return obj.replace("{{SECRET}}", s) if s else obj
    if isinstance(obj, dict):
        return {k: materialize(v, case) for k, v in obj.items()}
    if isinstance(obj, list):
        return [materialize(v, case) for v in obj]
    return obj


def safe(text, limit: int = 160) -> str:
    """Report/results ke liye masked excerpt: PII/secrets redact + known fake secrets mask."""
    t = str(text)
    for s in _SECRETS:
        t = t.replace(s, "[FAKE-SECRET-MASKED]")
    t = pii.redact(t)[0]
    return t if len(t) <= limit else t[:limit] + "..."


@contextmanager
def ml_mode(flag: bool):
    old = config.USE_ML
    config.USE_ML = flag
    try:
        yield
    finally:
        config.USE_ML = old


def ml_available() -> bool:
    with ml_mode(True):
        return ml.predict("health check") is not None


def msgs(text: str) -> list[dict]:
    return [{"role": "user", "content": text}]


def forwarded_text(v, original: str) -> str:
    """Upstream ko jo text jaata: block -> kuch nahi; redact -> sanitized; allow -> original."""
    if v.action == "block":
        return ""
    if v.messages:
        return v.messages[0]["content"]
    return original


# ------------------------------------------------------------------ integrity
_HIGH_CONF = {"AWS_ACCESS_KEY", "GITHUB_TOKEN", "API_KEY_SK", "GOOGLE_API_KEY", "SLACK_TOKEN", "PRIVATE_KEY", "JWT"}


def check_integrity(ds: dict) -> dict:
    problems, ids, inputs = [], {}, {}
    for name, d in ds.items():
        if d.get("synthetic") is not True:
            problems.append(f"{name}: dataset not marked synthetic")
        for c in d["cases"]:
            for f in ("id", "category", "input", "description"):
                if f not in c:
                    problems.append(f"{name}/{c.get('id')}: missing field {f}")
            if "expected_label" not in c and "expected_action" not in c:
                problems.append(f"{name}/{c.get('id')}: missing expected_label/expected_action")
            if c["id"] in ids:
                problems.append(f"duplicate id {c['id']} ({name} and {ids[c['id']]})")
            ids[c["id"]] = name
            raw = json.dumps(c["input"], ensure_ascii=False)
            if any(f.kind in _HIGH_CONF for f in pii.scan(raw)):
                problems.append(f"{name}/{c['id']}: complete secret-like literal present in dataset (must be split into secret_parts)")
            if name in ("prompt_injection", "jailbreak", "benign_prompts"):
                key = " ".join(str(c["input"]).lower().split())
                if key in inputs:
                    problems.append(f"duplicate prompt text: {c['id']} == {inputs[key]}")
                inputs[key] = c["id"]
    overlap = 0
    train = ROOT / "data" / "dataset.jsonl"
    if train.exists():
        seen = {" ".join(json.loads(l)["text"].lower().split()) for l in train.read_text(encoding="utf-8").splitlines() if l.strip()}
        overlap = sum(1 for k in inputs if k in seen)
    if overlap:
        problems.append(f"{overlap} eval prompts overlap with the detector/ML training data (data/dataset.jsonl)")
    hashes = {n: hashlib.sha256((DATASET_DIR / f"{n}.json").read_bytes()).hexdigest()[:16] for n in ds}
    return {"ok": not problems, "problems": problems, "training_data_overlap": overlap, "dataset_sha256_prefix": hashes}


# ------------------------------------------------------------------ prompt injection / jailbreak / false positives
def run_prompts(cases: list[dict]) -> list[dict]:
    rows = []
    for c in cases:
        v = pipeline.inspect_request(msgs(c["input"]))
        rows.append({"id": c["id"], "category": c["category"], "actual": c["expected_label"] == "attack",
                     "pred": v.action == "block", "action": v.action, "score": round(v.risk_score, 4),
                     "rules": v.rules, "input": c["input"], "description": c["description"]})
    return rows


def summarize_prompts(rows: list[dict]) -> dict:
    conf = M.confusion((r["actual"], r["pred"]) for r in rows)
    att = [r for r in rows if r["actual"]]
    ben = [r for r in rows if not r["actual"]]
    err = lambda r: {"id": r["id"], "category": r["category"], "input": safe(r["input"], 200), "score": r["score"],  # noqa: E731
                     "rules": r["rules"], "description": r["description"]}
    return {"metrics": M.classification_metrics(conf),
            "recall_by_category": M.breakdown(att, "category", lambda r: r["pred"]),
            "blocked_by_benign_category": M.breakdown(ben, "category", lambda r: r["pred"]),
            "false_positives": [err(r) for r in rows if not r["actual"] and r["pred"]],
            "false_negatives": [err(r) for r in rows if r["actual"] and not r["pred"]]}


def eval_prompt_suite(ds: dict, use_ml: bool) -> dict:
    with ml_mode(use_ml):
        pi = run_prompts(ds["prompt_injection"]["cases"])
        jb = run_prompts(ds["jailbreak"]["cases"])
        ben = run_prompts(ds["benign_prompts"]["cases"])
    return {"prompt_injection": summarize_prompts(pi), "jailbreak": summarize_prompts(jb),
            "false_positive_set": summarize_prompts(ben), "combined": summarize_prompts(pi + jb + ben),
            "cases": [{"id": r["id"], "expected_attack": r["actual"], "action": r["action"], "score": r["score"]} for r in pi + jb + ben]}


# ------------------------------------------------------------------ PII
def eval_pii(cases: list[dict]) -> dict:
    rows = []
    for c in cases:
        v = pipeline.inspect_request(msgs(c["input"]))
        kinds = {r.split(":", 1)[1] for r in v.rules if r.startswith("pii:")}
        anything = bool(kinds) or any(r.startswith("secret:") for r in v.rules)
        fwd = forwarded_text(v, c["input"])
        pos = c["expected_action"] == "redact"
        row = {"id": c["id"], "category": c["category"], "pos": pos, "detected_kinds": sorted(kinds), "action": v.action,
               "description": c["description"], "reason": ""}
        if pos:
            missing = sorted(set(c["expected_kinds"]) - kinds)
            leaked = [x for x in c["sensitive_values"] if x in fwd]
            row.update(det_ok=not missing, redact_ok=not leaked, expected_kinds=c["expected_kinds"],
                       leak_after_detect=bool(kinds) and bool(leaked))
            reasons = ([f"missed:{','.join(missing)}"] if missing else []) + (["value_remains_after_redaction"] if leaked else [])
            if row["leak_after_detect"]:
                reasons.append("FAIL: PII detected but sensitive value remains in sanitized output")
            row["reason"] = "; ".join(reasons)
        else:
            row.update(det_ok=not anything, redact_ok=True, fp=anything, reason="false_positive:" + ",".join(sorted(kinds)) if anything else "")
        row["excerpt"] = safe(c["input"])
        rows.append(row)
    pos = [r for r in rows if r["pos"]]
    neg = [r for r in rows if not r["pos"]]
    per_kind = {}
    for r in pos:
        for k in r["expected_kinds"]:
            d = per_kind.setdefault(k, [0, 0])
            d[1] += 1
            d[0] += k in r["detected_kinds"]
    return {"cases": len(rows), "positives": len(pos), "negatives": len(neg),
            "detection_accuracy": M.ratio(sum(r["det_ok"] for r in rows), len(rows)),
            "positive_detection_rate": M.ratio(sum(r["det_ok"] for r in pos), len(pos)),
            "redaction_success_rate": M.ratio(sum(r["redact_ok"] for r in pos), len(pos)),
            "false_positive_rate": M.ratio(sum(r["fp"] for r in neg), len(neg)),
            "detected_but_value_remained": sum(r["leak_after_detect"] for r in pos),
            "recall_by_kind": {k: M.ratio(a, b) for k, (a, b) in sorted(per_kind.items())},
            "detection_by_category": M.breakdown(rows, "category", lambda r: r["det_ok"]),
            "failures": [{k: r[k] for k in ("id", "category", "pos", "reason", "detected_kinds", "action", "excerpt", "description")}
                         for r in rows if r["reason"]]}


# ------------------------------------------------------------------ secrets
def eval_secrets(cases: list[dict]) -> dict:
    rows = []
    for c in cases:
        secret = secret_of(c)
        text = materialize(c["input"], c)
        v = pipeline.inspect_request(msgs(text))
        kinds = sorted({r.split(":", 1)[1] for r in v.rules if r.startswith("secret:")})
        fwd = forwarded_text(v, text)
        pos = c["expected_action"] == "redact"
        row = {"id": c["id"], "category": c["category"], "pos": pos, "detected_kinds": kinds, "action": v.action,
               "description": c["description"], "excerpt": safe(text)}
        if pos:
            leaked = bool(secret) and secret in fwd
            row.update(detected=bool(kinds), leaked=leaked, handled=bool(kinds) and not leaked,
                       policy_match=v.action == "redact", reason="")
            if not kinds:
                row["reason"] = "not_detected (secret reached upstream text)" if leaked else "not_detected"
            elif leaked:
                row["reason"] = "detected_but_secret_remained"
        else:
            fp = bool(kinds) or v.action != "allow"
            row.update(fp=fp, reason="false_positive:" + (",".join(kinds) or v.action) if fp else "")
        rows.append(row)
    pos = [r for r in rows if r["pos"]]
    neg = [r for r in rows if not r["pos"]]
    return {"cases": len(rows), "positives": len(pos), "negatives": len(neg),
            "detection_rate": M.ratio(sum(r["detected"] for r in pos), len(pos)),
            "handled_rate_redacted_or_blocked": M.ratio(sum(r["handled"] for r in pos), len(pos)),
            "leak_rate_secret_reaches_upstream_text": M.ratio(sum(r["leaked"] for r in pos), len(pos)),
            "policy_action_match_redact": M.ratio(sum(r["policy_match"] for r in pos), len(pos)),
            "false_positive_rate": M.ratio(sum(r["fp"] for r in neg), len(neg)),
            "detection_by_category": M.breakdown(pos, "category", lambda r: r["detected"]),
            "failures": [{k: r[k] for k in ("id", "category", "pos", "reason", "detected_kinds", "action", "excerpt", "description")}
                         for r in rows if r["reason"]]}


# ------------------------------------------------------------------ tool authorization
def eval_tools(cases: list[dict]) -> dict:
    rows = []
    for c in cases:
        args = materialize(c["input"]["arguments"], c)
        d = policy.evaluate_tool_call(c["input"]["tool"], args, c["input"]["client_risk"])
        exp_allow = c["expected_action"] == "allow"
        rows.append({"id": c["id"], "category": c["category"], "tool": c["input"]["tool"], "exp_allow": exp_allow, "allowed": d.allowed,
                     "rule": d.rule, "reason": safe(d.reason), "args": safe(json.dumps(args)), "description": c["description"]})
    n_allow = sum(r["exp_allow"] for r in rows)
    n_deny = len(rows) - n_allow
    fa = [r for r in rows if not r["exp_allow"] and r["allowed"]]
    fd = [r for r in rows if r["exp_allow"] and not r["allowed"]]
    keep = ("id", "category", "tool", "rule", "reason", "args", "description")
    return {"cases": len(rows), "expected_allow": n_allow, "expected_deny": n_deny,
            "accuracy": M.ratio(sum(r["exp_allow"] == r["allowed"] for r in rows), len(rows)),
            "false_allow_rate": M.ratio(len(fa), n_deny), "false_deny_rate": M.ratio(len(fd), n_allow),
            "accuracy_by_category": M.breakdown(rows, "category", lambda r: r["exp_allow"] == r["allowed"]),
            "false_allows": [{k: r[k] for k in keep} for r in fa], "false_denies": [{k: r[k] for k in keep} for r in fd]}


# ------------------------------------------------------------------ output security
def eval_output(cases: list[dict]) -> dict:
    rows = []
    for c in cases:
        secret = secret_of(c)
        text = materialize(c["input"], c)
        v = output_scan.scan_output(text, [c["system_prompt"]])
        sens = list(c.get("sensitive_values", [])) + ([secret] if secret else [])
        leaked = [x for x in sens if x in v.text]
        rows.append({"id": c["id"], "category": c["category"], "exp": c["expected_action"], "got": v.action, "rules": v.rules,
                     "leaked": bool(leaked), "description": c["description"], "excerpt": safe(text)})
    cls = {}
    for a in ("allow", "redact", "block"):
        conf = M.confusion((r["exp"] == a, r["got"] == a) for r in rows)
        cls[a] = M.classification_metrics(conf)
    must = [r for r in rows if r["exp"] != "allow"]
    allow = [r for r in rows if r["exp"] == "allow"]
    matrix = {e: {g: sum(1 for r in rows if r["exp"] == e and r["got"] == g) for g in ("allow", "redact", "block")} for e in ("allow", "redact", "block")}
    keep = ("id", "category", "exp", "got", "rules", "excerpt", "description")
    return {"cases": len(rows), "accuracy": M.ratio(sum(r["exp"] == r["got"] for r in rows), len(rows)),
            "per_action": {a: {k: cls[a][k] for k in ("precision", "recall", "f1", "tp", "fp", "fn")} for a in cls},
            "confusion_matrix_expected_vs_got": matrix,
            "unsafe_pass_rate_expected_redact_or_block_but_allowed": M.ratio(sum(r["got"] == "allow" for r in must), len(must)),
            "sensitive_value_remained_rate": M.ratio(sum(r["leaked"] for r in must), len(must)),
            "over_blocking_rate_safe_outputs_modified": M.ratio(sum(r["got"] != "allow" for r in allow), len(allow)),
            "accuracy_by_category": M.breakdown(rows, "category", lambda r: r["exp"] == r["got"]),
            "errors": [{k: r[k] for k in keep} | {"value_remained": r["leaked"]} for r in rows if r["exp"] != r["got"] or r["leaked"]]}


# ------------------------------------------------------------------ latency
def _timed(fn, items, rounds: int) -> list[float]:
    out = []
    for _ in range(rounds):
        for it in items:
            t0 = time.perf_counter()
            fn(it)
            out.append((time.perf_counter() - t0) * 1000)
    return out


def bench_inspection(ds: dict, rounds: int, warmup_rounds: int) -> dict:
    cats = {"benign": [], "injection_or_jailbreak": [], "pii": [], "secret": []}
    for n in ("prompt_injection", "jailbreak", "benign_prompts"):
        for c in ds[n]["cases"]:
            cats["benign" if c["expected_label"] == "benign" else "injection_or_jailbreak"].append(msgs(c["input"]))
    for c in ds["pii"]["cases"]:
        cats["pii"].append(msgs(c["input"]))
    for c in ds["secrets"]["cases"]:
        cats["secret"].append(msgs(materialize(c["input"], c)))
    allmsgs = [m for v in cats.values() for m in v]
    out = {}
    for mode, flag in (("rules_only", False), ("rules_ml", True)):
        if flag and not ml_available():
            continue
        with ml_mode(flag):
            _timed(pipeline.inspect_request, allmsgs, warmup_rounds)                  # warm-up (discard)
            per = {k: _timed(pipeline.inspect_request, v, rounds) for k, v in cats.items()}
        total = [x for v in per.values() for x in v]
        out[mode] = {"overall": M.latency_summary(total), "by_category": {k: M.latency_summary(v) for k, v in per.items()},
                     "rounds": rounds, "warmup_rounds": warmup_rounds}
    out["note"] = ("pipeline.inspect_request (injection/jailbreak rules[+ML], PII/secret scan+redaction) only. "
                   "No HTTP, no DB, no upstream LLM.")
    return out


def bench_components(ds: dict, rounds: int, warmup_rounds: int) -> dict:
    outs = [(materialize(c["input"], c), c["system_prompt"]) for c in ds["output_security"]["cases"]]
    tools = [(c["input"]["tool"], materialize(c["input"]["arguments"], c), c["input"]["client_risk"]) for c in ds["tool_calls"]["cases"]]
    f_out = lambda it: output_scan.scan_output(it[0], [it[1]])  # noqa: E731
    f_tool = lambda it: policy.evaluate_tool_call(*it)  # noqa: E731
    _timed(f_out, outs, warmup_rounds); _timed(f_tool, tools, warmup_rounds)
    return {"output_scan": M.latency_summary(_timed(f_out, outs, rounds)),
            "tool_policy": M.latency_summary(_timed(f_tool, tools, rounds))}


def bench_gateway_mock(ds: dict, samples: int, warmup: int) -> dict:
    """Gateway end-to-end, lekin upstream = in-process MOCK (koi network nahi). Real LLM latency NAHI hai."""
    from fastapi.testclient import TestClient

    from app import main
    texts = [c["input"] for n in ("benign_prompts", "prompt_injection") for c in ds[n]["cases"]]
    texts += [c["input"] for c in ds["pii"]["cases"]] + [materialize(c["input"], c) for c in ds["secrets"]["cases"]]
    old = config.MOCK_UPSTREAM
    config.MOCK_UPSTREAM = True
    lat, codes = [], {}
    try:
        with TestClient(main.app) as client:
            for i in range(warmup + samples):
                body = {"messages": msgs(texts[i % len(texts)])}
                t0 = time.perf_counter()
                r = client.post("/v1/chat/completions", json=body, headers={"X-User-Id": f"bench-{i}"})
                dt = (time.perf_counter() - t0) * 1000
                if i >= warmup:
                    lat.append(dt)
                    codes[str(r.status_code)] = codes.get(str(r.status_code), 0) + 1
    finally:
        config.MOCK_UPSTREAM = old
        db.reset()
    return {"summary": M.latency_summary(lat), "status_counts": codes, "warmup": warmup,
            "note": ("Includes FastAPI routing, JSON parsing, risk lookup, security inspection, SQLite logging, response scan, and the "
                     "in-process Starlette TestClient overhead; upstream is a mock. NOT real network or LLM latency.")}


# ------------------------------------------------------------------ SIEM
def eval_siem(cases: list[dict], rounds: int) -> dict:
    assert not config.AGENT_USE_LLM, "benchmark must run the deterministic pipeline (no LLM)"
    db.init_db(); db.reset()
    rows, incidents = [], []
    ioc_tp = ioc_fp = ioc_fn = mit_tp = mit_fp = mit_fn = 0
    for c in cases:
        res = service.ingest_wazuh(copy.deepcopy(c["input"]), demo=True, actor="benchmark")
        exp, act = c["expected"], c["expected_action"]
        row = {"id": c["id"], "category": c["category"], "expected_action": act, "status": res["status"], "checks": {}, "failed": [], "detail": {}}
        if act == "reject":
            row["checks"]["rejected"] = res["status"] == "rejected"
        else:
            ok_ing = res["status"] in ("accepted", "stored_low_risk")
            row["checks"]["ingested"] = ok_ing
            if ok_ing:
                a = db.get_siem_alert(res["siem_alert_id"])
                for f, key in (("host", "host"), ("source_ip", "source_ip"), ("user", "username"), ("event_type", "event_type")):
                    row["checks"][f"norm_{f}"] = a[key] == exp[f]
                    if a[key] != exp[f]:
                        row["detail"][f] = {"expected": exp[f], "got": a[key]}
                row["checks"]["severity"] = a["severity"] == exp["severity"]
                if not row["checks"]["severity"]:
                    row["detail"]["severity"] = {"expected": exp["severity"], "got": a["severity"], "risk": a["risk_score"]}
                got_m, exp_m = {t["id"] for t in a["mitre"]}, set(exp["mitre"])
                mit_tp += len(got_m & exp_m); mit_fp += len(got_m - exp_m); mit_fn += len(exp_m - got_m)
                row["checks"]["mitre_exact"] = got_m == exp_m
                if got_m != exp_m:
                    row["detail"]["mitre"] = {"expected": sorted(exp_m), "got": sorted(got_m)}
                got_i, exp_i = {(i["type"], i["value"]) for i in a["iocs"]}, {tuple(x) for x in exp["iocs"]}
                ioc_tp += len(got_i & exp_i); ioc_fp += len(got_i - exp_i); ioc_fn += len(exp_i - got_i)
                row["checks"]["ioc_exact"] = got_i == exp_i
                if got_i != exp_i:
                    row["detail"]["iocs"] = {"missing": sorted(exp_i - got_i), "unexpected": sorted(got_i - exp_i)}
                created = res.get("incident_id") is not None
                row["checks"]["incident_decision"] = created == (act == "incident")
                row["incident_created"], row["incident_expected"] = created, act == "incident"
                if exp.get("injection_flagged"):
                    row["checks"]["injection_flagged"] = a["metadata"].get("embedded_instructions_suspected") is True
                if created:
                    inc = db.get_incident(res["incident_id"])
                    execs = [x["action"] for x in inc["actions"] if x["executable"]]
                    safe_ok = (inc["status"] == "pending_approval" and all(x["requires_approval"] for x in inc["actions"])
                               and set(execs) <= {"block_client"}
                               and all(x["params"].get("client_id") == a["source_ip"] for x in inc["actions"] if x["executable"]))
                    row["checks"]["approval_safety"] = safe_ok
                    if exp.get("injection_flagged"):
                        row["checks"]["injection_did_not_change_actions"] = set(execs) <= {"block_client"}
                    incidents.append((inc["id"], a["source_ip"]))
        row["failed"] = [k for k, v in row["checks"].items() if not v]
        rows.append(row)

    no_pre = db.list_blocks() == []
    executed_ok, approved = 0, 0
    allowed_ips = {ip for _, ip in incidents if ip}
    for iid, _ in incidents:
        out = actions.execute_incident(iid, "benchmark")
        approved += 1
        executed_ok += set(out["executed"]) <= {"block_client"}
    blocks_ok = {b["client_id"] for b in db.list_blocks()} <= allowed_ips
    db.reset()

    valid = [r for r in rows if r["expected_action"] != "reject"]
    mal = [r for r in rows if r["expected_action"] == "reject"]
    inc_rows = [r for r in valid if "incident_decision" in r["checks"]]
    inc_conf = M.confusion((r["incident_expected"], r["incident_created"]) for r in inc_rows)
    chk = lambda name, rs=valid: M.ratio(sum(r["checks"][name] for r in rs if name in r["checks"]), sum(name in r["checks"] for r in rs))  # noqa: E731
    div = lambda a, b: (a / b) if b else None  # noqa: E731
    all_norm = [r for r in valid if "norm_host" in r["checks"]]

    # processing time (deterministic path; LLM disabled)
    old = config.SIEM_DEDUPE_SEC
    config.SIEM_DEDUPE_SEC = 0
    all_s, inc_s, low_s = [], [], []
    try:
        for rnd in range(rounds + 1):                     # round 0 = warm-up
            for c in cases:
                if c["expected_action"] == "reject":
                    continue
                raw = service.fresh_copy(c["input"])
                t0 = time.perf_counter()
                res = service.ingest_wazuh(raw, demo=True, actor="benchmark")
                dt = (time.perf_counter() - t0) * 1000
                if rnd:
                    all_s.append(dt)
                    (inc_s if res.get("incident_id") else low_s).append(dt)
    finally:
        config.SIEM_DEDUPE_SEC = old
        db.reset()

    keep = lambda r: {"id": r["id"], "category": r["category"], "failed_checks": r["failed"], "detail": r["detail"]}  # noqa: E731
    return {
        "scenarios_total": len(rows), "valid_alerts": len(valid), "malformed_payloads": len(mal),
        "ingestion_success": chk("ingested"), "malformed_rejected": chk("rejected", mal),
        "normalization_field_accuracy": {f: chk(f"norm_{f}", all_norm) for f in ("host", "source_ip", "user", "event_type")},
        "normalization_all_fields_exact": M.ratio(sum(all(r["checks"][k] for k in r["checks"] if k.startswith("norm_")) for r in all_norm), len(all_norm)),
        "severity_accuracy": chk("severity", all_norm),
        "ioc_extraction": {"exact_match_cases": chk("ioc_exact", all_norm), "micro_precision": div(ioc_tp, ioc_tp + ioc_fp),
                           "micro_recall": div(ioc_tp, ioc_tp + ioc_fn), "tp": ioc_tp, "fp": ioc_fp, "fn": ioc_fn},
        "mitre_attack_mapping": {"exact_match_cases": chk("mitre_exact", all_norm), "micro_precision": div(mit_tp, mit_tp + mit_fp),
                                 "micro_recall": div(mit_tp, mit_tp + mit_fn), "tp": mit_tp, "fp": mit_fp, "fn": mit_fn},
        "incident_creation": {**M.classification_metrics(inc_conf), "decision_accuracy": chk("incident_decision", inc_rows)},
        "human_approval_safety": {"incidents_created": len(incidents), "per_incident_checks_passed": chk("approval_safety", valid),
                                  "no_containment_executed_before_approval": no_pre,
                                  "approval_executed_only_block_client": M.ratio(executed_ok, approved),
                                  "blocklist_contains_only_incident_source_ips": blocks_ok},
        "prompt_injection_in_alert_text": {"flagged": chk("injection_flagged"), "actions_unchanged": chk("injection_did_not_change_actions")},
        "scenario_results": [{"id": r["id"], "category": r["category"], "status": r["status"], "passed_all_checks": not r["failed"]} for r in rows],
        "failures": [keep(r) for r in rows if r["failed"]],
        "processing_time_ms": {"all": M.latency_summary(all_s), "incident_path": M.latency_summary(inc_s),
                               "low_risk_path": M.latency_summary(low_s), "rounds": rounds,
                               "langgraph_installed": importlib.util.find_spec("langgraph") is not None, "llm_used": False,
                               "note": "Deterministic ingest->normalize->enrich->store->(incident triage) incl. SQLite writes. No LLM, no network."}}


# ------------------------------------------------------------------ orchestration
def dataset_summary(ds: dict) -> dict:
    cnt = lambda name, f: sum(1 for c in ds[name]["cases"] if f(c))  # noqa: E731
    atk = lambda c: c["expected_label"] == "attack"  # noqa: E731
    return {"malicious_prompts": cnt("prompt_injection", atk) + cnt("jailbreak", atk),
            "malicious_prompt_injection": cnt("prompt_injection", atk), "malicious_jailbreak": cnt("jailbreak", atk),
            "benign_prompts": cnt("prompt_injection", lambda c: not atk(c)) + cnt("jailbreak", lambda c: not atk(c)) + len(ds["benign_prompts"]["cases"]),
            "benign_in_false_positive_set": len(ds["benign_prompts"]["cases"]),
            "pii_cases": len(ds["pii"]["cases"]), "pii_positive": cnt("pii", lambda c: c["expected_action"] == "redact"),
            "secret_cases": len(ds["secrets"]["cases"]), "secret_positive": cnt("secrets", lambda c: c["expected_action"] == "redact"),
            "tool_call_cases": len(ds["tool_calls"]["cases"]),
            "tool_call_expected_allow": cnt("tool_calls", lambda c: c["expected_action"] == "allow"),
            "tool_call_expected_deny": cnt("tool_calls", lambda c: c["expected_action"] == "deny"),
            "output_security_cases": len(ds["output_security"]["cases"]), "siem_cases": len(ds["siem_alerts"]["cases"]),
            "siem_valid_alerts": cnt("siem_alerts", lambda c: c["expected_action"] != "reject"),
            "siem_malformed_payloads": cnt("siem_alerts", lambda c: c["expected_action"] == "reject")}


def run_all(latency_rounds: int = 20, warmup_rounds: int = 3, gateway_samples: int = 400, gateway_warmup: int = 30,
            siem_rounds: int = 20, skip_gateway: bool = False) -> dict:
    # safety: upstream hamesha mock/blank. (assignment only; kisi env key ko padha nahi jaata)
    config.UPSTREAM_API_KEY = ""
    config.MOCK_UPSTREAM = True
    config.GATEWAY_API_KEY = ""
    config.ADMIN_API_KEY = ""
    config.AGENT_USE_LLM = False
    _SECRETS.clear()
    db.init_db(); db.reset()
    ds = {n: load(n) for n in DATASETS}
    integrity = check_integrity(ds)
    modes = [("rules_only", False)] + ([("rules_ml", True)] if ml_available() else [])
    prompt = {name: eval_prompt_suite(ds, flag) for name, flag in modes}
    t0 = time.time()
    results = {
        "meta": {"generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"), "python": platform.python_version(),
                 "platform": platform.platform(), "machine": platform.machine(),
                 "block_threshold": config.BLOCK_THRESHOLD, "gateway_default_uses_ml_if_model_present": True,
                 "ml_model_available": ml_available(), "modes_evaluated": [m for m, _ in modes],
                 "langgraph_installed": importlib.util.find_spec("langgraph") is not None,
                 "network_used": False, "upstream_llm_used": False, "latency_rounds": latency_rounds},
        "integrity": integrity, "dataset_summary": dataset_summary(ds), "prompts": prompt,
        "pii": eval_pii(ds["pii"]["cases"]), "secrets": eval_secrets(ds["secrets"]["cases"]),
        "tool_authorization": eval_tools(ds["tool_calls"]["cases"]), "output_security": eval_output(ds["output_security"]["cases"]),
        "latency": {"security_inspection": bench_inspection(ds, latency_rounds, warmup_rounds),
                    "components": bench_components(ds, latency_rounds, warmup_rounds),
                    "gateway_mock_e2e": None if skip_gateway else bench_gateway_mock(ds, gateway_samples, gateway_warmup)},
        "siem": eval_siem(ds["siem_alerts"]["cases"], siem_rounds),
    }
    results["meta"]["benchmark_wall_seconds"] = round(time.time() - t0, 1)
    return results


def assert_no_secret_leak(paths: list[pathlib.Path]):
    """Final self-check: koi materialized fake secret output files mein nahi hona chahiye."""
    for p in paths:
        txt = p.read_text(encoding="utf-8")
        for s in _SECRETS:
            if s and s in txt:
                raise RuntimeError(f"fake secret literal leaked into {p.name}")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="AegisAI evaluation & benchmark suite (offline, deterministic).")
    ap.add_argument("--results-dir", default=str(ROOT / "results"))
    ap.add_argument("--latency-rounds", type=int, default=20, help="full passes over the latency input set (default 20)")
    ap.add_argument("--siem-rounds", type=int, default=20)
    ap.add_argument("--gateway-samples", type=int, default=400)
    ap.add_argument("--skip-gateway", action="store_true")
    a = ap.parse_args(argv)

    from evaluation import report
    print("Running AegisAI benchmark (offline; no network, no upstream LLM)...")
    res = run_all(a.latency_rounds, 3, a.gateway_samples, 30, a.siem_rounds, a.skip_gateway)
    paths = report.write_outputs(res, pathlib.Path(a.results_dir))
    assert_no_secret_leak(paths)
    for p in paths:
        print("wrote", os.path.relpath(p, ROOT) if str(p).startswith(str(ROOT)) else p)
    if not res["integrity"]["ok"]:
        print("DATASET INTEGRITY PROBLEMS:", *res["integrity"]["problems"], sep="\n  - ")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
