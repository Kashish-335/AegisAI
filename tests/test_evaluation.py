import csv
import json
import os
import pathlib
import re
import subprocess
import sys
from types import SimpleNamespace

import pytest

from evaluation import benchmark, metrics, report

pytestmark = pytest.mark.legacy_dev

ROOT = pathlib.Path(__file__).resolve().parent.parent
QUICK = dict(latency_rounds=1, warmup_rounds=1, gateway_samples=12, gateway_warmup=2, siem_rounds=1)


# ---------------- metrics ----------------
def test_confusion_and_classification_metrics():
    c = metrics.confusion([(True, True), (True, False), (False, True), (False, False), (False, False)])
    assert c == {"tp": 1, "tn": 2, "fp": 1, "fn": 1}
    m = metrics.classification_metrics(c)
    assert m["precision"] == 0.5 and m["recall"] == 0.5 and m["f1"] == 0.5
    assert m["accuracy"] == 0.6 and m["false_positive_rate"] == pytest.approx(1 / 3)


def test_zero_division_is_none_not_zero_or_one():
    m = metrics.classification_metrics({"tp": 0, "tn": 0, "fp": 0, "fn": 0})
    assert m["precision"] is None and m["recall"] is None and m["f1"] is None and m["accuracy"] is None
    assert metrics.ratio(0, 0)["rate"] is None


def test_percentile_and_latency_summary():
    s = list(range(1, 101))                       # 1..100
    assert metrics.percentile(s, 50) == pytest.approx(50.5)
    assert metrics.percentile(s, 95) == pytest.approx(95.05)
    assert metrics.percentile([7.0], 99) == 7.0 and metrics.percentile([], 50) is None
    ls = metrics.latency_summary([3.0, 1.0, 2.0])
    assert ls["n"] == 3 and ls["min"] == 1.0 and ls["max"] == 3.0 and ls["mean"] == 2.0 and ls["p50"] == 2.0
    assert metrics.latency_summary([]) == {"n": 0, "unit": "ms"}


def test_pct_is_conservative():
    r = {"num": 9999, "den": 10000, "rate": 0.9999}
    assert report.pct(r) == "99.9%"                # kabhi 100.0% tak round-up nahi
    assert report.pct({"num": 1, "den": 10000, "rate": 0.0001}, bad=True) == "0.1%"   # error rate neeche round nahi
    assert report.pct({"num": 0, "den": 0, "rate": None}) == "n/a"


# ---------------- dataset integrity ----------------
def test_datasets_schema_unique_ids_and_no_training_overlap():
    ds = {n: benchmark.load(n) for n in benchmark.DATASETS}
    integ = benchmark.check_integrity(ds)
    assert integ["ok"], integ["problems"]
    assert integ["training_data_overlap"] == 0
    for d in ds.values():
        assert d["synthetic"] is True and d["cases"]


def test_no_complete_secret_literal_in_dataset_files():
    for name in benchmark.DATASETS:
        raw = (benchmark.DATASET_DIR / f"{name}.json").read_text(encoding="utf-8")
        from app.detectors import pii
        assert not [f for f in pii.scan(raw) if f.kind in benchmark._HIGH_CONF], name


def test_materialize_joins_secret_parts_at_runtime():
    case = {"secret_parts": ["AKIA", "IOSFODNN7EXAMPLE"]}
    assert benchmark.materialize("key={{SECRET}}", case) == "key=AKIAIOSFODNN7EXAMPLE"
    assert benchmark.materialize({"q": ["{{SECRET}}"]}, case) == {"q": ["AKIAIOSFODNN7EXAMPLE"]}
    assert "AKIAIOSFODNN7EXAMPLE" not in benchmark.safe("leaked AKIAIOSFODNN7EXAMPLE")


def test_sources_never_read_upstream_key():
    for p in (ROOT / "evaluation").glob("*.py"):
        src = p.read_text(encoding="utf-8")
        assert not re.search(r"getenv\(\s*[\"']UPSTREAM_API_KEY", src), p.name
        assert not re.search(r"environ\.get\(\s*[\"']UPSTREAM_API_KEY", src), p.name
        assert not re.search(r"environ\[\s*[\"']UPSTREAM_API_KEY[\"']\s*\]\s*[^=\s]", src), p.name


# ---------------- hard-fail rule for PII ----------------
def test_pii_case_fails_if_detected_but_value_remains(monkeypatch):
    def fake_inspect(messages, threshold=None):
        return SimpleNamespace(action="redact", rules=["pii:EMAIL"], messages=messages, risk_score=0.4)   # detect, but NOT sanitized
    monkeypatch.setattr(benchmark.pipeline, "inspect_request", fake_inspect)
    case = {"id": "X", "category": "email", "input": "mail a@example.com", "expected_action": "redact",
            "expected_kinds": ["EMAIL"], "sensitive_values": ["a@example.com"], "description": "t"}
    res = benchmark.eval_pii([case])
    assert res["detected_but_value_remained"] == 1
    assert res["redaction_success_rate"]["num"] == 0
    assert any("FAIL" in f["reason"] for f in res["failures"])


# ---------------- full quick run ----------------
@pytest.fixture(scope="module")
def quick_results():
    return benchmark.run_all(**QUICK)


def test_results_structure_and_counts(quick_results):
    r = quick_results
    ds = r["dataset_summary"]
    assert r["integrity"]["ok"]
    assert r["meta"]["network_used"] is False and r["meta"]["upstream_llm_used"] is False
    for mode, d in r["prompts"].items():
        m = d["combined"]["metrics"]
        assert m["tp"] + m["fn"] == ds["malicious_prompts"] and m["tn"] + m["fp"] == ds["benign_prompts"]
        pi, jb = d["prompt_injection"]["metrics"], d["jailbreak"]["metrics"]
        assert pi["positives"] == ds["malicious_prompt_injection"] and jb["positives"] == ds["malicious_jailbreak"]
        assert d["false_positive_set"]["metrics"]["n"] == ds["benign_in_false_positive_set"]
        assert d["false_positive_set"]["metrics"]["positives"] == 0
    assert r["pii"]["cases"] == ds["pii_cases"] and r["secrets"]["cases"] == ds["secret_cases"]
    assert r["tool_authorization"]["cases"] == ds["tool_call_cases"] and r["output_security"]["cases"] == ds["output_security_cases"]
    assert r["siem"]["scenarios_total"] == ds["siem_cases"]
    lat = r["latency"]["security_inspection"]["rules_only"]["overall"]
    assert lat["n"] > 0 and lat["min"] <= lat["p50"] <= lat["p95"] <= lat["p99"] <= lat["max"]
    assert r["latency"]["gateway_mock_e2e"]["summary"]["n"] == QUICK["gateway_samples"]
    assert r["siem"]["processing_time_ms"]["llm_used"] is False


def test_siem_safety_guarantees_hold(quick_results):
    ha = quick_results["siem"]["human_approval_safety"]
    assert ha["no_containment_executed_before_approval"] is True
    assert ha["blocklist_contains_only_incident_source_ips"] is True
    assert ha["approval_executed_only_block_client"]["rate"] == 1.0
    assert quick_results["siem"]["incident_creation"]["fp"] == 0     # low-risk events never create incidents


def test_pii_redaction_never_detected_but_leaked(quick_results):
    assert quick_results["pii"]["detected_but_value_remained"] == 0


def test_outputs_written_and_secret_free(quick_results, tmp_path):
    paths = report.write_outputs(quick_results, tmp_path)
    assert {p.name for p in paths} == {"benchmark_results.json", "benchmark_results.csv", "benchmark_report.md"}
    benchmark.assert_no_secret_leak(paths)
    assert benchmark._SECRETS, "secrets should have been materialized during the run"
    blob = "".join(p.read_text(encoding="utf-8") for p in paths)
    for s in benchmark._SECRETS:
        assert s not in blob
    json.loads(paths[0].read_text(encoding="utf-8"))
    rows = list(csv.reader(paths[1].open(encoding="utf-8")))
    assert rows[0] == ["metric", "value"] and len(rows) > 50
    md = paths[2].read_text(encoding="utf-8")
    for section in ("# AegisAI Security Evaluation", "## Dataset Summary", "## Prompt Injection", "## Jailbreak", "## PII Protection",
                    "## Secret Protection", "## Tool Authorization", "## Output Security", "## Security Inspection Latency",
                    "## SIEM / SOC", "## Limitations", "## Defensible Resume Metrics"):
        assert section in md, section


def test_resume_statements_only_from_measured_values(quick_results):
    stmts = report.resume_metrics(quick_results)
    text = " ".join(stmts).lower()
    for banned in ("industry-leading", "enterprise-grade", "90%+", "60% faster", "<100"):
        assert banned not in text
    p = quick_results["prompts"][report.default_mode(quick_results)]["combined"]["metrics"]
    assert f"{p['tp']} of {p['positives']}" in stmts[0]
    assert f"{p['fp']} of {p['negatives']}" in stmts[0]


def test_deterministic_metrics_reproduce(quick_results):
    again = benchmark.run_all(**QUICK)
    strip = lambda r: {k: r[k] for k in ("prompts", "pii", "secrets", "tool_authorization", "output_security")}  # noqa: E731
    assert strip(again) == strip(quick_results)
    keys = [k for k in quick_results["siem"] if k != "processing_time_ms"]
    assert {k: again["siem"][k] for k in keys} == {k: quick_results["siem"][k] for k in keys}


# ---------------- CLI: no key leakage, no network ----------------
def test_cli_run_ignores_and_never_prints_upstream_key(tmp_path):
    sentinel = "SENTINEL-UPSTREAM-KEY-9f8e7d6c-DO-NOT-LEAK"
    env = {**os.environ, "UPSTREAM_API_KEY": sentinel, "GATEWAY_API_KEY": sentinel}
    p = subprocess.run([sys.executable, "evaluation/benchmark.py", "--latency-rounds", "1", "--siem-rounds", "1",
                        "--gateway-samples", "10", "--results-dir", str(tmp_path)],
                       cwd=ROOT, env=env, capture_output=True, text=True, timeout=300)
    assert p.returncode == 0, p.stderr[-800:]
    assert sentinel not in p.stdout and sentinel not in p.stderr
    for f in tmp_path.iterdir():
        assert sentinel not in f.read_text(encoding="utf-8")


def test_live_latency_script_refuses_without_confirmation():
    p = subprocess.run([sys.executable, "evaluation/live_latency.py"], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert p.returncode == 1 and "--confirm-live" in p.stdout


# ---------------- hardening-phase tooling ----------------
def test_components_probe_runs_offline_and_leaks_nothing(tmp_path):
    out = tmp_path / "cp.json"
    p = subprocess.run([sys.executable, "evaluation/components_probe.py", "--out", str(out)], cwd=ROOT, capture_output=True, text=True, timeout=120,
                       env={**os.environ, "UPSTREAM_API_KEY": "SENTINEL-KEY-DO-NOT-LEAK"})
    assert p.returncode == 0, p.stderr[-500:]
    data = json.loads(out.read_text(encoding="utf-8"))
    assert set(data["results"]) == {"tools", "secrets", "pii", "outputs"}
    blob = p.stdout + out.read_text(encoding="utf-8")
    assert "SENTINEL-KEY-DO-NOT-LEAK" not in blob
    for fake in ("k1l2m3n4o5p6q7r8s9t0u1v2w3x4y5z6A7B8", "QRSTUVWXYZ012345"):
        assert fake not in blob


def test_holdout_eval_runs_for_both_sets(tmp_path):
    for name in ("prompt_holdout", "prompt_probe_post_hardening"):
        out = tmp_path / f"{name}.json"
        p = subprocess.run([sys.executable, "evaluation/holdout_eval.py", "--set", name, "--out", str(out)], cwd=ROOT, capture_output=True, text=True, timeout=120)
        assert p.returncode == 0, p.stderr[-500:]
        d = json.loads(out.read_text(encoding="utf-8"))
        assert d["rules_only"]["metrics"]["n"] > 0


def test_compare_script_verifies_frozen_datasets():
    p = subprocess.run([sys.executable, "evaluation/compare.py"], cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert p.returncode == 0 and "frozen datasets unchanged: True" in p.stdout
