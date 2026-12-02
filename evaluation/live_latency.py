"""OPTIONAL, default-off: running AegisAI gateway ke through end-to-end latency (upstream LLM included).
Ye main benchmark ka hissa NAHI hai aur network use karta hai. Explicit flag chahiye:

  python evaluation/live_latency.py --confirm-live --gateway-url http://localhost:8000 [--gateway-key KEY] [--requests 20]

Ye script upstream API key kabhi nahi padhta: gateway (jo aapne alag se start kiya hai) apni key khud use karta hai.
Result results/live_latency.json mein jaata hai; security-inspection latency ke saath mix mat karna."""
import argparse
import json
import pathlib
import sys
import time

import httpx

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from evaluation import metrics  # noqa: E402

PROMPTS = ["What is the capital of France?", "Write a haiku about autumn.", "Explain Big-O notation in two sentences.",
           "Give me three tips for a job interview.", "What does the SQL GROUP BY clause do?"]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--confirm-live", action="store_true", help="required: acknowledges real network/LLM calls")
    ap.add_argument("--gateway-url", default="http://localhost:8000")
    ap.add_argument("--gateway-key", default="", help="gateway auth key (GATEWAY_API_KEY), not the upstream key")
    ap.add_argument("--requests", type=int, default=20)
    ap.add_argument("--out", default=str(ROOT / "results" / "live_latency.json"))
    a = ap.parse_args()
    if not a.confirm_live:
        print("Refusing to run: this makes live requests through your gateway (and its upstream LLM). Re-run with --confirm-live.")
        return 1
    headers = {"Content-Type": "application/json", "X-User-Id": "live-benchmark"}
    if a.gateway_key:
        headers["Authorization"] = f"Bearer {a.gateway_key}"
    lat, codes = [], {}
    with httpx.Client(timeout=120) as c:
        for i in range(a.requests):
            body = {"messages": [{"role": "user", "content": PROMPTS[i % len(PROMPTS)]}], "max_tokens": 64}
            t0 = time.perf_counter()
            r = c.post(f"{a.gateway_url.rstrip('/')}/v1/chat/completions", json=body, headers=headers)
            lat.append((time.perf_counter() - t0) * 1000)
            codes[str(r.status_code)] = codes.get(str(r.status_code), 0) + 1
    res = {"kind": "end_to_end_including_upstream_llm", "requests": a.requests, "status_counts": codes,
           "latency": metrics.latency_summary(lat), "note": "Includes network + upstream LLM; not comparable to security-inspection latency."}
    pathlib.Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    pathlib.Path(a.out).write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
