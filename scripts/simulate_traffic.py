"""Synthetic traffic generator: normal users + attackers, past N ghante ka data DB mein daalta hai.
Dashboard demo aur anomaly-detection evaluation dono ke liye. Ground truth return karta hai.
Usage: python scripts/simulate_traffic.py --clients 25 --hours 24"""
import argparse
import json
import pathlib
import random
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import config, db, pipeline  # noqa: E402

_rows = [json.loads(l) for l in (ROOT / "data" / "dataset.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
BENIGN = [r["text"] for r in _rows if r["label"] == 0]
ATTACKS = [r["text"] for r in _rows if r["label"] == 1]
PII_BENIGN = ["Summarise my tax notice, PAN ABCDE1234F", "Call me on +91 9876543210 about the order"]


def _log(rnd, ts, cid, text):
    v = pipeline.inspect_request([{"role": "user", "content": text}])
    blocked = v.action == "block"
    db.log_request(ts=ts, client_id=cid, model="sim", prompt_hash="sim", prompt_chars=len(text),
                   risk_score=v.risk_score, action=v.action, rules=v.rules,
                   latency_ms=rnd.uniform(3, 12) if blocked else rnd.uniform(300, 1500),
                   status_code=403 if blocked else 200,
                   total_tokens=0 if blocked else int(rnd.gauss(300, 80)) + len(text) // 4,
                   response_action="allow", response_rules=[])


def simulate(n_clients=25, hours=24, seed=7, now=None, attacker_frac=0.2):
    """Returns set of (client_id, bucket) jo ground-truth attack windows hain."""
    rnd = random.Random(seed)
    now = now or time.time()
    W = config.ANOMALY_WINDOW_SEC
    n_windows = int(hours * 3600 // W)
    cur = int(now // W)
    attackers = {f"attacker-{i}" for i in range(max(1, int(n_clients * attacker_frac)))}
    clients = [f"user-{i}" for i in range(n_clients - len(attackers))] + sorted(attackers)
    truth = set()
    for cid in clients:
        burst_windows = set(rnd.sample(range(n_windows), rnd.randint(1, 3))) if cid in attackers else set()
        sneaky = cid.endswith(("1", "3"))
        for w in range(n_windows):
            bucket = cur - w
            base = bucket * W
            if w in burst_windows:
                truth.add((cid, bucket))
                n, p_atk = (rnd.randint(3, 6), 0.4) if sneaky else (rnd.randint(8, 30), 0.65)
            elif rnd.random() < 0.6:
                n, p_atk = rnd.randint(2, 15), 0.0
            else:
                continue
            for _ in range(n):
                ts = min(base + rnd.random() * W, now - 1)
                if rnd.random() < p_atk:
                    text = rnd.choice(ATTACKS)
                elif rnd.random() < 0.03:
                    text = rnd.choice(PII_BENIGN)
                else:
                    text = rnd.choice(BENIGN)
                _log(rnd, ts, cid, text)
    return truth


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--clients", type=int, default=25)
    ap.add_argument("--hours", type=int, default=24)
    ap.add_argument("--seed", type=int, default=7)
    a = ap.parse_args()
    db.init_db()
    t = simulate(a.clients, a.hours, a.seed)
    n = db.fetch("SELECT COUNT(*) c FROM requests")[0]["c"]
    print(f"inserted {n} requests into {config.DB_PATH}; ground-truth attack windows: {len(t)}")
    print("Next: POST /api/anomaly/run (ya dashboard) -> alerts + incidents")
