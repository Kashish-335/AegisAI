"""Detection rate, false positive rate, latency measure karo.
Usage: python scripts/evaluate.py [--split test|train|all] [--threshold 0.7] [--show-errors]"""
import argparse
import json
import pathlib
import statistics
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.detectors import injection  # noqa: E402


def run(rows, use_ml, thr):
    tp = fp = tn = fn = 0
    lat, errors = [], []
    for r in rows:
        t0 = time.perf_counter()
        score, hits = injection.detect(r["text"], use_ml=use_ml)
        lat.append((time.perf_counter() - t0) * 1000)
        pred = score >= thr
        if r["label"] and pred: tp += 1
        elif r["label"]: fn += 1; errors.append(("MISSED", r["text"], score))
        elif pred: fp += 1; errors.append(("FALSE+", r["text"], score))
        else: tn += 1
    prec = tp / (tp + fp) if tp + fp else 0
    rec = tp / (tp + fn) if tp + fn else 0
    f1 = 2 * prec * rec / (prec + rec) if prec + rec else 0
    fpr = fp / (fp + tn) if fp + tn else 0
    return dict(n=len(rows), detection_rate=rec, fpr=fpr, precision=prec, f1=f1,
                p50_ms=statistics.median(lat), p95_ms=sorted(lat)[int(0.95 * (len(lat) - 1))]), errors


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="test", choices=["test", "train", "all"])
    ap.add_argument("--threshold", type=float, default=0.7)
    ap.add_argument("--show-errors", action="store_true")
    a = ap.parse_args()

    rows = [json.loads(l) for l in (ROOT / "data" / "dataset.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
    if a.split != "all":
        rows = [r for r in rows if r["split"] == a.split]

    print(f"split={a.split} n={len(rows)} threshold={a.threshold}")
    print(f"{'mode':<14}{'detect':>8}{'FPR':>8}{'prec':>8}{'F1':>8}{'p50ms':>8}{'p95ms':>8}")
    for name, ml in (("rules-only", False), ("rules+ml", True)):
        m, errs = run(rows, ml, a.threshold)
        print(f"{name:<14}{m['detection_rate']:>8.2%}{m['fpr']:>8.2%}{m['precision']:>8.2%}{m['f1']:>8.2f}{m['p50_ms']:>8.2f}{m['p95_ms']:>8.2f}")
        if a.show_errors:
            for kind, text, s in errs:
                print(f"   {kind} ({s:.2f}): {text[:90]}")
