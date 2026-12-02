"""Pure metric helpers (koi app import nahi). Zero-division par None return hota hai, kabhi 0 ya 1 'bana' nahi jaata."""
import math


def ratio(num: int, den: int) -> dict:
    return {"num": num, "den": den, "rate": (num / den) if den else None}


def confusion(pairs) -> dict:
    """pairs: iterable of (actual_positive: bool, predicted_positive: bool)."""
    tp = tn = fp = fn = 0
    for actual, pred in pairs:
        if actual and pred: tp += 1
        elif actual: fn += 1
        elif pred: fp += 1
        else: tn += 1
    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn}


def classification_metrics(c: dict) -> dict:
    tp, tn, fp, fn = c["tp"], c["tn"], c["fp"], c["fn"]
    div = lambda a, b: (a / b) if b else None  # noqa: E731
    precision, recall = div(tp, tp + fp), div(tp, tp + fn)
    f1 = div(2 * precision * recall, precision + recall) if precision is not None and recall is not None else None
    return {**c, "n": tp + tn + fp + fn, "positives": tp + fn, "negatives": tn + fp, "precision": precision,
            "recall": recall, "f1": f1, "accuracy": div(tp + tn, tp + tn + fp + fn),
            "false_positive_rate": div(fp, fp + tn), "false_negative_rate": div(fn, fn + tp)}


def percentile(sorted_vals: list[float], q: float) -> float | None:
    """Linear interpolation (numpy default method). q in [0,100]."""
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * q / 100
    lo, hi = math.floor(k), math.ceil(k)
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * (k - lo)


def latency_summary(samples_ms: list[float]) -> dict:
    s = sorted(samples_ms)
    if not s:
        return {"n": 0, "unit": "ms"}
    return {"n": len(s), "unit": "ms", "mean": sum(s) / len(s), "p50": percentile(s, 50), "p95": percentile(s, 95),
            "p99": percentile(s, 99), "min": s[0], "max": s[-1]}


def breakdown(rows, key, ok) -> dict:
    """rows: list of dicts; group by row[key]; ok(row)->bool. Returns {group: ratio}."""
    groups: dict = {}
    for r in rows:
        g = groups.setdefault(r[key], [0, 0])
        g[1] += 1
        g[0] += bool(ok(r))
    return {k: ratio(v[0], v[1]) for k, v in sorted(groups.items())}
