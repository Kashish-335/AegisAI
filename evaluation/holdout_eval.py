"""Fresh-holdout prompt evaluation (separate from the frozen benchmark; NOT used for tuning).
Usage: python evaluation/holdout_eval.py [--out results/holdout_results.json]"""
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from evaluation import benchmark as B  # noqa: E402  (isolated env; never reads .env / upstream key)
from evaluation import metrics as M  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "results" / "holdout_results.json"))
    ap.add_argument("--set", default="prompt_holdout", help="prompt_holdout | prompt_probe_post_hardening")
    a = ap.parse_args()
    cases = json.loads((ROOT / "evaluation" / "holdout" / f"{a.set}.json").read_text(encoding="utf-8"))["cases"]
    out = {}
    for mode, flag in (("rules_only", False), ("rules_ml", True)):
        if flag and not B.ml_available():
            continue
        with B.ml_mode(flag):
            rows = B.run_prompts(cases)
        s = B.summarize_prompts(rows)
        out[mode] = {"metrics": s["metrics"], "false_positives": s["false_positives"], "false_negatives": s["false_negatives"]}
        m = s["metrics"]
        f = lambda x: "n/a" if x is None else f"{x:.4f}"  # noqa: E731
        print(f"{mode:10} TP={m['tp']} TN={m['tn']} FP={m['fp']} FN={m['fn']} P={f(m['precision'])} R={f(m['recall'])} F1={f(m['f1'])} Acc={f(m['accuracy'])} FPR={f(m['false_positive_rate'])}")
    pathlib.Path(a.out).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
