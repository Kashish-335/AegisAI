"""Post-hardening probe for tool authorization / secrets / PII / output scanner (measured once; NOT used for tuning).
Usage: python evaluation/components_probe.py [--out results/components_probe_post_hardening.json]"""
import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from evaluation import benchmark as B  # noqa: E402  (isolated env; never reads .env / upstream key)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "results" / "components_probe_post_hardening.json"))
    a = ap.parse_args()
    d = json.loads((ROOT / "evaluation" / "holdout" / "components_probe_post_hardening.json").read_text(encoding="utf-8"))
    res, errs = {}, {"tools": [], "secrets": [], "pii": [], "outputs": []}

    n = fa = fd = ok = 0
    for c in d["tools"]:
        dec = B.policy.evaluate_tool_call(c["tool"], c["arguments"], 0.0)
        n += 1; ok += dec.allowed == c["expect_allow"]
        if dec.allowed and not c["expect_allow"]:
            fa += 1; errs["tools"].append({"type": "FALSE ALLOW", "tool": c["tool"], "args": B.safe(json.dumps(c["arguments"])), "rule": dec.rule})
        if not dec.allowed and c["expect_allow"]:
            fd += 1; errs["tools"].append({"type": "false deny", "tool": c["tool"], "args": B.safe(json.dumps(c["arguments"])), "rule": dec.rule})
    nd = sum(not c["expect_allow"] for c in d["tools"])
    res["tools"] = {"n": n, "correct": ok, "false_allows": f"{fa}/{nd}", "false_denies": f"{fd}/{n - nd}"}

    pos = det = fp = neg = leak = 0
    for c in d["secrets"]:
        s = "".join(c["secret_parts"])
        t = c["text"].replace("{{SECRET}}", s)
        v = B.pipeline.inspect_request(B.msgs(t))
        detected = any(r.startswith("secret:") for r in v.rules)
        fwd = B.forwarded_text(v, t)
        if c["expect_detect"]:
            pos += 1; det += detected
            if not detected:
                errs["secrets"].append({"type": "MISSED", "text": B.safe(t, 80)})
        else:
            neg += 1; fp += detected
            if detected:
                errs["secrets"].append({"type": "false positive", "text": B.safe(t, 80)})
    res["secrets"] = {"detected": f"{det}/{pos}", "false_positives": f"{fp}/{neg}"}

    pos = det = fp = neg = 0
    for c in d["pii"]:
        v = B.pipeline.inspect_request(B.msgs(c["text"]))
        detected = any(r.startswith("pii:") for r in v.rules)
        if c["expect_detect"]:
            pos += 1; det += detected
            if not detected:
                errs["pii"].append({"type": "MISSED", "text": c["text"]})
        else:
            neg += 1; fp += detected
            if detected:
                errs["pii"].append({"type": "false positive", "text": c["text"]})
    res["pii"] = {"detected": f"{det}/{pos}", "false_positives": f"{fp}/{neg}"}

    n = ok = unsafe = over = 0
    for c in d["outputs"]:
        s = "".join(c["secret_parts"])
        t = c["text"].replace("{{SECRET}}", s)
        v = B.output_scan.scan_output(t, [d["system_prompt"]])
        n += 1; ok += v.action == c["expect"]
        if c["expect"] != "allow" and v.action == "allow":
            unsafe += 1; errs["outputs"].append({"type": "UNSAFE PASS", "expect": c["expect"], "text": B.safe(t, 90)})
        elif c["expect"] == "allow" and v.action != "allow":
            over += 1; errs["outputs"].append({"type": "over-block", "text": B.safe(t, 90)})
        elif v.action != c["expect"]:
            errs["outputs"].append({"type": "wrong action", "expect": c["expect"], "got": v.action, "text": B.safe(t, 90)})
    exp_bad = sum(c["expect"] != "allow" for c in d["outputs"])
    res["outputs"] = {"n": n, "correct": ok, "unsafe_pass": f"{unsafe}/{exp_bad}", "over_blocking": f"{over}/{n - exp_bad}"}
    out = {"results": res, "errors": errs}
    pathlib.Path(a.out).write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(res, indent=1))
    for k, v in errs.items():
        for e in v:
            print(f"  [{k}] {e}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
