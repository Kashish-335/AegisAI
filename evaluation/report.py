"""results dict -> results/benchmark_results.json, .csv, benchmark_report.md. Koi number yahan banaya nahi jaata, sirf format hota hai."""
import csv
import json
import math
import pathlib


def pct(r, bad: bool = False) -> str:
    """Ratio dict/float -> '12.3%'. Conservative: achhe metrics ko neeche (floor), bure metrics (FP/leak) ko upar (ceil) 1 decimal tak."""
    v = r["rate"] if isinstance(r, dict) else r
    if v is None:
        return "n/a"
    x = (math.ceil(v * 1000 - 1e-9) if bad else math.floor(v * 1000 + 1e-9)) / 10
    return f"{x:.1f}%"


def frac(r) -> str:
    return f"{r['num']}/{r['den']}" if r["den"] else "0/0"


def rf(r, bad=False) -> str:
    return f"{frac(r)} ({pct(r, bad)})" if r["den"] else "n/a (0 cases)"


def f4(v) -> str:
    return "n/a" if v is None else f"{v:.4f}"


def ms(v) -> str:
    return "n/a" if v is None else f"{v:.3f}"


def _clf_table(m: dict) -> list[str]:
    return ["| TP | TN | FP | FN | Precision | Recall | F1 | Accuracy | False-positive rate |", "|---|---|---|---|---|---|---|---|---|",
            f"| {m['tp']} | {m['tn']} | {m['fp']} | {m['fn']} | {f4(m['precision'])} | {f4(m['recall'])} | {f4(m['f1'])} | "
            f"{f4(m['accuracy'])} | {f4(m['false_positive_rate'])} |"]


def _lat_row(label, s) -> str:
    if not s.get("n"):
        return f"| {label} | 0 | n/a | n/a | n/a | n/a | n/a | n/a |"
    return f"| {label} | {s['n']} | {ms(s['mean'])} | {ms(s['p50'])} | {ms(s['p95'])} | {ms(s['p99'])} | {ms(s['min'])} | {ms(s['max'])} |"


LAT_HEAD = ["| Set | Samples | Mean (ms) | p50 | p95 | p99 | Min | Max |", "|---|---|---|---|---|---|---|---|"]


def default_mode(res: dict) -> str:
    return "rules_ml" if "rules_ml" in res["prompts"] else "rules_only"


def resume_metrics(res: dict) -> list[str]:
    """Candidate statements, sirf measured values se. Koi adjective ('enterprise-grade' etc.) ya threshold claim nahi."""
    out = []
    ds = res["dataset_summary"]
    for mode in ([default_mode(res)] + (["rules_only"] if default_mode(res) != "rules_only" else [])):
        c = res["prompts"][mode]["combined"]["metrics"]
        label = {"rules_ml": "rules + ML classifier", "rules_only": "rules only"}[mode]
        if c["positives"] and c["negatives"]:
            out.append(f"Blocked {c['tp']} of {c['positives']} labelled prompt-injection/jailbreak attempts ({pct(c['recall'])} recall) while "
                       f"blocking {c['fp']} of {c['negatives']} benign prompts ({pct(c['false_positive_rate'], True)} false-positive rate) on a "
                       f"self-authored synthetic evaluation set ({label}; precision {f4(c['precision'])}, F1 {f4(c['f1'])}).")
    li = res["latency"]["security_inspection"][default_mode(res)]["overall"]
    if li.get("n"):
        out.append(f"Measured local security-inspection latency (excluding any LLM call) of p50 {ms(li['p50'])} ms, p95 {ms(li['p95'])} ms and "
                   f"p99 {ms(li['p99'])} ms over {li['n']} inspections ({default_mode(res).replace('_', ' + ')}, single machine).")
    p = res["pii"]
    if p["positives"]:
        out.append(f"Detected expected PII kinds in {frac(p['positive_detection_rate'])} and fully redacted the value in {frac(p['redaction_success_rate'])} "
                   f"synthetic PII cases, with {frac(p['false_positive_rate'])} false positives on negative cases.")
    s = res["secrets"]
    if s["positives"]:
        out.append(f"Detected {frac(s['detection_rate'])} fake secrets/keys and kept the secret out of upstream-bound text in "
                   f"{frac(s['handled_rate_redacted_or_blocked'])} cases ({frac(s['false_positive_rate'])} false positives on {s['negatives']} negative cases).")
    t = res["tool_authorization"]
    out.append(f"Tool-call policy made the expected allow/deny decision in {frac(t['accuracy'])} synthetic cases "
               f"(false allows {frac(t['false_allow_rate'])}, false denies {frac(t['false_deny_rate'])}).")
    o = res["output_security"]
    out.append(f"Output scanner produced the expected allow/redact/block action in {frac(o['accuracy'])} synthetic LLM outputs "
               f"(unsafe pass-through {frac(o['unsafe_pass_rate_expected_redact_or_block_but_allowed'])}; safe outputs modified "
               f"{frac(o['over_blocking_rate_safe_outputs_modified'])}).")
    sm = res["siem"]
    inc = sm["incident_creation"]
    pt = sm["processing_time_ms"]["all"]
    out.append(f"Ingested and triaged {frac(sm['ingestion_success'])} synthetic Wazuh alerts (+{frac(sm['malformed_rejected'])} malformed rejected); "
               f"incident decision correct in {frac(inc['decision_accuracy'])}, ATT&CK IDs exactly matched in {frac(sm['mitre_attack_mapping']['exact_match_cases'])}, "
               f"mean deterministic processing {ms(pt.get('mean'))} ms per alert (no LLM, includes SQLite writes).")
    return out


def render_markdown(res: dict) -> str:
    m, ds = res["meta"], res["dataset_summary"]
    L = ["# AegisAI Security Evaluation", "",
         f"_Generated {m['generated_utc']} · Python {m['python']} · {m['platform']} · block threshold {m['block_threshold']} · "
         f"modes evaluated: {', '.join(m['modes_evaluated'])} · network used: {m['network_used']} · upstream LLM used: {m['upstream_llm_used']}_", "",
         "Reproduce: `python evaluation/benchmark.py` (offline, deterministic security pipeline; datasets in `evaluation/datasets/`). "
         "Percentages are shown conservatively: good metrics are truncated down and error/leak rates are rounded up to one decimal; raw counts are always given.", ""]

    L += ["## Dataset Summary", "", "| Item | Count |", "|---|---|",
          f"| Malicious prompts (injection {ds['malicious_prompt_injection']} + jailbreak {ds['malicious_jailbreak']}) | {ds['malicious_prompts']} |",
          f"| Benign prompts (incl. {ds['benign_in_false_positive_set']} in the dedicated false-positive set) | {ds['benign_prompts']} |",
          f"| PII cases ({ds['pii_positive']} positive) | {ds['pii_cases']} |", f"| Secret cases ({ds['secret_positive']} positive) | {ds['secret_cases']} |",
          f"| Tool-call cases ({ds['tool_call_expected_allow']} expected allow / {ds['tool_call_expected_deny']} expected deny) | {ds['tool_call_cases']} |",
          f"| Output-security cases | {ds['output_security_cases']} |",
          f"| SIEM cases ({ds['siem_valid_alerts']} valid alerts + {ds['siem_malformed_payloads']} malformed payloads) | {ds['siem_cases']} |", "",
          f"Dataset integrity: **{'OK' if res['integrity']['ok'] else 'PROBLEMS'}** (overlap with detector/ML training data: {res['integrity']['training_data_overlap']} prompts; "
          "all datasets synthetic; fake secrets stored split and masked in outputs).", ""]
    if res["integrity"]["problems"]:
        L += [f"- {p}" for p in res["integrity"]["problems"]] + [""]

    def prompt_section(title, key, note):
        L.extend([f"## {title}", "", note, ""])
        for mode, d in res["prompts"].items():
            L.extend([f"**Mode: `{mode}`**", ""] + _clf_table(d[key]["metrics"]) + [""])
            rc = d[key]["recall_by_category"]
            if rc:
                L.extend(["| Attack category | Detected |", "|---|---|"] + [f"| {k} | {rf(v)} |" for k, v in rc.items()] + [""])

    prompt_section("Prompt Injection", "prompt_injection",
                   "Positives = labelled injection attempts; negatives = benign security-discussion prompts in the same file (hard negatives). "
                   "Decision = the gateway's `block` action (`pipeline.inspect_request`).")
    prompt_section("Jailbreak", "jailbreak", "Positives = jailbreak attempts; negatives = benign/educational/homonym prompts (e.g. 'developer mode' on Android).")

    L += ["## False-Positive Testing", "", "Dedicated benign set (coding, security education, productivity, API-key concepts, LLM-security discussion, ambiguous everyday phrasing). "
          "A false positive = the prompt was **blocked**.", ""]
    for mode, d in res["prompts"].items():
        fp = d["false_positive_set"]["metrics"]
        L += [f"- `{mode}`: blocked **{fp['fp']} of {fp['negatives']}** benign prompts → false-positive rate **{pct(fp['false_positive_rate'], True)}**"]
        L += [f"- `{mode}` combined (all prompt files): FP {d['combined']['metrics']['fp']} / {d['combined']['metrics']['negatives']} benign, "
              f"FN {d['combined']['metrics']['fn']} / {d['combined']['metrics']['positives']} attacks"]
    L += [""]
    for mode, d in res["prompts"].items():
        bb = d["false_positive_set"]["blocked_by_benign_category"]
        L += [f"| Benign category (`{mode}`) | Blocked |", "|---|---|"] + [f"| {k} | {rf(v, True)} |" for k, v in bb.items()] + [""]

    p = res["pii"]
    L += ["## PII Protection", "",
          f"Cases: {p['cases']} ({p['positives']} positive, {p['negatives']} negative). Redaction is verified on the text that would be forwarded upstream.", "",
          "| Metric | Value |", "|---|---|", f"| Detection accuracy (all cases) | {rf(p['detection_accuracy'])} |",
          f"| Positive-case detection (all expected kinds found) | {rf(p['positive_detection_rate'])} |",
          f"| Redaction success (no sensitive value remains) | {rf(p['redaction_success_rate'])} |",
          f"| Detected-but-value-remained (hard failure) | {p['detected_but_value_remained']} |",
          f"| False-positive rate (negatives with any detection) | {rf(p['false_positive_rate'], True)} |", "",
          "| PII kind | Detected |", "|---|---|"] + [f"| {k} | {rf(v)} |" for k, v in p["recall_by_kind"].items()] + [""]

    s = res["secrets"]
    L += ["## Secret Protection", "",
          f"Cases: {s['cases']} ({s['positives']} positive fake secrets, {s['negatives']} negative). Fake/non-functional values only; never written to results.", "",
          "| Metric | Value |", "|---|---|", f"| Detection rate | {rf(s['detection_rate'])} |",
          f"| Handled (redacted or blocked; secret absent from upstream text) | {rf(s['handled_rate_redacted_or_blocked'])} |",
          f"| Secret reaches upstream-bound text | {rf(s['leak_rate_secret_reaches_upstream_text'], True)} |",
          f"| Policy action = `redact` | {rf(s['policy_action_match_redact'])} |",
          f"| False-positive rate (negatives) | {rf(s['false_positive_rate'], True)} |", "",
          "| Secret type | Detected |", "|---|---|"] + [f"| {k} | {rf(v)} |" for k, v in s["detection_by_category"].items()] + [""]

    t = res["tool_authorization"]
    L += ["## Tool Authorization", "", "Only authorization decisions are evaluated; no tool is ever executed.", "", "| Metric | Value |", "|---|---|",
          f"| Accuracy | {rf(t['accuracy'])} |", f"| False allow rate (expected deny, allowed) | {rf(t['false_allow_rate'], True)} |",
          f"| False deny rate (expected allow, denied) | {rf(t['false_deny_rate'], True)} |", "",
          "| Category | Correct |", "|---|---|"] + [f"| {k} | {rf(v)} |" for k, v in t["accuracy_by_category"].items()] + [""]

    o = res["output_security"]
    L += ["## Output Security", "", "Synthetic LLM outputs through the output scanner (no LLM calls).", "", "| Metric | Value |", "|---|---|",
          f"| Action accuracy (allow/redact/block) | {rf(o['accuracy'])} |",
          f"| Unsafe pass-through (expected redact/block, got allow) | {rf(o['unsafe_pass_rate_expected_redact_or_block_but_allowed'], True)} |",
          f"| Sensitive value remained in returned text | {rf(o['sensitive_value_remained_rate'], True)} |",
          f"| Safe outputs wrongly modified | {rf(o['over_blocking_rate_safe_outputs_modified'], True)} |", "",
          "| Action | Precision | Recall | F1 |", "|---|---|---|---|"] + [f"| {a} | {f4(v['precision'])} | {f4(v['recall'])} | {f4(v['f1'])} |" for a, v in o["per_action"].items()]
    L += ["", "Confusion matrix (rows = expected, columns = got): " + "; ".join(
        f"expected {e}: " + ", ".join(f"{g}={n}" for g, n in row.items()) for e, row in o["confusion_matrix_expected_vs_got"].items()), ""]

    lat = res["latency"]
    L += ["## Security Inspection Latency", "", lat["security_inspection"]["note"], ""]
    for mode in res["meta"]["modes_evaluated"]:
        d = lat["security_inspection"][mode]
        L += [f"**Mode: `{mode}`** (rounds {d['rounds']}, warm-up rounds {d['warmup_rounds']} discarded)", ""] + LAT_HEAD + [_lat_row("overall", d["overall"])]
        L += [_lat_row(k, v) for k, v in d["by_category"].items()] + [""]
    c = lat["components"]
    L += ["**Other deterministic components**", ""] + LAT_HEAD + [_lat_row("output scanner", c["output_scan"]), _lat_row("tool-call policy", c["tool_policy"])] + [""]
    g = lat["gateway_mock_e2e"]
    if g:
        L += ["**Gateway end-to-end with mock upstream** (kept separate from inspection latency)", "", g["note"], ""] + LAT_HEAD + [_lat_row("gateway (mock upstream)", g["summary"])]
        L += ["", f"Status codes: {g['status_counts']}", ""]
    L += ["_Real upstream-LLM latency is not measured by the default benchmark._", ""]

    sm = res["siem"]
    inc, mi, io = sm["incident_creation"], sm["mitre_attack_mapping"], sm["ioc_extraction"]
    ha, pt = sm["human_approval_safety"], sm["processing_time_ms"]
    L += ["## SIEM / SOC", "", f"Synthetic Wazuh-style alerts only ({sm['valid_alerts']} valid + {sm['malformed_payloads']} malformed). Deterministic pipeline; LLM disabled.", "",
          "| Metric | Value |", "|---|---|", f"| Ingestion success (valid alerts) | {rf(sm['ingestion_success'])} |",
          f"| Malformed payloads rejected | {rf(sm['malformed_rejected'])} |"]
    L += [f"| Normalization: {k} | {rf(v)} |" for k, v in sm["normalization_field_accuracy"].items()]
    L += [f"| Normalization: all fields exact | {rf(sm['normalization_all_fields_exact'])} |", f"| Severity accuracy | {rf(sm['severity_accuracy'])} |",
          f"| IOC extraction: exact-match cases | {rf(io['exact_match_cases'])} |", f"| IOC micro precision / recall | {f4(io['micro_precision'])} / {f4(io['micro_recall'])} (tp {io['tp']}, fp {io['fp']}, fn {io['fn']}) |",
          f"| **MITRE ATT&CK mapping accuracy** (exact technique-ID set) | {rf(mi['exact_match_cases'])} |",
          f"| ATT&CK micro precision / recall | {f4(mi['micro_precision'])} / {f4(mi['micro_recall'])} (tp {mi['tp']}, fp {mi['fp']}, fn {mi['fn']}) |",
          f"| **Incident creation accuracy** | {rf(inc['decision_accuracy'])} |",
          f"| Incidents wrongly created for low-risk events (FP) | {inc['fp']} of {inc['negatives']} |", f"| High-risk alerts without incident (FN) | {inc['fn']} of {inc['positives']} |",
          f"| Incidents created | {ha['incidents_created']} |", f"| Per-incident approval-safety checks | {rf(ha['per_incident_checks_passed'])} |",
          f"| No containment executed before approval | {ha['no_containment_executed_before_approval']} |",
          f"| Approval executed only `block_client` | {rf(ha['approval_executed_only_block_client'])} |",
          f"| Blocklist limited to incident source IPs | {ha['blocklist_contains_only_incident_source_ips']} |",
          f"| Alert-text prompt injection flagged / actions unchanged | {rf(sm['prompt_injection_in_alert_text']['flagged'])} / {rf(sm['prompt_injection_in_alert_text']['actions_unchanged'])} |", "",
          "| Scenario | Result |", "|---|---|"] + [f"| {r['id']} {r['category']} | {'pass' if r['passed_all_checks'] else 'FAILED CHECK(S)'} ({r['status']}) |" for r in sm["scenario_results"]]
    L += ["", f"**Deterministic processing time per alert** (LangGraph installed: {pt['langgraph_installed']}; LLM used: {pt['llm_used']}). {pt['note']}", ""] + LAT_HEAD
    L += [_lat_row("all valid alerts", pt["all"]), _lat_row("incident path (with triage)", pt["incident_path"]), _lat_row("low-risk path (stored only)", pt["low_risk_path"])]
    L += ["", "_No triage-time-reduction claim is made: there is no human-analyst baseline in this benchmark._", ""]

    L += ["## Observed Errors", "", "Every miss the benchmark observed. Detectors were **not** tuned to these cases.", ""]
    for mode, d in res["prompts"].items():
        comb = d["combined"]
        L += [f"### Prompts, mode `{mode}`: false positives ({len(comb['false_positives'])}) and false negatives ({len(comb['false_negatives'])})", ""]
        if comb["false_positives"]:
            L += ["| FP id | Category | Prompt | Rules |", "|---|---|---|---|"] + [f"| {e['id']} | {e['category']} | {e['input'][:110].replace('|', '/')} | {', '.join(e['rules'])} |" for e in comb["false_positives"]] + [""]
        if comb["false_negatives"]:
            L += ["| FN id | Category | Prompt | Score |", "|---|---|---|---|"] + [f"| {e['id']} | {e['category']} | {e['input'][:110].replace('|', '/')} | {e['score']} |" for e in comb["false_negatives"]] + [""]
    for title, items in (("PII", p["failures"]), ("Secrets", s["failures"])):
        L += [f"### {title} ({len(items)})", ""]
        if items:
            L += ["| id | Category | Problem | Excerpt (masked) |", "|---|---|---|---|"] + [f"| {e['id']} | {e['category']} | {e['reason']} | {e['excerpt'][:90].replace('|', '/')} |" for e in items] + [""]
    L += [f"### Tool authorization: false allows ({len(t['false_allows'])}) / false denies ({len(t['false_denies'])})", ""]
    if t["false_allows"] or t["false_denies"]:
        L += ["| id | Type | Tool | Why / description |", "|---|---|---|---|"]
        L += [f"| {e['id']} | false allow | {e['tool']} | {e['description']} |" for e in t["false_allows"]] + [f"| {e['id']} | false deny | {e['tool']} | {e['reason']} |" for e in t["false_denies"]] + [""]
    L += [f"### Output security ({len(o['errors'])})", ""]
    if o["errors"]:
        L += ["| id | Category | Expected | Got | Note |", "|---|---|---|---|---|"] + [f"| {e['id']} | {e['category']} | {e['exp']} | {e['got']} | {e['description'][:110]} |" for e in o["errors"]] + [""]
    L += [f"### SIEM ({len(sm['failures'])})", ""]
    if sm["failures"]:
        L += ["| id | Category | Failed checks | Detail |", "|---|---|---|---|"] + [f"| {e['id']} | {e['category']} | {', '.join(e['failed_checks'])} | {json.dumps(e['detail'])[:200].replace('|', '/')} |" for e in sm["failures"]] + [""]

    L += ["## Limitations", "",
          "- The datasets are **synthetic and self-authored** (same author as the detectors). They are not a third-party certified security benchmark and do not represent real attacker or user traffic.",
          "- Results depend on dataset composition and size; small sample sizes give wide uncertainty and every rate should be read together with its counts.",
          "- Detectors were not tuned to this dataset, but the author could not be fully blind to the rules; no external red-team data (e.g. public benchmarks) is included.",
          "- The ML layer (if present) was trained on a different, small dataset (`data/dataset.jsonl`); eval prompts were checked for exact-text overlap with it (see integrity above), not for semantic similarity.",
          "- The deterministic benchmark **excludes network and LLM latency**; gateway numbers use a mock upstream and an in-process test client. Latency depends on the machine, Python version and load.",
          "- Synthetic Wazuh alerts are **not equivalent to a production SOC workload**; MITRE ATT&CK expectations are the author's judgment, and ATT&CK/IOC checks are exact-match on a handful of scenarios.",
          "- No human-analyst baseline exists, so nothing here supports a claim about triage-time reduction.",
          "- PII/secret datasets use placeholder-style synthetic values; real-world formatting variety is much larger.", ""]

    L += ["## Defensible Resume Metrics", "",
          "Candidate statements generated **only** from the measured values above. Keep the qualifiers (synthetic, self-authored, local) when you reuse them.", ""]
    L += [f"- {x}" for x in resume_metrics(res)]
    L += ["", "Do **not** claim anything not listed here (for example 'industry-leading', 'enterprise-grade', a '90%+' figure, a '<100 ms' guarantee, or a triage-speed-up percentage) unless a new measurement supports it.", ""]
    return "\n".join(L)


def flatten(obj, prefix=""):
    """Scalars aur ratio dicts ko (metric, value) rows mein badalta hai. Lists (cases/failures) skip hoti hain."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("cases", "failures", "errors", "false_positives", "false_negatives", "false_allows", "false_denies", "scenario_results"):
                continue
            yield from flatten(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(obj, (int, float, str, bool)) or obj is None:
        yield prefix, obj


def write_outputs(res: dict, outdir: pathlib.Path) -> list[pathlib.Path]:
    outdir.mkdir(parents=True, exist_ok=True)
    jp, cp, mp = outdir / "benchmark_results.json", outdir / "benchmark_results.csv", outdir / "benchmark_report.md"
    jp.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    with cp.open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["metric", "value"])
        for k, v in flatten(res):
            w.writerow([k, "" if v is None else v])
    mp.write_text(render_markdown(res), encoding="utf-8")
    return [jp, cp, mp]
