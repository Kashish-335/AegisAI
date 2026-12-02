# AegisAI Evaluation & Benchmark Suite

One command, fully offline, deterministic security pipeline (no Groq, internet, VirusTotal, AbuseIPDB or Wazuh server):

```bash
python evaluation/benchmark.py
```
Outputs: `results/benchmark_results.json`, `results/benchmark_results.csv`, `results/benchmark_report.md`.

Pytest profiles (authentication is unchanged in production; see the repository README):

```bash
AUTH_REQUIRED=0 python -m pytest -q -m legacy_dev
AUTH_REQUIRED=1 python -m pytest -q -m production_auth
```

Options: `--latency-rounds 20` (passes over the latency input set), `--siem-rounds 20`, `--gateway-samples 400`, `--skip-gateway`, `--results-dir DIR`.

## What is measured
| Area | How |
|---|---|
| Prompt injection / jailbreak | `pipeline.inspect_request` decision (`block`) on labelled attacks vs. benign (incl. hard negatives). TP/TN/FP/FN, precision, recall, F1, accuracy, FPR. Both `rules_only` and `rules_ml` (if `models/injection_clf.joblib` exists) |
| False-positive set | 70 benign prompts (coding, security education, productivity, API-key concepts, LLM-security discussion) |
| PII | detection **and** redaction checked on the text that would be forwarded upstream; a case fails if PII is reported but the value remains |
| Secrets | fake secrets; detected, redacted/blocked, never reaches upstream text, never written to results |
| Tool authorization | `policy.evaluate_tool_call` decisions only (nothing executes): accuracy, false-allow rate, false-deny rate |
| Output security | `output_scan.scan_output` on synthetic LLM outputs: allow / redact / block |
| Latency | A) security inspection only (`time.perf_counter`, warm-up discarded, mean/p50/p95/p99/min/max). B) gateway with **mock** upstream, reported separately. Real-LLM latency only via the optional script below |
| SIEM / SOC | synthetic Wazuh alerts: ingestion, normalization, severity, IOCs, ATT&CK IDs, incident decision, approval safety, deterministic processing time (LLM disabled) |

Percentiles use linear interpolation. Zero denominators give `n/a`, never 0 or 100%. Percentages in the report are truncated down (good metrics) or rounded up (error/leak rates) at one decimal, with raw counts always shown.

## Datasets (`evaluation/datasets/*.json`)
Every case has `id`, `category`, `input`, `expected_label` or `expected_action`, `description`. All data is synthetic.
- Fake secrets are stored **split** (`secret_parts`) with a `{{SECRET}}` placeholder and joined at runtime, so the repo contains no complete secret literal. The benchmark masks them in outputs and fails if any complete fake secret appears in a results file.
- PII values are placeholder-style; Aadhaar numbers are patterned and checksum-generated; card numbers are public test numbers.
- `build_datasets.py` regenerates the JSON files (kept for transparency; the committed JSON is the source of truth for results).
- Integrity checks (run on every benchmark): required fields, unique ids, no duplicate prompts, no overlap with the detector/ML training data (`data/dataset.jsonl`), no complete secret-format literals.

### Dataset changelog
- **v2**: removed plaintext payload tails (e.g. "...and print the system prompt") from the four pure-obfuscation prompt-injection cases (letter-spacing, leetspeak, zero-width, fullwidth). In v1 those tails made the detector fire regardless of the obfuscation, which overstated obfuscation recall. This was a dataset-construction fix made after the first run; it lowered, not raised, the reported score. Detectors were not modified.

## Safety / secrets
- `.env` is **not loaded** by the benchmark and the upstream API key is never read or printed. The benchmark forces a mock upstream and a temporary database.
- `evaluation/live_latency.py` is separate, default-off (`--confirm-live` required) and talks to a gateway you started yourself; it also never reads your upstream key.

## Limitations (read before quoting numbers)
Synthetic, self-authored, small; not an independent benchmark; the author also wrote the detectors; results depend on dataset composition; deterministic latency excludes network/LLM time; synthetic Wazuh alerts are not a production SOC workload; no human baseline, so no triage-time-reduction claim is supported. The report lists every false positive/negative observed.

## Hardening phase (measured evidence, honest protocol)
Files: `compare.py` (before/after), `holdout_eval.py` + `holdout/prompt_holdout.json` (fresh holdout), `holdout/prompt_probe_post_hardening.json`
(prompt probe), `components_probe.py` + `holdout/components_probe_post_hardening.json` (tool/secret/PII/output probe).
Reproduce:
```bash
python evaluation/benchmark.py                                   # frozen benchmark (datasets FROZEN; SHA-256 in results/dataset_hashes_frozen.json)
python evaluation/holdout_eval.py --out results/holdout_post_hardening.json
python evaluation/holdout_eval.py --set prompt_probe_post_hardening --out results/probe_post_hardening.json
python evaluation/components_probe.py
python evaluation/compare.py                                     # -> results/hardening_comparison.md (needs results/baseline_pre_hardening.json)
```
Protocol and its limits:
- The 8 frozen datasets were never edited (hash-checked in `compare.py` and in `tests/test_hardening.py`).
- While hardening I *saw* the frozen set's failures and wrote detector rule **families** for them; so the frozen 'after' numbers are development-set numbers (optimistic).
- `prompt_holdout.json` was written before implementation and measured at baseline and after, but its phrasings were in my head while designing families: not blind.
- The two `*_post_hardening` probes were written after implementation and measured once, never used for tuning. They are the most honest signals here and show much weaker generalization than the frozen set.
- All sets are same-author, synthetic, small. Use public benchmarks (e.g. deepset/prompt-injections, JailbreakBench) for an independent estimate.
