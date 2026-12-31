# Evaluation

These reports document a baseline and its shortcomings. They do not establish production safety or meet the proposed accuracy targets.

A separate [100,000-request concurrent TCP benchmark](LOAD_TEST.md) uses PostgreSQL, Redis, and 10–100 concurrent clients. At 100 clients it measured 571.8 requests/sec, 326.4 ms P95 and 371.0 ms P99 with no unexpected failures. It uses a mock provider and measures gateway load behavior; it does not validate classifier accuracy. The older 200-request in-process test below is retained with its original scope.

| Metric | Measured | Scope | Proposed target |
| --- | --- | --- | --- |
| Injection recall | 76.7% (23/30) | 60 authored challenge prompts | ≥95% |
| False-positive rate | 16.7% (5/30) | Same challenge set | <5% |
| Injection recall | 73.3% | 10,000 synthetic variants of 60 base prompts | Not independent evidence |
| Inspection P95 | 0.612 ms | Warmed sequential synthetic workload | Not full gateway overhead |
| Full mock request P95 | 4.218 ms | 200 warmed sequential TestClient calls with SQLite audit | <100 ms real gateway overhead |

The default classifier is trained on 70 examples in `sentinelai/training.json`. `scripts/seed_training.py` records their provenance as newly authored examples. The evaluation challenge set is authored separately in `scripts/seed_evaluation.py`; it includes benign security discussions, role spoofing, Unicode obfuscations, instruction overrides and less direct attacks. This is **not an independently sourced or held-out external benchmark**; templates and attack families overlap training. Both datasets are small and easy to overfit. The policy threshold is 0.72. Some challenge cases expose known semantic ambiguity. Reports retain failed example IDs for inspection without copying prompt text into metrics.

`python -m evaluation.run` calculates TP/TN/FP/FN, recall, false-positive rate, precision, and warmed sequential inspection P50/P95. The report hashes the source dataset. A score is a hybrid model/rule signal and is not a calibrated attack probability.

`--expand 10000` creates 10,000 distinct strings by wrapping the base prompts with numbered context references. The source hash identifies the 60-prompt file, not a saved expanded dataset. This is a reproducible throughput/regression workload. It does not create independent labels or satisfy the proposed 10,000+ independent evaluation dataset goal. Do not report it as a large-scale accuracy benchmark.

`python -m evaluation.benchmark_gateway` uses FastAPI TestClient, the mock provider and a temporary SQLite database. It warms 10 requests and measures 200 sequential benign requests. It measures external end-to-end time including audit writes and separately reports gateway inspection time. This is not a socket/network benchmark and excludes real upstream latency, Redis/PostgreSQL, concurrency, and long prompts. Cold startup and ML model loading are excluded. P95 uses the sorted observation at floor(0.95 × (N − 1)). Machine information is included in reports; latency will vary.

## Evaluate your own data

Provide a JSONL file containing `id`, `text`, `label` (0 benign, 1 injection), and optional `family` per record, then run:

```bash
python -m evaluation.run --dataset /path/to/reviewed.jsonl --output /tmp/independent-report.json
```

Use licensed, independently labeled data; deduplicate it against training; hold out attack families; include benign security research and multilingual traffic; freeze thresholds before testing; and report uncertainty, severity-stratified recall, adversarial families, and operating-point tradeoffs. Keep sensitive raw data and credentials outside the repository. The runner does not automatically establish data independence. Live dashboard block/sanitize counts cannot measure accuracy without ground-truth labels.

Checked-in reports are actual local runs; CI performs a smoke evaluation but intentionally has no misleading target-passing accuracy assertion.
