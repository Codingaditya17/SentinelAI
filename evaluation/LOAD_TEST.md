# Concurrent gateway benchmark

`python -m evaluation.load_test` launches a dedicated single-worker Uvicorn gateway and sends real HTTP/1.1 requests over loopback TCP. Each concurrent virtual user owns one persistent HTTPX connection and submits its next request after receiving the previous response, with no think time and no retries. This is a **closed-loop** workload; response slowdown reduces the offered request rate. It does not establish fixed-arrival-rate capacity or overload resilience. See [Grafana's explanation of open and closed load models](https://grafana.com/docs/k6/latest/using-k6/scenarios/concepts/open-vs-closed/).

The full run has three sequential phases: 10,000 requests at 10 clients, 30,000 at 50 clients, and 60,000 at 100 clients, for **100,000 measured requests**. An additional 200 sequential warmup requests are excluded. Each phase has 60% benign prompts, 20% sensitive-data prompts, and 20% known injection fixtures. Every prompt has a unique numeric reference; 5% have medium-length context. These are 100,000 load-test requests, not 100,000 independently labeled accuracy examples.

Every measured request traverses gateway Bearer authentication, the configured rate limiter, hybrid ML/rule input inspection, and durable SQL auditing. Allowed/sanitized requests also traverse the mock provider and output validation. The mock provider performs no external network call or token generation. Expected HTTP 403 injection blocks count as correct policy outcomes. The runner checks expected decisions, validates completion structure, checks the known sensitive fixture values are absent, and counts transport/schema/HTTP/policy failures separately.

The runner uses an isolated operator policy with a **1,000,000 requests/minute quota** so the default 60/minute limit does not dominate a throughput test. Rate limiting remains enabled and executes for every request. This explicit benchmark quota is not the application's default. The maximum configurable operator quota was raised to support load testing; its default remains 60.

## Published 100,000-request result

Measured against source commit `21ff205` with a clean working tree, a single local gateway worker, PostgreSQL 17 and Redis 7 containers, and the deterministic mock provider:

| Concurrent clients | Measured requests | Throughput (req/s) | P50 (ms) | P95 (ms) | P99 (ms) | Unexpected failures |
| --- | --- | --- | --- | --- | --- | --- |
| 10 | 10,000 | 354.947 | 28.302 | 34.961 | 47.331 | 0 |
| 50 | 30,000 | 347.423 | 158.378 | 181.517 | 198.862 | 0 |
| 100 | 60,000 | 571.811 | 177.240 | 326.429 | 370.965 | 0 |

All phases together contained **100,000 requests**: **60,000 allowed, 20,000 sanitized, and 20,000 expected injection blocks**. There were no unexpected failures, HTTP 429/5xx responses, or server error log lines. Exactly 100,000 additional audit events were committed. The original <100 ms P95 target was exceeded at 50 and 100 clients. These are observed local mock-provider results, not production SLOs or live-provider latency.

The [JSON summary](reports/concurrent-100k.json), [100,000 raw samples](reports/concurrent-100k.csv.gz), and [service image/resource metadata](reports/concurrent-100k-services.json) are checked in. The raw CSV was independently checked for unique request indices, status/decision counts, percentile calculations, checksum, and audit-count reconciliation. All latency samples, including the slowest, are retained. Throughput is a whole-phase average, not a guaranteed minimum rate. Phases ran sequentially; cache state and host activity may differ, so this is not an isolated A/B comparison of concurrency levels.

## Reproduce with PostgreSQL and Redis

From the repository root, with Python 3.11, pinned dependencies and a running Docker daemon:

```bash
pip install -r requirements-dev.lock
pip install --no-deps -e .
docker compose -p sentinelai-benchmark -f evaluation/compose.benchmark.yaml up -d --wait
python -m evaluation.load_test \
  --users 10 50 100 --counts 10000 30000 60000 --warmup 200 \
  --database-url postgresql+asyncpg://sentinel:benchmark_only@127.0.0.1:15432/sentinel_benchmark \
  --redis-url redis://127.0.0.1:16379/0 \
  --output evaluation/reports/concurrent-100k.json
# Stop these isolated benchmark services when finished.
docker compose -p sentinelai-benchmark -f evaluation/compose.benchmark.yaml stop
```

The database credentials above are local fixture credentials. Only loopback ports are published; do not reuse the credentials in a deployment. Each run generates a fresh gateway key that is never saved or printed. Existing unrelated SentinelAI servers and databases are not used. To exercise SQLite and the in-memory limiter instead, omit the two connection URL flags; SQLite audit data is then temporary and the report identifies this configuration.

The report includes the benchmark code's source commit and SHA-256, dependency versions, hardware/OS summary, per-phase throughput, P50/P95/P99/max client latency, status/decision distributions, failure counts, and an audit-row delta reconciled against the measured request count. Latency is measured client-side from request submission through complete response parsing, including connection acquisition, network transport, policy work, and audit commit. Timing uses a monotonic clock. No latency samples are discarded. P95/P99 use the sorted observation at floor(p × (N − 1)); P50 is the median. Aggregate throughput divides all measured requests by the sum of phase durations.

The compressed CSV contains all per-request measurements with no raw prompts, responses, matched secrets, or credentials. Its SHA-256 is recorded in the summary. The aggregate and per-phase distributions can be recomputed from these samples. A separate checked-in services metadata file records the actual Docker image digests and resource limits used for the published run.

## Interpretation

- Count expected blocks separately from errors. A 20% block rate is intentional for this fixture mix, not a 20% service error rate.
- A zero unexpected-outcome rate means every fixture produced its expected outcome during this run. It does not establish injection recall, false-positive rate, or universal redaction correctness.
- Client and gateway share a host; PostgreSQL and Redis run in Docker on that host. CPU, memory, Docker networking and storage contend with the client. Single-worker results are specific to this setup.
- Local mock-provider latency excludes external LLM networking and inference. Do not describe this as a live-provider or production benchmark.
- Higher concurrency can increase queuing and tail latency. Report each phase, including regressions, rather than selecting an unqualified best result.
- Existing 60-prompt detection-quality reports remain separate; this load test does not improve their accuracy.
