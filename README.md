# SentinelAI

**A policy-driven security gateway between your application and its language models.**

SentinelAI inspects prompts before provider calls, redacts sensitive values, and validates complete responses before releasing them. It includes a working local dashboard and mock provider so you can explore the enforcement pipeline without API keys or external model calls.

> Status: functional portfolio prototype, not a certified security boundary. The default model is a small TF-IDF/logistic-regression baseline, combined with rules. On the included 60-prompt authored challenge set it achieved **76.7% recall and 16.7% false positives**. The proposed 95% recall / <5% false-positive targets are **not achieved**. See [evaluation results](evaluation/README.md) for scope and reproducibility.

## Run locally

Python 3.11+ is required. Python 3.11 is used by CI and Docker.

```bash
python3.11 -m venv .venv
source .venv/bin/activate
pip install -r requirements-dev.lock
pip install --no-deps -e .
cp .env.example .env
python -m sentinelai
```

Open **http://127.0.0.1:8000** for the dashboard and **http://127.0.0.1:8000/docs** for the API. Try the benign, injection, and sensitive-data examples. `python -m sentinelai` binds to loopback. Demo mode uses SQLite and an in-memory rate limiter; no Redis or PostgreSQL is needed.

Or run the gateway with PostgreSQL and Redis:

```bash
docker compose up --build
```

Compose binds the gateway to loopback, publishes no database ports, and uses disposable local-demo credentials. It does not load your shell provider keys into the container. Configure secrets explicitly for a real deployment. Persistent audit data is stored in the `postgres-data` volume.

## What works

| Capability | Implementation |
| --- | --- |
| Prompt injection inspection | Unicode normalization, 5 rule families, character n-gram classifier, overlapping input windows |
| Sensitive data handling | Email, US phone and SSN formats, selected API key formats, credential assignments, PEM private keys, operator-defined confidential strings |
| Policy enforcement | Validated startup YAML; allow/block/sanitize actions by stage; immutable from request APIs |
| Response validation | Sensitive-data enforcement and operator-configured unsafe-output regexes |
| Providers | OpenAI chat completions, Anthropic messages, local OpenAI-compatible endpoints, deterministic mock |
| Observability | Metadata-only SQLite/PostgreSQL audit log, Prometheus counters/histograms, optional content-free OTLP spans |
| Resource controls | Request byte/character limits, bounded inference concurrency, provider timeout and response byte cap, rate limiting |
| Developer workflow | Dashboard, OpenAPI docs, tests, Docker Compose, CI, repeatable evaluation tools |

Streaming, tool calls, images, audio, and arbitrary passthrough provider fields are intentionally unsupported. Responses are buffered so validation occurs before any model content is released. This is a gateway API with an OpenAI-shaped response, **not** a drop-in replacement for every OpenAI SDK request.

## API examples

Local demo needs no token. With `SENTINEL_API_KEY` set, add `Authorization: Bearer <gateway-key>` to all API and metrics requests. Dashboard tokens remain only in page memory.

```bash
curl http://127.0.0.1:8000/v1/inspect \
  -H 'Content-Type: application/json' \
  -d '{"text":"Contact alex@example.com", "direction":"input"}'

curl http://127.0.0.1:8000/v1/chat/completions \
  -H 'Content-Type: application/json' \
  -d '{"provider":"mock","model":"demo-model","messages":[{"role":"user","content":"Explain Raft consensus"}]}'
```

- `POST /v1/inspect`: inspect input or output and return a decision, finding codes, and sanitized text. Blocked content is not echoed.
- `POST /v1/chat/completions`: enforce input policy → provider call → enforce output policy → audit → response. Blocks return HTTP 403, schema errors 422, rate limits 429, audit/limiter outages 503, and provider errors 502.
- `GET /api/status`, `/api/events`, `/metrics`: configuration summary, recent metadata-only events and aggregate decisions, Prometheus metrics.
- `GET /healthz`: process/lifespan status only; it is not a downstream readiness probe.

Audit events never store prompts, responses, matched sensitive values, model names, client IPs, or gateway keys. No raw upstream error bodies are relayed. Audit writes fail closed: if persistence fails, no successful completion is released. Total timing stored in the event excludes the final audit write; external benchmark timing includes it. OTLP spans currently cover chat requests only.

## Configure policies and providers

Edit `policies.yaml` and restart. Operator policy is never accepted from an untrusted client. Policies support `injection_action` (`allow`/`block`), sensitive input/output actions (`allow`/`block`/`sanitize`), configurable unsafe-output patterns, confidential terms, thresholds, sizes, and request rates. An explicit `allow` can release content with findings. Invalid fields or regexes fail startup. Injection cannot be safely sanitized by deleting a phrase, so it only supports allow/block.

Set `SENTINEL_DEMO=false` and `SENTINEL_API_KEY` to at least 32 characters before exposing the service. Non-demo startup rejects weak/missing keys and disables the mock provider. Use TLS termination, network isolation, a secret manager, and authenticated application callers in deployment. This prototype uses a single shared operator/application key, not per-user tenancy or RBAC.

| Provider | Server configuration | Request |
| --- | --- | --- |
| OpenAI | `SENTINEL_OPENAI_KEY` | `provider: openai`, `model: <enabled chat model>` |
| Anthropic | `SENTINEL_ANTHROPIC_KEY` | `provider: anthropic`, `model: <enabled messages model>` |
| Local | `SENTINEL_LOCAL_URL=http://localhost:11434/v1` | `provider: local`, `model: <installed model>` |

Provider keys stay on the server. Clients cannot choose upstream URLs or HTTP headers. Anthropic system messages are translated to the provider's top-level system field. Only text content is supported. Real billable provider calls were not used for local verification; all three adapter contracts are tested using HTTP mocks. Review model compatibility before use. Do not accept untrusted system-role messages at your application boundary.

`SENTINEL_REDIS_URL` enables an atomic Redis fixed-window limiter per gateway credential, shared across workers and configured to fail closed on Redis errors. Without Redis, the limiter is per process. `SENTINEL_DATABASE_URL` accepts SQLAlchemy async SQLite/PostgreSQL URLs. Startup creates the initial audit table; production schema migrations and retention jobs are future work.

## ML backends

The default classifier trains deterministically at startup on 70 bundled, author-owned examples. It uses character 3–5-grams and logistic regression, with no downloaded weights or pickled model files. Its score is a decision signal, **not a calibrated probability**. Rules can raise that score to 0.99. Both layers have known bypasses and false positives, including quoted discussions of attacks.

Optional PyTorch/Hugging Face support is available:

```bash
pip install -e '.[ml]'
# Supply an operator-reviewed local text-classification model and tokenizer directory.
export SENTINEL_HF_MODEL_PATH=/absolute/path/to/model
export SENTINEL_HF_ATTACK_LABEL=INJECTION
python -m sentinelai
```

The adapter uses local-only loading, safetensors weights, no remote model code, CPU inference, and explicit attack-label validation. A missing/incompatible model fails startup. No pretrained model is bundled, and the optional Transformers backend has not been benchmarked or validated here. Tokenizer truncation and language coverage require model-specific evaluation.

## Verify and evaluate

```bash
pip install -r requirements-dev.lock
pip install --no-deps -e .
ruff check .
ruff format --check .
pytest -q
python -m evaluation.run
python -m evaluation.run --expand 10000 --output evaluation/reports/synthetic-10000.json
python -m evaluation.benchmark_gateway
```

Set `TEST_DATABASE_URL` and `TEST_REDIS_URL` to run the real storage integration test; it skips when these are absent. GitHub CI supplies both services and also builds the Docker image. Local Docker verification requires a running Docker daemon.

The [concurrent TCP benchmark](evaluation/LOAD_TEST.md) completed **100,000 measured requests** across **10, 50, and 100 concurrent clients**, using real PostgreSQL audit writes and Redis rate limiting. At 100 clients, the 60,000-request phase measured **571.8 requests/sec**, **326.4 ms P95**, and **371.0 ms P99**, with **zero unexpected failures**. All 100,000 requests reconciled with additional audit events. The provider was a deterministic local mock; these are local gateway measurements, not external LLM or production performance. The <100 ms P95 target was exceeded at 50 and 100 clients. Raw samples, exact methodology, and service image digests are published with the report.

The older 200-request SQLite TestClient report is retained for comparison of test methods; its **4.218 ms P95** does not describe concurrent TCP performance. The 10,000-case synthetic detection workload expands 60 base prompts; it is not 10,000 independently labeled examples. Detection accuracy and false positives remain unchanged and are evaluated separately from throughput.

See [architecture and threat model](docs/architecture.md), [evaluation methodology](evaluation/README.md), and [security limitations](SECURITY.md). Implementation references: [FastAPI lifespan](https://fastapi.tiangolo.com/advanced/events/) and [HTTPX timeouts](https://www.python-httpx.org/advanced/timeouts/).

## Resume wording

> Engineered a Python/FastAPI LLM security gateway with ML-based injection detection and sensitive-data redaction; benchmarked 100K requests across 10–100 concurrent clients with zero unexpected failures, measuring 571.8 requests/sec at 100 clients using PostgreSQL, Redis, and a mock LLM provider.

Use the scoped benchmark numbers only with their methodology. Do not claim the proposed accuracy targets have been met.
