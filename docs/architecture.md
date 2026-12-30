# Architecture and threat model

```mermaid
flowchart LR
    App[Trusted application] --> Auth[Authentication and rate limit]
    Auth --> Input[Normalize and inspect all input]
    Input --> Policy{Input policy}
    Policy -->|block| Audit[Metadata-only audit]
    Policy -->|allow or sanitize| Adapter[Fixed-destination provider adapter]
    Adapter --> LLM[OpenAI / Anthropic / local model]
    LLM --> Output[Buffer and validate output]
    Output --> Decision{Output policy}
    Decision -->|block| Audit
    Decision -->|allow or sanitize| Audit
    Audit --> Response[Release approved response or block result]
    Input -.-> Metrics[Prometheus / OTLP]
    Output -.-> Metrics
```

The trusted application controls user authorization, tool permissions, retrieval provenance, and its own system prompts. The gateway treats all message text as potentially hostile, including assistant history. It checks the combined conversation and each message; sanitization preserves role boundaries. Provider credentials, provider URLs, policy files, confidential terms, and optional ML model files are operator-controlled.

Input is bounded to 128 KiB at the ASGI layer, 32 messages, and a configurable combined character budget (16,000 by default). The byte check includes chunked bodies. A four-slot semaphore bounds concurrent classifier work; inference runs in a worker thread. Deployment still needs connection limits, request deadlines, and ingress admission control to bound queued requests and slow clients. Provider calls have HTTP timeouts, a 40-second outer deadline, no redirects, and a 256 KiB decompressed response limit. The provider's response is buffered, parsed, validated, and audited before release.

The classifier uses overlapping character windows, Unicode NFKC normalization, and removal of Unicode format characters. This covers several simple obfuscations; it does not decode arbitrary encoded payloads or understand all languages and attack contexts. Rules apply across combined input, which can introduce false positives in otherwise benign conversation history. HF tokenization can truncate individual windows; verify coverage for any chosen tokenizer.

## Failure behavior

| Failure | Behavior |
| --- | --- |
| Invalid policy/model configuration | Startup fails |
| Missing/weak key outside demo | Startup fails |
| Gateway key missing or incorrect | 401 |
| Request exceeds configured budget | 413/422, no provider call |
| Redis unavailable when configured | 503, no provider call |
| Input blocked | 403, no provider call |
| Upstream malformed, oversized, timed out, or unavailable | Generic 502; metadata-only error audit |
| Output blocked | 403, output discarded |
| Audit write fails | 503, completion not released |

Audit writes for upstream failure and blocked input also fail closed. Authentication failures, schema errors, body-limit rejections, and rate-limit rejections are not currently persisted as security events. `/v1/inspect` is an authenticated text-returning analysis endpoint, so its returned sanitized text should receive the same confidentiality treatment as a completion.

SQLAlchemy supports SQLite for a single-process local demo and PostgreSQL for shared audit storage. The Redis Lua script applies increment and TTL atomically. Fixed windows permit bursts around minute boundaries; the limiter is keyed by the single shared credential. Prometheus labels use bounded provider/decision values and never incorporate prompt text, client input, or request IDs. Histogram security time excludes upstream latency and audit writes; total event timing includes the provider but ends before persistence.

## Production work remaining

Independent dataset acquisition and labeling; stronger trained and calibrated models; multilingual/encoded attacks; comprehensive harmful-output moderation; contextual PII/NER; egress/network policy; per-tenant identity and quotas; robust load shedding; external readiness probes; schema migrations; retention/deletion workflows; integration deployment/load tests; model provenance and versioned artifacts. This gateway does not inspect or authorize tool execution, prevent application-level SSRF, or replace least-privilege tools and retrieval access control.
