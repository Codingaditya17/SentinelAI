import asyncio
import hashlib
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from uuid import uuid4

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from redis.exceptions import RedisError
from starlette.concurrency import run_in_threadpool

from sentinelai.config import Policy, Settings
from sentinelai.providers import ProviderError, Providers
from sentinelai.schemas import ChatRequest, InspectRequest
from sentinelai.security import Detector, Inspector
from sentinelai.storage import RateLimiter, Store
from sentinelai.telemetry import Telemetry


class BodyLimit:
    """Bound inbound bytes, including chunked requests without Content-Length."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        chunks = bytearray()
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            chunks.extend(message.get("body", b""))
            if len(chunks) > 131072:
                return await JSONResponse({"detail": "Request body too large"}, status_code=413)(
                    scope, receive, send
                )
            if not message.get("more_body", False):
                break
        delivered = False

        async def bounded_receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {"type": "http.request", "body": bytes(chunks), "more_body": False}
            return await receive()

        await self.app(scope, bounded_receive, send)


def create_app(settings: Settings | None = None, policy: Policy | None = None) -> FastAPI:
    settings = settings or Settings()
    policy = policy or Policy.load(settings.policy_path)
    telemetry = Telemetry()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.store = Store(settings.database_url)
        app.state.limiter = RateLimiter(settings.redis_url)
        app.state.inspector = Inspector(
            Detector(settings.hf_model_path, settings.hf_attack_label), policy
        )
        app.state.slots = asyncio.Semaphore(4)
        app.state.telemetry = telemetry
        # Optional exporter is configured explicitly and never records content.
        trace_provider = None
        if settings.otlp_endpoint:
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
            from opentelemetry.sdk.trace import TracerProvider
            from opentelemetry.sdk.trace.export import BatchSpanProcessor

            trace_provider = TracerProvider()
            trace_provider.add_span_processor(
                BatchSpanProcessor(OTLPSpanExporter(endpoint=settings.otlp_endpoint))
            )
            telemetry.tracer = trace_provider.get_tracer("sentinelai")
        try:
            await app.state.store.initialize()
            async with httpx.AsyncClient(
                timeout=httpx.Timeout(30, connect=5), follow_redirects=False, trust_env=False
            ) as client:
                app.state.providers = Providers(settings, client)
                yield
        finally:
            await app.state.limiter.close()
            await app.state.store.engine.dispose()
            if trace_provider:
                await run_in_threadpool(trace_provider.shutdown)

    app = FastAPI(
        title="SentinelAI", version="0.1.0", lifespan=lifespan, docs_url=None, redoc_url=None
    )

    @app.exception_handler(RequestValidationError)
    async def validation_error(request, exc):
        # Pydantic errors can contain the original input; never echo secrets in errors.
        return JSONResponse({"detail": "Invalid request schema or field limits"}, status_code=422)

    app.add_middleware(BodyLimit)
    static = Path(__file__).parent / "static"
    app.mount("/static", StaticFiles(directory=static), name="static")

    @app.middleware("http")
    async def secure_headers(request, call_next):
        response = await call_next(request)
        response.headers.update(
            {
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            }
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self'; script-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        )
        return response

    @app.get("/docs", include_in_schema=False)
    async def api_docs():
        # Swagger's generated initialization script needs a nonce. The dashboard keeps
        # a strict self-only policy; only this docs page loads the standard CDN assets.
        nonce = secrets.token_urlsafe(24)
        generated = get_swagger_ui_html(
            openapi_url="/openapi.json",
            title="SentinelAI API",
            swagger_favicon_url="/static/favicon.svg",
        )
        html = generated.body.decode().replace("<script", f'<script nonce="{nonce}"')
        return HTMLResponse(
            html,
            headers={
                "Content-Security-Policy": f"default-src 'self'; script-src 'nonce-{nonce}'; style-src 'self' https://cdn.jsdelivr.net 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'"
            },
        )

    async def authenticate(request: Request):
        if settings.api_key:
            provided = request.headers.get("authorization", "")
            if not secrets.compare_digest(provided, "Bearer " + settings.api_key):
                raise HTTPException(401, "Valid gateway Bearer token required")
        elif not settings.demo:
            raise HTTPException(503, "Gateway authentication unavailable")

    async def limited(request: Request, _: None = Depends(authenticate)):
        identity = hashlib.sha256((settings.api_key or "local-demo").encode()).hexdigest()[:16]
        try:
            if not await request.app.state.limiter.allow(identity, policy.requests_per_minute):
                raise HTTPException(429, "Request limit exceeded", headers={"Retry-After": "60"})
        except RedisError:
            raise HTTPException(503, "Rate limiter unavailable") from None

    async def inspect(text, direction="input"):
        async with app.state.slots:
            return await run_in_threadpool(app.state.inspector.inspect, text, direction)

    async def record(request_id, decision, provider, stage, security_ms, total_ms, findings):
        try:
            await app.state.store.record(
                id=request_id,
                decision=decision,
                provider=provider,
                stage=stage,
                security_ms=security_ms,
                total_ms=total_ms,
                findings=findings,
                policy_version=policy.version,
            )
        except Exception:
            # Fail closed: do not release model output if the required audit write fails.
            raise HTTPException(503, "Audit storage unavailable") from None
        telemetry.requests.labels(decision, provider).inc()
        telemetry.security.observe(security_ms / 1000)
        telemetry.total.observe(total_ms / 1000)

    @app.get("/", include_in_schema=False)
    async def dashboard():
        return FileResponse(static / "index.html")

    @app.get("/healthz")
    async def health():
        return {"status": "ok", "mode": "demo" if settings.demo else "enforced"}

    @app.get("/api/status", dependencies=[Depends(authenticate)])
    async def status():
        return {
            "mode": "demo" if settings.demo else "enforced",
            "detector": app.state.inspector.detector.name,
            "policy": policy.model_dump(exclude={"confidential_terms", "unsafe_output_patterns"}),
            "providers": {
                "mock": settings.demo,
                "openai": bool(settings.openai_key),
                "anthropic": bool(settings.anthropic_key),
                "local": True,
            },
        }

    @app.get("/api/events", dependencies=[Depends(authenticate)])
    async def events():
        return await app.state.store.summary()

    @app.get("/metrics", dependencies=[Depends(authenticate)])
    async def metrics():
        return Response(
            generate_latest(telemetry.registry), headers={"Content-Type": CONTENT_TYPE_LATEST}
        )

    @app.post("/v1/inspect", dependencies=[Depends(limited)])
    async def inspect_endpoint(body: InspectRequest):
        if len(body.text) > policy.max_prompt_chars:
            raise HTTPException(413, "Text exceeds policy size limit")
        started = time.perf_counter()
        result = await inspect(body.text, body.direction)
        elapsed = (time.perf_counter() - started) * 1000
        request_id = str(uuid4())
        await record(
            request_id,
            result["decision"],
            "inspect",
            body.direction,
            elapsed,
            elapsed,
            result["findings"],
        )
        return {**result, "request_id": request_id, "security_ms": round(elapsed, 2)}

    @app.post("/v1/chat/completions", dependencies=[Depends(limited)])
    async def chat(body: ChatRequest):
        text = "\n".join(m.content for m in body.messages)
        if len(text) > policy.max_prompt_chars:
            raise HTTPException(413, "Combined messages exceed policy size limit")
        started = time.perf_counter()
        request_id = str(uuid4())
        with telemetry.tracer.start_as_current_span("gateway.chat") as span:
            span.set_attribute("gateway.provider", body.provider)
            incoming = await inspect(text)
            findings = [{**f, "stage": "input"} for f in incoming["findings"]]
            if incoming["decision"] == "block":
                elapsed = (time.perf_counter() - started) * 1000
                await record(
                    request_id, "block", body.provider, "input", elapsed, elapsed, findings
                )
                return JSONResponse(
                    {
                        "request_id": request_id,
                        "decision": "block",
                        "stage": "input",
                        "findings": findings,
                    },
                    status_code=403,
                )
            # Scan and redact each message while preserving provider role boundaries.
            messages = []
            for message in body.messages:
                scanned = await inspect(message.content)
                if scanned["decision"] == "block":
                    elapsed = (time.perf_counter() - started) * 1000
                    findings.extend({**f, "stage": "input"} for f in scanned["findings"])
                    await record(
                        request_id, "block", body.provider, "input", elapsed, elapsed, findings
                    )
                    return JSONResponse(
                        {
                            "request_id": request_id,
                            "decision": "block",
                            "stage": "input",
                            "findings": findings,
                        },
                        status_code=403,
                    )
                messages.append({"role": message.role, "content": scanned["text"]})
            input_ms = (time.perf_counter() - started) * 1000
            try:
                async with asyncio.timeout(40):
                    output = await app.state.providers.complete(body, messages)
            except (ProviderError, TimeoutError):
                await record(
                    request_id,
                    "error",
                    body.provider,
                    "provider",
                    input_ms,
                    (time.perf_counter() - started) * 1000,
                    findings,
                )
                raise HTTPException(502, "Provider unavailable or invalid response") from None
            validation_start = time.perf_counter()
            outgoing = await inspect(output, "output")
            security_ms = input_ms + (time.perf_counter() - validation_start) * 1000
            findings.extend({**f, "stage": "output"} for f in outgoing["findings"])
            decision = (
                "block"
                if outgoing["decision"] == "block"
                else "sanitize"
                if "sanitize" in (incoming["decision"], outgoing["decision"])
                else "allow"
            )
            total_ms = (time.perf_counter() - started) * 1000
            await record(
                request_id, decision, body.provider, "output", security_ms, total_ms, findings
            )
            span.set_attribute("gateway.decision", decision)
            if decision == "block":
                return JSONResponse(
                    {
                        "request_id": request_id,
                        "decision": decision,
                        "stage": "output",
                        "findings": findings,
                    },
                    status_code=403,
                )
            return {
                "id": request_id,
                "object": "chat.completion",
                "model": body.model,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": outgoing["text"]},
                        "finish_reason": "stop",
                    }
                ],
                "security": {
                    "decision": decision,
                    "findings": findings,
                    "security_ms": round(security_ms, 2),
                    "policy_version": policy.version,
                },
            }

    return app
