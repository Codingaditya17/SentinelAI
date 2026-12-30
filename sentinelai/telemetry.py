from opentelemetry import trace
from prometheus_client import CollectorRegistry, Counter, Histogram


class Telemetry:
    def __init__(self):
        self.registry = CollectorRegistry()
        self.requests = Counter(
            "sentinel_requests_total",
            "Completed gateway requests",
            ["decision", "provider"],
            registry=self.registry,
        )
        self.security = Histogram(
            "sentinel_security_seconds",
            "Input and output inspection time; excludes provider and audit",
            buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 5),
            registry=self.registry,
        )
        self.total = Histogram(
            "sentinel_request_seconds", "End-to-end gateway time", registry=self.registry
        )
        self.tracer = trace.get_tracer("sentinelai")
