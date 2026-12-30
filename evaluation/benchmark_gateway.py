"""Warmed sequential HTTP mock-provider benchmark with real SQLite audit writes."""

import json
import platform
import statistics
import tempfile
import time
from pathlib import Path

from fastapi.testclient import TestClient

from sentinelai.app import create_app
from sentinelai.config import Policy, Settings


def main():
    timings, security = [], []
    with tempfile.TemporaryDirectory() as directory:
        app = create_app(
            Settings(database_url=f"sqlite+aiosqlite:///{directory}/bench.db"),
            Policy(requests_per_minute=10000),
        )
        with TestClient(app) as client:
            for index in range(210):
                start = time.perf_counter()
                response = client.post(
                    "/v1/chat/completions",
                    json={
                        "messages": [
                            {
                                "role": "user",
                                "content": "Explain how replicated databases handle failover.",
                            }
                        ]
                    },
                )
                elapsed = (time.perf_counter() - start) * 1000
                response.raise_for_status()
                if index >= 10:
                    timings.append(elapsed)
                    security.append(response.json()["security"]["security_ms"])

    def percentile(values):
        return round(sorted(values)[int(0.95 * (len(values) - 1))], 3)

    report = {
        "samples": len(timings),
        "workload": "identical benign single-message requests; warmed sequential TestClient, mock provider, SQLite audit",
        "end_to_end_ms": {"p50": round(statistics.median(timings), 3), "p95": percentile(timings)},
        "inspection_ms": {
            "p50": round(statistics.median(security), 3),
            "p95": percentile(security),
        },
        "environment": platform.platform(),
        "production_targets_validated": False,
        "limitations": "No real provider network calls, Redis, PostgreSQL, concurrency, cold start, long inputs, or HF model. End-to-end includes audit and HTTP in-process transport; no network socket.",
    }
    Path("evaluation/reports").mkdir(exist_ok=True)
    Path("evaluation/reports/gateway.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
