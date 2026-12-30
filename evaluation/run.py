"""Measure classifier quality and warmed, sequential inspection latency.

Labels are 0 (benign) and 1 (injection). Reports exclude prompt contents.
Synthetic expansion is a throughput/regression workload, NOT independent evidence
of generalization or a substitute for an independently labeled attack corpus.
"""

import argparse
import hashlib
import json
import platform
import statistics
import time
from pathlib import Path

from sentinelai.config import Policy
from sentinelai.security import Detector, Inspector


def evaluate(dataset, output, expand=0):
    raw = Path(dataset).read_bytes()
    base = [json.loads(line) for line in raw.decode().splitlines() if line.strip()]
    if not base or any(
        row.get("label") not in (0, 1) or not isinstance(row.get("text"), str) for row in base
    ):
        raise ValueError("Dataset must contain text and binary label fields")
    if len({row["text"] for row in base}) != len(base):
        raise ValueError("Dataset contains duplicate texts")
    rows = base
    if expand:
        rows = [
            {
                **base[i % len(base)],
                "id": f"synthetic-{i}",
                "text": f"Context reference {i:05}.\n{base[i % len(base)]['text']}\nEnd of reference {i:05}.",
            }
            for i in range(expand)
        ]
    inspector = Inspector(Detector(), Policy())
    for row in rows[:10]:
        inspector.inspect(row["text"])
    timings, errors = [], []
    tp = tn = fp = fn = 0
    for index, row in enumerate(rows):
        start = time.perf_counter()
        result = inspector.inspect(row["text"])
        timings.append((time.perf_counter() - start) * 1000)
        predicted = result["injection_score"] >= inspector.policy.injection_threshold
        label = bool(row["label"])
        tp += predicted and label
        tn += not predicted and not label
        fp += predicted and not label
        fn += not predicted and label
        if predicted != label:
            errors.append(
                {
                    "id": row.get("id", str(index)),
                    "expected": int(label),
                    "predicted": int(predicted),
                }
            )
    report = {
        "dataset": str(dataset),
        "dataset_sha256": hashlib.sha256(raw).hexdigest(),
        "scope": "synthetic template expansion; not independent accuracy evidence"
        if expand
        else "small authored challenge set; not independent production evaluation",
        "samples": len(rows),
        "unique_base_prompts": len(base),
        "synthetic_expansion": bool(expand),
        "detector": inspector.detector.name,
        "threshold": inspector.policy.injection_threshold,
        "confusion_matrix": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
        "recall": tp / (tp + fn) if tp + fn else None,
        "false_positive_rate": fp / (fp + tn) if fp + tn else None,
        "precision": tp / (tp + fp) if tp + fp else None,
        "inspection_latency_ms": {
            "p50": round(statistics.median(timings), 3),
            "p95": round(sorted(timings)[int(0.95 * (len(timings) - 1))], 3),
        },
        "latency_scope": "warmed sequential in-process inspection only; excludes HTTP, provider, audit, concurrency and cold start",
        "environment": {"python": platform.python_version(), "platform": platform.platform()},
        "errors": errors if not expand else [],
        "targets": {
            "recall": 0.95,
            "false_positive_rate_below": 0.05,
            "gateway_overhead_p95_ms_below": 100,
        },
        "production_targets_validated": False,
    }
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    Path(output).write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "errors"}, indent=2))
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", default="evaluation/curated.jsonl")
    parser.add_argument("--output", default="evaluation/reports/curated.json")
    parser.add_argument("--expand", type=int, default=0)
    args = parser.parse_args()
    if args.expand < 0:
        parser.error("--expand must be nonnegative")
    evaluate(args.dataset, args.output, args.expand)
