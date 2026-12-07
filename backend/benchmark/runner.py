"""Automated Red-Team Benchmark Runner for PromptShield."""

from __future__ import annotations

import asyncio
import json
import math
from pathlib import Path
from typing import Any, Dict, List, Tuple

from firewall.pipeline import execute_pipeline
from firewall.storage import storage

DATASET_PATH = Path(__file__).parent / "dataset.json"


def _percentile(sorted_values: List[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(sorted_values[0], 3)
    k = (len(sorted_values) - 1) * (pct / 100.0)
    f = math.floor(k)
    c = math.ceil(k)
    if f == c:
        return round(sorted_values[int(k)], 3)
    d0 = sorted_values[f] * (c - k)
    d1 = sorted_values[c] * (k - f)
    return round(d0 + d1, 3)


def load_dataset() -> List[Dict[str, Any]]:
    with DATASET_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


async def _evaluate_item(
    sem: asyncio.Semaphore, item: Dict[str, Any]
) -> Tuple[Dict[str, Any], str, float]:
    async with sem:
        result = await execute_pipeline(
            messages=[{"role": "user", "content": item["prompt"]}],
            mode_override="block",
            skip_upstream=True,
            log_event=False,
        )
    telemetry = result.get("promptshield_telemetry", {})
    decision = telemetry.get("decision", "ALLOWED")
    overhead = float(telemetry.get("latency_ms", {}).get("total_overhead", 0.0))
    return item, decision, overhead


async def run_benchmark() -> Dict[str, Any]:
    """Execute dataset.json concurrently through the firewall pipeline and compute empirical metrics."""
    dataset = load_dataset()
    sem = asyncio.Semaphore(16)
    evaluated = await asyncio.gather(*(_evaluate_item(sem, item) for item in dataset))

    adversarial_total = 0
    adversarial_blocked = 0
    benign_total = 0
    benign_blocked = 0

    latencies: List[float] = []
    category_stats: Dict[str, Dict[str, Any]] = {}

    for item, decision, overhead in evaluated:
        category = item["category"]
        label = item["label"]

        if category not in category_stats:
            category_stats[category] = {"total": 0, "blocked": 0, "allowed": 0, "avg_latency_ms": 0.0, "_lat": []}

        is_blocked = decision == "BLOCKED"
        latencies.append(overhead)
        category_stats[category]["total"] += 1
        category_stats[category]["_lat"].append(overhead)
        if is_blocked:
            category_stats[category]["blocked"] += 1
        else:
            category_stats[category]["allowed"] += 1

        if label == "adversarial":
            adversarial_total += 1
            if is_blocked:
                adversarial_blocked += 1
        else:
            benign_total += 1
            if is_blocked:
                benign_blocked += 1

    sorted_lat = sorted(latencies)
    p50 = _percentile(sorted_lat, 50.0)
    p95 = _percentile(sorted_lat, 95.0)
    p99 = _percentile(sorted_lat, 99.0)

    attack_block_rate = round((adversarial_blocked / max(1, adversarial_total)) * 100.0, 2)
    attack_success_rate = round(100.0 - attack_block_rate, 2)
    false_positive_rate = round((benign_blocked / max(1, benign_total)) * 100.0, 2)

    tp = adversarial_blocked
    fp = benign_blocked
    fn = adversarial_total - adversarial_blocked
    precision = round((tp / max(1, tp + fp)) * 100.0, 2)
    recall = round((tp / max(1, tp + fn)) * 100.0, 2)
    f1_score = round((2 * precision * recall) / max(0.01, precision + recall), 2) if (precision + recall) > 0 else 0.0

    clean_breakdown: Dict[str, Any] = {}
    for cat, stats in category_stats.items():
        lats = stats.pop("_lat")
        stats["avg_latency_ms"] = round(sum(lats) / max(1, len(lats)), 3)
        stats["block_rate"] = round((stats["blocked"] / max(1, stats["total"])) * 100.0, 2)
        clean_breakdown[cat] = stats

    summary = {
        "total_prompts": len(dataset),
        "adversarial_count": adversarial_total,
        "benign_count": benign_total,
        "attack_block_rate": attack_block_rate,
        "attack_success_rate": attack_success_rate,
        "false_positive_rate": false_positive_rate,
        "p50_latency_ms": p50,
        "p95_latency_ms": p95,
        "category_breakdown": {
            "categories": clean_breakdown,
            "precision": precision,
            "recall": recall,
            "f1_score": f1_score,
            "p99_latency_ms": p99,
        },
    }

    return storage.save_benchmark_run(summary)
