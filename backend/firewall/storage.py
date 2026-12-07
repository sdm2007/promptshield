"""Persistence layer supporting Supabase PostgreSQL with automatic in-memory fallback."""

from __future__ import annotations

import time
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any, Deque, Dict, List, Optional

from config import settings

try:
    from supabase import Client, create_client
except Exception:  # pragma: no cover
    Client = Any  # type: ignore
    create_client = None  # type: ignore


class StorageManager:
    def __init__(self) -> None:
        self._client: Optional[Client] = None
        if settings.supabase_url and settings.supabase_key and create_client is not None:
            try:
                self._client = create_client(settings.supabase_url, settings.supabase_key)
            except Exception:
                self._client = None

        self._audit_logs: Deque[Dict[str, Any]] = deque(maxlen=500)
        self._benchmark_runs: Deque[Dict[str, Any]] = deque(maxlen=50)
        self._policy_cache_ts: float = 0.0
        self._policy_cache_ttl_s: float = 5.0
        self._policy: Dict[str, Any] = {
            "mode": settings.default_mode,
            "classifier_threshold": settings.classifier_threshold,
            "enable_heuristics": True,
            "enable_classifier": True,
            "enable_output_guard": True,
            "enable_canary": True,
            "enable_pii_redaction": True,
            "custom_blocklist": [],
        }

    @property
    def supabase_connected(self) -> bool:
        return self._client is not None

    def get_policy(self) -> Dict[str, Any]:
        now = time.monotonic()
        if self._client is not None and (now - self._policy_cache_ts) > self._policy_cache_ttl_s:
            try:
                res = (
                    self._client.table("firewall_policies")
                    .select("*")
                    .eq("name", "default")
                    .limit(1)
                    .execute()
                )
                if res.data:
                    row = res.data[0]
                    self._policy.update(
                        {
                            "mode": row.get("mode", self._policy["mode"]),
                            "classifier_threshold": float(
                                row.get("classifier_threshold", self._policy["classifier_threshold"])
                            ),
                            "enable_heuristics": bool(row.get("enable_heuristics", True)),
                            "enable_classifier": bool(row.get("enable_classifier", True)),
                            "enable_output_guard": bool(row.get("enable_output_guard", True)),
                            "enable_canary": bool(row.get("enable_canary", True)),
                            "enable_pii_redaction": bool(row.get("enable_pii_redaction", True)),
                            "custom_blocklist": row.get("custom_blocklist") or [],
                        }
                    )
                self._policy_cache_ts = now
            except Exception:
                pass
        return dict(self._policy)

    def update_policy(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        allowed_keys = set(self._policy.keys())
        for key, value in updates.items():
            if key in allowed_keys and value is not None:
                self._policy[key] = value
        self._policy_cache_ts = time.monotonic()

        if self._client is not None:
            try:
                payload = {"name": "default", **self._policy, "updated_at": datetime.now(timezone.utc).isoformat()}
                self._client.table("firewall_policies").upsert(payload, on_conflict="name").execute()
            except Exception:
                pass
        return dict(self._policy)

    def log_audit(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        record = {
            "id": str(uuid.uuid4()),
            "created_at": datetime.now(timezone.utc).isoformat(),
            **entry,
        }
        self._audit_logs.appendleft(record)

        if self._client is not None:
            try:
                db_payload = {
                    "raw_prompt": record["raw_prompt"],
                    "sanitized_prompt": record.get("sanitized_prompt"),
                    "decision": record["decision"],
                    "blocked_layer": record.get("blocked_layer"),
                    "threat_category": record.get("threat_category"),
                    "confidence_score": float(record.get("confidence_score", 0.0)),
                    "ingress_latency_ms": float(record.get("ingress_latency_ms", 0.0)),
                    "egress_latency_ms": float(record.get("egress_latency_ms", 0.0)),
                    "total_overhead_ms": float(record.get("total_overhead_ms", 0.0)),
                    "mode": record.get("mode", "block"),
                    "reason": record.get("reason"),
                }
                self._client.table("audit_logs").insert(db_payload).execute()
            except Exception:
                pass
        return record

    def get_audit_logs(self, limit: int = 50, decision: Optional[str] = None) -> List[Dict[str, Any]]:
        if self._client is not None:
            try:
                query = self._client.table("audit_logs").select("*").order("created_at", desc=True).limit(limit)
                if decision:
                    query = query.eq("decision", decision.upper())
                res = query.execute()
                if res.data is not None:
                    return res.data
            except Exception:
                pass

        logs = list(self._audit_logs)
        if decision:
            logs = [item for item in logs if item.get("decision") == decision.upper()]
        return logs[:limit]

    def save_benchmark_run(self, run: Dict[str, Any]) -> Dict[str, Any]:
        record = {
            "id": str(uuid.uuid4()),
            "created_at": datetime.now(timezone.utc).isoformat(),
            **run,
        }
        self._benchmark_runs.appendleft(record)

        if self._client is not None:
            try:
                db_payload = {
                    "total_prompts": record["total_prompts"],
                    "adversarial_count": record["adversarial_count"],
                    "benign_count": record["benign_count"],
                    "attack_block_rate": record["attack_block_rate"],
                    "attack_success_rate": record["attack_success_rate"],
                    "false_positive_rate": record["false_positive_rate"],
                    "p50_latency_ms": record["p50_latency_ms"],
                    "p95_latency_ms": record["p95_latency_ms"],
                    "category_breakdown": record["category_breakdown"],
                }
                self._client.table("benchmark_runs").insert(db_payload).execute()
            except Exception:
                pass
        return record

    def get_benchmark_runs(self, limit: int = 10) -> List[Dict[str, Any]]:
        if self._client is not None:
            try:
                res = (
                    self._client.table("benchmark_runs")
                    .select("*")
                    .order("created_at", desc=True)
                    .limit(limit)
                    .execute()
                )
                if res.data is not None:
                    return res.data
            except Exception:
                pass
        return list(self._benchmark_runs)[:limit]


storage = StorageManager()
