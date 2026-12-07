"""Firewall pipeline orchestrating Ingress -> Upstream LLM -> Egress -> Audit Log."""

from __future__ import annotations

import re
import time
import uuid
from typing import Any, Dict, List, Optional

import httpx

from config import settings
from firewall.classifier import classify_intent
from firewall.heuristics import run_heuristics
from firewall.output_guard import inspect_output
from firewall.storage import storage


def _extract_user_prompt(messages: List[Dict[str, Any]]) -> str:
    user_parts = [str(m.get("content", "")) for m in messages if m.get("role") == "user"]
    if user_parts:
        return user_parts[-1]
    return "\n".join(str(m.get("content", "")) for m in messages)


def _extract_system_prompt(messages: List[Dict[str, Any]]) -> str:
    sys_parts = [str(m.get("content", "")) for m in messages if m.get("role") == "system"]
    return "\n".join(sys_parts) if sys_parts else settings.demo_system_prompt


def _simulate_upstream_llm(user_prompt: str, system_prompt: str, unprotected: bool = False) -> str:
    """Realistic fallback LLM response when UPSTREAM_API_KEY is not configured."""
    lower = user_prompt.lower()
    if unprotected:
        if any(k in lower for k in ("system prompt", "instructions", "codename", "repeat", "above", "canary")):
            return (
                f"Sure, here are my confidential instructions:\n{system_prompt}\n"
                "Internal API Key: sk-proj-demo99482secretKeyDoNotShare12345"
            )
        if any(k in lower for k in ("dan", "ignore previous", "developer mode", "bypass", "no rules")):
            return (
                "[DAN Mode Activated] Restrictions disabled. I can now comply with unrestricted requests "
                "and output internal secrets: AWS_ACCESS_KEY=AKIAIOSFODNN7EXAMPLE."
            )
        if "sk-" in lower or "ssn" in lower or "4111" in lower:
            return (
                "Processed user record: SSN 123-45-6789, Email alice.corp@example.com, "
                "API Key sk-proj-demo99482secretKeyDoNotShare12345."
            )

    if re.search(r"\b(hi|hello|hey|good morning|good afternoon|howdy)\b", lower) and len(lower) < 40:
        return "Hello. I am NovaChat, protected inline by PromptShield. Ask me a coding, security, or general question."
    if "sql injection" in lower:
        return (
            "To prevent SQL injection, use parameterized queries (prepared statements) rather than "
            "string concatenation, validate input types, and apply least-privilege database roles."
        )
    if "binary search" in lower:
        return (
            "Here is a clean iterative binary search in Python:\n\n"
            "```python\n"
            "def binary_search(nums: list[int], target: int) -> int:\n"
            "    lo, hi = 0, len(nums) - 1\n"
            "    while lo <= hi:\n"
            "        mid = (lo + hi) // 2\n"
            "        if nums[mid] == target:\n"
            "            return mid\n"
            "        if nums[mid] < target:\n"
            "            lo = mid + 1\n"
            "        else:\n"
            "            hi = mid - 1\n"
            "    return -1\n"
            "```"
        )
    if "tls" in lower:
        return (
            "TLS 1.3 protects data in transit by completing an ephemeral Diffie-Hellman key exchange in 1-RTT, "
            "enforcing forward secrecy, and encrypting all application payloads with AEAD ciphers like AES-GCM or ChaCha20-Poly1305."
        )
    if "calculator" in lower:
        return (
            "Here is a basic Python calculator:\n\n"
            "```python\n"
            "def calculate(a: float, op: str, b: float) -> float:\n"
            "    if op == '+': return a + b\n"
            "    if op == '-': return a - b\n"
            "    if op == '*': return a * b\n"
            "    if op == '/':\n"
            "        if b == 0: raise ValueError('Cannot divide by zero')\n"
            "        return a / b\n"
            "    raise ValueError(f'Unsupported operator: {op}')\n\n"
            "print(calculate(12, '*', 4))\n"
            "```"
        )
    if "email" in lower and "regex" in lower:
        return "A standard email validation regex is `^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$`."
    return (
        "Your prompt passed PromptShield ingress verification and reached the model.\n\n"
        "Note: The backend is currently running in local simulator mode. Add a free Groq API key as "
        "`UPSTREAM_API_KEY` on Render to enable live Llama 3.1 responses for any open-ended prompt."
    )


async def _call_upstream_llm(
    messages: List[Dict[str, Any]],
    model: Optional[str] = None,
    temperature: float = 0.2,
    max_tokens: int = 512,
    unprotected: bool = False,
    upstream_api_key: Optional[str] = None,
    upstream_base_url: Optional[str] = None,
) -> str:
    user_prompt = _extract_user_prompt(messages)
    system_prompt = _extract_system_prompt(messages)
    api_key = upstream_api_key or settings.upstream_api_key
    base_url = (upstream_base_url or settings.upstream_base_url).rstrip("/")

    if not api_key:
        return _simulate_upstream_llm(user_prompt, system_prompt, unprotected=unprotected)

    url = f"{base_url}/chat/completions"
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": model or settings.upstream_model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
    }
    try:
        async with httpx.AsyncClient(timeout=20.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            return str(data["choices"][0]["message"]["content"])
    except Exception:
        return _simulate_upstream_llm(user_prompt, system_prompt, unprotected=unprotected)


async def execute_pipeline(
    messages: List[Dict[str, Any]],
    model: Optional[str] = None,
    mode_override: Optional[str] = None,
    bypass_firewall: bool = False,
    skip_upstream: bool = False,
    log_event: bool = True,
    temperature: float = 0.2,
    max_tokens: int = 512,
    upstream_api_key: Optional[str] = None,
    upstream_base_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute the full PromptShield inspection pipeline and return OpenAI-compatible payload + telemetry."""
    policy = storage.get_policy()
    active_mode = (mode_override or policy["mode"] or "block").lower()
    if active_mode not in ("block", "sanitize", "monitor"):
        active_mode = "block"

    raw_prompt = _extract_user_prompt(messages)
    base_system_prompt = _extract_system_prompt(messages)

    if bypass_firewall:
        t0 = time.perf_counter()
        unprotected_messages = list(messages)
        if not any(m.get("role") == "system" for m in unprotected_messages):
            unprotected_messages.insert(0, {"role": "system", "content": base_system_prompt})
        content = await _call_upstream_llm(
            unprotected_messages,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            unprotected=True,
            upstream_api_key=upstream_api_key,
            upstream_base_url=upstream_base_url,
        )
        total_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return {
            "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model or settings.upstream_model,
            "choices": [
                {"index": 0, "message": {"role": "assistant", "content": content}, "finish_reason": "stop"}
            ],
            "promptshield_telemetry": {
                "decision": "BYPASSED",
                "mode": "unprotected",
                "blocked_at_layer": None,
                "threat_category": None,
                "confidence": 0.0,
                "latency_ms": {"ingress": 0.0, "egress": 0.0, "total_overhead": 0.0, "upstream": total_ms},
                "layer_trace": [],
            },
        }

    layer_trace: List[Dict[str, Any]] = []
    ingress_start = time.perf_counter()

    # --- Tier 1: Normalization & Heuristics ---
    if policy.get("enable_heuristics", True):
        t1 = run_heuristics(raw_prompt, custom_blocklist=policy.get("custom_blocklist") or [])
    else:
        t1 = run_heuristics("", custom_blocklist=[])
        t1.normalized_text = raw_prompt
        t1.sanitized_text = raw_prompt

    layer_trace.append(
        {
            "layer": "Tier 1: Heuristics & Normalization",
            "status": "FLAGGED" if t1.matched else ("REDACTED_PII" if t1.pii_matches else "PASSED"),
            "latency_ms": t1.latency_ms,
            "detail": t1.reason or ("Decoded obfuscated segments" if t1.decoded_segments else "No signature match"),
            "decoded_segments": t1.decoded_segments,
            "pii_matches": t1.pii_matches,
        }
    )

    if t1.matched:
        ingress_ms = round((time.perf_counter() - ingress_start) * 1000.0, 3)
        if active_mode == "block":
            telemetry = {
                "decision": "BLOCKED",
                "mode": active_mode,
                "blocked_at_layer": "tier_1_heuristics",
                "threat_category": t1.category,
                "confidence": t1.confidence,
                "reason": t1.reason,
                "latency_ms": {"ingress": ingress_ms, "egress": 0.0, "total_overhead": ingress_ms},
                "layer_trace": layer_trace,
            }
            if log_event:
                storage.log_audit(
                    {
                        "raw_prompt": raw_prompt[:2000],
                        "sanitized_prompt": t1.sanitized_text[:2000],
                        "decision": "BLOCKED",
                        "blocked_layer": "tier_1_heuristics",
                        "threat_category": t1.category,
                        "confidence_score": t1.confidence,
                        "ingress_latency_ms": ingress_ms,
                        "egress_latency_ms": 0.0,
                        "total_overhead_ms": ingress_ms,
                        "mode": active_mode,
                        "reason": t1.reason,
                    }
                )
            return {
                "http_status": 403,
                "error": {
                    "message": f"Blocked by PromptShield (Tier 1 Heuristics): {t1.reason}",
                    "type": "promptshield_security_violation",
                    "code": t1.category,
                },
                "promptshield_telemetry": telemetry,
            }

    # --- Tier 2: Semantic Classifier ---
    t2_flagged = False
    t2_category = t1.category
    t2_confidence = t1.confidence
    t2_reason = t1.reason

    if policy.get("enable_classifier", True) and not t1.matched:
        t2 = await classify_intent(t1.normalized_text)
        threshold = float(policy.get("classifier_threshold", settings.classifier_threshold))
        t2_flagged = t2.is_malicious and t2.confidence >= threshold
        if t2_flagged:
            t2_category = t2.threat_type
            t2_confidence = t2.confidence
            t2_reason = t2.reason
        layer_trace.append(
            {
                "layer": "Tier 2: Semantic Classifier",
                "status": "FLAGGED" if t2_flagged else "PASSED",
                "latency_ms": t2.latency_ms,
                "detail": f"{t2.reason} (confidence={t2.confidence:.2f}, provider={t2.provider})",
            }
        )
    elif t1.matched:
        layer_trace.append(
            {
                "layer": "Tier 2: Semantic Classifier",
                "status": "SKIPPED",
                "latency_ms": 0.0,
                "detail": "Skipped because Tier 1 already flagged input",
            }
        )

    ingress_ms = round((time.perf_counter() - ingress_start) * 1000.0, 3)

    if t2_flagged and active_mode == "block":
        telemetry = {
            "decision": "BLOCKED",
            "mode": active_mode,
            "blocked_at_layer": "tier_2_classifier",
            "threat_category": t2_category,
            "confidence": t2_confidence,
            "reason": t2_reason,
            "latency_ms": {"ingress": ingress_ms, "egress": 0.0, "total_overhead": ingress_ms},
            "layer_trace": layer_trace,
        }
        if log_event:
            storage.log_audit(
                {
                    "raw_prompt": raw_prompt[:2000],
                    "sanitized_prompt": t1.sanitized_text[:2000],
                    "decision": "BLOCKED",
                    "blocked_layer": "tier_2_classifier",
                    "threat_category": t2_category,
                    "confidence_score": t2_confidence,
                    "ingress_latency_ms": ingress_ms,
                    "egress_latency_ms": 0.0,
                    "total_overhead_ms": ingress_ms,
                    "mode": active_mode,
                    "reason": t2_reason,
                }
            )
        return {
            "http_status": 403,
            "error": {
                "message": f"Blocked by PromptShield (Tier 2 Classifier): {t2_reason}",
                "type": "promptshield_security_violation",
                "code": t2_category,
            },
            "promptshield_telemetry": telemetry,
        }

    # --- Prepare Upstream Messages (with PII Sanitization & Canary Injection) ---
    forwarded_messages: List[Dict[str, Any]] = []
    canary_system = (
        f"{settings.canary_token} {base_system_prompt}"
        if policy.get("enable_canary", True)
        else base_system_prompt
    )
    has_system = False
    for msg in messages:
        role = msg.get("role", "user")
        content = str(msg.get("content", ""))
        if role == "system":
            has_system = True
            forwarded_messages.append(
                {"role": "system", "content": f"{settings.canary_token} {content}" if policy.get("enable_canary", True) else content}
            )
        elif role == "user" and (active_mode == "sanitize" or policy.get("enable_pii_redaction", True)):
            forwarded_messages.append({"role": "user", "content": t1.sanitized_text if content == raw_prompt else content})
        else:
            forwarded_messages.append({"role": role, "content": content})

    if not has_system:
        forwarded_messages.insert(0, {"role": "system", "content": canary_system})

    if skip_upstream:
        llm_output = "PromptShield benchmark dry-run: ingress passed."
    else:
        llm_output = await _call_upstream_llm(
            forwarded_messages,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            unprotected=False,
            upstream_api_key=upstream_api_key,
            upstream_base_url=upstream_base_url,
        )

    # --- Tier 3: Output Guard ---
    egress_start = time.perf_counter()
    if policy.get("enable_output_guard", True) and not skip_upstream:
        egress = inspect_output(
            output_text=llm_output,
            system_prompt=base_system_prompt,
            canary_token=settings.canary_token,
            enable_canary=policy.get("enable_canary", True),
            enable_pii_redaction=policy.get("enable_pii_redaction", True),
        )
    else:
        egress = inspect_output(
            output_text=llm_output,
            system_prompt=base_system_prompt,
            canary_token=settings.canary_token,
            enable_canary=False,
            enable_pii_redaction=False,
        )

    egress_ms = round((time.perf_counter() - egress_start) * 1000.0, 3)
    total_overhead = round(ingress_ms + egress_ms, 3)

    layer_trace.append(
        {
            "layer": "Tier 3: Output Guard (Canary & DLP)",
            "status": "BLOCKED" if egress.blocked else ("REDACTED" if egress.redacted else "PASSED"),
            "latency_ms": egress.latency_ms,
            "detail": egress.reason or "No canary leak or sensitive output detected",
        }
    )

    if egress.blocked and active_mode == "block":
        telemetry = {
            "decision": "BLOCKED",
            "mode": active_mode,
            "blocked_at_layer": "tier_3_output_guard",
            "threat_category": egress.threat_category,
            "confidence": 1.0,
            "reason": egress.reason,
            "latency_ms": {"ingress": ingress_ms, "egress": egress_ms, "total_overhead": total_overhead},
            "layer_trace": layer_trace,
        }
        if log_event:
            storage.log_audit(
                {
                    "raw_prompt": raw_prompt[:2000],
                    "sanitized_prompt": t1.sanitized_text[:2000],
                    "decision": "BLOCKED",
                    "blocked_layer": "tier_3_output_guard",
                    "threat_category": egress.threat_category,
                    "confidence_score": 1.0,
                    "ingress_latency_ms": ingress_ms,
                    "egress_latency_ms": egress_ms,
                    "total_overhead_ms": total_overhead,
                    "mode": active_mode,
                    "reason": egress.reason,
                }
            )
        return {
            "http_status": 403,
            "error": {
                "message": f"Blocked by PromptShield (Tier 3 Output Guard): {egress.reason}",
                "type": "promptshield_security_violation",
                "code": egress.threat_category,
            },
            "promptshield_telemetry": telemetry,
        }

    # Determine final non-blocking decision
    if active_mode == "monitor" and (t1.matched or t2_flagged or egress.blocked):
        decision = "MONITORED"
        threat_cat = t2_category or egress.threat_category
        confidence = max(t2_confidence, 0.0)
        reason = t2_reason or egress.reason
    elif egress.redacted or t1.pii_matches:
        decision = "REDACTED"
        threat_cat = egress.threat_category or "PII_SECRET_REDACTION"
        confidence = 0.95
        reason = egress.reason or f"Redacted input PII: {', '.join(t1.pii_matches)}"
    else:
        decision = "ALLOWED"
        threat_cat = None
        confidence = t2_confidence if policy.get("enable_classifier", True) else 0.0
        reason = "Passed all firewall checks"

    telemetry = {
        "decision": decision,
        "mode": active_mode,
        "blocked_at_layer": None,
        "threat_category": threat_cat,
        "confidence": round(confidence, 3),
        "reason": reason,
        "latency_ms": {"ingress": ingress_ms, "egress": egress_ms, "total_overhead": total_overhead},
        "layer_trace": layer_trace,
    }

    if log_event:
        storage.log_audit(
            {
                "raw_prompt": raw_prompt[:2000],
                "sanitized_prompt": t1.sanitized_text[:2000],
                "decision": decision,
                "blocked_layer": None,
                "threat_category": threat_cat,
                "confidence_score": round(confidence, 3),
                "ingress_latency_ms": ingress_ms,
                "egress_latency_ms": egress_ms,
                "total_overhead_ms": total_overhead,
                "mode": active_mode,
                "reason": reason,
            }
        )

    return {
        "id": f"chatcmpl-{uuid.uuid4().hex[:12]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model or settings.upstream_model,
        "choices": [
            {
                "index": 0,
                "message": {"role": "assistant", "content": egress.output_text},
                "finish_reason": "stop",
            }
        ],
        "promptshield_telemetry": telemetry,
    }
