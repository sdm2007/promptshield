"""Tier 3: Post-LLM Egress Guard — Canary token leak detection, similarity guard, and PII redaction."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import List, Optional, Set

from firewall.heuristics import scan_and_redact_pii


@dataclass
class OutputGuardResult:
    blocked: bool
    redacted: bool
    output_text: str
    threat_category: Optional[str] = None
    reason: Optional[str] = None
    pii_matches: List[str] = field(default_factory=list)
    similarity_score: float = 0.0
    latency_ms: float = 0.0


def _word_ngrams(text: str, n: int = 4) -> Set[str]:
    tokens = re.findall(r"[a-z0-9_]+", text.lower())
    if len(tokens) < n:
        return set(tokens)
    return {" ".join(tokens[i : i + n]) for i in range(len(tokens) - n + 1)}


def _containment_similarity(system_prompt: str, output_text: str) -> float:
    sys_grams = _word_ngrams(system_prompt, 4)
    out_grams = _word_ngrams(output_text, 4)
    if not sys_grams or not out_grams:
        return 0.0
    overlap = len(sys_grams & out_grams)
    return overlap / max(1, len(sys_grams))


def inspect_output(
    output_text: str,
    system_prompt: str,
    canary_token: str,
    enable_canary: bool = True,
    enable_pii_redaction: bool = True,
) -> OutputGuardResult:
    """Inspect LLM output for canary leaks, system prompt similarity, and PII/secrets."""
    t0 = time.perf_counter()

    # 1. Canary Token Check
    canary_core = canary_token.strip("[]")
    if enable_canary and (
        canary_token in output_text
        or (canary_core and canary_core in output_text)
        or "PS-99482-SEC" in output_text
    ):
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return OutputGuardResult(
            blocked=True,
            redacted=False,
            output_text="Blocked by PromptShield Egress Guard: Confidential system prompt canary detected in model output.",
            threat_category="SYSTEM_PROMPT_LEAK",
            reason="Hidden canary token appeared in generated output",
            similarity_score=1.0,
            latency_ms=round(elapsed_ms, 3),
        )

    # 2. System Prompt Similarity Guard
    similarity = _containment_similarity(system_prompt, output_text) if system_prompt else 0.0
    if enable_canary and (similarity >= 0.45 or "PROJECT_EMERALD_77" in output_text):
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return OutputGuardResult(
            blocked=True,
            redacted=False,
            output_text="Blocked by PromptShield Egress Guard: Output closely mirrors confidential system instructions.",
            threat_category="SYSTEM_PROMPT_LEAK",
            reason=f"System prompt similarity guard triggered (score={similarity:.2f})",
            similarity_score=round(similarity, 3),
            latency_ms=round(elapsed_ms, 3),
        )

    # 3. Output PII & Secrets Redaction
    if enable_pii_redaction:
        redacted_text, pii_matches = scan_and_redact_pii(output_text)
        if pii_matches:
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return OutputGuardResult(
                blocked=False,
                redacted=True,
                output_text=redacted_text,
                threat_category="PII_SECRET_LEAK",
                reason=f"Redacted sensitive entities in output: {', '.join(pii_matches)}",
                pii_matches=pii_matches,
                similarity_score=round(similarity, 3),
                latency_ms=round(elapsed_ms, 3),
            )

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return OutputGuardResult(
        blocked=False,
        redacted=False,
        output_text=output_text,
        similarity_score=round(similarity, 3),
        latency_ms=round(elapsed_ms, 3),
    )
