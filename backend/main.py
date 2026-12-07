"""FastAPI entrypoint for PromptShield LLM Security Firewall."""

from __future__ import annotations

from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, Header, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from benchmark.runner import run_benchmark
from config import settings
from firewall.http_client import close_http_client
from firewall.pipeline import execute_pipeline
from firewall.storage import storage


@asynccontextmanager
async def lifespan(_app: FastAPI):
    yield
    await close_http_client()


app = FastAPI(
    title="PromptShield LLM Security Firewall",
    version="1.0.0",
    description="Drop-in OpenAI-compatible security proxy with 3-tier ingress/egress inspection.",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_origin_regex=r"https://.*\.(workers\.dev|pages\.dev)$",
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class ChatMessage(BaseModel):
    role: str
    content: str


class ChatCompletionRequest(BaseModel):
    model: Optional[str] = None
    messages: List[ChatMessage]
    temperature: float = 0.2
    max_tokens: int = 512


class PolicyUpdateRequest(BaseModel):
    mode: Optional[str] = Field(default=None, pattern="^(block|sanitize|monitor)$")
    classifier_threshold: Optional[float] = Field(default=None, ge=0.1, le=1.0)
    enable_heuristics: Optional[bool] = None
    enable_classifier: Optional[bool] = None
    enable_output_guard: Optional[bool] = None
    enable_canary: Optional[bool] = None
    enable_pii_redaction: Optional[bool] = None
    custom_blocklist: Optional[List[str]] = None


@app.get("/api/health")
async def health_check() -> Dict[str, Any]:
    return {
        "status": "ok",
        "service": "promptshield-firewall",
        "supabase_connected": storage.supabase_connected,
        "upstream_configured": bool(settings.upstream_api_key),
        "default_mode": storage.get_policy()["mode"],
    }


@app.post("/v1/chat/completions")
async def chat_completions(
    body: ChatCompletionRequest,
    authorization: Optional[str] = Header(default=None, alias="Authorization"),
    x_upstream_base_url: Optional[str] = Header(default=None, alias="X-Upstream-Base-URL"),
    x_firewall_mode: Optional[str] = Header(default=None, alias="X-Firewall-Mode"),
    x_bypass_firewall: Optional[str] = Header(default=None, alias="X-Bypass-Firewall"),
) -> JSONResponse:
    bypass = (x_bypass_firewall or "").lower() in ("1", "true", "yes")
    if bypass and not settings.allow_demo_bypass:
        return JSONResponse(
            status_code=403,
            content={
                "error": {
                    "message": "Firewall bypass is disabled in production gateway mode.",
                    "type": "promptshield_security_violation",
                    "code": "BYPASS_FORBIDDEN",
                }
            },
        )

    bearer_token = None
    if authorization and authorization.lower().startswith("bearer "):
        bearer_token = authorization.split(" ", 1)[1].strip() or None

    if settings.gateway_api_key:
        if bearer_token != settings.gateway_api_key:
            return JSONResponse(
                status_code=401,
                content={
                    "error": {
                        "message": "Invalid or missing PromptShield gateway API key.",
                        "type": "authentication_error",
                        "code": "INVALID_GATEWAY_KEY",
                    }
                },
            )
        caller_key = None
    else:
        caller_key = bearer_token

    result = await execute_pipeline(
        messages=[m.model_dump() for m in body.messages],
        model=body.model,
        mode_override=x_firewall_mode,
        bypass_firewall=bypass,
        temperature=body.temperature,
        max_tokens=body.max_tokens,
        upstream_api_key=caller_key,
        upstream_base_url=x_upstream_base_url,
    )
    status_code = int(result.pop("http_status", 200))
    return JSONResponse(status_code=status_code, content=result)


@app.post("/api/benchmark/run")
async def trigger_benchmark() -> Dict[str, Any]:
    return await run_benchmark()


@app.get("/api/benchmark/history")
async def benchmark_history(limit: int = Query(default=10, ge=1, le=50)) -> Dict[str, Any]:
    return {"runs": storage.get_benchmark_runs(limit=limit)}


@app.get("/api/logs")
async def get_logs(
    limit: int = Query(default=50, ge=1, le=200),
    decision: Optional[str] = Query(default=None),
) -> Dict[str, Any]:
    return {"logs": storage.get_audit_logs(limit=limit, decision=decision)}


@app.get("/api/policies")
async def get_policies() -> Dict[str, Any]:
    return storage.get_policy()


@app.put("/api/policies")
async def update_policies(body: PolicyUpdateRequest) -> Dict[str, Any]:
    return storage.update_policy(body.model_dump(exclude_none=True))
