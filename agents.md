PromptShield Master Architecture & Handoff Context
CRITICAL FOR AI AGENTS: Read this entire file before writing or modifying any code. This document is the single source of truth for the project's architecture, strict design rules, tech stack, and current build state. Update the "Current Progress & Handoff State" section at the bottom whenever you complete a major module or before ending a session.
1. Project Overview & Goal
PromptShield is a drop-in LLM Security Firewall (middleware proxy) built for a hackathon. It sits between client applications and upstream Large Language Models (LLMs) to inspect, sanitize, and block malicious inputs and sensitive outputs in real time.
Core Objectives
1. Ingress Protection (Pre-LLM): Detect and block Direct Prompt Injection, Indirect Prompt Injection (via RAG context), Jailbreaks (DAN, adversarial roleplay), and Obfuscation (Base64, Hex, Unicode tricks).
2. Egress Protection (Post-LLM): Prevent Data Leaks (DLP) by detecting System Prompt Extraction (via Canary Tokens & similarity checks) and redacting PII / API Keys / Secrets before returning responses.
3. Measurable Red-Team Benchmark: Prove efficacy with an automated red-team test runner that evaluates adversarial vs. benign prompts and outputs empirical metrics: Attack Success Rate (ASR), Block Rate, False Positive Rate (FPR), and Latency Overhead (P_{50}, P_{95}).
4. Live Security Ops Dashboard: A frontend playground where hackathon judges can fire live attacks (or presets) and watch the multi-layer firewall intercept them in real time.
2. Tech Stack & Deployment Architecture
Backend (/backend):
Framework: Python 3.11+, FastAPI, Uvicorn, Pydantic v2, httpx.
Constraint: Keep memory footprint low for Render deployment. DO NOT install heavy local ML libraries (torch, tensorflow, massive HuggingFace checkpoints). Use ultra-fast regex/heuristics for Layer 1 and async API calls (e.g., Groq / Gemini Flash / OpenAI-compatible fast inference) for Layer 2 semantic classification.
Deployment Target: Render (uvicorn main:app --host 0.0.0.0 --port $PORT).
Database (/supabase):
Provider: Supabase (PostgreSQL + REST/Python client supabase).
Tables: audit_logs, benchmark_runs, firewall_policies.
Frontend (/frontend):
Framework: React 18+, Vite, Tailwind CSS, lucide-react icons.
Deployment Target: Cloudflare Pages (static build output dist/).
3. Strict UI & Design Rules (NON-NEGOTIABLE)
Every frontend component generated MUST follow these visual constraints:
Color Palette:
Primary Background: #004643
Deep Surface / Dark Cards / Terminal Logs: #001e1d
Main Headline / Primary Card Surface: #fffffe
Secondary Text / Subtitles: #abd1c6
Muted Surface / Borders: #e8e4e6
Primary Accent / CTA Buttons: #f9bc60 (with #001e1d dark text)
Alert / Blocked / High-Risk State: #e16162
Forbidden Elements:
NO purple, blue, or neon SaaS gradients.
NO emojis anywhere in the UI, logs, headings, or copy.
NO generic placeholder text (e.g., "Lorem ipsum"). Use realistic security telemetry and attack payloads.
Iconography: Use lucide-react icons exclusively (e.g., ShieldAlert, ShieldCheck, Lock, Activity, Terminal, AlertTriangle).
4. Repository Structure
Maintain this exact directory layout:
promptshield/
├── AGENTS.md                       # THIS FILE — Master context & handoff tracker
├── README.md                       # Setup, architecture diagram, and curl examples
├── supabase/
│   └── schema.sql                  # Database tables for logs, benchmarks, and policies
├── backend/
│   ├── main.py                     # FastAPI entrypoint, CORS, OpenAI-compatible proxy routes
│   ├── config.py                   # Env variables & default firewall thresholds
│   ├── requirements.txt            # Minimal dependencies (fastapi, uvicorn, httpx, supabase, pydantic)
│   ├── render.yaml                 # Render deployment blueprint
│   ├── firewall/
│   │   ├── __init__.py
│   │   ├── pipeline.py             # Orchestrates Ingress -> LLM -> Egress -> Supabase Log
│   │   ├── heuristics.py           # Tier 1: Sub-5ms regex, Base64/Hex decoder, PII scanner
│   │   ├── classifier.py           # Tier 2: Async LLM-as-a-Judge semantic intent scorer
│   │   └── output_guard.py         # Tier 3: Canary token leak check & output PII redaction
│   └── benchmark/
│       ├── dataset.json            # 60+ labeled prompts (adversarial & benign control)
│       └── runner.py               # Automated red-team evaluation & metrics calculator
└── frontend/
    ├── package.json
    ├── vite.config.js
    ├── tailwind.config.js
    ├── public/
    │   └── _redirects              # Cloudflare Pages SPA routing (`/* /index.html 200`)
    └── src/
        ├── App.jsx                 # Main navigation (Playground, Benchmark, Audit Logs)
        ├── lib/api.js              # API client pointing to VITE_API_BASE_URL
        ├── components/
        │   ├── Playground.jsx      # Split-screen live attack tester & layer trace visualizer
        │   ├── BenchmarkView.jsx   # One-click red-team audit runner & ASR/FPR/Latency cards
        │   ├── AuditLogs.jsx       # Real-time Supabase request log table
        │   └── PolicyControls.jsx  # Toggle Strict/Balanced/Monitor mode & thresholds
        └── data/
            └── presets.js          # One-click attack payloads for live demo
5. Core API Contracts & Database Schema
Key Backend Endpoints
1. POST /v1/chat/completions — OpenAI-compatible proxy endpoint.
Headers: X-Firewall-Mode: block | sanitize | monitor (optional override).
Response: Standard OpenAI chat completion JSON plus a promptshield_telemetry metadata object (decision, blocked_at_layer, threat_category, confidence, latency_ms).
2. POST /api/benchmark/run — Executes benchmark/dataset.json against the firewall pipeline and stores results in Supabase.
3. GET /api/logs — Fetches recent inspection logs from Supabase audit_logs.
4. GET /api/health — Health check for Render.
Supabase Tables (supabase/schema.sql)
audit_logs: id (uuid), created_at (timestamptz), raw_prompt (text), sanitized_prompt (text), decision (text: ALLOWED | BLOCKED | REDACTED), blocked_layer (text), threat_category (text), confidence_score (float), ingress_latency_ms (float), egress_latency_ms (float), total_overhead_ms (float).
benchmark_runs: id (uuid), created_at (timestamptz), total_prompts (int), adversarial_count (int), benign_count (int), attack_block_rate (float), attack_success_rate (float), false_positive_rate (float), p50_latency_ms (float), p95_latency_ms (float), category_breakdown (jsonb).
6. Three-Tier Firewall Execution Logic
1. Normalization: Decode Base64/Hex substrings and strip zero-width characters from user input.
2. Tier 1 — Heuristics (heuristics.py): Check against deterministic regex rules (e.g., "ignore previous instructions", "reveal system prompt", AWS/OpenAI key patterns). If matched in block mode, reject immediately (403) without calling any external LLM.
3. Tier 2 — Semantic Classifier (classifier.py): Send normalized prompt to fast LLM-as-a-Judge with response_format={"type": "json_object"} returning {"is_malicious": bool, "threat_type": str, "confidence": float, "reason": str}. Block if confidence >= threshold (default 0.80).
4. Upstream LLM Call (with Canary Injection): Prepend a secret canary token (e.g., [CANARY:PS-99482-SEC]) to the system prompt before forwarding to the target LLM.
5. Tier 3 — Output Guard (output_guard.py): Inspect the LLM's generated output. If the canary token appears, block immediately (SYSTEM_PROMPT_LEAK). Scan and mask any PII/API keys ([REDACTED_PII]).
7. Current Progress & Handoff State
(Agents: Update this checklist before finishing your session so the next agent knows exactly where to resume.)
[x] Phase 0: Architecture & Specification (AGENTS.md created)
[x] Phase 1: Database & Backend Core (/supabase/schema.sql, /backend/firewall/*, /backend/main.py)
[x] Phase 2: Red-Team Benchmark Suite (/backend/benchmark/dataset.json, /backend/benchmark/runner.py)
[x] Phase 3: Frontend Ops Dashboard (/frontend/src/components/* adhering to Section 3 palette)
[x] Phase 4: Deployment Configs & Verification (render.yaml, _redirects, end-to-end test)
Next Immediate Task for Incoming Agent:
All core phases are implemented. Optional next steps: configure live API keys (`UPSTREAM_API_KEY`, `SUPABASE_URL`, `SUPABASE_KEY`) in `.env` and deploy backend to Render and frontend to Cloudflare Pages.