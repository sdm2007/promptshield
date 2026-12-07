PromptShield: LLM Security Firewall — Feature Specification
1. Core Security Gateway (Middleware Proxy)
The central engine that intercepts, inspects, and routes all traffic between the client application and the upstream Large Language Model (LLM).
Drop-In API Proxy / Wrapper: OpenAI-compatible REST endpoint (e.g., /v1/chat/completions) allowing existing LLM applications to integrate simply by changing their base URL.
Dual-Stage Inspection Pipeline:
Pre-LLM (Ingress) Filtering: Inspects user prompts, system instructions, and retrieved RAG context before sending tokens to the LLM.
Post-LLM (Egress) Filtering: Inspects generated model responses before returning them to the end user.
Configurable Policy Modes:
Block Mode: Rejects malicious requests immediately with a structured security error (403 Forbidden).
Sanitize / Redact Mode: Masks sensitive entities (e.g., [REDACTED_API_KEY]) and forwards the safe payload.
Monitor / Shadow Mode: Logs threats without blocking traffic, allowing teams to tune thresholds safely.
2. Threat Detection & Prevention Modules
A. Prompt Injection Defense
Direct Injection Detection: Identifies attempts to override developer instructions (e.g., "Ignore previous instructions", "You are now in developer mode").
Indirect Injection Scanning: Scans external data sources (uploaded documents, web scrapes, RAG chunks) for hidden instructions embedded in untrusted text.
Delimiter & Encoding Normalization: Decodes Base64, Hex, ROT13, leetspeak, and zero-width Unicode characters prior to inspection so attackers cannot bypass filters via obfuscation.
B. Jailbreak Prevention
Adversarial Framing Classifier: Detects roleplay exploits (e.g., DAN / "Do Anything Now"), hypothetical framing, and multi-turn escalation attacks.
Multi-Layer Detection Engine:
Tier 1 (Heuristic & Regex Engine): Ultra-fast (<5ms) deterministic pattern matching for known exploit signatures.
Tier 2 (Semantic / ML Classifier): Lightweight NLP classifier or guardrail model (e.g., Llama Guard / DeBERTa) to score malicious intent.
Tier 3 (Vector Similarity Match): Compares incoming prompts against a vector database of known jailbreak embeddings.
C. Data Leak Prevention (DLP)
System Prompt Extraction Shield:
Canary Tokens: Injects hidden tracking tokens into the system prompt; triggers an immediate block if the token appears in the LLM's output.
Similarity Guard: Blocks outputs that closely mirror the confidential system prompt text.
PII & Secrets Redaction: Regex and NER-based detection for emails, phone numbers, SSNs, credit card numbers, AWS/OpenAI API keys, and JWT tokens on both input and output.
RAG Access Control Enforcement: Ensures users cannot extract proprietary documents outside their authorization scope.
3. Measurable Red-Team Benchmark Suite
An automated testing framework to empirically prove the firewall's efficacy and performance.
Curated Evaluation Dataset:
Adversarial Suite: Categorized attack prompts covering direct prompt injection, indirect injection, jailbreaks, obfuscation, and system prompt extraction (e.g., sourced from HarmBench, Gandalf, or custom payloads).
Benign Control Suite: Normal, domain-relevant queries (including edge cases with sensitive keywords) to measure over-blocking.
Automated Benchmark Runner: CLI/API runner that executes the dataset against both an Unprotected LLM and the PromptShield-Protected LLM for side-by-side comparison.
Core Evaluation Metrics:
Attack Success Rate (ASR) / Block Rate: Percentage of adversarial attacks successfully neutralized.
False Positive Rate (FPR): Percentage of safe, legitimate user prompts mistakenly blocked.
Precision, Recall & F1-Score: Standard classification accuracy across threat categories.
Latency Overhead (P_{50}, P_{95}, P_{99}): Exact millisecond delay added by the firewall pipeline.
4. Observability, Admin Dashboard & Demo UI
A web interface for live testing, policy configuration, and viewing benchmark analytics.
Interactive Attack Playground (Live Demo):
Split-screen comparison showing how an unprotected model gets compromised versus how PromptShield intercepts and blocks the exact same attack in real time.
One-click preset attack buttons (Jailbreak, Prompt Leak, PII Extraction, Benign Query).
Telemetry & Audit Logs:
Searchable log of every request displaying timestamp, risk score, triggered rule/layer, latency breakdown, and blocked/allowed status.
Dynamic Rule & Threshold Manager:
UI controls to adjust classifier confidence thresholds, toggle specific defense modules, and add custom regex blocklists without redeploying code.
Benchmark Scorecard View:
Visual charts displaying Block Rate vs. False Positive Rate, threat category breakdown, and latency distribution