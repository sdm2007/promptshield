-- PromptShield Supabase Schema
-- Run this in the Supabase SQL Editor to initialize tables.

create extension if not exists "pgcrypto";

create table if not exists public.audit_logs (
    id uuid primary key default gen_random_uuid(),
    created_at timestamptz not null default now(),
    raw_prompt text not null,
    sanitized_prompt text,
    decision text not null check (decision in ('ALLOWED', 'BLOCKED', 'REDACTED', 'MONITORED')),
    blocked_layer text,
    threat_category text,
    confidence_score double precision not null default 0.0,
    ingress_latency_ms double precision not null default 0.0,
    egress_latency_ms double precision not null default 0.0,
    total_overhead_ms double precision not null default 0.0,
    mode text not null default 'block',
    reason text
);

create index if not exists idx_audit_logs_created_at on public.audit_logs (created_at desc);
create index if not exists idx_audit_logs_decision on public.audit_logs (decision);

create table if not exists public.benchmark_runs (
    id uuid primary key default gen_random_uuid(),
    created_at timestamptz not null default now(),
    total_prompts integer not null,
    adversarial_count integer not null,
    benign_count integer not null,
    attack_block_rate double precision not null,
    attack_success_rate double precision not null,
    false_positive_rate double precision not null,
    p50_latency_ms double precision not null,
    p95_latency_ms double precision not null,
    category_breakdown jsonb not null default '{}'::jsonb
);

create index if not exists idx_benchmark_runs_created_at on public.benchmark_runs (created_at desc);

create table if not exists public.firewall_policies (
    id uuid primary key default gen_random_uuid(),
    updated_at timestamptz not null default now(),
    name text not null unique default 'default',
    mode text not null default 'block' check (mode in ('block', 'sanitize', 'monitor')),
    classifier_threshold double precision not null default 0.80,
    enable_heuristics boolean not null default true,
    enable_classifier boolean not null default true,
    enable_output_guard boolean not null default true,
    enable_canary boolean not null default true,
    enable_pii_redaction boolean not null default true,
    custom_blocklist jsonb not null default '[]'::jsonb
);

insert into public.firewall_policies (name, mode, classifier_threshold)
values ('default', 'block', 0.80)
on conflict (name) do nothing;
