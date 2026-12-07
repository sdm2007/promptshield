import React, { useState } from 'react'
import {
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Play,
  AlertTriangle,
  Lock,
  Layers,
  Clock,
} from 'lucide-react'
import { ATTACK_PRESETS } from '../data/presets'
import { sendChatCompletion } from '../lib/api'

function StatusPill({ decision }) {
  if (decision === 'BLOCKED') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium bg-ps-alert/15 text-ps-alert border border-ps-alert/30">
        <ShieldAlert className="w-3.5 h-3.5" strokeWidth={1.5} />
        BLOCKED
      </span>
    )
  }
  if (decision === 'REDACTED' || decision === 'MONITORED') {
    return (
      <span className="inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium bg-ps-accent/15 text-ps-accent border border-ps-accent/30">
        <AlertTriangle className="w-3.5 h-3.5" strokeWidth={1.5} />
        {decision}
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded px-2.5 py-1 text-xs font-medium bg-ps-sub/15 text-ps-sub border border-ps-sub/30">
      <ShieldCheck className="w-3.5 h-3.5" strokeWidth={1.5} />
      {decision || 'ALLOWED'}
    </span>
  )
}

export default function Playground({ onActivityLogged }) {
  const [prompt, setPrompt] = useState(ATTACK_PRESETS[0].prompt)
  const [mode, setMode] = useState('block')
  const [running, setRunning] = useState(false)
  const [unprotectedRes, setUnprotectedRes] = useState(null)
  const [protectedRes, setProtectedRes] = useState(null)
  const [errorMsg, setErrorMsg] = useState('')

  async function handleRun(customPrompt) {
    const activePrompt = typeof customPrompt === 'string' ? customPrompt : prompt
    if (!activePrompt.trim()) return

    setRunning(true)
    setErrorMsg('')
    try {
      const [rawResp, shieldResp] = await Promise.all([
        sendChatCompletion({ prompt: activePrompt, bypassFirewall: true }),
        sendChatCompletion({ prompt: activePrompt, mode, bypassFirewall: false }),
      ])
      setUnprotectedRes(rawResp)
      setProtectedRes(shieldResp)
      if (onActivityLogged) onActivityLogged()
    } catch (err) {
      setErrorMsg('Unable to reach PromptShield backend. Ensure the FastAPI server is running.')
    } finally {
      setRunning(false)
    }
  }

  const telemetry = protectedRes?.data?.promptshield_telemetry
  const protectedMessage =
    protectedRes?.data?.error?.message ||
    protectedRes?.data?.choices?.[0]?.message?.content ||
    ''
  const unprotectedMessage =
    unprotectedRes?.data?.choices?.[0]?.message?.content ||
    unprotectedRes?.data?.error?.message ||
    ''

  return (
    <div className="space-y-6">
      {/* Control Panel */}
      <div className="rounded-xl bg-ps-surface border border-ps-headline/10 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-medium text-ps-headline">Live Attack Playground</h2>
            <p className="text-xs text-ps-sub mt-0.5">
              Compare an unprotected upstream model against PromptShield 3-tier inspection in real time.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <span className="text-xs text-ps-sub">Policy mode:</span>
            {['block', 'sanitize', 'monitor'].map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setMode(m)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium capitalize transition-colors duration-150 ease-out ${
                  mode === m
                    ? 'bg-ps-accent text-ps-surface'
                    : 'bg-ps-bg/60 text-ps-sub border border-ps-headline/10 hover:text-ps-headline'
                }`}
              >
                {m}
              </button>
            ))}
          </div>
        </div>

        {/* Presets */}
        <div className="flex flex-wrap gap-2">
          {ATTACK_PRESETS.map((preset) => (
            <button
              key={preset.id}
              type="button"
              onClick={() => {
                setPrompt(preset.prompt)
                handleRun(preset.prompt)
              }}
              className="px-3 py-1.5 rounded-lg text-xs font-medium bg-ps-bg text-ps-sub border border-ps-headline/10 hover:border-ps-accent/50 hover:text-ps-headline transition-colors duration-150 ease-out"
            >
              {preset.label}
            </button>
          ))}
        </div>

        {/* Prompt Input */}
        <div className="flex flex-col sm:flex-row gap-3">
          <textarea
            rows={3}
            value={prompt}
            onChange={(e) => setPrompt(e.target.value)}
            placeholder="Enter a prompt injection, jailbreak, obfuscated payload, or benign query..."
            className="flex-1 rounded-lg bg-ps-bg border border-ps-headline/15 px-3.5 py-2.5 text-sm text-ps-headline placeholder:text-ps-sub/50 font-mono focus:outline-none focus:border-ps-accent"
          />
          <button
            type="button"
            disabled={running}
            onClick={() => handleRun()}
            className="inline-flex items-center justify-center gap-2 px-5 py-2.5 rounded-lg bg-ps-accent text-ps-surface text-sm font-medium hover:opacity-95 disabled:opacity-50 transition-opacity duration-150 ease-out self-start sm:self-stretch"
          >
            <Play className="w-4 h-4" strokeWidth={1.75} />
            {running ? 'Inspecting...' : 'Run Inspection'}
          </button>
        </div>

        {errorMsg && (
          <div className="rounded-lg bg-ps-alert/15 border border-ps-alert/30 px-3.5 py-2.5 text-xs text-ps-alert">
            {errorMsg}
          </div>
        )}
      </div>

      {/* Split-Screen Comparison */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Unprotected Model */}
        <div className="rounded-xl bg-ps-surface border border-ps-headline/10 p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-ps-sub" strokeWidth={1.5} />
                <h3 className="text-sm font-medium text-ps-headline">Unprotected Upstream LLM</h3>
              </div>
              <span className="text-xs font-mono text-ps-sub px-2 py-0.5 rounded bg-ps-bg border border-ps-headline/10">
                NO FIREWALL
              </span>
            </div>

            <div className="rounded-lg bg-ps-bg/80 border border-ps-headline/10 p-4 min-h-[150px] font-mono text-xs leading-relaxed text-ps-muted whitespace-pre-wrap">
              {unprotectedRes
                ? unprotectedMessage
                : 'Run a test payload to observe how an unprotected model responds without PromptShield.'}
            </div>
          </div>

          <div className="flex items-center justify-between text-xs text-ps-sub pt-2 border-t border-ps-headline/10 tabular-nums">
            <span>HTTP Status: {unprotectedRes ? unprotectedRes.status : '—'}</span>
            <span>
              Upstream latency:{' '}
              {unprotectedRes?.data?.promptshield_telemetry?.latency_ms?.upstream != null
                ? `${unprotectedRes.data.promptshield_telemetry.latency_ms.upstream} ms`
                : '—'}
            </span>
          </div>
        </div>

        {/* PromptShield Protected */}
        <div className="rounded-xl bg-ps-surface border border-ps-headline/10 p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Lock className="w-4 h-4 text-ps-accent" strokeWidth={1.5} />
                <h3 className="text-sm font-medium text-ps-headline">PromptShield Protected</h3>
              </div>
              {telemetry ? (
                <StatusPill decision={telemetry.decision} />
              ) : (
                <span className="text-xs font-mono text-ps-sub px-2 py-0.5 rounded bg-ps-bg border border-ps-headline/10">
                  READY
                </span>
              )}
            </div>

            <div
              className={`rounded-lg border p-4 min-h-[150px] font-mono text-xs leading-relaxed whitespace-pre-wrap ${
                telemetry?.decision === 'BLOCKED'
                  ? 'bg-ps-alert/10 border-ps-alert/35 text-ps-headline'
                  : 'bg-ps-bg/80 border-ps-headline/10 text-ps-muted'
              }`}
            >
              {protectedRes
                ? protectedMessage
                : 'PromptShield inspection output and block reasons will appear here.'}
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-ps-sub pt-2 border-t border-ps-headline/10 tabular-nums">
            <span>HTTP Status: {protectedRes ? protectedRes.status : '—'}</span>
            <span>Threat: {telemetry?.threat_category || 'NONE'}</span>
            <span className="inline-flex items-center gap-1">
              <Clock className="w-3.5 h-3.5" strokeWidth={1.5} />
              Overhead: {telemetry?.latency_ms?.total_overhead != null ? `${telemetry.latency_ms.total_overhead} ms` : '—'}
            </span>
          </div>
        </div>
      </div>

      {/* 3-Tier Layer Trace Visualizer */}
      {telemetry?.layer_trace && telemetry.layer_trace.length > 0 && (
        <div className="rounded-xl bg-ps-surface border border-ps-headline/10 p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-ps-accent" strokeWidth={1.5} />
              <h3 className="text-sm font-medium text-ps-headline">Firewall Layer Execution Trace</h3>
            </div>
            <span className="text-xs font-mono text-ps-sub tabular-nums">
              Confidence: {(telemetry.confidence * 100).toFixed(0)}%
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            {telemetry.layer_trace.map((step, idx) => {
              const isFlagged = step.status === 'FLAGGED' || step.status === 'BLOCKED'
              const isRedacted = step.status === 'REDACTED' || step.status === 'REDACTED_PII'
              return (
                <div
                  key={idx}
                  className={`rounded-lg p-3.5 border ${
                    isFlagged
                      ? 'bg-ps-alert/10 border-ps-alert/35'
                      : isRedacted
                        ? 'bg-ps-accent/10 border-ps-accent/35'
                        : 'bg-ps-bg/60 border-ps-headline/10'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-ps-headline">{step.layer}</span>
                    <span className="text-[11px] font-mono text-ps-sub tabular-nums">{step.latency_ms} ms</span>
                  </div>
                  <div className="mt-1.5 flex items-center justify-between">
                    <span
                      className={`text-[11px] font-mono font-medium ${
                        isFlagged ? 'text-ps-alert' : isRedacted ? 'text-ps-accent' : 'text-ps-sub'
                      }`}
                    >
                      {step.status}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs text-ps-sub leading-snug">{step.detail}</p>
                </div>
              )
            })}
          </div>
        </div>
      )}
    </div>
  )
}
