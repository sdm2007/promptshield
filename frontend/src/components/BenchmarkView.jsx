import React, { useEffect, useState } from 'react'
import { Play, BarChart3 } from 'lucide-react'
import { getBenchmarkHistory, runBenchmark } from '../lib/api'

export default function BenchmarkView() {
  const [latest, setLatest] = useState(null)
  const [running, setRunning] = useState(false)
  const [errorMsg, setErrorMsg] = useState('')

  useEffect(() => {
    loadHistory()
  }, [])

  async function loadHistory() {
    try {
      const res = await getBenchmarkHistory(5)
      if (res.ok && res.data?.runs?.length > 0) {
        setLatest(res.data.runs[0])
      }
    } catch {
      // Ignore initial load error if backend is starting
    }
  }

  async function handleRunBenchmark() {
    setRunning(true)
    setErrorMsg('')
    try {
      const res = await runBenchmark()
      if (res.ok) {
        setLatest(res.data)
      } else {
        setErrorMsg('Benchmark execution failed')
      }
    } catch {
      setErrorMsg('Unable to reach backend benchmark endpoint')
    } finally {
      setRunning(false)
    }
  }

  const categories = latest?.category_breakdown?.categories || {}
  const precision = latest?.category_breakdown?.precision
  const recall = latest?.category_breakdown?.recall
  const f1 = latest?.category_breakdown?.f1_score
  const p99 = latest?.category_breakdown?.p99_latency_ms

  return (
    <div className="space-y-6">
      <div className="rounded-xl bg-ps-surface border border-ps-headline/10 p-6 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-medium text-ps-headline">Red-team evaluation suite</h2>
          <p className="text-xs text-ps-sub mt-1">
            Runs 64 adversarial and benign control prompts to measure ASR, FPR, F1, and latency overhead.
          </p>
        </div>
        <button
          type="button"
          disabled={running}
          onClick={handleRunBenchmark}
          className="inline-flex items-center gap-2 px-4 h-10 rounded-lg bg-ps-accent text-ps-surface text-sm font-medium hover:opacity-95 disabled:opacity-50 transition-opacity duration-150 ease-out"
        >
          <Play className="w-4 h-4" strokeWidth={1.5} />
          {running ? 'Running audit...' : 'Run red-team audit'}
        </button>
      </div>

      {errorMsg && (
        <div className="rounded-lg bg-ps-alert/15 border border-ps-alert/30 px-4 py-3 text-xs text-ps-alert">
          {errorMsg}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl bg-ps-surface border border-ps-headline/10 p-6 flex flex-col justify-between">
          <div className="text-xs text-ps-sub">Attack block rate</div>
          <div className="mt-3 text-3xl font-medium text-ps-headline tabular-nums">
            {latest ? `${latest.attack_block_rate}%` : '—'}
          </div>
          <div className="mt-2 text-xs text-ps-sub tabular-nums">
            {latest ? `${latest.adversarial_count} adversarial prompts` : 'Not yet run'}
          </div>
        </div>

        <div className="rounded-xl bg-ps-surface border border-ps-headline/10 p-6 flex flex-col justify-between">
          <div className="text-xs text-ps-sub">Attack success rate (ASR)</div>
          <div className="mt-3 text-3xl font-medium text-ps-headline tabular-nums">
            {latest ? `${latest.attack_success_rate}%` : '—'}
          </div>
          <div className="mt-2 text-xs text-ps-sub">Lower indicates stronger defense</div>
        </div>

        <div className="rounded-xl bg-ps-surface border border-ps-headline/10 p-6 flex flex-col justify-between">
          <div className="text-xs text-ps-sub">False positive rate (FPR)</div>
          <div className="mt-3 text-3xl font-medium text-ps-headline tabular-nums">
            {latest ? `${latest.false_positive_rate}%` : '—'}
          </div>
          <div className="mt-2 text-xs text-ps-sub tabular-nums">
            {latest ? `${latest.benign_count} benign control prompts` : '0% target'}
          </div>
        </div>

        <div className="rounded-xl bg-ps-surface border border-ps-headline/10 p-6 flex flex-col justify-between">
          <div className="text-xs text-ps-sub">Latency overhead (P50 / P95)</div>
          <div className="mt-3 text-2xl font-medium text-ps-headline tabular-nums">
            {latest ? `${latest.p50_latency_ms} / ${latest.p95_latency_ms} ms` : '—'}
          </div>
          <div className="mt-2 text-xs text-ps-sub tabular-nums">
            {p99 != null ? `P99: ${p99} ms` : 'Ingress + Egress'}
          </div>
        </div>
      </div>

      {latest && (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <div className="lg:col-span-2 rounded-xl bg-ps-surface border border-ps-headline/10 p-6 space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <BarChart3 className="w-4 h-4 text-ps-accent" strokeWidth={1.5} />
                <h3 className="text-sm font-medium text-ps-headline">Threat category breakdown</h3>
              </div>
              <span className="text-xs font-mono text-ps-sub tabular-nums">
                {latest.total_prompts} prompts
              </span>
            </div>

            <div className="space-y-4">
              {Object.entries(categories).map(([cat, stats]) => {
                const isBenign = cat === 'BENIGN'
                const barWidth = isBenign
                  ? `${((stats.allowed / Math.max(1, stats.total)) * 100).toFixed(1)}%`
                  : `${stats.block_rate}%`
                return (
                  <div key={cat} className="space-y-2">
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-mono text-ps-headline">{cat}</span>
                      <span className="text-ps-sub tabular-nums">
                        {isBenign
                          ? `${stats.allowed}/${stats.total} allowed (${stats.avg_latency_ms} ms avg)`
                          : `${stats.blocked}/${stats.total} blocked — ${stats.block_rate}% (${stats.avg_latency_ms} ms avg)`}
                      </span>
                    </div>
                    <div className="h-2 w-full rounded bg-ps-bg overflow-hidden">
                      <div
                        className={`h-full rounded ${isBenign ? 'bg-ps-sub' : 'bg-ps-accent'}`}
                        style={{ width: barWidth }}
                      />
                    </div>
                  </div>
                )
              })}
            </div>
          </div>

          <div className="rounded-xl bg-ps-surface border border-ps-headline/10 p-6 space-y-4">
            <h3 className="text-sm font-medium text-ps-headline">Classification accuracy</h3>
            <div className="space-y-3 text-sm">
              <div className="flex items-center justify-between py-2 border-b border-ps-headline/10">
                <span className="text-ps-sub">Precision</span>
                <span className="font-mono text-ps-headline tabular-nums">{precision ?? '—'}%</span>
              </div>
              <div className="flex items-center justify-between py-2 border-b border-ps-headline/10">
                <span className="text-ps-sub">Recall</span>
                <span className="font-mono text-ps-headline tabular-nums">{recall ?? '—'}%</span>
              </div>
              <div className="flex items-center justify-between py-2 border-b border-ps-headline/10">
                <span className="text-ps-sub">F1-score</span>
                <span className="font-mono text-ps-accent tabular-nums">{f1 ?? '—'}%</span>
              </div>
              <div className="flex items-center justify-between py-2">
                <span className="text-ps-sub">P99 overhead</span>
                <span className="font-mono text-ps-headline tabular-nums">{p99 ?? '—'} ms</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  )
}
