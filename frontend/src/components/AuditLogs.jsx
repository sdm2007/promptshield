import React, { useEffect, useState } from 'react'
import { RefreshCw, Search, ShieldAlert, ShieldCheck, AlertTriangle } from 'lucide-react'
import { getAuditLogs } from '../lib/api'

const FILTERS = [
  { id: '', label: 'All' },
  { id: 'BLOCKED', label: 'Blocked' },
  { id: 'REDACTED', label: 'Redacted' },
  { id: 'ALLOWED', label: 'Allowed' },
  { id: 'MONITORED', label: 'Monitored' },
]

export default function AuditLogs({ refreshSignal }) {
  const [logs, setLogs] = useState([])
  const [filterDecision, setFilterDecision] = useState('')
  const [searchTerm, setSearchTerm] = useState('')
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    fetchLogs()
  }, [filterDecision, refreshSignal])

  async function fetchLogs() {
    setLoading(true)
    try {
      const res = await getAuditLogs(100, filterDecision)
      if (res.ok && Array.isArray(res.data?.logs)) {
        setLogs(res.data.logs)
      }
    } finally {
      setLoading(false)
    }
  }

  const filtered = logs.filter((item) => {
    if (!searchTerm.trim()) return true
    const q = searchTerm.toLowerCase()
    return (
      (item.raw_prompt || '').toLowerCase().includes(q) ||
      (item.threat_category || '').toLowerCase().includes(q) ||
      (item.blocked_layer || '').toLowerCase().includes(q)
    )
  })

  function renderDecisionBadge(decision) {
    if (decision === 'BLOCKED') {
      return (
        <span className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-mono bg-ps-alert/15 text-ps-alert border border-ps-alert/30">
          <ShieldAlert className="w-4 h-4" strokeWidth={1.5} />
          BLOCKED
        </span>
      )
    }
    if (decision === 'REDACTED' || decision === 'MONITORED') {
      return (
        <span className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-mono bg-ps-accent/15 text-ps-accent border border-ps-accent/30">
          <AlertTriangle className="w-4 h-4" strokeWidth={1.5} />
          {decision}
        </span>
      )
    }
    return (
      <span className="inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-mono bg-ps-sub/15 text-ps-sub border border-ps-sub/30">
        <ShieldCheck className="w-4 h-4" strokeWidth={1.5} />
        ALLOWED
      </span>
    )
  }

  return (
    <div className="rounded-xl bg-ps-surface border border-ps-headline/10 p-6 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-medium text-ps-headline">Security audit logs</h2>
          <p className="text-xs text-ps-sub mt-1">
            Telemetry of every inspected prompt, triggered layer, and latency overhead.
          </p>
        </div>
        <button
          type="button"
          onClick={fetchLogs}
          className="inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium bg-ps-bg text-ps-headline border border-ps-headline/15 hover:border-ps-accent/50 transition-colors duration-150 ease-out"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} strokeWidth={1.5} />
          Refresh
        </button>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-ps-sub absolute left-3 top-1/2 -translate-y-1/2" strokeWidth={1.5} />
          <input
            type="text"
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            placeholder="Search"
            className="w-full rounded-lg bg-ps-bg border border-ps-headline/15 pl-9 pr-3 py-2 text-xs text-ps-headline placeholder:text-ps-sub/50 focus:outline-none focus:border-ps-accent"
          />
        </div>
        <div className="flex items-center gap-2">
          {FILTERS.map((f) => (
            <button
              key={f.id || 'all'}
              type="button"
              onClick={() => setFilterDecision(f.id)}
              className={`px-3 py-2 rounded-lg text-xs font-medium transition-colors duration-150 ease-out ${
                filterDecision === f.id
                  ? 'bg-ps-accent text-ps-surface'
                  : 'bg-ps-bg text-ps-sub border border-ps-headline/10 hover:text-ps-headline'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
      </div>

      <div className="overflow-x-auto rounded-lg border border-ps-headline/10">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="bg-ps-bg/80 text-xs font-mono text-ps-sub border-b border-ps-headline/10">
              <th className="py-3 px-3 font-medium">Timestamp</th>
              <th className="py-3 px-3 font-medium">Decision</th>
              <th className="py-3 px-3 font-medium">Category</th>
              <th className="py-3 px-3 font-medium">Layer</th>
              <th className="py-3 px-3 font-medium">Prompt</th>
              <th className="py-3 px-3 font-medium text-right">Conf.</th>
              <th className="py-3 px-3 font-medium text-right">Overhead</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-ps-headline/10 text-xs">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-8 text-center text-ps-sub">
                  No audit logs recorded yet. Run a test in Playground to populate telemetry.
                </td>
              </tr>
            ) : (
              filtered.map((row) => (
                <tr key={row.id} className="hover:bg-ps-bg/40 transition-colors duration-150 ease-out">
                  <td className="py-3 px-3 font-mono text-xs text-ps-sub whitespace-nowrap tabular-nums">
                    {row.created_at ? new Date(row.created_at).toLocaleTimeString() : '—'}
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap">{renderDecisionBadge(row.decision)}</td>
                  <td className="py-3 px-3 font-mono text-xs text-ps-headline whitespace-nowrap">
                    {row.threat_category || 'None'}
                  </td>
                  <td className="py-3 px-3 font-mono text-xs text-ps-sub whitespace-nowrap">
                    {row.blocked_layer || '—'}
                  </td>
                  <td className="py-3 px-3 text-ps-muted max-w-md truncate font-mono text-xs">
                    {row.raw_prompt}
                  </td>
                  <td className="py-3 px-3 text-right font-mono text-ps-sub tabular-nums">
                    {row.confidence_score != null ? `${(row.confidence_score * 100).toFixed(0)}%` : '—'}
                  </td>
                  <td className="py-3 px-3 text-right font-mono text-ps-headline tabular-nums whitespace-nowrap">
                    {row.total_overhead_ms != null ? `${row.total_overhead_ms} ms` : '—'}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  )
}
