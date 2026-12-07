import React, { useEffect, useState } from 'react'
import { ShieldCheck, Terminal, BarChart3, Activity, SlidersHorizontal } from 'lucide-react'
import Playground from './components/Playground'
import BenchmarkView from './components/BenchmarkView'
import AuditLogs from './components/AuditLogs'
import PolicyControls from './components/PolicyControls'
import { getHealth } from './lib/api'

const TABS = [
  { id: 'playground', label: 'Playground', icon: Terminal },
  { id: 'benchmark', label: 'Benchmark', icon: BarChart3 },
  { id: 'logs', label: 'Audit logs', icon: Activity },
  { id: 'policies', label: 'Policy controls', icon: SlidersHorizontal },
]

export default function App() {
  const [activeTab, setActiveTab] = useState('playground')
  const [health, setHealth] = useState(null)
  const [logRefreshSignal, setLogRefreshSignal] = useState(0)

  useEffect(() => {
    getHealth()
      .then((res) => {
        if (res.ok) setHealth(res.data)
      })
      .catch(() => setHealth(null))
  }, [])

  return (
    <div className="min-h-screen bg-ps-bg text-ps-headline flex flex-col">
      <header className="border-b border-ps-headline/10 bg-ps-surface">
        <div className="max-w-7xl mx-auto px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-lg bg-ps-accent flex items-center justify-center text-ps-surface">
              <ShieldCheck className="w-4 h-4" strokeWidth={1.5} />
            </div>
            <div>
              <div className="text-sm font-semibold tracking-tight text-ps-headline">PromptShield</div>
              <div className="text-xs text-ps-sub">LLM security firewall</div>
            </div>
          </div>

          <nav className="flex items-center gap-1 overflow-x-auto">
            {TABS.map((tab) => {
              const Icon = tab.icon
              const active = activeTab === tab.id
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveTab(tab.id)}
                  className={`inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium whitespace-nowrap transition-colors duration-150 ease-out ${
                    active
                      ? 'bg-ps-accent text-ps-surface'
                      : 'text-ps-sub hover:text-ps-headline hover:bg-ps-bg/50'
                  }`}
                >
                  <Icon className="w-4 h-4" strokeWidth={1.5} />
                  {tab.label}
                </button>
              )
            })}
          </nav>

          <div className="hidden md:flex items-center gap-2 text-xs font-mono text-ps-sub">
            <span className={`w-2 h-2 rounded-full ${health ? 'bg-ps-sub' : 'bg-ps-alert'}`} />
            <span>{health ? 'Gateway online' : 'Gateway offline'}</span>
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-7xl w-full mx-auto px-6 py-6">
        {activeTab === 'playground' && (
          <Playground onActivityLogged={() => setLogRefreshSignal((n) => n + 1)} />
        )}
        {activeTab === 'benchmark' && <BenchmarkView />}
        {activeTab === 'logs' && <AuditLogs refreshSignal={logRefreshSignal} />}
        {activeTab === 'policies' && <PolicyControls />}
      </main>
    </div>
  )
}
