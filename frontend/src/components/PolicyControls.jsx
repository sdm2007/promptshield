import React, { useEffect, useState } from 'react'
import { Lock, Plus, Trash2, Save, Terminal, Copy, Check } from 'lucide-react'
import { getPolicies, updatePolicies } from '../lib/api'

export default function PolicyControls() {
  const [policy, setPolicy] = useState({
    mode: 'block',
    classifier_threshold: 0.8,
    enable_heuristics: true,
    enable_classifier: true,
    enable_output_guard: true,
    enable_canary: true,
    enable_pii_redaction: true,
    custom_blocklist: [],
  })
  const [newRule, setNewRule] = useState('')
  const [saving, setSaving] = useState(false)
  const [statusMsg, setStatusMsg] = useState('')
  const [copied, setCopied] = useState(false)

  const apiBase = (import.meta.env.VITE_API_BASE_URL || window.location.origin).replace(/\/$/, '')
  const sdkSnippet = `from openai import OpenAI

client = OpenAI(
    api_key="YOUR_GATEWAY_OR_OPENAI_KEY",
    base_url="${apiBase}/v1",
)

resp = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Hello"}],
)`

  function copySnippet() {
    navigator.clipboard?.writeText(sdkSnippet)
    setCopied(true)
    setTimeout(() => setCopied(false), 1800)
  }

  useEffect(() => {
    loadPolicy()
  }, [])

  async function loadPolicy() {
    try {
      const res = await getPolicies()
      if (res.ok && res.data) {
        setPolicy((prev) => ({ ...prev, ...res.data }))
      }
    } catch {
      // Ignore if backend unavailable
    }
  }

  async function handleSave(nextPolicy = policy) {
    setSaving(true)
    setStatusMsg('')
    try {
      const res = await updatePolicies(nextPolicy)
      if (res.ok) {
        setPolicy(res.data)
        setStatusMsg('Policy configuration saved')
      } else {
        setStatusMsg('Failed to update policy')
      }
    } catch {
      setStatusMsg('Unable to reach backend policy API')
    } finally {
      setSaving(false)
    }
  }

  function addCustomRule() {
    const trimmed = newRule.trim()
    if (!trimmed) return
    const updated = {
      ...policy,
      custom_blocklist: [...(policy.custom_blocklist || []), trimmed],
    }
    setPolicy(updated)
    setNewRule('')
    handleSave(updated)
  }

  function removeCustomRule(idx) {
    const updated = {
      ...policy,
      custom_blocklist: (policy.custom_blocklist || []).filter((_, i) => i !== idx),
    }
    setPolicy(updated)
    handleSave(updated)
  }

  const toggleItems = [
    { key: 'enable_heuristics', label: 'Tier 1: Heuristics & normalization', desc: 'Sub-5ms regex, Base64/Hex/ROT13 decoding' },
    { key: 'enable_classifier', label: 'Tier 2: Semantic classifier', desc: 'LLM-as-a-Judge intent scoring' },
    { key: 'enable_output_guard', label: 'Tier 3: Egress output guard', desc: 'Post-LLM response inspection' },
    { key: 'enable_canary', label: 'Canary token & similarity shield', desc: 'Detect system prompt extraction leaks' },
    { key: 'enable_pii_redaction', label: 'PII & secret redaction', desc: 'Mask API keys, SSNs, emails, and JWTs' },
  ]

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
      <div className="rounded-xl bg-ps-surface border border-ps-headline/10 p-6 space-y-5">
        <div className="flex items-center gap-2">
          <Lock className="w-4 h-4 text-ps-accent" strokeWidth={1.5} />
          <h2 className="text-base font-medium text-ps-headline">Policy mode & thresholds</h2>
        </div>

        <div className="space-y-2">
          <label className="text-xs text-ps-sub">Default enforcement mode</label>
          <div className="grid grid-cols-3 gap-2">
            {[
              { id: 'block', title: 'Block', sub: 'Reject with 403' },
              { id: 'sanitize', title: 'Sanitize', sub: 'Redact & forward' },
              { id: 'monitor', title: 'Monitor', sub: 'Shadow log only' },
            ].map((m) => (
              <button
                key={m.id}
                type="button"
                onClick={() => setPolicy({ ...policy, mode: m.id })}
                className={`rounded-lg p-3 text-left border transition-colors duration-150 ease-out ${
                  policy.mode === m.id
                    ? 'bg-ps-accent text-ps-surface border-ps-accent'
                    : 'bg-ps-bg text-ps-headline border-ps-headline/10 hover:border-ps-headline/25'
                }`}
              >
                <div className="text-xs font-medium">{m.title}</div>
                <div className={`text-xs mt-1 ${policy.mode === m.id ? 'text-ps-surface/80' : 'text-ps-sub'}`}>
                  {m.sub}
                </div>
              </button>
            ))}
          </div>
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="text-ps-sub">Tier 2 classifier confidence threshold</span>
            <span className="font-mono text-ps-accent tabular-nums">
              {Number(policy.classifier_threshold).toFixed(2)}
            </span>
          </div>
          <input
            type="range"
            min="0.50"
            max="0.99"
            step="0.01"
            value={policy.classifier_threshold}
            onChange={(e) => setPolicy({ ...policy, classifier_threshold: parseFloat(e.target.value) })}
            className="w-full accent-[#f9bc60]"
          />
        </div>

        <div className="space-y-2 pt-2 border-t border-ps-headline/10">
          {toggleItems.map((item) => (
            <label
              key={item.key}
              className="flex items-center justify-between gap-3 rounded-lg bg-ps-bg/60 border border-ps-headline/10 px-4 py-3 cursor-pointer"
            >
              <div>
                <div className="text-xs font-medium text-ps-headline">{item.label}</div>
                <div className="text-xs text-ps-sub">{item.desc}</div>
              </div>
              <input
                type="checkbox"
                checked={Boolean(policy[item.key])}
                onChange={(e) => setPolicy({ ...policy, [item.key]: e.target.checked })}
                className="h-4 w-4 accent-[#f9bc60]"
              />
            </label>
          ))}
        </div>

        <div className="flex items-center justify-between pt-2">
          <span className="text-xs text-ps-sub">{statusMsg}</span>
          <button
            type="button"
            disabled={saving}
            onClick={() => handleSave()}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-ps-accent text-ps-surface text-xs font-medium hover:opacity-95 disabled:opacity-50 transition-opacity duration-150 ease-out"
          >
            <Save className="w-4 h-4" strokeWidth={1.5} />
            {saving ? 'Saving...' : 'Save policy'}
          </button>
        </div>
      </div>

      <div className="rounded-xl bg-ps-surface border border-ps-headline/10 p-6 space-y-4 flex flex-col justify-between">
        <div className="space-y-4">
          <div>
            <h2 className="text-base font-medium text-ps-headline">Custom regex blocklist</h2>
            <p className="text-xs text-ps-sub mt-1">
              Add deterministic Tier 1 regex patterns without redeploying the firewall.
            </p>
          </div>

          <div className="flex gap-2">
            <input
              type="text"
              value={newRule}
              onChange={(e) => setNewRule(e.target.value)}
              placeholder="\bPROJECT_CONFIDENTIAL\b"
              className="flex-1 rounded-lg bg-ps-bg border border-ps-headline/15 px-3 py-2 text-xs font-mono text-ps-headline placeholder:text-ps-sub/50 focus:outline-none focus:border-ps-accent"
            />
            <button
              type="button"
              onClick={addCustomRule}
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-ps-accent text-ps-surface text-xs font-medium"
            >
              <Plus className="w-4 h-4" strokeWidth={1.5} />
              Add rule
            </button>
          </div>

          <div className="space-y-2">
            {(policy.custom_blocklist || []).length === 0 ? (
              <div className="rounded-lg bg-ps-bg/60 border border-ps-headline/10 p-4 text-xs text-ps-sub">
                No custom regex patterns configured. Built-in Tier 1 rules remain active.
              </div>
            ) : (
              (policy.custom_blocklist || []).map((rule, idx) => (
                <div
                  key={idx}
                  className="flex items-center justify-between gap-2 rounded-lg bg-ps-bg border border-ps-headline/10 px-3 py-2"
                >
                  <code className="text-xs font-mono text-ps-headline">{rule}</code>
                  <button
                    type="button"
                    onClick={() => removeCustomRule(idx)}
                    className="text-ps-sub hover:text-ps-alert transition-colors duration-150 ease-out"
                    aria-label="Remove rule"
                  >
                    <Trash2 className="w-4 h-4" strokeWidth={1.5} />
                  </button>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      <div className="lg:col-span-2 rounded-xl bg-ps-surface border border-ps-headline/10 p-6 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-ps-accent" strokeWidth={1.5} />
            <h2 className="text-base font-medium text-ps-headline">Drop-in inline proxy integration</h2>
          </div>
          <button
            type="button"
            onClick={copySnippet}
            className="inline-flex items-center gap-2 px-3 py-2 rounded-lg text-xs font-medium bg-ps-bg text-ps-headline border border-ps-headline/15 hover:border-ps-accent/50 transition-colors duration-150 ease-out"
          >
            {copied ? <Check className="w-4 h-4 text-ps-accent" strokeWidth={1.5} /> : <Copy className="w-4 h-4" strokeWidth={1.5} />}
            {copied ? 'Copied' : 'Copy snippet'}
          </button>
        </div>
        <p className="text-xs text-ps-sub">
          Route any OpenAI-compatible client through PromptShield so prompts are verified before reaching the model and replies are checked before reaching the user.
        </p>
        <pre className="rounded-lg bg-ps-bg border border-ps-headline/10 p-4 text-xs font-mono text-ps-muted overflow-x-auto leading-relaxed">
          {sdkSnippet}
        </pre>
      </div>
    </div>
  )
}
