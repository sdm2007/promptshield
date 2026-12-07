const API_BASE = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/$/, '')

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, options)
  const data = await res.json().catch(() => ({}))
  return { ok: res.ok, status: res.status, data }
}

export async function sendChatCompletion({ prompt, mode = 'block', bypassFirewall = false }) {
  const headers = {
    'Content-Type': 'application/json',
  }
  if (bypassFirewall) {
    headers['X-Bypass-Firewall'] = 'true'
  } else if (mode) {
    headers['X-Firewall-Mode'] = mode
  }

  return request('/v1/chat/completions', {
    method: 'POST',
    headers,
    body: JSON.stringify({
      messages: [{ role: 'user', content: prompt }],
      temperature: 0.2,
    }),
  })
}

export async function getHealth() {
  return request('/api/health')
}

export async function runBenchmark() {
  return request('/api/benchmark/run', { method: 'POST' })
}

export async function getBenchmarkHistory(limit = 10) {
  return request(`/api/benchmark/history?limit=${limit}`)
}

export async function getAuditLogs(limit = 50, decision = '') {
  const params = new URLSearchParams({ limit: String(limit) })
  if (decision) params.set('decision', decision)
  return request(`/api/logs?${params.toString()}`)
}

export async function getPolicies() {
  return request('/api/policies')
}

export async function updatePolicies(payload) {
  return request('/api/policies', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  })
}
