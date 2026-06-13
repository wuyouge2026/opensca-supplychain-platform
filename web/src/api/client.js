const API_BASE = '/api'

export async function healthCheck() {
  const res = await fetch(`${API_BASE}/health`)
  return res.json()
}

export async function submitScan(config) {
  const res = await fetch(`${API_BASE}/scan`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(config)
  })
  return res.json()
}

export async function getScanResult(scanId) {
  const res = await fetch(`${API_BASE}/scan/${scanId}`)
  return res.json()
}

export async function listScans() {
  const res = await fetch(`${API_BASE}/scan`)
  return res.json()
}
