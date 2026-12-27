export async function api(url, body) {
  const options = body && {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  }
  return request(url, options)
}

export async function request(url, options) {
  const headers = { ...(options?.headers || {}) }
  const apiKey = sessionStorage.getItem('netkit-api-key')
  if (apiKey) headers['x-api-key'] = apiKey
  const response = await fetch(url, { ...options, headers })
  const data = await response.json().catch(() => ({}))
  if (!response.ok) {
    throw Error(typeof data.detail === 'string' ? data.detail : 'Request failed. Is the backend running?')
  }
  return data
}
