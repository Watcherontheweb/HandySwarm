import { ApiError } from './apiError'
import { passkeyProofHeaders } from './proofHeaders'
export { ApiError }

/**
 * REST client used by the interface.
 *
 * When VITE_SKEIN_BACKEND is unset or "mock", calls stay inside the page mock.
 * When it is "go", calls use same-origin fetch with the session cookie.
 * The session cookie is HttpOnly, so script never reads it. State-changing
 * requests send X-Skein-Request: 1. No token is stored in localStorage.
 */
export const BACKEND: 'mock' | 'go' = import.meta.env.VITE_SKEIN_BACKEND === 'go' ? 'go' : 'mock'

/** The nonce request and passkey sign-in routes run before a session exists. */
function proofFree(path: string): boolean {
  if (path === '/auth/pop-nonce' || path === '/auth/login') return true
  if (path === '/auth/passkey/approval-status' || path.indexOf('/auth/passkey/enroll/') === 0) return false
  return path.indexOf('/auth/passkey/') === 0
}

async function httpRequest<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { 'X-Skein-Request': '1' }
  if (!proofFree(path)) {
    const proof = await passkeyProofHeaders(method, path)
    for (const name of Object.keys(proof)) headers[name] = proof[name]
  }
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const res = await fetch('/api' + path, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (res.status === 204) return undefined as T
  const text = await res.text()
  let data: unknown = null
  try { data = text ? JSON.parse(text) : null } catch { data = null }
  if (!res.ok) {
    const payload = data as { error?: string; detail?: string; code?: string } | null
    const msg = payload?.detail ? (payload?.error ? (payload.error + ': ' + payload.detail) : payload.detail) : (payload?.error ?? res.statusText ?? 'Request failed')
    throw new ApiError(res.status, msg, payload?.code)
  }
  return data as T
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  if (import.meta.env.VITE_SKEIN_BACKEND !== 'go') {
    const mock = await import('../mock/server')
    return mock.mockRequest<T>(method, path, body)
  }
  return httpRequest<T>(method, path, body)
}

export const api = {
  get: <T>(path: string) => request<T>('GET', path),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, body ?? {}),
  put: <T>(path: string, body?: unknown) => request<T>('PUT', path, body ?? {}),
  patch: <T>(path: string, body?: unknown) => request<T>('PATCH', path, body ?? {}),
  delete: <T>(path: string, body?: unknown) => request<T>('DELETE', path, body),
}
