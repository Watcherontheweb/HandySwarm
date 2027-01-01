import { currentSessionKey } from './sessionKey'
import { popHeaders } from './pop'
import { guardLocked, proofFreeWhileSignedIn } from './idleLock'
import { ApiError } from './apiError'

/**
 * Proof-of-possession headers for an HTTP request that returns non-public data, or {} when the page has no passkey
 * session key (password sessions). The nonce is fetched fresh for each request and used once.
 *
 * This lives apart from the session module and does not import the REST client. The local bundler copies exports
 * when a module is first required, and a cycle between the REST client and the session module left the REST client
 * undefined, so the first session check threw and first-run setup never appeared.
 */
export async function passkeyProofHeaders(method: string, path: string): Promise<Record<string, string>> {
  const key = currentSessionKey()
  if (!key || proofFreeWhileSignedIn(path)) return {}
  // A locked window gets 423 for the nonce (G2-50): that locks the page.
  const nonce = async () => (await guardLocked(fetchNonce())).nonce // locked window
  return popHeaders(key.privateKey, nonce, method, '/api' + path)
}

async function fetchNonce(): Promise<{ nonce: string }> {
  const res = await fetch('/api/auth/pop-nonce', {
    method: 'GET',
    headers: { 'X-Skein-Request': '1' },
    credentials: 'same-origin',
  })
  const text = await res.text()
  let data: { nonce?: string; error?: string; code?: string } | null = null
  try { data = text ? JSON.parse(text) : null } catch { data = null }
  if (!res.ok) {
    throw new ApiError(res.status, data?.error ?? res.statusText ?? 'Request failed', data?.code)
  }
  return { nonce: data?.nonce ?? '' }
}
