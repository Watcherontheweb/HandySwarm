import { base64url } from './sessionKey'

/**
 * Proof of possession (plan 3.6, G2-27 labelled bytes, G2-44 wire contract). Every proof is an Ed25519 signature by the
 * session key over "skein-pop-v1|" + nonce + "|" + method + "|" + target, with a single-use nonce the node issued just
 * before:
 *  - HTTP: method and URL path (no query string), sent as X-Skein-Pop-Nonce and X-Skein-Pop-Sig (base64url);
 *  - websocket connect: G2-27's ("GET", "ws/connect"), in the first frame {"t":"pop","nonce","sig"};
 *  - a state-changing websocket frame: G2-27's ("FRAME", "frame/<type>"), as {"pop":{"nonce","sig"}}.
 * pop-vectors.json holds golden vectors the Go side checks too, so the two sides cannot drift apart.
 */
export const POP_LABEL = 'skein-pop-v1'
export const CONNECT_METHOD = 'GET'
export const CONNECT_PATH = 'ws/connect'
export const FRAME_METHOD = 'FRAME'
export const FRAME_PREFIX = 'frame/'

/** The exact bytes a proof signs. */
export function popPreimage(nonce: string, method: string, target: string): Uint8Array {
  return new TextEncoder().encode(POP_LABEL + '|' + nonce + '|' + method + '|' + target)
}

/** The URL path a proof covers: the path only, never the query string or fragment. */
export function popPath(url: string): string {
  const u = new URL(url, 'https://gui.invalid')
  return u.pathname
}

/** Signs one proof and returns the base64url signature. */
export async function signPoP(key: CryptoKey, nonce: string, method: string, target: string, subtle: SubtleCrypto = crypto.subtle): Promise<string> {
  const sig = await subtle.sign({ name: 'Ed25519' }, key, popPreimage(nonce, method, target) as BufferSource)
  return base64url(new Uint8Array(sig))
}

/** The two proof headers for one HTTP request. getNonce fetches a fresh node nonce (GET /api/auth/pop-nonce). */
export async function popHeaders(key: CryptoKey, getNonce: () => Promise<string>, method: string, url: string, subtle?: SubtleCrypto): Promise<Record<string, string>> {
  const nonce = await getNonce()
  return { 'X-Skein-Pop-Nonce': nonce, 'X-Skein-Pop-Sig': await signPoP(key, nonce, method.toUpperCase(), popPath(url), subtle) }
}

/** The websocket connect proof frame. */
export async function wsConnectFrame(key: CryptoKey, nonce: string, subtle?: SubtleCrypto): Promise<{ t: 'pop'; nonce: string; sig: string }> {
  return { t: 'pop', nonce, sig: await signPoP(key, nonce, CONNECT_METHOD, CONNECT_PATH, subtle) }
}

/** The proof a state-changing websocket frame of type carries. */
export async function wsFramePoP(key: CryptoKey, nonce: string, type: string, subtle?: SubtleCrypto): Promise<{ nonce: string; sig: string }> {
  return { nonce, sig: await signPoP(key, nonce, FRAME_METHOD, FRAME_PREFIX + type, subtle) }
}
