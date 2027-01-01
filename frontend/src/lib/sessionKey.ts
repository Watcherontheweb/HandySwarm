/**
 * The browser's session key for passkey sign-in (plan 3.6, G2-43). A non-extractable Ed25519 WebCrypto key pair: the
 * private half can only sign, the public half is sent once at sign-in and bound into the node's session certificate.
 *
 *  - personal device: the key handle may be kept in IndexedDB (a non-extractable key stays non-extractable there), so
 *    a reload keeps the session.
 *  - shared device (and any device whose tier is not known): the key lives in page memory only. Nothing is written to
 *    sessionStorage, localStorage or IndexedDB.
 *
 * Ed25519 only: a browser without it is refused with a plain message, never moved to another algorithm.
 * The tier is the one the user picks on the sign-in screen before signing in (shared by default); the node checks it
 * against the device registration and refuses a mismatch.
 */
export type DeviceTier = 'personal' | 'shared'

export const UNSUPPORTED_KEY = 'This browser cannot make the session key passkey sign-in needs (Ed25519). Use an up-to-date browser.'

/** Where a personal device keeps its key handle. Only personal sessions ever reach it. */
export interface KeyPersistence {
  put(pair: CryptoKeyPair): Promise<void>
  get(): Promise<CryptoKeyPair | null>
  clear(): Promise<void>
}

let memoryKey: CryptoKeyPair | null = null

/** Makes a new session key: Ed25519, private key non-extractable and usable for signing only. */
export async function makeSessionKey(subtle: SubtleCrypto = crypto.subtle): Promise<CryptoKeyPair> {
  let pair: CryptoKeyPair
  try {
    pair = (await subtle.generateKey({ name: 'Ed25519' }, false, ['sign', 'verify'])) as CryptoKeyPair
  } catch {
    throw new Error(UNSUPPORTED_KEY)
  }
  if (!pair?.privateKey || pair.privateKey.extractable || pair.privateKey.usages.join() !== 'sign') throw new Error(UNSUPPORTED_KEY)
  return pair
}

/** The raw 32-byte public key. */
export async function exportPublicKey(pair: CryptoKeyPair, subtle: SubtleCrypto = crypto.subtle): Promise<Uint8Array> {
  return new Uint8Array(await subtle.exportKey('raw', pair.publicKey))
}

/** base64url without padding, as the backend reads keys and signatures. */
export function base64url(bytes: Uint8Array): string {
  let s = ''
  for (const b of bytes) s += String.fromCharCode(b)
  return btoa(s).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

/** Keeps the key for this page; a personal device also stores the handle through persist. */
export async function keepSessionKey(pair: CryptoKeyPair, tier: DeviceTier, persist?: KeyPersistence): Promise<void> {
  memoryKey = pair
  if (tier === 'personal' && persist) await persist.put(pair)
}

/** The key this page holds, if any. */
export function currentSessionKey(): CryptoKeyPair | null { return memoryKey }

/** On a personal device, takes the stored handle back into the page after a reload. */
export async function restoreSessionKey(persist?: KeyPersistence): Promise<CryptoKeyPair | null> {
  if (!memoryKey && persist) memoryKey = await persist.get()
  return memoryKey
}

/** Drops the key from the page and from any store (sign-out). */
export async function dropSessionKey(persist?: KeyPersistence): Promise<void> {
  memoryKey = null
  if (persist) await persist.clear()
}

const DB = 'skein-session-key'
const STORE = 'keys'
const ID = 'current'

function openDB(idb: IDBFactory): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = idb.open(DB, 1)
    req.onupgradeneeded = () => { req.result.createObjectStore(STORE) }
    req.onsuccess = () => resolve(req.result)
    req.onerror = () => reject(req.error)
  })
}

function run<T>(idb: IDBFactory, mode: IDBTransactionMode, f: (s: IDBObjectStore) => IDBRequest): Promise<T> {
  return openDB(idb).then((db) => new Promise<T>((resolve, reject) => {
    const req = f(db.transaction(STORE, mode).objectStore(STORE))
    req.onsuccess = () => { db.close(); resolve(req.result as T) }
    req.onerror = () => { db.close(); reject(req.error) }
  }))
}

/**
 * Whether a personal device stored a key handle earlier. It lists databases (read only) and never opens one, so a
 * shared device's storage is never touched, not even to create an empty database.
 */
export async function hasStoredKey(idb: IDBFactory | undefined = globalThis.indexedDB): Promise<boolean> {
  if (!idb || typeof idb.databases !== 'function') return false
  try { return (await idb.databases()).some((d) => d.name === DB) } catch { return false }
}

/** IndexedDB persistence for personal devices (the key objects are stored as handles, never exported). */
export function indexedDBPersistence(idb: IDBFactory = indexedDB): KeyPersistence {
  return {
    put: (pair) => run<void>(idb, 'readwrite', (s) => s.put(pair, ID)),
    get: async () => (await run<CryptoKeyPair | undefined>(idb, 'readonly', (s) => s.get(ID))) ?? null,
    clear: () => run<void>(idb, 'readwrite', (s) => s.delete(ID)),
  }
}

/** Test hook: forget the in-memory key. */
export function resetSessionKeyForTests(): void { memoryKey = null }
