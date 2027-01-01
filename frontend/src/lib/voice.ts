export type ListenMode = 'ptt' | 'always_on' | 'wake_word'

export type MicStatus =
  | 'muted'
  | 'idle'
  | 'listening'
  | 'waiting_wake_word'
  | 'transcribing'
  | 'speaking'

export interface VoiceEntry {
  id: string
  name: string
  engine: 'browser' | 'kokoro' | 'piper' | 'byo'
  language: string
  license: string
  upstream_source: string
  bundled: boolean
  user_fetched: boolean
  byo_compatible: boolean
  description: string
}

export interface VoiceConfig {
  listen_mode: ListenMode
  wake_word: string
  muted: boolean
  selected_voice_id: string
  tts_endpoint: string
  stt_endpoint: string
  byo_voice_id: string
  byo_headers_redacted: string[]
  allowed_endpoints: string[]
}

export interface VoiceCatalogResponse {
  voices: VoiceEntry[]
  bundled_count: number
  license_note: string
}

export interface TranscribeResult {
  text: string
  language?: string
  model?: string
  duration_ms?: number
}

export interface SpeakResult {
  mode: 'local_tts' | 'browser_fallback'
  audioBlob?: Blob
  voice_id: string
  text?: string
}

/** Curated free catalog (MIT, Apache-2.0, CC0-1.0 only; zero bundled weights — D135/D136). */
export const DEFAULT_VOICE_CATALOG: VoiceEntry[] = [
  {
    id: 'browser-default',
    name: 'Built-in OS / Browser Voice',
    engine: 'browser',
    language: 'auto',
    license: 'Built-in OS/Browser',
    upstream_source: 'Web Speech API (speechSynthesis)',
    bundled: false,
    user_fetched: false,
    byo_compatible: true,
    description: 'Uses your device built-in speechSynthesis voice with zero server setup.',
  },
  {
    id: 'kokoro-af_heart',
    name: 'Kokoro — Heart (US English)',
    engine: 'kokoro',
    language: 'en-US',
    license: 'Apache-2.0',
    upstream_source: 'hexgrad/Kokoro-82M',
    bundled: false,
    user_fetched: true,
    byo_compatible: true,
    description: 'Natural US English female voice; user-fetched at runtime for a local Kokoro server.',
  },
  {
    id: 'kokoro-am_michael',
    name: 'Kokoro — Michael (US English)',
    engine: 'kokoro',
    language: 'en-US',
    license: 'Apache-2.0',
    upstream_source: 'hexgrad/Kokoro-82M',
    bundled: false,
    user_fetched: true,
    byo_compatible: true,
    description: 'Clear US English male voice; user-fetched at runtime for a local Kokoro server.',
  },
  {
    id: 'kokoro-bf_emma',
    name: 'Kokoro — Emma (UK English)',
    engine: 'kokoro',
    language: 'en-GB',
    license: 'Apache-2.0',
    upstream_source: 'hexgrad/Kokoro-82M',
    bundled: false,
    user_fetched: true,
    byo_compatible: true,
    description: 'UK English female voice; user-fetched at runtime for a local Kokoro server.',
  },
  {
    id: 'piper-en_US-lessac-medium',
    name: 'Piper — Lessac Medium (US English)',
    engine: 'piper',
    language: 'en-US',
    license: 'MIT',
    upstream_source: 'rhasspy/piper-voices',
    bundled: false,
    user_fetched: true,
    byo_compatible: true,
    description: 'Fast CPU-friendly US English voice; user-fetched at runtime for a local Piper server.',
  },
  {
    id: 'piper-en_US-libritts_r-medium',
    name: 'Piper — LibriTTS-R Medium (US English)',
    engine: 'piper',
    language: 'en-US',
    license: 'CC0-1.0',
    upstream_source: 'rhasspy/piper-voices',
    bundled: false,
    user_fetched: true,
    byo_compatible: true,
    description: 'Public-domain (CC0-1.0) US English voice; user-fetched for local Piper.',
  },
  {
    id: 'piper-en_GB-alba-medium',
    name: 'Piper — Alba Medium (UK English)',
    engine: 'piper',
    language: 'en-GB',
    license: 'CC0-1.0',
    upstream_source: 'rhasspy/piper-voices',
    bundled: false,
    user_fetched: true,
    byo_compatible: true,
    description: 'Public-domain (CC0-1.0) UK English voice; user-fetched for local Piper.',
  },
  {
    id: 'byo-custom',
    name: 'Custom / BYO Voice',
    engine: 'byo',
    language: 'any',
    license: 'User-supplied',
    upstream_source: 'User-configured local OpenAI-compatible /v1/audio/speech server',
    bundled: false,
    user_fetched: true,
    byo_compatible: true,
    description: 'Plug in any custom voice ID and local OpenAI-compatible TTS server (Piper, Kokoro, XTTS, or private model).',
  },
]

export const DEFAULT_VOICE_CONFIG: VoiceConfig = {
  listen_mode: 'ptt',
  wake_word: 'hey swarm',
  muted: false,
  selected_voice_id: 'browser-default',
  tts_endpoint: '',
  stt_endpoint: '',
  byo_voice_id: '',
  byo_headers_redacted: [],
  allowed_endpoints: [],
}

/** Curated downloadable voices must strictly use MIT, Apache-2.0, or CC0-1.0. */
export function isCuratedLicenseSafe(license: string): boolean {
  const norm = license.trim()
  return norm === 'MIT' || norm === 'Apache-2.0' || norm === 'CC0-1.0'
}

/**
 * Local-only wake-word gate. Checks whether transcript contains wakeWord
 * (case- and punctuation-insensitive) and strips everything up through the wake phrase.
 */
export function matchesWakeWord(transcript: string, wakeWord: string): { matched: boolean; stripped: string } {
  const phrase = wakeWord.trim().toLowerCase().replace(/[^\p{L}\p{N}\s]/gu, '').replace(/\s+/g, ' ')
  if (!phrase) return { matched: false, stripped: '' }

  const raw = transcript.trim()
  if (!raw) return { matched: false, stripped: '' }

  const words = phrase.split(' ').map((w) => w.replace(/[.*+?^$()|[\]\\]/g, '\\$&'))
  const pattern = new RegExp(`(?:^|[\\s,.;:!?])(${words.join('[\\s,.;:!?]+')})(?:[\\s,.;:!?]+|$)`, 'i')
  const m = pattern.exec(raw)
  if (!m || m.index === undefined) return { matched: false, stripped: '' }

  const after = raw.slice(m.index + m[0].length).replace(/^[,.;:!?\s]+/, '').trim()
  return { matched: true, stripped: after }
}

/** Computes root-mean-square audio energy for local Always-On VAD gating. */
export function computeRmsLevel(samples: Float32Array): number {
  if (samples.length === 0) return 0
  let sum = 0
  for (let i = 0; i < samples.length; i++) {
    const v = samples[i]
    sum += v * v
  }
  return Math.sqrt(sum / samples.length)
}

/** Client-side validation helper for loopback-first local voice endpoints. */
export function validateLocalEndpoint(raw: string): string | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  try {
    const u = new URL(trimmed)
    if (u.protocol !== 'http:' && u.protocol !== 'https:') {
      return 'Endpoint must use http:// or https://'
    }
    if (u.username || u.password) {
      return 'Credentials in URL are not allowed'
    }
    const host = u.hostname.toLowerCase().replace(/^\[|\]$/g, '')
    const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host.startsWith('127.')
    if (!isLoopback) {
      return 'Non-loopback endpoints require an explicit entry in allowed_endpoints on the node.'
    }
    return null
  } catch {
    return 'Enter a valid http:// or https:// URL (e.g. http://127.0.0.1:8880)'
  }
}

/** Speaks text via the device's built-in OS/browser speechSynthesis API if available. */
export function speakWithBrowser(text: string, opts?: { voiceName?: string; rate?: number; onEnd?: () => void }): boolean {
  if (typeof window === 'undefined' || !('speechSynthesis' in window) || typeof SpeechSynthesisUtterance === 'undefined') {
    opts?.onEnd?.()
    return false
  }
  const trimmed = text.trim()
  if (!trimmed) {
    opts?.onEnd?.()
    return false
  }
  window.speechSynthesis.cancel()
  const utter = new SpeechSynthesisUtterance(trimmed)
  if (opts?.rate && opts.rate >= 0.25 && opts.rate <= 4) {
    utter.rate = opts.rate
  }
  if (opts?.voiceName) {
    const found = window.speechSynthesis.getVoices().find((v) => v.name === opts.voiceName)
    if (found) utter.voice = found
  }
  utter.onend = () => opts?.onEnd?.()
  utter.onerror = () => opts?.onEnd?.()
  window.speechSynthesis.speak(utter)
  return true
}

/** Immediately halts any active built-in OS/browser speechSynthesis playback. */
export function cancelBrowserSpeech(): void {
  if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
    window.speechSynthesis.cancel()
  }
}

/** Lists built-in OS/browser speechSynthesis voices when running in a browser. */
export function listBrowserVoices(): { name: string; lang: string }[] {
  if (typeof window === 'undefined' || !('speechSynthesis' in window)) return []
  return window.speechSynthesis.getVoices().map((v) => ({ name: v.name, lang: v.lang }))
}
