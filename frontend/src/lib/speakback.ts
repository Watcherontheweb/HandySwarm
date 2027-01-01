import { isLocalVoiceID } from './localVoiceID'
import { applySpeaker } from '../components/VoiceSetupExtras'
/**
 * Speakback: reads a bot's text reply aloud in chat, so someone who does not read well (a child, for example) can
 * hear the answer. It uses the device's own voice (the browser speechSynthesis API) first. When the device has no
 * voice of its own but the household set up a local voice server on the Voice page, it asks the node to make the
 * speech instead. Nothing here needs an admin page.
 */

const KEY = 'skein.speakback.'

/** Turns a chat message (Markdown) into plain words to read aloud. */
export function speechText(markdown: string): string {
  let s = markdown ?? ''
  s = s.replace(/```[\s\S]*?```/g, ' code block omitted. ')
  s = s.replace(/`([^`]*)`/g, '$1')
  s = s.replace(/!\[([^\]]*)\]\([^)]*\)/g, '$1')
  s = s.replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
  s = s.replace(/<[^>]+>/g, ' ')
  s = s.replace(/^\s{0,3}#{1,6}\s+/gm, '')
  s = s.replace(/^\s{0,3}>\s?/gm, '')
  s = s.replace(/^\s*([-*+]|\d+[.)])\s+/gm, '')
  s = s.replace(/(\*\*|__|\*|_|~~)/g, '')
  s = s.replace(/https?:\/\/\S+/g, ' link ')
  return s.replace(/\s+/g, ' ').trim()
}

/** Whether this device can speak by itself. */
export function browserSpeechAvailable(): boolean {
  return typeof window !== 'undefined' && 'speechSynthesis' in window && typeof SpeechSynthesisUtterance !== 'undefined'
}

/** The saved read-aloud choice for this person, or the default: on for a child account, off for everyone else. */
export function readAloudSetting(userId: string | null, isMinor: boolean): boolean {
  try {
    const v = userId ? window.localStorage.getItem(KEY + userId) : null
    if (v === 'on') return true
    if (v === 'off') return false
  } catch {
    /* storage blocked: use the default */
  }
  return isMinor
}

export function saveReadAloudSetting(userId: string | null, on: boolean): void {
  try {
    if (userId) window.localStorage.setItem(KEY + userId, on ? 'on' : 'off')
  } catch {
    /* storage blocked: the choice lasts for this page only */
  }
}

let currentAudio: HTMLAudioElement | null = null
let currentUrl: string | null = null
let token = 0

export function stopSpeaking(): void {
  token++
  if (typeof window !== 'undefined' && 'speechSynthesis' in window) window.speechSynthesis.cancel()
  if (currentAudio) {
    currentAudio.pause()
    currentAudio = null
  }
  if (currentUrl) {
    URL.revokeObjectURL(currentUrl)
    currentUrl = null
  }
}

export type SpeakOutcome = 'spoken' | 'no-voice' | 'stopped'

/**
 * Reads text aloud, stopping anything already being read. Resolves when the speech ends, or with 'no-voice' when
 * neither the device nor a local voice server could speak.
 */
export async function speakAloud(text: string, botVoice?: string): Promise<SpeakOutcome> {
  const words = speechText(text)
  if (!words) return 'spoken'
  stopSpeaking()
  const mine = token
  let selectedLocal = ''
  if (import.meta.env.VITE_SKEIN_BACKEND === 'go') {
    try {
      if (botVoice && isLocalVoiceID(botVoice)) selectedLocal = botVoice
      else {
        const cfg = await fetch('/api/node/v1/voice/config', { credentials: 'same-origin', headers: { 'X-Skein-Request': '1' } })
        if (cfg.ok) {
          const c = await cfg.json() as { selected_voice_id?: string }
          if (isLocalVoiceID(c.selected_voice_id)) selectedLocal = c.selected_voice_id!
        }
      }
    } catch { /* keep existing speech behavior */ }
    if (mine !== token) return 'stopped'
  }
  if (!selectedLocal && browserSpeechAvailable() && window.speechSynthesis.getVoices().length > 0) {
    return new Promise((resolve) => {
      const u = new SpeechSynthesisUtterance(words)
      u.onend = () => resolve(mine === token ? 'spoken' : 'stopped')
      u.onerror = () => resolve(mine === token ? 'no-voice' : 'stopped')
      window.speechSynthesis.speak(u)
    })
  }
  // No voice on this device: try the local voice server, if one is set up.
  try {
    const r = await fetch('/api/node/v1/voice/speak', {
      method: 'POST',
      headers: { 'X-Skein-Request': '1', 'Content-Type': 'application/json' },
      body: JSON.stringify(selectedLocal ? { text: words, voice_id: selectedLocal } : { text: words }),
    })
    if (mine !== token) return 'stopped'
    const mode = r.headers.get('X-Skein-Voice-Mode')
    if (!r.ok || mode !== 'local_tts') {
      if (selectedLocal) return 'no-voice'
      // Last chance: the device may still speak with its default voice even if it listed none.
      if (browserSpeechAvailable()) {
        return new Promise((resolve) => {
          const u = new SpeechSynthesisUtterance(words)
          u.onend = () => resolve(mine === token ? 'spoken' : 'stopped')
          u.onerror = () => resolve(mine === token ? 'no-voice' : 'stopped')
          window.speechSynthesis.speak(u)
        })
      }
      return 'no-voice'
    }
    const blob = await r.blob()
    if (mine !== token) return 'stopped'
    currentUrl = URL.createObjectURL(blob)
    const audio = new Audio(currentUrl)
    await applySpeaker(audio)
    currentAudio = audio
    return await new Promise<SpeakOutcome>((resolve) => {
      audio.onended = () => resolve(mine === token ? 'spoken' : 'stopped')
      audio.onerror = () => resolve(mine === token ? 'no-voice' : 'stopped')
      audio.play().catch(() => resolve('no-voice'))
    })
  } catch {
    return 'no-voice'
  }
}
