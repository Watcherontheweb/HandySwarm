import { useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { Volume2, VolumeX, Square } from '../lib/icons'
import { useStore } from '../store'
import { useT } from '../lib/i18n'
import type { Message } from '../lib/types'
import { readAloudSetting, saveReadAloudSetting, speakAloud, stopSpeaking } from '../lib/speakback'
import { api, BACKEND } from '../lib/api'

/**
 * Speakback in chat: a per-person "Read aloud" switch in the chat header, saved on the server so it follows the person to every device and every chat. The per-reply Listen buttons were removed; one Stop button stays in the header.
 * For a child account, read-aloud starts on, so new bot replies are read out by themselves.
 */

let speakingId: string | null = null
const listeners = new Set<() => void>()
function setSpeaking(id: string | null) {
  speakingId = id
  listeners.forEach((l) => l())
}
function useSpeaking(): string | null {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l)
      return () => listeners.delete(l)
    },
    () => speakingId,
    () => speakingId,
  )
}

let noVoice = false
const noVoiceListeners = new Set<() => void>()
function setNoVoice(v: boolean) {
  noVoice = v
  noVoiceListeners.forEach((l) => l())
}
function useNoVoice(): boolean {
  return useSyncExternalStore(
    (l) => {
      noVoiceListeners.add(l)
      return () => noVoiceListeners.delete(l)
    },
    () => noVoice,
    () => noVoice,
  )
}

async function speakMessage(id: string, text: string, botVoice?: string) {
  setSpeaking(id)
  const out = await speakAloud(text, botVoice)
  if (speakingId === id) setSpeaking(null)
  setNoVoice(out === 'no-voice')
}

function stopAll() {
  stopSpeaking()
  setSpeaking(null)
}

/** The signed-in person's read-aloud choice. */
export function useReadAloud(): [boolean, (on: boolean) => void, boolean] {
  const meId = useStore((s) => s.meId)
  const isMinor = useStore((s) => (s.meId ? !!s.users[s.meId]?.is_minor : false))
  const [on, setOn] = useState(() => readAloudSetting(meId, isMinor))
  useEffect(() => {
    setOn(readAloudSetting(meId, isMinor))
  }, [meId, isMinor])
  useEffect(() => {
    if (BACKEND !== 'go' || !meId) return
    let alive = true
    void api.get<{ readback: boolean; readback_saved: boolean }>('/users/@me/prefs').then((p) => {
      if (!alive) return
      if (p.readback_saved) { saveReadAloudSetting(meId, p.readback); setOn(p.readback) }
    }).catch(() => { /* keep the cached choice */ })
    return () => { alive = false }
  }, [meId])
  const set = (v: boolean) => {
    saveReadAloudSetting(meId, v)
    setOn(v)
    if (!v) stopAll()
    if (BACKEND === 'go') void api.put('/users/@me/prefs', { readback: v }).catch(() => { /* cached locally */ })
  }
  return [on, set, isMinor]
}

/** Header switch: "Read aloud" on or off, and a Stop button while something is being read. */
export function ReadAloudToggle({ on, set }: { on: boolean; set: (on: boolean) => void }) {
  const t = useT()
  const speaking = useSpeaking()
  return (
    <>
      <button
        type="button"
        onClick={() => set(!on)}
        aria-pressed={on}
        className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-xs font-medium transition ${
          on ? 'border-text-0 bg-bg-4 text-text-0' : 'border-line bg-bg-3 text-text-1 hover:bg-bg-4 hover:text-text-0'
        }`}
        title={on ? t('Bot replies are read aloud. Click to turn off.') : t('Read bot replies aloud. Click to turn on.')}
        data-read-aloud-toggle
        data-read-aloud={on ? 'on' : 'off'}
      >
        {on ? <Volume2 size={16} /> : <VolumeX size={16} />}
        <span>{on ? t('Read aloud: on') : t('Read aloud: off')}</span>
      </button>
      {speaking && (
        <button
          type="button"
          onClick={stopAll}
          className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-bg-3 px-2.5 py-1 text-xs font-medium text-text-1 hover:bg-bg-4 hover:text-text-0 transition"
          title={t('Stop reading')}
          data-speak-stop
        >
          <Square size={14} />
          <span>{t('Stop')}</span>
        </button>
      )}
    </>
  )
}

/** "Listen" under a bot reply: reads that reply aloud again (or stops it). */
export function ListenButton({ m }: { m: Message }) {
  const botVoice = useStore((s) => s.users[m.author_id]?.agent?.voice)
  const t = useT()
  const speaking = useSpeaking()
  const mine = speaking === m.id
  if (!m.content || m.streaming) return null
  return (
    <button
      type="button"
      onClick={() => (mine ? stopAll() : void speakMessage(m.id, m.content, botVoice))}
      className="mt-1 inline-flex items-center gap-1.5 rounded-full border border-line bg-bg-3 px-2.5 py-0.5 text-xs font-medium text-text-1 hover:bg-bg-4 hover:text-text-0 transition"
      aria-label={mine ? t('Stop reading this reply') : t('Listen to this reply')}
      title={mine ? t('Stop reading this reply') : t('Listen to this reply')}
      data-listen-btn={m.id}
      data-listening={mine ? 'true' : undefined}
    >
      {mine ? <Square size={13} /> : <Volume2 size={14} />}
      <span>{mine ? t('Stop') : t('Listen')}</span>
    </button>
  )
}

/** Shown in chat when neither this device nor a local voice server could read a reply aloud. */
export function NoVoiceNotice() {
  const t = useT()
  const none = useNoVoice()
  if (!none) return null
  return (
    <div className="mb-2 flex items-center justify-between gap-2 rounded-lg border border-line bg-bg-3 px-3 py-1.5 text-xs text-text-1" role="status" data-no-voice-hint>
      <span>{t('This device could not read the reply aloud. It has no speaking voice installed.')}</span>
      <button type="button" onClick={() => setNoVoice(false)} className="text-text-2 hover:text-text-0" aria-label={t('Dismiss')}>
        <span aria-hidden>×</span>
      </button>
    </div>
  )
}

/**
 * Reads new bot replies in this chat aloud while read-aloud is on. Replies already on screen when the chat opens
 * are not read; only replies that finish after that.
 */
export function useAutoSpeak(channelId: string, messages: Message[], loaded: boolean, on: boolean) {
  const users = useStore((s) => s.users)
  const seen = useRef<{ channel: string; ids: Set<string>; ready: boolean }>({ channel: '', ids: new Set(), ready: false })
  useEffect(() => {
    const s = seen.current
    if (s.channel !== channelId) {
      seen.current = { channel: channelId, ids: new Set(), ready: false }
    }
    const cur = seen.current
    if (!cur.ready) {
      // First look at this chat: remember what is already here. An empty list may just be still loading.
      if (!loaded) return
      for (const m of messages) if (!m.streaming) cur.ids.add(m.id)
      cur.ready = true
      return
    }
    let latest: Message | null = null
    for (const m of messages) {
      if (m.streaming || cur.ids.has(m.id)) continue
      cur.ids.add(m.id)
      const a = users[m.author_id]
      if (a?.account_type === 'agent' && m.content && m.kind !== 'approval') latest = m
    }
    if (latest && on) void speakMessage(latest.id, latest.content, users[latest.author_id]?.agent?.voice)
  }, [channelId, messages, loaded, on, users])
  useEffect(() => () => stopAll(), [channelId])
}
