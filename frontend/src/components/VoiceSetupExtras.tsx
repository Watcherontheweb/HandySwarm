import { useEffect, useRef, useState } from 'react'
import { useT } from '../lib/i18n'
import { updateVoiceConfig } from '../lib/nodeControlApi'
import type { VoiceConfig } from '../lib/nodeControlApi'

/** Saved microphone / speaker choice (browser device ids). Empty = system default. */
export const MIC_KEY = 'hs.voice.micDeviceId'
export const SPEAKER_KEY = 'hs.voice.speakerDeviceId'

export function savedMicId(): string {
  try { return localStorage.getItem(MIC_KEY) ?? '' } catch { return '' }
}
export function savedSpeakerId(): string {
  try { return localStorage.getItem(SPEAKER_KEY) ?? '' } catch { return '' }
}

/** getUserMedia constraints that honor the chosen microphone and fall back to the default. */
export function micConstraints(): MediaTrackConstraints | boolean {
  const id = savedMicId()
  return id ? { deviceId: { ideal: id } } : true
}

/** Route an audio element to the chosen speaker when the browser supports it. */
export async function applySpeaker(audio: HTMLAudioElement): Promise<void> {
  const id = savedSpeakerId()
  const a = audio as HTMLAudioElement & { setSinkId?: (id: string) => Promise<void> }
  if (id && typeof a.setSinkId === 'function') {
    try { await a.setSinkId(id) } catch { /* chosen speaker gone: use default */ }
  }
}

export function VoiceSetupExtras({ config, onSaved }: { config: VoiceConfig | null; onSaved?: (c: VoiceConfig) => void }) {
  const t = useT()
  const [key, setKey] = useState('')
  const [testMsg, setTestMsg] = useState('')
  const [mics, setMics] = useState<MediaDeviceInfo[]>([])
  const [speakers, setSpeakers] = useState<MediaDeviceInfo[]>([])
  const [mic, setMic] = useState(savedMicId())
  const [speaker, setSpeaker] = useState(savedSpeakerId())
  const [level, setLevel] = useState(0)
  const [metering, setMetering] = useState(false)
  const stopRef = useRef<(() => void) | null>(null)
  const keySet = Boolean(config?.byo_headers_redacted?.some((h) => h.toLowerCase() === 'authorization'))

  const refreshDevices = async () => {
    try {
      const list = await navigator.mediaDevices.enumerateDevices()
      setMics(list.filter((d) => d.kind === 'audioinput'))
      setSpeakers(list.filter((d) => d.kind === 'audiooutput'))
    } catch { /* no device list */ }
  }
  useEffect(() => { void refreshDevices(); return () => stopRef.current?.() }, [])

  const saveKey = async () => {
    try {
      const headers: Record<string, string> = key.trim() ? { Authorization: 'Bearer ' + key.trim() } : {}
      const next = await updateVoiceConfig({ byo_headers: headers } as never)
      setKey('')
      onSaved?.(next)
      setTestMsg(key.trim() ? t('Voice server key saved.') : t('Voice server key cleared.'))
    } catch { setTestMsg(t('Could not save the voice server key.')) }
  }

  const testVoice = async () => {
    setTestMsg(t('Testing...'))
    try {
      const r = await fetch('/api/node/v1/voice/speak', {
        method: 'POST',
        headers: { 'X-Skein-Request': '1', 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: 'HandySwarm voice test.', voice_id: 'byo-custom' }),
      })
      const mode = r.headers.get('X-Skein-Voice-Mode')
      if (!r.ok) { setTestMsg(t('The voice server did not answer. Check the server URL and key.')); return }
      if (mode !== 'local_tts') { setTestMsg(t('No voice server answered, so the browser voice would be used. Check the server URL.')); return }
      const blob = await r.blob()
      const audio = new Audio(URL.createObjectURL(blob))
      await applySpeaker(audio)
      await audio.play()
      setTestMsg(t('Success: the voice server answered and the test phrase is playing.'))
    } catch { setTestMsg(t('The voice test failed. Check the server URL and key.')) }
  }

  const startMeter = async () => {
    stopRef.current?.()
    try {
      const stream = await navigator.mediaDevices.getUserMedia({ audio: micConstraints() })
      void refreshDevices()
      const ctx = new AudioContext()
      const src = ctx.createMediaStreamSource(stream)
      const an = ctx.createAnalyser()
      an.fftSize = 1024
      src.connect(an)
      const buf = new Float32Array(an.fftSize)
      let raf = 0
      const tick = () => {
        an.getFloatTimeDomainData(buf)
        let sum = 0
        for (let i = 0; i < buf.length; i++) sum += buf[i] * buf[i]
        setLevel(Math.min(1, Math.sqrt(sum / buf.length) * 4))
        raf = requestAnimationFrame(tick)
      }
      tick()
      setMetering(true)
      stopRef.current = () => { cancelAnimationFrame(raf); stream.getTracks().forEach((tr) => tr.stop()); void ctx.close(); setMetering(false); setLevel(0) }
    } catch { setTestMsg(t('Could not open the microphone. Pick another one or allow microphone access.')) }
  }

  const testSpeaker = async () => {
    try {
      const ctx = new AudioContext()
      const dest = ctx.createMediaStreamDestination()
      const osc = ctx.createOscillator()
      const gain = ctx.createGain()
      gain.gain.value = 0.15
      osc.frequency.value = 440
      osc.connect(gain).connect(dest)
      const audio = new Audio()
      audio.srcObject = dest.stream
      await applySpeaker(audio)
      osc.start()
      await audio.play()
      setTimeout(() => { osc.stop(); audio.pause(); void ctx.close() }, 700)
    } catch { setTestMsg(t('Could not play the test sound on that speaker.')) }
  }

  const chooseMic = (id: string) => { setMic(id); try { localStorage.setItem(MIC_KEY, id) } catch { /* ignore */ } }
  const chooseSpeaker = (id: string) => { setSpeaker(id); try { localStorage.setItem(SPEAKER_KEY, id) } catch { /* ignore */ } }

  return (
    <div className="space-y-3" data-voice-setup-extras>
      <section className="space-y-1.5 rounded-lg border border-line bg-bg-2 p-3" data-byo-voice-server>
        <div className="text-xs font-semibold text-text-0">{t('Bring-your-own voice server')}</div>
        <p className="text-[11px] text-text-2">{t('Uses the text-to-speech server URL above. The server must offer the OpenAI-compatible /v1/audio/speech API.')}</p>
        <div className="flex flex-wrap gap-2">
          <input type="password" value={key} onChange={(e) => setKey(e.target.value)} placeholder={keySet ? t('Key saved (type to replace)') : t('API key (optional)')} className="min-h-[40px] flex-1 rounded-lg bg-bg-3 border border-line px-3 py-2 text-xs text-text-0" data-byo-voice-key autoComplete="off" />
          <button type="button" onClick={() => void saveKey()} className="rounded-lg border border-line px-3 py-1.5 text-xs text-text-0" data-byo-voice-key-save>{t('Save key')}</button>
          <button type="button" onClick={() => void testVoice()} className="rounded-lg border border-accent px-3 py-1.5 text-xs text-text-0" data-byo-voice-test>{t('Test voice')}</button>
        </div>
        {testMsg && <div className="text-[11px] text-text-1" data-voice-test-msg>{testMsg}</div>}
      </section>

      <section className="space-y-1.5 rounded-lg border border-line bg-bg-2 p-3" data-audio-devices>
        <div className="text-xs font-semibold text-text-0">{t('Microphone and speaker')}</div>
        <div className="grid gap-2 sm:grid-cols-2">
          <label className="block space-y-1 text-[11px] text-text-2">
            <span>{t('Microphone')}</span>
            <select value={mic} onChange={(e) => chooseMic(e.target.value)} className="w-full rounded-lg bg-bg-3 border border-line px-2 py-2 text-xs text-text-0" data-mic-select>
              <option value="">{t('System default')}</option>
              {mics.map((d, i) => <option key={d.deviceId || i} value={d.deviceId}>{d.label || t('Microphone') + ' ' + (i + 1)}</option>)}
            </select>
          </label>
          <label className="block space-y-1 text-[11px] text-text-2">
            <span>{t('Speaker')}</span>
            <select value={speaker} onChange={(e) => chooseSpeaker(e.target.value)} className="w-full rounded-lg bg-bg-3 border border-line px-2 py-2 text-xs text-text-0" data-speaker-select>
              <option value="">{t('System default')}</option>
              {speakers.map((d, i) => <option key={d.deviceId || i} value={d.deviceId}>{d.label || t('Speaker') + ' ' + (i + 1)}</option>)}
            </select>
          </label>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <button type="button" onClick={() => (metering ? stopRef.current?.() : void startMeter())} className="rounded-lg border border-line px-3 py-1.5 text-xs text-text-0" data-mic-meter-toggle>{metering ? t('Stop mic test') : t('Test microphone')}</button>
          <div className="h-2 w-40 rounded bg-bg-3 overflow-hidden" data-mic-level><div className="h-2 bg-emerald-400" style={{ width: Math.round(level * 100) + '%' }} /></div>
          <button type="button" onClick={() => void testSpeaker()} className="rounded-lg border border-line px-3 py-1.5 text-xs text-text-0" data-speaker-test>{t('Play test sound')}</button>
        </div>
        <p className="text-[11px] text-text-2">{t('If a chosen device is unplugged, the system default is used.')}</p>
      </section>
    </div>
  )
}
