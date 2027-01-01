import { VoiceSetupExtras, micConstraints } from './VoiceSetupExtras'
import { useT } from '../lib/i18n'
import BringYourOwnVoiceDialog, { isLocalVoiceID, playLocalVoice } from './BringYourOwnVoiceDialog'
import { updateVoiceConfig } from '../lib/nodeControlApi'
import { Mic, MicOff, Radio, SlidersHorizontal, Volume2, VolumeX, Waves } from '../lib/icons'
import { useCallback, useEffect, useRef, useState } from 'react'
import {
  DEFAULT_VOICE_CATALOG,
  DEFAULT_VOICE_CONFIG,
  cancelBrowserSpeech,
  computeRmsLevel,
  listBrowserVoices,
  matchesWakeWord,
  speakWithBrowser,
  validateLocalEndpoint,
  type ListenMode,
  type MicStatus,
  type VoiceConfig,
  type VoiceEntry,
} from '../lib/voice'

export interface VoiceControlProps {
  /** Called when speech-in produces a gated transcript ready for the chat composer. */
  onTranscript: (text: string) => void
  /** Optional latest assistant/reply text for one-tap or auto talk-back. */
  lastReplyText?: string
  /** Optional initial config override (used in tests or hydrated node config). */
  initialConfig?: Partial<VoiceConfig>
  /** Optional catalog override (defaults to curated MIT/Apache-2.0/CC0 + browser + BYO). */
  catalog?: VoiceEntry[]
  /** Whether the voice settings drawer starts expanded. */
  defaultOpen?: boolean
  /** Optional callback when config changes (e.g. persist via POST /v1/voice/config). */
  onConfigChange?: (next: VoiceConfig) => void
  /** Optional custom transcription handler (e.g. POST /v1/voice/transcribe). */
  onTranscribeAudio?: (blob: Blob) => Promise<string>
  /** Optional custom speak handler (e.g. POST /v1/voice/speak). */
  onSpeakText?: (text: string, cfg: VoiceConfig) => Promise<boolean>
}

const VAD_THRESHOLD = 0.025
const VAD_SILENCE_MS = 1100

const MODE_LABELS: Record<ListenMode, { short: string; title: string; hint: string }> = {
  ptt: {
    short: 'Push-to-Talk',
    title: 'Push-to-Talk (PTT)',
    hint: 'Hold or tap the mic button to record a message.',
  },
  always_on: {
    short: 'Always On',
    title: 'Always On (Hands-Free VAD)',
    hint: 'Local voice-activity detection captures speech automatically.',
  },
  wake_word: {
    short: 'Wake-Word',
    title: 'Code-Word / Wake-Word',
    hint: 'Listens locally and only submits after your wake phrase is heard.',
  },
}

/**
 * Mobile-first, touch-friendly local Voice Control bar + expandable settings drawer.
 * Designed with >=44px tap targets for phone viewports, prominent one-tap Mute,
 * live mic-active indicator, 3 listening modes, and a license-clean + BYO voice picker.
 */
export default function VoiceControl({
  onTranscript,
  lastReplyText = '',
  initialConfig,
  catalog = DEFAULT_VOICE_CATALOG,
  defaultOpen = false,
  onConfigChange,
  onTranscribeAudio,
  onSpeakText,
}: VoiceControlProps) {
  const t = useT()
  const [config, setConfig] = useState<VoiceConfig>({ ...DEFAULT_VOICE_CONFIG, ...initialConfig })
  const [panelOpen, setPanelOpen] = useState(defaultOpen)
  const [status, setStatus] = useState<MicStatus>(initialConfig?.muted ? 'muted' : 'idle')
  const [byovOpen, setByovOpen] = useState(false)
  const [autoSpeak, setAutoSpeak] = useState(false)
  const [browserVoiceName, setBrowserVoiceName] = useState('')
  const [browserVoices, setBrowserVoices] = useState<{ name: string; lang: string }[]>([])
  const [feedback, setFeedback] = useState<string | null>(null)

  const recorderRef = useRef<MediaRecorder | null>(null)
  const streamRef = useRef<MediaStream | null>(null)
  const chunksRef = useRef<Blob[]>([])
  const vadTimerRef = useRef<number | null>(null)
  const audioCtxRef = useRef<AudioContext | null>(null)
  const lastSpokenRef = useRef<string>('')

  useEffect(() => {
    setBrowserVoices(listBrowserVoices())
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      const refresh = () => setBrowserVoices(listBrowserVoices())
      window.speechSynthesis.onvoiceschanged = refresh
      return () => {
        window.speechSynthesis.onvoiceschanged = null
      }
    }
    return undefined
  }, [])

  const updateConfig = useCallback(
    (patch: Partial<VoiceConfig>) => {
      setConfig((prev) => {
        const next = { ...prev, ...patch }
        onConfigChange?.(next)
        return next
      })
    },
    [onConfigChange],
  )

  const stopCapture = useCallback(() => {
    if (vadTimerRef.current !== null) {
      window.clearInterval(vadTimerRef.current)
      vadTimerRef.current = null
    }
    if (recorderRef.current && recorderRef.current.state !== 'inactive') {
      try {
        recorderRef.current.stop()
      } catch {
        // ignore recorder already stopped
      }
    }
    recorderRef.current = null
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((tr) => tr.stop())
      streamRef.current = null
    }
    if (audioCtxRef.current) {
      void audioCtxRef.current.close()
      audioCtxRef.current = null
    }
  }, [])

  useEffect(() => () => stopCapture(), [stopCapture])

  const handleToggleMute = useCallback(() => {
    setConfig((prev) => {
      const nextMuted = !prev.muted
      if (nextMuted) {
        stopCapture()
        cancelBrowserSpeech()
        setStatus('muted')
      } else {
        setStatus('idle')
      }
      const next = { ...prev, muted: nextMuted }
      onConfigChange?.(next)
      return next
    })
  }, [onConfigChange, stopCapture])

  const deliverTranscript = useCallback(
    (rawText: string) => {
      const cleaned = rawText.trim()
      if (!cleaned) return
      if (config.listen_mode === 'wake_word') {
        const gate = matchesWakeWord(cleaned, config.wake_word)
        if (!gate.matched) {
          setFeedback(`Heard speech without wake word "${config.wake_word}" — ignored locally.`)
          return
        }
        if (gate.stripped) {
          onTranscript(gate.stripped)
          setFeedback(null)
        }
        return
      }
      onTranscript(cleaned)
      setFeedback(null)
    },
    [config.listen_mode, config.wake_word, onTranscript],
  )

  const processRecordedBlob = useCallback(
    async (blob: Blob) => {
      if (blob.size === 0) return
      setStatus('transcribing')
      try {
        if (onTranscribeAudio) {
          const text = await onTranscribeAudio(blob)
          deliverTranscript(text)
        } else {
          setFeedback('Local STT endpoint is not connected yet — configure a local Whisper server in Voice settings.')
        }
      } catch (e) {
        setFeedback(e instanceof Error ? e.message : 'Transcription failed.')
      } finally {
        setStatus(config.muted ? 'muted' : 'idle')
      }
    },
    [config.muted, deliverTranscript, onTranscribeAudio],
  )

  const startCapture = useCallback(async () => {
    if (config.muted) return
    if (typeof navigator === 'undefined' || !navigator.mediaDevices?.getUserMedia || typeof MediaRecorder === 'undefined') {
      setFeedback('Microphone capture requires a browser with MediaRecorder support.')
      return
    }
    try {
      setFeedback(null)
      const stream = await navigator.mediaDevices.getUserMedia({ audio: micConstraints() })
      streamRef.current = stream
      chunksRef.current = []
      const recorder = new MediaRecorder(stream)
      recorderRef.current = recorder
      recorder.ondataavailable = (ev) => {
        if (ev.data.size > 0) chunksRef.current.push(ev.data)
      }
      recorder.onstop = () => {
        const blob = new Blob(chunksRef.current, { type: recorder.mimeType || 'audio/webm' })
        chunksRef.current = []
        void processRecordedBlob(blob)
      }
      recorder.start()
      setStatus(config.listen_mode === 'wake_word' ? 'waiting_wake_word' : 'listening')

      // Local VAD energy monitor for Always-On / Wake-Word continuous modes.
      if ((config.listen_mode === 'always_on' || config.listen_mode === 'wake_word') && typeof AudioContext !== 'undefined') {
        const ctx = new AudioContext()
        audioCtxRef.current = ctx
        const src = ctx.createMediaStreamSource(stream)
        const analyser = ctx.createAnalyser()
        analyser.fftSize = 1024
        src.connect(analyser)
        const buf = new Float32Array(analyser.fftSize)
        let lastVoiceAt = Date.now()
        let sawVoice = false
        vadTimerRef.current = window.setInterval(() => {
          analyser.getFloatTimeDomainData(buf)
          const rms = computeRmsLevel(buf)
          if (rms >= VAD_THRESHOLD) {
            sawVoice = true
            lastVoiceAt = Date.now()
            setStatus('listening')
          } else if (sawVoice && Date.now() - lastVoiceAt > VAD_SILENCE_MS) {
            stopCapture()
          }
        }, 120)
      }
    } catch {
      setFeedback('Microphone access was denied or unavailable.')
      setStatus(config.muted ? 'muted' : 'idle')
    }
  }, [config.listen_mode, config.muted, processRecordedBlob, stopCapture])

  const isCapturing = status === 'listening' || status === 'waiting_wake_word'

  const handleMicToggle = useCallback(() => {
    if (config.muted) return
    if (isCapturing) {
      stopCapture()
    } else {
      void startCapture()
    }
  }, [config.muted, isCapturing, startCapture, stopCapture])

  const speakText = useCallback(
    async (text: string) => {
      if (config.muted || !text.trim()) return
      setStatus('speaking')
      setFeedback(null)
      try {
        if (isLocalVoiceID(config.selected_voice_id)) {
          await playLocalVoice(config.selected_voice_id, text, () => setStatus((cur) => cur === 'muted' ? 'muted' : 'idle'))
          return
        }
        if (onSpeakText && config.selected_voice_id !== 'browser-default' && config.tts_endpoint.trim()) {
          const handled = await onSpeakText(text, config)
          if (handled) {
            setStatus(config.muted ? 'muted' : 'idle')
            return
          }
        }
        speakWithBrowser(text, {
          voiceName: browserVoiceName || undefined,
          onEnd: () => setStatus((cur) => (cur === 'muted' ? 'muted' : 'idle')),
        })
      } catch (e) {
        setFeedback(e instanceof Error ? e.message : 'Talk-back failed.')
        setStatus(config.muted ? 'muted' : 'idle')
      }
    },
    [browserVoiceName, config, onSpeakText],
  )

  useEffect(() => {
    if (!autoSpeak || config.muted || !lastReplyText.trim() || lastReplyText === lastSpokenRef.current) return
    lastSpokenRef.current = lastReplyText
    void speakText(lastReplyText)
  }, [autoSpeak, config.muted, lastReplyText, speakText])

  const browserCatalog = catalog.filter((v) => v.engine === 'browser')
  const curatedCatalog = catalog.filter((v) => v.engine === 'kokoro' || v.engine === 'piper')
  const byoCatalog = catalog.filter((v) => v.engine === 'byo')
  const ttsHint = validateLocalEndpoint(config.tts_endpoint)
  const sttHint = validateLocalEndpoint(config.stt_endpoint)

  const statusText = (() => {
    switch (status) {
      case 'muted':
        return t('voice.muted')
      case 'listening':
        return t("Mic Active — Listening…")
      case 'waiting_wake_word':
        return t('Mic Active — Waiting for "{word}"', { word: config.wake_word })
      case 'transcribing':
        return t("Transcribing locally…")
      case 'speaking':
        return t("Speaking…")
      default:
        return t('Mic Ready ({mode})', { mode: t(MODE_LABELS[config.listen_mode].short) })
    }
  })()

  const indicatorDotClass = (() => {
    if (status === 'muted') return 'bg-danger'
    if (status === 'listening' || status === 'waiting_wake_word') return 'bg-ok animate-pulse'
    if (status === 'transcribing' || status === 'speaking') return 'bg-accent animate-pulse'
    return 'bg-text-2'
  })()

  return (
    <div className="px-3 sm:px-4 pb-2 shrink-0" data-voice-control>
      {/* Always-accessible mobile-first control strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg bg-bg-3 border border-line px-2.5 py-2">
        <div className="flex items-center gap-2 min-w-0">
          {/* Primary Mic / PTT action (large >=44px touch target) */}
          <button
            type="button"
            disabled={config.muted}
            onClick={handleMicToggle}
            onPointerDown={config.listen_mode === 'ptt' && !config.muted && !isCapturing ? () => void startCapture() : undefined}
            onPointerUp={config.listen_mode === 'ptt' && isCapturing ? () => stopCapture() : undefined}
            aria-label={isCapturing ? t('Stop microphone') : config.listen_mode === 'ptt' ? t('Push to talk') : t('Start listening')}
            aria-pressed={isCapturing}
            data-voice-mic-btn
            className={`min-h-[44px] min-w-[44px] px-3 rounded-lg font-medium text-sm flex items-center justify-center gap-2 transition select-none touch-manipulation ${
              config.muted
                ? 'bg-bg-2 text-text-2 opacity-50 cursor-not-allowed'
                : isCapturing
                  ? 'bg-ok text-bg-0 shadow-sm'
                  : 'bg-accent text-bg-0 hover:opacity-90'
            }`}
          >
            {isCapturing ? <Waves size={18} /> : <Mic size={18} />}
            <span className="whitespace-nowrap">
              {isCapturing ? t('Listening') : config.listen_mode === 'ptt' ? t('Hold / Tap to Talk') : t('Listen')}
            </span>
          </button>

          {/* Prominent one-tap Mute button (always accessible, >=44px) */}
          <button
            type="button"
            onClick={handleToggleMute}
            aria-pressed={config.muted}
            aria-label={config.muted ? t('Unmute voice') : t('Mute voice')}
            data-voice-mute
            className={`min-h-[44px] min-w-[44px] px-3 rounded-lg font-medium text-sm flex items-center justify-center gap-1.5 transition touch-manipulation ${
              config.muted
                ? 'bg-danger text-white'
                : 'bg-bg-2 text-text-0 border border-line hover:bg-bg-4'
            }`}
          >
            {config.muted ? <MicOff size={18} /> : <Volume2 size={18} />}
            <span>{config.muted ? t('voice.muted') : t('Mute')}</span>
          </button>
        </div>

        {/* Live Mic-Active Indicator + Settings Toggle */}
        <div className="flex items-center gap-2 ml-auto">
          <div
            role="status"
            aria-live="polite"
            data-voice-indicator
            className="flex items-center gap-2 text-xs text-text-1 px-2 py-1 rounded bg-bg-2 border border-line"
          >
            <span className={`h-2.5 w-2.5 rounded-full shrink-0 ${indicatorDotClass}`} />
            <span className="truncate max-w-[180px] sm:max-w-[260px]">{statusText}</span>
          </div>

          <button
            type="button"
            onClick={() => setPanelOpen((o) => !o)}
            aria-expanded={panelOpen}
            aria-label={t("Voice settings")}
            data-voice-settings-toggle
            className="min-h-[44px] min-w-[44px] px-2.5 rounded-lg bg-bg-2 border border-line text-text-1 hover:text-text-0 flex items-center justify-center gap-1.5 text-xs touch-manipulation"
          >
            <SlidersHorizontal size={16} />
            <span className="hidden sm:inline">{t("Voice")}</span>
          </button>
        </div>
      </div>

      {feedback && (
        <div className="mt-1.5 text-xs text-text-2 px-1" role="alert" data-voice-feedback>
          {t(feedback)}
        </div>
      )}

      {/* Expandable Mobile-Responsive Voice Settings Panel */}
      {panelOpen && (
        <div
          className="mt-2 rounded-lg bg-bg-2 border border-line p-3 space-y-4 text-sm"
          data-voice-panel
        >
          {/* Section 1: 3 Listening Modes */}
          <section className="space-y-2">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-text-2 flex items-center gap-1.5">
                <Radio size={14} /> {t("Listening Mode")}{' '}</h3>
              <span className="text-[11px] text-text-2">{t("Local-only capture")}</span>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2" role="radiogroup" aria-label={t("Listening mode")}>
              {(['ptt', 'always_on', 'wake_word'] as ListenMode[]).map((mode) => {
                const active = config.listen_mode === mode
                return (
                  <button
                    key={mode}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    data-listen-mode={mode}
                    onClick={() => {
                      stopCapture()
                      updateConfig({ listen_mode: mode })
                    }}
                    className={`min-h-[44px] text-left rounded-lg border px-3 py-2 transition touch-manipulation ${
                      active
                        ? 'border-accent bg-bg-3 text-text-0'
                        : 'border-line bg-bg-1 text-text-1 hover:bg-bg-3'
                    }`}
                  >
                    <div className="font-medium text-xs">{t(MODE_LABELS[mode].title)}</div>
                    <div className="text-[11px] text-text-2 mt-0.5">{t(MODE_LABELS[mode].hint)}</div>
                  </button>
                )
              })}
            </div>

            {config.listen_mode === 'wake_word' && (
              <label className="block space-y-1 pt-1">
                <span className="text-xs text-text-1">{t("Local Wake-Word / Code-Word Phrase")}</span>
                <input
                  type="text"
                  value={config.wake_word}
                  maxLength={64}
                  onChange={(e) => updateConfig({ wake_word: e.target.value })}
                  placeholder={t("e.g. hey swarm")}
                  data-wake-word-input
                  className="w-full min-h-[44px] rounded-lg bg-bg-3 border border-line px-3 py-2 text-sm text-text-0 outline-none focus:border-accent"
                />
              </label>
            )}
          </section>

          {/* Section 2: Talk-Back Voice Picker */}
          <section className="space-y-2.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-text-2 flex items-center gap-1.5">
                <Volume2 size={14} /> {t("Talk-Back Voice")}{' '}</h3>
              <div className="flex items-center gap-2">
                <label className="flex items-center gap-1.5 text-xs text-text-1 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={autoSpeak}
                    onChange={(e) => setAutoSpeak(e.target.checked)}
                    className="rounded"
                  />
                  {t("Auto-speak replies")}{' '}</label>
                <button
                  type="button"
                  disabled={config.muted}
                  onClick={() => void speakText(lastReplyText || 'Local talk-back is ready.')}
                  data-voice-test-speak
                  className="min-h-[36px] px-2.5 rounded bg-bg-3 border border-line text-xs text-text-0 hover:bg-bg-4 disabled:opacity-40"
                >
                  {t("Test Voice")}{' '}</button>
              </div>
            </div>

            {/* (a) Built-in OS / Browser Voice */}
            <div className="space-y-1.5">
              <div className="text-[11px] font-medium text-text-2">{t("Built-in OS / Browser Voices (Free, zero setup)")}</div>
              {browserCatalog.map((v) => (
                <button
                  key={v.id}
                  type="button"
                  data-voice-option={v.id}
                  onClick={() => updateConfig({ selected_voice_id: v.id })}
                  className={`w-full min-h-[44px] text-left rounded-lg border px-3 py-2 flex items-center justify-between gap-2 touch-manipulation ${
                    config.selected_voice_id === v.id ? 'border-accent bg-bg-3' : 'border-line bg-bg-1 hover:bg-bg-3'
                  }`}
                >
                  <div>
                    <div className="text-xs font-medium text-text-0">{t(v.name)}</div>
                    <div className="text-[11px] text-text-2">{t(v.description)}</div>
                  </div>
                  <span className="shrink-0 text-[10px] px-2 py-0.5 rounded bg-bg-4 text-text-1">{t(v.license)}</span>
                </button>
              ))}
              {config.selected_voice_id === 'browser-default' && browserVoices.length > 0 && (
                <select
                  value={browserVoiceName}
                  onChange={(e) => setBrowserVoiceName(e.target.value)}
                  aria-label={t("OS browser voice")}
                  className="w-full min-h-[44px] rounded-lg bg-bg-3 border border-line px-3 py-2 text-xs text-text-0"
                >
                  <option value="">{t("System Default Voice")}</option>
                  {browserVoices.map((bv) => (
                    <option key={bv.name} value={bv.name}>
                      {bv.name} ({bv.lang})
                    </option>
                  ))}
                </select>
              )}
            </div>

            {/* (b) Curated Free Permissively Licensed Local Voices */}
            <div className="space-y-1.5">
              <div className="flex flex-wrap items-center justify-between gap-1">
                <span className="text-[11px] font-medium text-text-2">{t("Curated Free Local Voices (MIT / Apache-2.0 / CC0-1.0)")}</span>
                <span className="text-[11px] text-text-2" data-unbundled-notice>
                  {t("User-fetched at runtime — never bundled in HandySwarm")}{' '}</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                {curatedCatalog.map((v) => (
                  <button
                    key={v.id}
                    type="button"
                    data-voice-option={v.id}
                    onClick={() => updateConfig({ selected_voice_id: v.id })}
                    className={`min-h-[44px] text-left rounded-lg border px-3 py-2 flex items-start justify-between gap-2 touch-manipulation ${
                      config.selected_voice_id === v.id ? 'border-accent bg-bg-3' : 'border-line bg-bg-1 hover:bg-bg-3'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-medium text-text-0 truncate">{t(v.name)}</div>
                      <div className="text-[11px] text-text-2 truncate">{v.upstream_source}</div>
                    </div>
                    <span
                      data-license-badge={t(v.license)}
                      className="shrink-0 text-[10px] font-mono px-1.5 py-0.5 rounded bg-bg-4 text-text-1"
                    >
                      {t(v.license)}
                    </span>
                  </button>
                ))}
              </div>
            </div>

            {byovOpen && <BringYourOwnVoiceDialog key="bring-your-own-voice-dialog" onClose={() => setByovOpen(false)} onAdded={async (voice) => {
              await updateVoiceConfig({ selected_voice_id: voice.id })
              updateConfig({ selected_voice_id: voice.id })
            }} />}
            {/* (c) Plug in any Custom / BYO Voice */}
            <div className="space-y-2 rounded-lg border border-line bg-bg-1 p-2.5">
              <div className="flex items-center justify-between gap-2">
                {byoCatalog.map((v) => (
                  <button
                    key={v.id}
                    type="button"
                    data-voice-option={v.id}
                    onClick={() => setByovOpen(true)}
                    className={`min-h-[40px] px-3 py-1.5 rounded-lg border text-xs font-medium touch-manipulation ${
                      config.selected_voice_id === v.id
                        ? 'border-accent bg-bg-3 text-text-0'
                        : 'border-line bg-bg-2 text-text-1 hover:bg-bg-3'
                    }`}
                  >
                    {t("Plug in any Custom / BYO Voice")}{' '}</button>
                ))}
                <span className="text-[11px] text-text-2">{t("Piper · Kokoro · XTTS · Private")}</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <label className="block space-y-1">
                  <span className="text-[11px] text-text-2">{t("Custom / BYO Voice ID")}</span>
                  <input
                    type="text"
                    value={config.byo_voice_id}
                    onChange={(e) => updateConfig({ byo_voice_id: e.target.value, selected_voice_id: 'byo-custom' })}
                    placeholder={t("e.g. my-custom-voice")}
                    data-byo-voice-id
                    className="w-full min-h-[44px] rounded-lg bg-bg-3 border border-line px-3 py-2 text-xs text-text-0 outline-none focus:border-accent"
                  />
                </label>
                <label className="block space-y-1">
                  <span className="text-[11px] text-text-2">{t("Local text-to-speech server")}</span>
                  <input
                    type="url"
                    value={config.tts_endpoint}
                    onChange={(e) => updateConfig({ tts_endpoint: e.target.value })}
                    placeholder="http://127.0.0.1:8880"
                    data-tts-endpoint
                    className="w-full min-h-[44px] rounded-lg bg-bg-3 border border-line px-3 py-2 text-xs text-text-0 outline-none focus:border-accent"
                  />
                  {ttsHint && <span className="text-[11px] text-danger">{t(ttsHint)}</span>}
                </label>
              </div>
            </div>
          </section>

          {/* Section 3: Local Speech-In (Whisper STT) Endpoint */}
          <section className="space-y-1">
            <label className="block space-y-1">
              <span className="text-xs font-medium text-text-1">{t("Local speech-to-text server (Whisper)")}</span>
              <input
                type="url"
                value={config.stt_endpoint}
                onChange={(e) => updateConfig({ stt_endpoint: e.target.value })}
                placeholder={t("http://127.0.0.1:8881 (loopback default)")}
                data-stt-endpoint
                className="w-full min-h-[44px] rounded-lg bg-bg-3 border border-line px-3 py-2 text-xs text-text-0 outline-none focus:border-accent"
              />
              {sttHint && <span className="text-[11px] text-danger">{t(sttHint)}</span>}
            </label>
            <div className="flex items-center gap-1.5 text-[11px] text-text-2">
              <VolumeX size={12} /> {t("Zero cloud calls or telemetry by default; loopback endpoints only unless allowlisted on the node.")}{' '}</div>
          </section>
      <VoiceSetupExtras config={config} />
        </div>
      )}
    </div>
  )
}
