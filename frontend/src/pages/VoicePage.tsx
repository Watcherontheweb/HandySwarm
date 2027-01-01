import { readableValue } from '../lib/displayLabels'
import { VoiceSetupExtras } from '../components/VoiceSetupExtras'
import { Mic, RefreshCw, Volume2 } from '../lib/icons'
import { useCallback, useEffect, useState } from 'react'
import { api } from '../lib/api'
import BringYourOwnVoiceDialog, { BYOV_OPTION, isLocalVoiceID, playLocalVoice } from '../components/BringYourOwnVoiceDialog'
import { useT } from '../lib/i18n'
import {
  fetchTinyASRStatus,
  installTinyASR,
  fetchVoiceCatalog,
  fetchVoiceConfig,
  updateVoiceConfig,
  type TinyASRStatus,
  type VoiceCatalogResponse,
  type VoiceConfig,
  type VoiceConfigPatch,
  type VoiceListenMode,
} from '../lib/nodeControlApi'

export default function VoicePage() {
  const t = useT()
  const [catalog, setCatalog] = useState<VoiceCatalogResponse | null>(null)
  const [config, setConfig] = useState<VoiceConfig | null>(null)
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [tiny, setTiny] = useState<TinyASRStatus | null>(null)
  const [installing, setInstalling] = useState(false)
  const [byovOpen, setByovOpen] = useState(false)
  const [localVoices, setLocalVoices] = useState<Array<{ id: string; name: string }>>([])
  const loadLocalVoices = useCallback(async () => {
    const choices = await api.get<{ local_files: Array<{ id: string; name: string }> }>('/node/v1/voice/choices')
    setLocalVoices(choices.local_files ?? [])
  }, [])
  useEffect(() => { void loadLocalVoices().catch(() => {}) }, [loadLocalVoices])

  const load = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [cat, cfg] = await Promise.all([fetchVoiceCatalog(), fetchVoiceConfig()])
      setCatalog(cat)
      setConfig(cfg)
      try {
        setTiny(await fetchTinyASRStatus())
      } catch {
        setTiny(null)
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    if (window.location.hash !== '#voice-servers') return
    const timer = setTimeout(() => document.getElementById('voice-servers')?.scrollIntoView({ behavior: 'smooth', block: 'center' }), 300)
    return () => clearTimeout(timer)
  }, [])
  useEffect(() => {
    void load()
  }, [load])

  const patch = async (p: VoiceConfigPatch) => {
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      const next = await updateVoiceConfig(p)
      setConfig(next)
      setNotice(t('Voice settings updated.'))
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const install = async () => {
    setInstalling(true)
    setError(null)
    setNotice(null)
    try {
      const st = await installTinyASR()
      setTiny(st)
      setNotice(t('TinyASR model downloaded.'))
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
      try { setTiny(await fetchTinyASRStatus()) } catch { /* keep previous status */ }
    } finally {
      setInstalling(false)
    }
  }

  const engine = config?.stt_engine === 'tinyasr' ? 'tinyasr' : 'whisper'

  const listenModes: Array<{ value: VoiceListenMode; label: string }> = [
    { value: 'ptt', label: t('Push to talk') },
    { value: 'wake_word', label: t('Wake word') },
    { value: 'always_on', label: t('Always listening') },
  ]

  return (
    <div className="flex-1 overflow-y-auto bg-bg-2 p-6" data-voice-page>
      <div className="mx-auto max-w-4xl space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="flex items-center gap-2 text-2xl font-bold text-text-0">
              <Mic size={22} />
              {t('Voice Settings')}
            </h1>
            <p className="mt-1 text-sm text-text-2">
              {t('Configure local speech-to-text, talk-back voices, and audio preferences on this node.')}
            </p>
          </div>
          <button
            type="button"
            onClick={() => void load()}
            disabled={loading || busy}
            className="inline-flex items-center gap-2 rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
            data-voice-refresh
          >
            <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
            {t('Refresh')}
          </button>
        </div>

        {error && (
          <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger">
            {error}
          </div>
        )}
        {notice && (
          <div role="status" className="rounded-lg border border-success/40 bg-success/10 px-4 py-3 text-sm text-success">
            {t(notice)}
          </div>
        )}

        <section key="voice-section-1" className="rounded-xl border border-line bg-bg-1 p-5 space-y-4">
          <div className="flex items-center gap-2 text-base font-semibold text-text-0">
            <Volume2 size={18} />
            {t('Local Speech & Talk-Back')}
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <label className="block">
              <span className="label">{t('Listening mode')}</span>
              <select
                value={config?.listen_mode ?? 'ptt'}
                disabled={busy}
                onChange={(e) => void patch({ listen_mode: e.target.value })}
                className="input"
                data-voice-listen-mode
              >
                {listenModes.map((m) => (
                  <option key={m.value} value={m.value}>{m.label}</option>
                ))}
              </select>
            </label>
            <label className="flex items-center justify-between rounded-lg border border-line bg-bg-2 px-4 py-3 text-sm self-end">
              <span className="font-medium text-text-0">{t('Mute talk-back audio')}</span>
              <input
                type="checkbox"
                checked={!!config?.muted}
                disabled={busy}
                onChange={(e) => void patch({ muted: e.target.checked })}
                data-voice-muted
              />
            </label>
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <label className="block">
              <span className="label">{t('Selected voice')}</span>
              <select
                value={config?.selected_voice_id ?? ''}
                disabled={busy}
                onChange={(e) => {
                  const v = e.target.value
                  if (v === 'byo-custom' || v === BYOV_OPTION) { setByovOpen(true); return }
                  void patch({ selected_voice_id: v })
                }}
                className="input"
                data-voice-select
              >
                <option value="">{t('System default')}</option>
                {(catalog?.voices ?? []).map((v) => (
                  <option key={v.id} value={v.id}>{t(v.name)} ({readableValue(v.engine)})</option>
                ))}
                {localVoices.length > 0 && <optgroup label={t('Local voice files')}>
                  {localVoices.map((v) => <option key={v.id} value={v.id}>{v.name}</option>)}
                </optgroup>}
                {config?.selected_voice_id && !(catalog?.voices ?? []).some((v) => v.id === config.selected_voice_id) && !localVoices.some((v) => v.id === config.selected_voice_id) &&
                  <option value={config.selected_voice_id}>{config.selected_voice_id}</option>}
                {!(catalog?.voices ?? []).some((v) => v.id === 'byo-custom') && <option value={BYOV_OPTION}>{t('Bring your own voice (BYOV)…')}</option>}
              </select>
            </label>
            <label className="block">
              <span className="label">{t('Wake word')}</span>
              <input
                value={config?.wake_word ?? ''}
                disabled={busy}
                onChange={(e) => setConfig((c) => (c ? { ...c, wake_word: e.target.value } : c))}
                onBlur={(e) => void patch({ wake_word: e.target.value })}
                placeholder={t('Hey Swarm')}
                className="input"
                data-voice-wake-word
              />
            </label>
          </div>
          <div className="ml-row" data-voice-custom-section>
            <button type="button" className="ml-button" disabled={busy || !config} onClick={() => setByovOpen(true)} data-voice-add-own>{t('Bring your own voice (BYOV)…')}</button>
            {config && isLocalVoiceID(config.selected_voice_id) && <button type="button" className="ml-button" disabled={busy} data-voice-local-test
              onClick={() => { setError(null); void playLocalVoice(config.selected_voice_id, 'Hello! This is my new voice.').catch((e) => setError(e instanceof Error ? e.message : String(e))) }}>
              {t('Test speak')}
            </button>}
          </div>
          {byovOpen && <BringYourOwnVoiceDialog key="bring-your-own-voice-dialog" onClose={() => setByovOpen(false)} onAdded={async (voice) => {
            const next = await updateVoiceConfig({ selected_voice_id: voice.id })
            setConfig(next)
            await loadLocalVoices()
            setNotice(t('Voice settings updated.'))
          }} />}

          <div className="grid gap-4 sm:grid-cols-2" data-voice-stt-engine-section>
            <label className="block">
              <span className="label">{t('Speech-to-text engine')}</span>
              <select
                value={engine}
                disabled={busy}
                onChange={(e) => void patch({ stt_engine: e.target.value })}
                className="input"
                data-voice-stt-engine
              >
                <option value="whisper">{t('Whisper (local speech-to-text server)')}</option>
                <option value="tinyasr">{t('TinyASR (built in, runs on this computer)')}</option>
              </select>
            </label>
            {engine === 'tinyasr' && (
              <label className="block">
                <span className="label">{t('TinyASR language')}</span>
                <select
                  value={config?.stt_language || 'en'}
                  disabled={busy}
                  onChange={(e) => void patch({ stt_language: e.target.value })}
                  className="input"
                  data-voice-stt-language
                >
                  <option value="en">{t('English')}</option>
                  <option value="ru">{t('Russian')}</option>
                  <option value="uk">{t('Ukrainian')}</option>
                </select>
              </label>
            )}
          </div>
          {engine === 'tinyasr' && (
            <div className="rounded-lg border border-line bg-bg-2 px-4 py-3 text-sm space-y-2" data-voice-tinyasr-status>
              <p className="text-text-1">
                {tiny?.installed
                  ? t('TinyASR model is installed. Microphone recordings are turned into text on this computer.')
                  : t('TinyASR model is not downloaded yet (about 35 MB, Apache-2.0, from Hugging Face).')}
              </p>
              {tiny?.last_error && <p className="text-xs text-danger">{tiny.last_error}</p>}
              {!tiny?.installed && (
                <button
                  type="button"
                  onClick={() => void install()}
                  disabled={installing || !!tiny?.downloading}
                  className="inline-flex items-center gap-2 rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
                  data-voice-tinyasr-install
                >
                  {installing || tiny?.downloading ? t('Downloading TinyASR model…') : t('Download TinyASR model')}
                </button>
              )}
            </div>
          )}
          <div id="voice-servers" className="grid gap-4 sm:grid-cols-2" data-voice-endpoints>
            <label className="block">
              <span className="label">{t('Voice server address (bring your own)')}</span>
              <input
                key={'tts-' + (config?.tts_endpoint ?? '')}
                defaultValue={config?.tts_endpoint ?? ''}
                disabled={busy}
                onBlur={(e) => { const v = e.target.value.trim(); if (v !== (config?.tts_endpoint ?? '')) void patch({ tts_endpoint: v }) }}
                placeholder={t('For example http://127.0.0.1:8880')}
                className="input font-mono"
                data-voice-tts-endpoint
              />
            </label>
            {engine !== 'tinyasr' && (
              <label className="block">
                <span className="label">{t('Speech-to-text server address')}</span>
                <input
                  key={'stt-' + (config?.stt_endpoint ?? '')}
                  defaultValue={config?.stt_endpoint ?? ''}
                  disabled={busy}
                  onBlur={(e) => { const v = e.target.value.trim(); if (v !== (config?.stt_endpoint ?? '')) void patch({ stt_endpoint: v }) }}
                  placeholder={t('For example http://127.0.0.1:9000')}
                  className="input font-mono"
                  data-voice-stt-endpoint
                />
              </label>
            )}
          </div>
          <VoiceSetupExtras config={config} onSaved={(c) => setConfig(c)} />
          {catalog?.license_note && (
            <p className="text-xs text-text-2">{t(catalog.license_note)}</p>
          )}
        </section>
      </div>
    </div>
  )
}
