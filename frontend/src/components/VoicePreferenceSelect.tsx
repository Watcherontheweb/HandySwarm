import { useEffect, useRef, useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { listBrowserVoices } from '../lib/voice'
import BringYourOwnVoiceDialog, { BYOV_OPTION } from './BringYourOwnVoiceDialog'

interface VoiceChoice { id: string; name: string; source: string }
interface VoiceChoices { default: string; server_configured: boolean; server_voices: string; voices: VoiceChoice[]; local_files: VoiceChoice[] }

const MORE = '__hs_get_more_voices__'
const LOCAL = '__hs_local_voice_file__'
export const BROWSER_VOICE_PREFIX = 'browser:'

/**
 * Bot voice preference: a dropdown of the voices available right now.
 * Default, the device's built-in voices, voices from the configured voice server or
 * bring-your-own key, and local voice files. Plus "Get more voices…" and
 * "Use a local voice file…". A saved value that is not in the list stays as a custom entry.
 */
export default function VoicePreferenceSelect({ id, value, disabled, onChange, className }: {
  id?: string
  value: string
  disabled?: boolean
  onChange: (v: string) => void
  className?: string
}) {
  const t = useT()
  const fileRef = useRef<HTMLInputElement | null>(null)
  const [choices, setChoices] = useState<VoiceChoices | null>(null)
  const [device, setDevice] = useState<Array<{ name: string; lang: string }>>([])
  const [note, setNote] = useState('')
  const [byovOpen, setByovOpen] = useState(false)

  const load = () => api.get<VoiceChoices>('/node/v1/voice/choices').then(setChoices).catch(() => setChoices(null))
  useEffect(() => {
    void load()
    const refresh = () => setDevice(listBrowserVoices())
    refresh()
    if (typeof window !== 'undefined' && 'speechSynthesis' in window) {
      window.speechSynthesis.addEventListener?.('voiceschanged', refresh)
      const timer = setTimeout(refresh, 800)
      return () => { window.speechSynthesis.removeEventListener?.('voiceschanged', refresh); clearTimeout(timer) }
    }
  }, [])

  const known = new Set<string>(['', 'browser-default'])
  const server = (choices?.voices ?? []).filter((v) => v.source !== 'catalog' || v.id !== 'browser-default')
  for (const v of server) known.add(v.id)
  for (const d of device) known.add(BROWSER_VOICE_PREFIX + d.name)
  for (const f of choices?.local_files ?? []) known.add(f.id)
  const custom = value && !known.has(value) ? value : ''

  const pickFile = async (file: File | undefined) => {
    if (!file) return
    setNote('')
    try {
      const withPath = file as File & { path?: string }
      let body: Record<string, string>
      if (withPath.path) {
        body = { path: withPath.path }
      } else {
        const buf = new Uint8Array(await file.arrayBuffer())
        let bin = ''
        for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode(...buf.subarray(i, i + 0x8000))
        body = { name: file.name, data: btoa(bin) }
      }
      const saved = await api.post<{ path: string; name: string }>('/node/v1/voice/local-files', body)
      const next = await api.get<VoiceChoices>('/node/v1/voice/choices')
      setChoices(next)
      onChange(next.local_files.find((f) => f.name === saved.name)?.id ?? saved.path)
    } catch {
      setNote(t('Could not use that file. Choose a voice model or audio file.'))
    }
  }

  return (
    <div className="space-y-1">
      <select
        id={id}
        value={value}
        disabled={disabled}
        data-voice-preference
        className={className}
        onChange={(e) => {
          const v = e.target.value
          if (v === MORE || v === LOCAL || v === BYOV_OPTION) {
            setByovOpen(true)
            return
          }
          onChange(v)
        }}
      >
        <option value="">{t('Default')}</option>
        <optgroup label={t('Built-in voices')}>
          <option value="browser-default">{t('Built-in OS / Browser Voice')}</option>
          {device.map((d) => (
            <option key={BROWSER_VOICE_PREFIX + d.name} value={BROWSER_VOICE_PREFIX + d.name}>{d.name}{d.lang ? ' (' + d.lang + ')' : ''}</option>
          ))}
        </optgroup>
        {server.length > 0 && (
          <optgroup label={choices?.server_configured ? t('Voices from your voice server') : t('Voice server voices')}>
            {server.map((v) => <option key={v.source + v.id} value={v.id}>{t(v.name)}</option>)}
          </optgroup>
        )}
        {(choices?.local_files?.length ?? 0) > 0 && (
          <optgroup label={t('Local voice files')}>
            {choices!.local_files.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
          </optgroup>
        )}
        {custom && <option value={custom}>{t('Custom: {value}', { value: custom.length > 60 ? '…' + custom.slice(-57) : custom })}</option>}
        <option value={MORE}>{t('Get more voices…')}</option>
        <option value={LOCAL}>{t('Use a local voice file…')}</option>
        <option value={BYOV_OPTION}>{t('Bring your own voice (BYOV)…')}</option>
      </select>
      <input
        ref={fileRef}
        type="file"
        accept=".onnx,.bin,.pt,.pth,.safetensors,.gguf,.json,.wav,.mp3,.ogg,.flac,.m4a,.opus,audio/*"
        className="hidden"
        data-voice-local-file
        onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ''; void pickFile(f) }}
      />
      {byovOpen && <BringYourOwnVoiceDialog key="bring-your-own-voice-dialog" onClose={() => setByovOpen(false)} onAdded={async (voice) => { await load(); onChange(voice.id) }} />}
      {note && <p className="text-xs text-danger" data-voice-local-note>{note}</p>}
    </div>
  )
}
