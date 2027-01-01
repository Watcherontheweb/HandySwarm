import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { passkeyProofHeaders } from '../lib/proofHeaders'
import { applySpeaker } from './VoiceSetupExtras'

const piperFormats = () => ': ' + ['.onnx', '.onnx.json'].join(' + ') + ' (' + 'Piper' + ')'
const serverFormats = () => ': ' + ['.bin','.pt','.pth','.safetensors','.gguf','.wav','.mp3','.ogg','.flac','.m4a','.opus'].join(', ')

export interface AddedVoice { id: string; path: string; name: string }
export const BYOV_OPTION = '__hs_bring_your_own_voice__'

export { isLocalVoiceID } from '../lib/localVoiceID'

let previewAudio: HTMLAudioElement | null = null

export async function playLocalVoice(id: string, text: string, onEnd?: () => void): Promise<void> {
  stopLocalVoice()
  const path = '/node/v1/voice/speak'
  const r = await fetch('/api' + path, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'X-Skein-Request': '1', 'Content-Type': 'application/json', ...await passkeyProofHeaders('POST', path) },
    body: JSON.stringify({ text, voice_id: id, format: 'wav' }),
  })
  if (!r.ok) {
    let detail = ''
    try { detail = ((await r.json()) as { error?: string }).error ?? '' } catch { /* use generic error */ }
    throw new Error(detail || 'The voice could not be played.')
  }
  if (r.headers.get('X-Skein-Voice-Mode') !== 'local_tts') throw new Error('The voice could not be played.')
  const url = URL.createObjectURL(await r.blob())
  const audio = new Audio(url)
  previewAudio = audio
  const cleanup = () => {
    URL.revokeObjectURL(url)
    if (previewAudio === audio) previewAudio = null
    onEnd?.()
  }
  audio.onended = cleanup
  audio.onerror = cleanup
  try {
    await applySpeaker(audio)
    await audio.play()
  } catch (e) {
    cleanup()
    throw e
  }
}

export function stopLocalVoice() {
  if (previewAudio) {
    const a = previewAudio
    previewAudio = null
    a.pause()
    a.dispatchEvent(new Event('ended'))
  }
}

export default function BringYourOwnVoiceDialog({ onClose, onAdded }: {
  onClose: () => void
  onAdded: (voice: AddedVoice) => void | Promise<void>
}) {
  const t = useT()
  const input = useRef<HTMLInputElement>(null)
  const dialog = useRef<HTMLDivElement>(null)
  const [online, setOnline] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [added, setAdded] = useState<AddedVoice | null>(null)
  const [selected, setSelected] = useState(false)
  const [text, setText] = useState('Hello! This is my new voice.')
  const [preview, setPreview] = useState('')
  const [testing, setTesting] = useState(false)
  const [status, setStatus] = useState<{ piper_available: boolean; server_configured: boolean } | null>(null)

  useEffect(() => {
    dialog.current?.focus()
    void api.get<{ piper_available: boolean; server_configured: boolean }>('/node/v1/voice/import').then(setStatus).catch(() => {})
    return () => stopLocalVoice()
  }, [])

  const fail = (e: unknown) => setError(e instanceof Error ? e.message : String(e))

  const test = async (voice = added) => {
    if (!voice || !text.trim()) return
    setTesting(true)
    setError('')
    setPreview('')
    let ended=false
    try {
      await playLocalVoice(voice.id, text.trim(), () => { ended=true; setPreview('') })
      if (!ended) setPreview(t('Playing the test phrase with your added voice.'))
    } catch (e) { fail(e) }
    finally { setTesting(false) }
  }

  const choose = async (files: File[]) => {
    if (!files.length) return
    setError('')
    setBusy(true)
    try {
      const piper = files.filter((f) => f.name.toLowerCase().endsWith('.onnx'))
      const configs = files.filter((f) => f.name.toLowerCase().endsWith('.onnx.json'))
      let voice: File | undefined
      let config: File | undefined
      if (piper.length === 1) {
        voice = piper[0]
        const name = voice.name.toLowerCase() + '.json'
        config = configs.find((f) => f.name.toLowerCase() === name)
        if (!config || files.length !== 2) throw new Error(t('Select both files together: the .onnx voice model and its matching .onnx.json file.'))
      } else if (files.length === 1 && status?.server_configured && /\.(bin|pt|pth|safetensors|gguf|wav|mp3|ogg|flac|m4a|opus)$/i.test(files[0].name)) {
        voice = files[0]
      } else {
        throw new Error(t('Select both files together: the .onnx voice model and its matching .onnx.json file.'))
      }
      if (voice.size === 0 || voice.size > 256 * 1024 * 1024) throw new Error(t('Choose a voice file that is not empty and is no larger than 256 MB.'))
      const body = new FormData()
      body.append('voice', voice)
      if (config) body.append('config', config)
      const path = '/node/v1/voice/import'
      const r = await fetch('/api' + path, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'X-Skein-Request': '1', ...await passkeyProofHeaders('POST', path) },
        body,
      })
      const data = await r.json() as AddedVoice & { error?: string }
      if (!r.ok) throw new Error(data.error || t('Could not add that voice.'))
      setAdded(data)
      await onAdded(data)
      setSelected(true)
      // The button below remains available if the browser requires another click to play audio.
    } catch (e) { fail(e) }
    finally { setBusy(false) }
  }

  const retrySelect = async () => {
    if (!added) return
    setBusy(true)
    setError('')
    try { await onAdded(added); setSelected(true) }
    catch (e) { fail(e) }
    finally { setBusy(false) }
  }

  const accept = '.onnx,.onnx.json' + (status?.server_configured ? ',.bin,.pt,.pth,.safetensors,.gguf,.wav,.mp3,.ogg,.flac,.m4a,.opus' : '')

  return createPortal(
    <div className="ml-overlay" data-byov-root>
      <div className="ml-dialog ml-card byov-dialog" role="dialog" aria-modal="true" aria-label={t('Add your own voice')} tabIndex={-1} ref={dialog} data-byov-dialog
        onKeyDown={(e) => { e.stopPropagation(); if (e.key === 'Escape' && !busy) onClose() }}>
        <div className="ml-between">
          <h2>{t('Add your own voice')}</h2>
          <button type="button" className="ml-button" disabled={busy} onClick={onClose}>{added ? t('Done') : t('Cancel')}</button>
        </div>
        {!added && <>
          <p key="intro" className="byov-text">{t('You need a voice model, which is a file that turns text into speech. A Piper voice comes as two files: the voice model (.onnx) and its settings (.onnx.json). Choose both files together.')}</p>
          <p key="formats" className="ml-muted">{t('Supported files')}{piperFormats()}</p>
          <button type="button" key="file" className="ml-button ml-primary byov-option" disabled={busy} onClick={() => input.current?.click()} data-byov-file>
            {t('Use a voice file on this computer…')}
          </button>
          <button type="button" key="online" className="ml-button byov-option" disabled={busy} aria-expanded={online} onClick={() => setOnline((v) => !v)} data-byov-online>
            {t('Get voices online…')}
          </button>
          <input key="input" ref={input} type="file" multiple accept={accept} hidden data-byov-input
            onChange={(e) => { const files = Array.from(e.target.files ?? []); e.target.value = ''; void choose(files) }} />
          {busy && <p key="busy" role="status" className="byov-text">{t('Saving your voice…')}</p>}
          {online && <section key="online-info" className="byov-info" data-byov-online-info>
            <h3>{t('Where to get voices')}</h3>
            <p>{t('Download a voice from the Piper collection on Hugging Face. Open a language folder, then a voice folder, and download both the .onnx file and the file ending in .onnx.json. Then return here and choose the files on this computer.')}</p>
            <a href="https://huggingface.co/rhasspy/piper-voices/tree/main" target="_blank" rel="noreferrer" className="ml-link">{t('Piper voices on Hugging Face')}</a>
            <p>{t('Check the voice’s model card for its license. A plain recording of someone speaking is not a voice model and cannot make new sentences by itself.')}</p>
            {status?.server_configured && <p>{t('Your configured voice server can also receive these files, if that server supports them')}{serverFormats()}</p>}
          </section>}
          {status && !status.piper_available && !status.server_configured && <div key="engine-missing" className="byov-info" data-byov-engine-missing>
            <p>{t('Piper, the program that reads these voice files, was not found on this computer. You can still add a voice now. Install Piper before testing or using it.')}</p>
            <a href="https://github.com/OHF-Voice/piper1-gpl" target="_blank" rel="noreferrer" className="ml-link">{t('Get the Piper speech program')}</a>
          </div>}
        </>}
        {added && <>
          <p role="status" key="added" className="byov-text" data-byov-added>{selected ? t('Voice saved and selected') : t('Voice saved')}: <strong>{added.name}</strong></p>
          {!selected && !busy && <button key="retry" type="button" className="ml-button" onClick={() => void retrySelect()}>{t('Select this voice')}</button>}
          <label key="phrase" className="byov-label">{t('Test phrase')}
            <input className="byov-input" value={text} maxLength={1000} onChange={(e) => setText(e.target.value)} data-byov-text />
          </label>
          <div key="preview-controls" className="ml-row">
            <button type="button" className="ml-button ml-primary" disabled={busy || testing || !text.trim()} onClick={() => void test()} data-byov-test>
              {testing ? t('Generating speech…') : t('Test speak')}
            </button>
            <button type="button" className="ml-button" onClick={() => { stopLocalVoice(); setPreview('') }}>{t('Stop')}</button>
          </div>
          {preview && <p key="preview" role="status" className="byov-text">{preview}</p>}
          <div key="done" className="ml-row ml-end"><button type="button" className="ml-button" disabled={busy} onClick={onClose} data-byov-done>{t('Done')}</button></div>
        </>}
        {error && <p key="error" role="alert" className="ml-error" data-byov-error>{t(error)}</p>}
      </div>
    </div>,
    document.body,
  )
}
