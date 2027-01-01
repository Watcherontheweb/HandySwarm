import { useRef, useState } from 'react'
import { useT } from '../lib/i18n'
import type { FoundModelServer } from './ModelQuickSetup'

export default function ModelServerKey({ server, busy, onCheck }: {
  server: FoundModelServer
  busy: boolean
  onCheck: (key: string, useStartupKey: boolean) => void
}) {
  const t = useT()
  const [key, setKey] = useState('')
  const [fileNote, setFileNote] = useState<string | null>(null)
  const fileRef = useRef<HTMLInputElement | null>(null)
  // Reads a key file the user picks and uses its first key line, trimmed. The key is not logged.
  const readKeyFile = async (file: File | undefined) => {
    if (!file) return
    const text = (await file.text()).replace(/^\uFEFF/, '')
    const line = text.split(/\r?\n/).map((l) => l.trim()).find((l) => l && !l.startsWith('#')) ?? ''
    if (!line) {
      setFileNote(t('That file does not contain a key. Enter the key manually.'))
      return
    }
    setFileNote(null)
    setKey(line)
    onCheck(line, false)
  }
  return (
    <div style={{ flexBasis: '100%' }} className="space-y-2" data-model-needs-key>
      {server.needs_key && <p className="text-sm text-text-1" data-model-needs-key-ask>{t('This model server needs its API key. Enter the key, or choose the key file saved next to the server.')}</p>}
      {server.startup_key_file && (
        <p className="text-sm text-text-1" style={{ overflowWrap: 'anywhere' }} data-model-startup-key-file>
          {server.has_startup_key
            ? t('Key file: {path}', { path: server.startup_key_file })
            : t('Could not read a key from {path}. Enter the key manually.', { path: server.startup_key_file })}
        </p>
      )}
      <form className="flex flex-wrap gap-2" onSubmit={(e) => { e.preventDefault(); if (key.trim()) onCheck(key.trim(), false) }}>
        <input
          type="password"
          autoComplete="off"
          className="rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-sm text-text-0"
          aria-label={t('Server key')}
          placeholder={t('Server key')}
          value={key}
          disabled={busy}
          onChange={(e) => setKey(e.target.value)}
          data-model-key
        />
        <button type="submit" className="rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0 disabled:opacity-60" disabled={busy || !key.trim()} data-model-key-check>{t('List models')}</button>
        <input ref={fileRef} type="file" className="hidden" data-model-key-file-input onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ''; void readKeyFile(f) }} />
        <button type="button" className="rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0 disabled:opacity-60" disabled={busy} onClick={() => fileRef.current?.click()} data-model-key-file>
          {t('Choose key file…')}
        </button>
        {server.has_startup_key && (
          <button type="button" className="rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0 disabled:opacity-60" disabled={busy} onClick={() => onCheck('', true)} data-model-startup-key>
            {t('Use the key this server was started with')}
          </button>
        )}
      </form>
      {fileNote && <p className="text-xs text-text-2" data-model-key-file-note>{fileNote}</p>}
    </div>
  )
}
