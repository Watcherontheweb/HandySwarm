import { useEffect, useRef, useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { approveModelDownload, modelButton, modelPrimaryButton, type PreparedModelDownload } from '../lib/modelDownloadsApi'

const base = '/node/v1/setup/cloud/'
const field = 'mt-1 block w-full rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0 disabled:opacity-50'
const primary = modelPrimaryButton + ' px-3 py-2 disabled:opacity-50'
const button = modelButton + ' px-3 py-2 disabled:opacity-50'
const message = (e: unknown) => e instanceof Error ? e.message : String(e)

interface Pending {
  id: string
  tool: string
  summary: string
  stage: string
  download?: PreparedModelDownload
  file?: string
}
interface State {
  providers: { id: string; name: string; endpoint: string }[]
  connected: boolean
  provider?: string
  endpoint?: string
  model?: string
  member?: boolean
  finished?: string
  storage?: string
  events: { role: string; text: string }[] | null
  pending: Pending | null
  local_models?: { id: string; model: string; machine: string }[]
  lead?: { engine_id: string; model: string }
  notice?: string
  busy?: boolean
}

const toolLabels: Record<string, string> = {
  detect_hardware: 'Hardware detection',
  scan_existing: 'Scan for existing models and engines',
  recommend_setup: 'Recommendations for this computer',
  installation_status: 'Installation status',
  find_computers: 'Computers on the local network',
}

export function StartChoice({ onDone }: { onDone: () => void }) {
  const t = useT()
  const [choice, setChoice] = useState<'' | 'cloud'>('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [st, setSt] = useState<State | null>(null)

  useEffect(() => {
    let live = true
    api.get<State>(base + 'status').then((s) => {
      if (!live) return
      setSt(s)
      if (s.connected && !s.finished) setChoice('cloud')
      else if (s.connected && s.finished) onDone()
    }).catch(() => undefined)
    return () => { live = false }
    // Check once when the first-run choice opens.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  if (choice === 'cloud') return <CloudSetup onDone={onDone} onBack={() => setChoice('')} />

  const local = async () => {
    setBusy(true); setError('')
    try {
      if (st?.connected) await api.post(base + 'discard', {})
      onDone()
    } catch (e) { setError(message(e)); setBusy(false) }
  }
  return (
    <div className="space-y-4" data-start-choice>
      <h2 className="text-lg font-bold">{t('How do you want to set up your swarm?')}</h2>
      <button type="button" disabled={busy} className="w-full rounded-xl border border-line bg-bg-0 p-4 text-left hover:border-accent" onClick={() => setChoice('cloud')} data-start-cloud>
        <span className="block font-semibold">{t('Start with a cloud AI I already use')}</span>
        <span className="mt-1 block text-sm text-text-1">{t('Connect your cloud AI and let it help you set up engines, models and other computers.')}</span>
      </button>
      <button type="button" disabled={busy} className="w-full rounded-xl border border-line bg-bg-0 p-4 text-left hover:border-accent" onClick={() => void local()} data-start-local>
        <span className="block font-semibold">{t('Start local')}</span>
        <span className="mt-1 block text-sm text-text-1">{t('Set up AI on your own computers without connecting a cloud AI.')}</span>
      </button>
      {error && <p role="alert" className="text-sm text-danger">{error}</p>}
    </div>
  )
}

function PrivacyNotice({ endpoint, storage }: { endpoint?: string; storage?: string }) {
  const t = useT()
  return (
    <div className="rounded-lg border border-line bg-bg-0 p-3 text-xs text-text-1 space-y-1" data-cloud-privacy>
      <p className="font-semibold text-text-0">{t('What is sent to the cloud')}</p>
      <p>{t('HandySwarm connects directly to the provider you choose and sends it your API key to sign in. The first test sends only a short request to check the connection.')}</p>
      <p>{t('During setup, the provider receives your chat messages, a hardware summary (operating system, processor count, memory and graphics), the names of model files and engines found on this computer, model sizes and installation status, and the names of computers on your local network.')}</p>
      <p>{t('File contents are never sent unless you review a file and approve sending it. Pairing codes are not sent to the cloud.')}</p>
      {endpoint && <p className="break-all">{t('Destination')}: {endpoint}</p>}
      {storage && <p>{t(storage)}</p>}
    </div>
  )
}

function Approval({ p, busy, run, setSt }: {
  p: Pending
  busy: boolean
  run: (fn: () => Promise<void>) => Promise<void>
  setSt: (s: State) => void
}) {
  const t = useT()
  const [code, setCode] = useState('')
  const [downloadError, setDownloadError] = useState('')
  const decide = (approve: boolean) => run(async () => {
    const s = await api.post<State>(base + 'decision', { id: p.id, approve, ...(p.tool === 'pair_computer' && approve ? { pair_code: code } : {}) })
    setCode('')
    setSt(s)
  })
  return (
    <div className="rounded-xl border border-accent bg-bg-0 p-3 space-y-2" data-cloud-approval={p.tool}>
      <p className="text-xs font-semibold text-text-2">{t('Permissions: your approval is required')}</p>
      <p className="text-sm font-semibold break-words">{p.summary}</p>
      {p.stage === 'approval' ? (
        <>
          {p.tool === 'pair_computer' && (
            <label className="block text-xs text-text-1">{t('Pairing code from the other computer (stays on your network)')}
              <input type="password" className={field} value={code} onChange={(e) => setCode(e.target.value)} autoComplete="off" data-cloud-pair-code />
            </label>
          )}
          {p.tool === 'download_model' && <p className="text-xs text-text-1">{t('A new model download also requires your passkey.')}</p>}
          <div className="flex flex-wrap gap-2">
            <button type="button" className={primary} disabled={busy || (p.tool === 'pair_computer' && !code.trim())} onClick={() => void decide(true)} data-cloud-approve>{t('Approve this action')}</button>
            <button type="button" className={button} disabled={busy} onClick={() => void decide(false)} data-cloud-decline>{t('Decline')}</button>
          </div>
        </>
      ) : (
        <>
          <p className="text-sm break-all">{t('File')}: {p.file}</p>
          {downloadError && <p role="alert" className="text-xs text-danger">{downloadError}</p>}
          <div className="flex flex-wrap gap-2">
            <button type="button" className={primary} disabled={busy || !p.download} onClick={() => void run(async () => {
              setDownloadError('')
              try {
                await approveModelDownload(p.download!)
              } catch (e) {
                setDownloadError(message(e))
                return
              }
              setSt(await api.post<State>(base + 'download-result', { id: p.id }))
            })} data-cloud-passkey-download>{t('Confirm download with passkey')}</button>
            <button type="button" className={button} disabled={busy} onClick={() => void run(async () => {
              setSt(await api.post<State>(base + 'download-result', { id: p.id, error: downloadError }))
            })}>{t('Check download or cancel')}</button>
          </div>
        </>
      )}
      <p className="text-xs text-text-2">{t('This approval applies only to this action. You can turn off AI changes on the Permissions page.')}</p>
    </div>
  )
}

export function CloudSetupPermissions() {
  const t = useT()
  const [st, setSt] = useState<State | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [open, setOpen] = useState(false)
  useEffect(() => {
    let live = true
    api.get<State>(base + 'status').then((s) => { if (live) setSt(s) }).catch(() => undefined)
    return () => { live = false }
  }, [open])
  const run = async (fn: () => Promise<void>) => {
    setBusy(true); setError('')
    try { await fn() } catch (e) { setError(message(e)) } finally { setBusy(false) }
  }
  if (!st?.connected) return null
  return (
    <section className="mt-4 rounded-xl border border-line bg-bg-1 p-4 space-y-3" data-cloud-permissions>
      <h2 className="text-base font-semibold">{t('Setup assistant')}</h2>
      <p className="text-sm text-text-1 break-all">{st.model} — {st.endpoint}</p>
      {open ? (
        <CloudSetup onDone={() => setOpen(false)} onBack={() => setOpen(false)} />
      ) : (
        <>
          {st.pending && <Approval key={st.pending.id} p={st.pending} busy={busy} run={run} setSt={setSt} />}
          <div className="flex flex-wrap gap-2">
            {!st.finished && <button type="button" className={button} onClick={() => setOpen(true)}>{t('Resume setup')}</button>}
            <button type="button" className={button} disabled={busy} onClick={() => void run(async () => { setSt(await api.post<State>(base + 'discard', {})) })}>{t('Remove cloud connection')}</button>
          </div>
        </>
      )}
      {error && <p role="alert" className="text-sm text-danger">{error}</p>}
    </section>
  )
}

export default function CloudSetup({ onDone, onBack }: { onDone: () => void; onBack: () => void }) {
  const t = useT()
  const [st, setSt] = useState<State | null>(null)
  const [provider, setProvider] = useState('')
  const [endpoint, setEndpoint] = useState('')
  const [key, setKey] = useState('')
  const [model, setModel] = useState('')
  const [models, setModels] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [draft, setDraft] = useState('')
  const [finishing, setFinishing] = useState(false)
  const [finishChoice, setFinishChoice] = useState<'' | 'keep' | 'local'>('')
  const [localID, setLocalID] = useState('')
  const [file, setFile] = useState<{ name: string; content: string } | null>(null)
  const end = useRef<HTMLDivElement>(null)

  useEffect(() => {
    let live = true
    api.get<State>(base + 'status').then((s) => { if (live) setSt(s) }).catch((e) => { if (live) setError(message(e)) })
    return () => { live = false }
  }, [])

  useEffect(() => {
    if (st?.events?.length) end.current?.scrollIntoView({ block: 'nearest' })
  }, [st?.events?.length, st?.pending?.id])

  const run = async (fn: () => Promise<void>) => {
    setBusy(true); setError('')
    try {
      await fn()
    } catch (e) {
      setError(message(e))
      try { setSt(await api.get<State>(base + 'status')) } catch { /* keep the current view */ }
    } finally {
      setBusy(false)
    }
  }
  const connection = { provider, endpoint: provider === 'custom' ? endpoint.trim() : '', api_key: key }
  const selected = st?.providers?.find((p) => p.id === provider)
  const ready = !!provider && (provider !== 'custom' || !!endpoint.trim()) && (!!key.trim() || provider === 'custom')

  if (!st) return (
    <div className="space-y-3">
      {error ? <p role="alert" className="text-sm text-danger">{error}</p> : <p className="text-sm">{t('Loading…')}</p>}
      <button type="button" className={button} onClick={onBack}>{t('Back')}</button>
    </div>
  )

  if (!st.connected) return (
    <div className="space-y-3" data-cloud-connect>
      <h2 className="text-lg font-bold">{t('Connect your cloud AI')}</h2>
      <fieldset className="space-y-2" disabled={busy}>
        <legend className="text-sm font-semibold">{t('Provider')}</legend>
        {st.providers.map((p) => (
          <label key={p.id} className="flex items-center gap-2 text-sm">
            <input type="radio" name="cloud-provider" value={p.id} checked={provider === p.id} onChange={() => { setProvider(p.id); setModels([]); setModel('') }} data-cloud-provider={p.id} />
            {p.id === 'custom' ? t('OpenAI-compatible endpoint') : p.name}
          </label>
        ))}
      </fieldset>
      {provider === 'custom' && (
        <label className="block text-sm">{t('Endpoint address')}
          <input className={field} value={endpoint} disabled={busy} placeholder="https://example.com/v1" onChange={(e) => { setEndpoint(e.target.value); setModels([]); setModel('') }} data-cloud-endpoint />
        </label>
      )}
      <label className="block text-sm">{t('API key')}
        <input className={field} type="password" autoComplete="new-password" spellCheck={false} value={key} disabled={busy} onChange={(e) => setKey(e.target.value)} data-cloud-key />
      </label>
      {models.length > 0 && (
        <label className="block text-sm">{t('Available models')}
          <select className={field} value={models.includes(model) ? model : ''} disabled={busy} onChange={(e) => setModel(e.target.value)} data-cloud-model-list>
            <option value="">{t('Choose a model')}</option>
            {models.map((m) => <option key={m} value={m}>{m}</option>)}
          </select>
        </label>
      )}
      <div className="flex items-end gap-2">
        <label className="block flex-1 text-sm">{t('Model name')}
          <input className={field} value={model} disabled={busy} onChange={(e) => setModel(e.target.value)} data-cloud-model />
        </label>
        <button type="button" className={button} disabled={busy || !ready} onClick={() => void run(async () => {
          const r = await api.post<{ models: string[] | null }>(base + 'models', connection)
          setModels(r.models ?? [])
          if (!r.models?.length) setError(t('The provider listed no models. Enter a model name yourself.'))
        })} data-cloud-load-models>{t('Load models')}</button>
      </div>
      <p className="text-xs text-text-1">{t('Choose a model that supports tool calls. Your provider may charge for these requests.')}</p>
      <PrivacyNotice endpoint={provider === 'custom' ? endpoint.trim() : selected?.endpoint} storage={st.storage} />
      {error && <p role="alert" className="text-sm text-danger">{error}</p>}
      {st.notice && <p role="alert" className="text-sm text-danger">{st.notice}</p>}
      <div className="flex flex-wrap gap-2">
        <button type="button" className={primary} disabled={busy || !ready || !model.trim()} data-cloud-test onClick={() => void run(async () => {
          const s = await api.post<State>(base + 'connect', { ...connection, model: model.trim() })
          setKey('')
          setSt(s)
        })}>{busy ? t('Working…') : t('Test connection and save key')}</button>
        <button type="button" className={button} disabled={busy} onClick={() => { setKey(''); onBack() }}>{t('Back')}</button>
      </div>
    </div>
  )

  const events = st.events ?? []
  const locked = busy || !!st.pending
  const send = (text: string) => {
    if (!text.trim() || locked) return
    void run(async () => {
      const s = await api.post<State>(base + 'message', { message: text })
      setDraft('')
      setSt(s)
    })
  }
  return (
    <div className="space-y-3" data-cloud-chat>
      <div>
        <h2 className="text-lg font-bold">{t('Setup assistant')}</h2>
        <p className="text-xs text-text-1 break-all" data-cloud-tested>{t('Connection test succeeded')}: {st.model} — {st.endpoint}</p>
      </div>
      <details open={events.length === 0}>
        <summary className="cursor-pointer text-xs text-text-1">{t('Privacy and data sent to the cloud')}</summary>
        <PrivacyNotice endpoint={st.endpoint} storage={st.storage} />
      </details>
      <div className="max-h-72 overflow-y-auto space-y-2 rounded-lg border border-line bg-bg-0 p-3" data-cloud-events aria-live="polite">
        {events.length === 0 && <button type="button" className={primary} disabled={locked} data-cloud-begin onClick={() => send('Help me set up HandySwarm on this computer. Detect my hardware, check for existing models and engines, and recommend what to use.')}>{t('Inspect this computer and recommend a setup')}</button>}
        {events.map((e, i) => (
          <div key={i} className={e.role === 'error' ? 'text-xs text-danger whitespace-pre-wrap break-words' : e.role === 'tool' ? 'text-xs text-text-2 whitespace-pre-wrap break-words' : 'text-sm whitespace-pre-wrap break-words'}>
            {e.role === 'user' && <span className="font-semibold">{t('You')}: </span>}
            {e.role === 'tool' && toolLabels[e.text] ? t(toolLabels[e.text]) : e.text}
          </div>
        ))}
        {busy && <p className="text-xs text-text-2">{t('Working…')}</p>}
        <div ref={end} />
      </div>
      {st.pending && <Approval key={st.pending.id} p={st.pending} busy={busy} run={run} setSt={setSt} />}
      <form className="flex gap-2" onSubmit={(e) => { e.preventDefault(); send(draft) }}>
        <input className={field + ' !mt-0 flex-1'} aria-label={t('Message to the Setup assistant')} placeholder={t('Message to the Setup assistant')} value={draft} disabled={locked} onChange={(e) => setDraft(e.target.value)} data-cloud-message />
        <button type="submit" className={primary} disabled={locked || !draft.trim()} data-cloud-send>{t('Send')}</button>
      </form>
      <label className="block text-xs text-text-1">{t('Share a text file with the cloud AI (optional)')}
        <input type="file" className="mt-1 block w-full text-xs" disabled={locked} accept=".txt,.md,.json,.yaml,.yml,.toml,.log,.sh,.bat,.ps1,text/plain" data-cloud-file onChange={(e) => {
          const f = e.target.files?.[0]
          e.target.value = ''
          if (!f) return
          if (f.size === 0 || f.size > 32768) { setError(t('Choose a text file no larger than 32 KB.')); return }
          void f.text().then((content) => setFile({ name: f.name, content })).catch((err) => setError(message(err)))
        }} />
      </label>
      {file && (
        <div className="rounded-lg border border-accent p-3 space-y-2" data-cloud-file-approval>
          <p className="text-sm font-semibold break-all">{t('Send the contents of this file to the cloud?')} {file.name}</p>
          <pre className="max-h-40 overflow-auto whitespace-pre-wrap break-words text-xs bg-bg-0 p-2">{file.content}</pre>
          <div className="flex gap-2">
            <button type="button" className={primary} disabled={locked} data-cloud-file-approve onClick={() => void run(async () => {
              const s = await api.post<State>(base + 'share', { approve: true, file_name: file.name, content: file.content })
              setFile(null); setSt(s)
            })}>{t('Approve and send file')}</button>
            <button type="button" className={button} disabled={busy} onClick={() => setFile(null)}>{t('Decline')}</button>
          </div>
        </div>
      )}
      {(error || st.notice) && <p role="alert" className="text-sm text-danger">{error || st.notice}</p>}
      {!finishing ? (
        <div className="flex flex-wrap items-center justify-between gap-2">
          <button type="button" className={primary} disabled={locked} data-cloud-finish onClick={() => void run(async () => {
            setSt(await api.get<State>(base + 'status'))
            setFinishChoice(''); setLocalID(''); setFinishing(true)
          })}>{t('Finish and choose routing')}</button>
          <button type="button" className="text-xs text-text-1 underline" disabled={busy} onClick={() => void run(async () => {
            await api.post(base + 'discard', {})
            onBack()
          })}>{t('Remove cloud connection and go back')}</button>
        </div>
      ) : (
        <div className="rounded-xl border border-line p-3 space-y-3" data-cloud-routing>
          <h3 className="font-semibold">{t('How should your swarm continue?')}</h3>
          <label className="flex gap-2 text-sm">
            <input type="radio" name="cloud-finish" checked={finishChoice === 'keep'} onChange={() => setFinishChoice('keep')} data-cloud-keep />
            <span><span className="block font-semibold">{t('Keep the cloud model as a swarm member')}</span>
              <span className="block text-xs text-text-1">{t('The key stays encrypted and the model is available in Swarm chat. If a local lead model is running, it stays the lead. Otherwise, the cloud model becomes the lead.')}</span></span>
          </label>
          <label className="flex gap-2 text-sm">
            <input type="radio" name="cloud-finish" checked={finishChoice === 'local'} onChange={() => setFinishChoice('local')} data-cloud-local />
            <span><span className="block font-semibold">{t('Hand routing over to a local lead model')}</span>
              <span className="block text-xs text-text-1">{t('The saved cloud API key is deleted.')}</span></span>
          </label>
          {finishChoice === 'local' && (
            <label className="block text-sm">{t('Local lead model')}
              <select className={field} value={localID} onChange={(e) => setLocalID(e.target.value)} data-cloud-local-model>
                <option value="">{t('Choose a model')}</option>
                {(st.local_models ?? []).map((m) => <option key={m.id} value={m.id}>{m.model} — {m.machine === 'this computer' ? t('This computer') : m.machine}</option>)}
              </select>
              {(st.local_models ?? []).length === 0 && <span className="mt-1 block text-xs text-text-1">{t('No local model is running. Go back to the chat and ask the Setup assistant to start one.')}</span>}
            </label>
          )}
          <div className="flex gap-2">
            <button type="button" className={primary} disabled={busy || !finishChoice || (finishChoice === 'local' && !localID)} data-cloud-routing-confirm onClick={() => void run(async () => {
              await api.post<State>(base + 'finish', { choice: finishChoice, id: localID })
              onDone()
            })}>{t('Confirm and finish')}</button>
            <button type="button" className={button} disabled={busy} onClick={() => setFinishing(false)}>{t('Back')}</button>
          </div>
        </div>
      )}
    </div>
  )
}
