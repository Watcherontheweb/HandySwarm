import { readableMessage } from '../lib/displayLabels'
import { useCallback, useEffect, useState } from 'react'
import { Brain, CheckCircle2, ChevronDown, ChevronRight, XCircle } from '../lib/icons'
import Toggle from './Toggle'
import { useT } from '../lib/i18n'
import {
  fetchMemoryConfig,
  saveMemoryConfig,
  testHonchoConnection,
  type MemoryBackend,
  type MemoryConfigResponse,
  type MemoryState,
} from '../lib/nodeMemoryApi'

export interface MemoryPanelViewProps {
  config: MemoryConfigResponse | null
  state?: MemoryState
  stateDetail?: string
  advancedOpen?: boolean
  busy?: boolean
  error?: string | null
  notice?: string | null
  onChoose?: (b: MemoryBackend) => void
  onTest?: () => void
  onToggleAdvanced?: () => void
  t?: (s: string) => string
}

export function MemoryBadge({ state, detail, t }: { state?: MemoryState; detail?: string; t: (s: string) => string }) {
  if (!state || state === 'builtin') {
    return <span className="inline-flex items-center gap-1 text-xs text-text-2" data-memory-status={state ?? 'builtin'}><Brain size={13} /> {t('Built-in memory')}</span>
  }
  if (state === 'connected') {
    return <span className="inline-flex items-center gap-1 text-xs text-success" data-memory-status="connected"><CheckCircle2 size={13} /> {t('Connected')}{detail ? ' · ' + detail : ''}</span>
  }
  if (state === 'fallback') {
    return <span className="inline-flex items-center gap-1 text-xs text-warning" data-memory-status="fallback"><XCircle size={13} /> {t('Honcho offline — using built-in memory')}{detail ? ' · ' + detail : ''}</span>
  }
  return <span className="inline-flex items-center gap-1 text-xs text-danger" data-memory-status="offline"><XCircle size={13} /> {t('Honcho offline')}{detail ? ' · ' + detail : ''}</span>
}

export function MemoryPanelView(p: MemoryPanelViewProps) {
  const t = p.t ?? ((s: string) => s)
  const backend = p.config?.backend ?? 'builtin'
  const choice = (id: MemoryBackend, title: string, desc: string) => (
    <button
      type="button"
      disabled={p.busy}
      aria-pressed={backend === id}
      data-memory-choice={id}
      onClick={() => p.onChoose?.(id)}
      className={'flex-1 min-w-[14rem] rounded-xl border p-4 text-left transition ' + (backend === id ? 'border-accent bg-accent/10' : 'border-line bg-bg-2 hover:bg-bg-3')}
    >
      <div className="text-sm font-semibold text-text-0">{title}</div>
      <div className="mt-1 text-xs text-text-2">{desc}</div>
    </button>
  )
  return (
    <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-memory-panel>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-base font-semibold text-text-0">
          <Brain size={18} className="text-accent" />
          {t('Memory')}
        </div>
        <MemoryBadge state={p.state} detail={p.stateDetail} t={t} />
      </div>
      <p className="text-xs text-text-2">
        {t('Choose where long-term memory lives. Built-in memory stays on this computer. External Honcho is optional: you run your own Honcho server separately, and HandySwarm includes no Honcho code.')}
      </p>
      <div className="flex flex-wrap gap-3">
        {choice('builtin', t('Built-in Memory (Default — SQLite)'), t('Lean, private memory stored by HandySwarm itself.'))}
        {choice('honcho_external', t('External Honcho Server (Optional)'), t('Connect a Honcho server you host on this computer or your home network.'))}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={p.busy}
          onClick={() => p.onTest?.()}
          data-memory-test
          className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0 hover:bg-bg-3 disabled:opacity-50"
        >
          {t('Test Connection')}
        </button>
        <button
          type="button"
          onClick={() => p.onToggleAdvanced?.()}
          aria-expanded={!!p.advancedOpen}
          data-memory-advanced-toggle
          className="inline-flex items-center gap-1 rounded-lg px-2 py-1.5 text-xs text-text-1 hover:bg-bg-3"
        >
          {p.advancedOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
          {t('Advanced / Connection Settings')}
        </button>
      </div>
      {p.notice && <div className="text-xs text-success" data-memory-notice>{p.notice}</div>}
      {p.error && <div className="text-xs text-danger" data-memory-error>{readableMessage(p.error)}</div>}
    </section>
  )
}

export default function MemoryPanel() {
  const t = useT()
  const [config, setConfig] = useState<MemoryConfigResponse | null>(null)
  const [state, setState] = useState<MemoryState | undefined>()
  const [detail, setDetail] = useState<string | undefined>()
  const [advanced, setAdvanced] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [endpoint, setEndpoint] = useState('http://127.0.0.1:8000')
  const [workspace, setWorkspace] = useState('skeinworks')
  const [apiKey, setApiKey] = useState('')
  const [fallback, setFallback] = useState(true)
  const [timeoutMs, setTimeoutMs] = useState(1500)

  const apply = useCallback((c: MemoryConfigResponse) => {
    setConfig(c)
    setEndpoint(c.honcho.endpoint)
    setWorkspace(c.honcho.workspace_id)
    setFallback(c.honcho.fallback_to_builtin)
    setTimeoutMs(c.honcho.timeout_ms)
    if (c.status) {
      setState(c.status.state)
      setDetail(c.status.probe?.error)
    }
  }, [])

  useEffect(() => {
    fetchMemoryConfig().then(apply).catch((e) => setError(e instanceof Error ? e.message : String(e)))
  }, [apply])

  const run = async (fn: () => Promise<void>) => {
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      await fn()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const choose = (b: MemoryBackend) => run(async () => {
    apply(await saveMemoryConfig({ backend: b }))
    setNotice(b === 'builtin' ? t('Using built-in memory.') : t('Using your external Honcho server.'))
  })

  const test = () => run(async () => {
    const res = await testHonchoConnection({ endpoint: endpoint.trim(), ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}) })
    setState(res.state)
    setDetail(res.probe.reachable ? res.probe.latency_ms + ' ms' : res.probe.error)
  })

  const saveAdvanced = () => run(async () => {
    const c = await saveMemoryConfig({
      honcho: {
        endpoint: endpoint.trim(),
        workspace_id: workspace.trim(),
        fallback_to_builtin: fallback,
        timeout_ms: Number(timeoutMs) || 1500,
        ...(apiKey.trim() ? { api_key: apiKey.trim() } : {}),
      },
    })
    setApiKey('')
    apply(c)
    setNotice(t('Connection settings saved.'))
  })

  const clearKey = () => run(async () => {
    apply(await saveMemoryConfig({ honcho: { clear_api_key: true } }))
    setApiKey('')
    setNotice(t('Saved API key cleared.'))
  })

  return (
    <div className="space-y-0">
      <MemoryPanelView
        config={config}
        state={state}
        stateDetail={detail}
        advancedOpen={advanced}
        busy={busy}
        error={error}
        notice={notice}
        onChoose={(b) => void choose(b)}
        onTest={() => void test()}
        onToggleAdvanced={() => setAdvanced((v) => !v)}
        t={t}
      />
      {advanced && (
        <div className="mt-3 rounded-xl border border-line bg-bg-1 p-5 space-y-3" data-memory-advanced>
          <label className="block text-xs text-text-1">
            {t('Local or home-network Honcho address')}
            <input value={endpoint} disabled={busy} onChange={(e) => setEndpoint(e.target.value)} data-memory-endpoint
              placeholder="http://127.0.0.1:8000" className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-mono text-text-0" />
          </label>
          <label className="block text-xs text-text-1">
            {t('Workspace ID')}
            <input value={workspace} disabled={busy} onChange={(e) => setWorkspace(e.target.value)} data-memory-workspace
              className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-mono text-text-0" />
          </label>
          <label className="block text-xs text-text-1">
            {t('API key (optional)')} {config?.honcho.api_key_set ? '· ' + t('a key is saved') : ''}
            <input type="password" value={apiKey} disabled={busy} onChange={(e) => setApiKey(e.target.value)} data-memory-api-key autoComplete="new-password"
              placeholder={config?.honcho.api_key_set ? t('Leave blank to keep the saved key') : t('Only needed if your Honcho server requires one')}
              className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
          </label>
          <label className="block text-xs text-text-1">
            {t('Timeout (milliseconds)')}
            <input type="number" min={100} max={10000} value={timeoutMs} disabled={busy} onChange={(e) => setTimeoutMs(Number(e.target.value))} data-memory-timeout
              className="mt-1 w-40 rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
          </label>
          <div className="flex items-center gap-3 text-xs text-text-1">
            <Toggle checked={fallback} disabled={busy} onChange={setFallback} label={t('Fall back to built-in memory if Honcho is offline')} />
            <span>{t('Fall back to built-in memory if Honcho is offline')}</span>
          </div>
          <div className="flex flex-wrap gap-2">
            <button type="button" disabled={busy} onClick={() => void saveAdvanced()} data-memory-save
              className="rounded-lg bg-accent px-3 py-1.5 text-xs text-white disabled:opacity-50">{t('Save connection settings')}</button>
            {config?.honcho.api_key_set && (
              <button type="button" disabled={busy} onClick={() => void clearKey()} data-memory-clear-key
                className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0 hover:bg-bg-3 disabled:opacity-50">{t('Clear Key')}</button>
            )}
          </div>
          <p className="text-xs text-text-2">{t('Only http:// addresses on this computer or a private home-network address are accepted. The API key is stored privately on this node and is never shown again.')}</p>
        </div>
      )}
    </div>
  )
}
