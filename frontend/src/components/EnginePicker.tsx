import { OpenRouterSettings } from './OpenRouterSettings'
import { useCallback, useEffect, useRef, useState } from 'react'
import { CheckCircle2, ChevronDown, ChevronRight, Cpu, Plus, XCircle } from '../lib/icons'
import { useT } from '../lib/i18n'
import {
  discoverEngines,
  EVERYDAY_ENGINE_IDS,
  fetchEngines,
  removeCustomEngine,
  saveCustomEngine,
  saveEngineConfig,
  type EngineInfo,
  type EngineProbe,
  FALLBACK_ENGINES,
} from '../lib/nodeEnginesApi'

export { FALLBACK_ENGINES }

export function isEverydayEngine(id: string): boolean {
  return EVERYDAY_ENGINE_IDS.includes(id)
}

export interface EnginePickerViewProps {
  engines: EngineInfo[]
  selected: string
  probes?: EngineProbe[]
  advancedOpen?: boolean
  dropinProblems?: string[]
  busy?: boolean
  error?: string | null
  compact?: boolean
  editingId?: string | null
  onSelect?: (id: string) => void
  onProbe?: () => void
  onToggleAdvanced?: () => void
  onSaveOverride?: (id: string, endpoint: string) => void
  openRouter?: import('../lib/openrouter').OpenRouterRouting
  onSaveOpenRouter?: (patch: { api_keys?: Record<string, string>; openrouter: import('../lib/openrouter').OpenRouterRouting }) => void
  onSaveCustom?: (input: { id?: string; name: string; endpoint: string; api_path_prefix?: string; notes?: string }) => void
  onEditCustom?: (id: string | null) => void
  onDeleteCustom?: (id: string) => void
  t?: (s: string) => string
}

function StatusBadge({ probe, t }: { probe?: EngineProbe; t: (s: string) => string }) {
  if (!probe) return <span className="text-xs text-text-2" data-engine-status="unknown">{t('Not checked yet')}</span>
  if (probe.reachable) {
    return (
      <span className="inline-flex items-center gap-1 text-xs text-success" data-engine-status="running">
        <CheckCircle2 size={13} /> {t('Running')} · {probe.models.length} {t('models')}
      </span>
    )
  }
  return (
    <span className="inline-flex items-center gap-1 text-xs text-text-2" data-engine-status="stopped">
      <XCircle size={13} /> {probe.error === 'no address set' ? t('No address set') : t('Not running')}
    </span>
  )
}

function OverrideInput({ engine, busy, onSave, t }: { engine: EngineInfo; busy: boolean; onSave?: (id: string, ep: string) => void; t: (s: string) => string }) {
  const [draft, setDraft] = useState(engine.endpoint ?? '')
  useEffect(() => setDraft(engine.endpoint ?? ''), [engine.endpoint])
  return (
    <div className="flex flex-wrap items-center gap-2">
      <input
        value={draft}
        disabled={busy}
        onChange={(ev) => setDraft(ev.target.value)}
        placeholder={engine.default_endpoint || 'http://127.0.0.1:8080'}
        aria-label={`${t('Local address for')} ${engine.name}`}
        data-engine-override={engine.id}
        className="min-w-[14rem] flex-1 rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0 font-mono"
      />
      <button
        type="button"
        disabled={busy}
        onClick={() => onSave?.(engine.id, draft.trim() === engine.default_endpoint ? '' : draft.trim())}
        data-engine-save-override={engine.id}
        className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0 hover:bg-bg-3 disabled:opacity-50"
      >
        {t('Save address')}
      </button>
    </div>
  )
}

function CustomEngineForm({
  initial,
  busy,
  onSave,
  onCancel,
  t,
}: {
  initial?: EngineInfo
  busy: boolean
  onSave?: EnginePickerViewProps['onSaveCustom']
  onCancel?: () => void
  t: (s: string) => string
}) {
  const [name, setName] = useState(initial?.name ?? '')
  const [endpoint, setEndpoint] = useState(initial?.endpoint ?? 'http://127.0.0.1:')
  const [prefix, setPrefix] = useState(initial?.api_path_prefix ?? '/v1')
  const [notes, setNotes] = useState(initial?.notes ?? '')
  return (
    <div className="rounded-lg border border-line bg-bg-2 p-3 space-y-2" data-custom-engine-form={initial ? 'edit' : 'add'}>
      <div className="text-sm font-medium text-text-0">{initial ? t('Edit Custom Engine') : t('Add Custom Engine')}</div>
      <div className="grid gap-2 sm:grid-cols-2">
        <input value={name} onChange={(ev) => setName(ev.target.value)} placeholder={t('Name (for example, My local bridge)')} aria-label={t('Custom engine name')} data-custom-engine-name className="rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0" />
        <input value={endpoint} onChange={(ev) => setEndpoint(ev.target.value)} placeholder="http://127.0.0.1:8080" aria-label={t('Custom engine local address')} data-custom-engine-endpoint className="rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0 font-mono" />
        <input value={prefix} onChange={(ev) => setPrefix(ev.target.value)} placeholder="/v1" aria-label={t('API path prefix')} data-custom-engine-prefix className="rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0 font-mono" />
        <input value={notes} onChange={(ev) => setNotes(ev.target.value)} placeholder={t('Notes (optional)')} aria-label={t('Notes')} data-custom-engine-notes className="rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm text-text-0" />
      </div>
      <p className="text-xs text-text-2">{t('Use a local address on this computer, such as http://127.0.0.1:8080. The API path prefix is /v1 for almost every engine.')}</p>
      <div className="flex gap-2">
        <button
          type="button"
          disabled={busy || !name.trim() || !endpoint.trim()}
          onClick={() => onSave?.({ id: initial?.id, name: name.trim(), endpoint: endpoint.trim(), api_path_prefix: prefix.trim() || '/v1', notes: notes.trim() })}
          data-custom-engine-save
          className="rounded-lg bg-accent px-3 py-1.5 text-xs font-medium text-white hover:opacity-90 disabled:opacity-50"
        >
          {initial ? t('Save changes') : t('Add engine')}
        </button>
        {onCancel && (
          <button type="button" onClick={onCancel} className="rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs text-text-0">
            {t('Cancel')}
          </button>
        )}
      </div>
    </div>
  )
}

export function EnginePickerView({
  engines,
  selected,
  probes,
  advancedOpen = false,
  dropinProblems = [],
  busy = false,
  error = null,
  compact = false,
  editingId = null,
  onSelect,
  onProbe,
  onToggleAdvanced,
  onSaveOverride,
  openRouter,
  onSaveOpenRouter,
  onSaveCustom,
  onEditCustom,
  onDeleteCustom,
  t = (s) => s,
}: EnginePickerViewProps) {
  const probeFor = (id: string) => probes?.find((p) => p.engine === id)
  const everyday = engines.filter((x) => isEverydayEngine(x.id))
  const advanced = engines.filter((x) => !isEverydayEngine(x.id) && !x.source)
  const userDefined = engines.filter((x) => x.source === 'config' || x.source === 'dropin')
  const current = engines.find((x) => x.id === selected)
  const nameOf = (id: string) => engines.find((x) => x.id === id)?.name ?? id
  const sharedNote = (id: string) => {
    const p = probeFor(id)
    if (!p?.shared_with?.length) return null
    return (
      <div className="text-xs text-warning" data-engine-shared={id}>
        {t('Shares its address with')} {p.shared_with.map(nameOf).join(', ')}. {t('A reply there does not prove which one is running.')}
      </div>
    )
  }
  const selectBtn = (x: EngineInfo, small = false) => (
    <button
      type="button"
      disabled={busy || x.id === selected}
      onClick={() => onSelect?.(x.id)}
      data-engine-select-button={x.id}
      data-selected={x.id === selected}
      className={`rounded-lg px-3 py-1.5 text-xs font-medium disabled:opacity-60 data-[selected=true]:disabled:opacity-100 data-[selected=true]:cursor-default data-[selected=true]:border data-[selected=true]:border-success/50 ${x.id === selected ? 'bg-success/20 text-success' : 'bg-accent text-white hover:opacity-90'} ${small ? '' : ''}`}
    >
      {x.id === selected ? t('Selected') : t('Select')}
    </button>
  )

  return (
    <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-engine-picker data-engine-selected={selected}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-base font-semibold text-text-0">
          <Cpu size={18} className="text-accent" />
          {t('Local Inference Engine')}
        </div>
        {onProbe && (
          <button type="button" disabled={busy} onClick={() => onProbe()} data-engine-probe-button className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0 hover:bg-bg-3 disabled:opacity-50">
            {t('Check which engines are running')}
          </button>
        )}
      </div>
      {!compact && (
        <p className="text-sm text-text-2">
          {t('Pick the program that runs your local models. Press Select to use one, then check whether it is running. Engine programs and model weights are installed by you; none are bundled.')}
        </p>
      )}
      {current && (
        <div className="text-sm text-text-1" data-engine-current>
          {t('Currently selected:')} <span className="font-medium text-text-0">{current.name}</span>
          {current.endpoint ? <> · <span className="font-mono text-xs">{current.endpoint}</span></> : <> · {t('no address set yet')}</>}
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2" data-engine-everyday>
        {everyday.map((x) => (
          <div key={x.id} className={`rounded-lg border p-3 space-y-2 ${x.id === selected ? 'border-accent bg-accent/5' : 'border-line bg-bg-2'}`} data-engine-card={x.id}>
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold text-text-0">{x.name}</span>
              {selectBtn(x)}
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-text-2">
              <StatusBadge probe={probeFor(x.id)} t={t} />
              <span className="font-mono">{x.endpoint || x.default_endpoint}</span>
            </div>
            {!compact && <div className="text-xs text-text-2">{t(x.description)}</div>}
            {sharedNote(x.id)}
          </div>
        ))}
      </div>

      <div className="border-t border-line pt-3" data-engine-advanced>
        <button type="button" onClick={() => onToggleAdvanced?.()} aria-expanded={advancedOpen} data-engine-advanced-toggle className="flex items-center gap-1 text-sm font-medium text-text-1 hover:text-text-0">
          {advancedOpen ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
          {t('Advanced / More Engines')}
        </button>
        {advancedOpen && (
          <div className="mt-3 space-y-4" data-engine-advanced-panel>
            <div className="space-y-2">
              {advanced.map((x) => (
                <div key={x.id} className={`rounded-lg border p-3 space-y-2 ${x.id === selected ? 'border-accent bg-accent/5' : 'border-line bg-bg-2'}`} data-engine-card={x.id}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-sm font-medium text-text-0">{x.name}</span>
                    <div className="flex items-center gap-2">
                      <StatusBadge probe={probeFor(x.id)} t={t} />
                      {selectBtn(x, true)}
                    </div>
                  </div>
                  <div className="text-xs text-text-2">{t(x.description)}</div>
                  {sharedNote(x.id)}
                  {x.id !== 'openrouter' && <OverrideInput engine={x} busy={busy} onSave={onSaveOverride} t={t} />}
                  {x.id === 'openrouter' && (
                    <OpenRouterSettings routing={openRouter} apiKeySet={x.api_key_set} busy={busy} onSave={onSaveOpenRouter} t={t} />
                  )}
                </div>
              ))}
            </div>

            <div className="space-y-2">
              <div className="text-xs uppercase tracking-wide text-text-2">{t('Addresses for the everyday engines')}</div>
              {everyday.map((x) => (
                <div key={x.id} className="space-y-1">
                  <div className="text-xs text-text-1">{x.name}</div>
                  <OverrideInput engine={x} busy={busy} onSave={onSaveOverride} t={t} />
                </div>
              ))}
            </div>

            <div className="space-y-2" data-engine-user-defined>
              <div className="text-xs uppercase tracking-wide text-text-2">{t('Your own engines')}</div>
              {userDefined.length === 0 && <p className="text-xs text-text-2">{t('None added yet. Use the form below to add any local engine that speaks the OpenAI-compatible API.')}</p>}
              {userDefined.map((x) =>
                editingId === x.id ? (
                  <CustomEngineForm key={x.id} initial={x} busy={busy} onSave={onSaveCustom} onCancel={() => onEditCustom?.(null)} t={t} />
                ) : (
                  <div key={x.id} className={`rounded-lg border p-3 space-y-2 ${x.id === selected ? 'border-accent bg-accent/5' : 'border-line bg-bg-2'}`} data-engine-card={x.id} data-engine-source={x.source}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-sm font-medium text-text-0">{x.name}</span>
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusBadge probe={probeFor(x.id)} t={t} />
                        {selectBtn(x, true)}
                        {x.source === 'config' && (
                          <>
                            <button type="button" disabled={busy} onClick={() => onEditCustom?.(x.id)} data-custom-engine-edit={x.id} className="rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs text-text-0">{t('Edit')}</button>
                            <button type="button" disabled={busy} onClick={() => onDeleteCustom?.(x.id)} data-custom-engine-delete={x.id} className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-1.5 text-xs text-danger">{t('Delete')}</button>
                          </>
                        )}
                      </div>
                    </div>
                    <div className="text-xs text-text-2 font-mono">{x.endpoint}{x.api_path_prefix ?? '/v1'}</div>
                    {x.notes && <div className="text-xs text-text-2">{t(x.notes)}</div>}
                    {x.source === 'dropin' && <div className="text-xs text-text-2">{t('Added from a drop-in file. Edit or remove it by changing that file.')}</div>}
                  </div>
                ),
              )}
              {dropinProblems.length > 0 && (
                <ul className="text-xs text-warning" data-engine-dropin-problems>
                  {dropinProblems.map((p) => <li key={p}>{t('Skipped drop-in file')}: {p}</li>)}
                </ul>
              )}
              {editingId === null && (
                <CustomEngineForm busy={busy} onSave={onSaveCustom} t={t} />
              )}
              <p className="text-xs text-text-2 inline-flex items-center gap-1"><Plus size={12} /> {t('Developers can also drop a small JSON file into the engines/custom folder; see the custom engines guide.')}</p>
            </div>
          </div>
        )}
      </div>

      {error && (
        <div role="alert" className="text-xs text-danger" data-engine-error>
          {error}
        </div>
      )}
    </section>
  )
}

export interface EnginePickerProps {
  compact?: boolean
  initialAdvanced?: boolean
  onEngineChange?: (engine: EngineInfo) => void
}

export default function EnginePicker({ compact = false, onEngineChange, initialAdvanced = false }: EnginePickerProps) {
  const t = useT()
  const [engines, setEngines] = useState<EngineInfo[]>(FALLBACK_ENGINES)
  const [selected, setSelected] = useState('llama.cpp')
  const [probes, setProbes] = useState<EngineProbe[] | undefined>(undefined)
  const [problems, setProblems] = useState<string[]>([])
  const [advancedOpen, setAdvancedOpen] = useState(initialAdvanced)
  const [editingId, setEditingId] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [openRouter, setOpenRouter] = useState<import('../lib/openrouter').OpenRouterRouting | undefined>(undefined)
  const changeRef = useRef(onEngineChange)
  changeRef.current = onEngineChange

  const apply = useCallback((res: { engines?: EngineInfo[]; selected: string; dropin_problems?: string[]; config?: { openrouter?: import('../lib/openrouter').OpenRouterRouting } }) => {
    if (res.config) setOpenRouter(res.config.openrouter)
    const safe = res.engines && res.engines.length > 0 ? res.engines : FALLBACK_ENGINES
    setEngines(safe)
    setSelected(res.selected)
    if (res.dropin_problems) setProblems(res.dropin_problems)
    const cur = safe.find((x) => x.id === res.selected)
    if (cur) {
      changeRef.current?.(cur)
      if (!isEverydayEngine(cur.id)) setAdvancedOpen(true)
    }
  }, [])

  const probe = useCallback(async () => {
    try {
      const res = await discoverEngines()
      setProbes(res.probes ?? [])
    } catch {
      /* status badges simply stay "Not checked yet" */
    }
  }, [])

  useEffect(() => {
    void (async () => {
      try {
        apply(await fetchEngines())
      } catch (err) {
        setError(err instanceof Error ? err.message : String(err))
      }
      await probe()
    })()
  }, [apply, probe])

  const run = async (fn: () => Promise<{ engines?: EngineInfo[]; selected: string; dropin_problems?: string[] } | void>) => {
    setBusy(true)
    setError(null)
    try {
      const res = await fn()
      if (res) apply(res)
      await probe()
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <EnginePickerView
      engines={engines}
      selected={selected}
      probes={probes}
      advancedOpen={advancedOpen}
      dropinProblems={problems}
      busy={busy}
      error={error}
      compact={compact}
      editingId={editingId}
      onSelect={(id) => void run(() => saveEngineConfig({ selected: id }))}
      onProbe={() => void run(async () => undefined)}
      onToggleAdvanced={() => setAdvancedOpen((v) => !v)}
      onSaveOverride={(id, endpoint) => void run(() => saveEngineConfig({ endpoints: { [id]: endpoint } }))}
      openRouter={openRouter}
      onSaveOpenRouter={(patch) => void run(() => saveEngineConfig(patch))}
      onSaveCustom={(input) =>
        void run(async () => {
          const res = await saveCustomEngine(input)
          setEditingId(null)
          return res
        })
      }
      onEditCustom={setEditingId}
      onDeleteCustom={(id) => void run(() => removeCustomEngine(id))}
      t={t}
    />
  )
}
