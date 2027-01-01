import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useT } from '../lib/i18n'
import { api } from '../lib/api'
import { Link } from '../lib/router'

export interface LocalModel {
  id: string
  name: string
  path: string
  resolved_path?: string
  size_bytes: number
  type: string
  image?: boolean
  kind?: string
  image_family?: string
  classification_source?: string
  in_library?: boolean
  duplicate_of?: string
  modified_ns?: number
  modified_ms?: number
  status?: string
  source?: string
  model_id?: string
}
interface SearchFolder { path: string; label: string; default: boolean; enabled: boolean }
export interface FindState {
  status: string
  current: string
  folders_scanned: number
  roots: number
  roots_done: number
  scanned: boolean
  scan_id: string
  errors: string[] | null
  added: number
  min_size_mb: number
  folders: SearchFolder[] | null
  results: LocalModel[] | null
  library: LocalModel[] | null
}
interface Browse { path: string; parent: string; folders: Array<{ name: string; path: string }> | null; roots: string[]; home: string }

const BASE = '/node/v1/models/find'
const SAFETENSORS_LABEL = ['Safe','tensors'].join('')
const isBusy = (s?: FindState | null) => s?.status === 'scanning' || s?.status === 'adding'
const msg = (e: unknown) => e instanceof Error ? e.message : String(e)

export function useModelFinder(active: boolean, loading: boolean) {
  const [state, setState] = useState<FindState | null>(null)
  const [error, setError] = useState('')
  const sequence = useRef(0)
  const reload = useCallback(async () => {
    const n = ++sequence.current
    try {
      const s = await api.get<FindState>(BASE)
      if (n === sequence.current) {
        setState(s)
        setError((old) => old.startsWith('load:') ? '' : old)
      }
    } catch (e) {
      if (n === sequence.current) setError('load:' + msg(e))
    }
  }, [])
  useEffect(() => { if (active && !loading) void reload() }, [active, loading, reload])
  const busy = isBusy(state)
  useEffect(() => {
    if (!busy) return
    let live = true
    let timer: ReturnType<typeof setTimeout>
    const poll = async () => {
      await reload()
      if (live) timer = setTimeout(() => void poll(), 700)
    }
    timer = setTimeout(() => void poll(), 300)
    return () => { live = false; clearTimeout(timer) }
  }, [busy, reload])
  const action = useCallback(async (name: string, body: Record<string, unknown> = {}) => {
    try {
      await api.post(BASE + name, body)
      setError('')
      await reload()
      return true
    } catch (e) {
      setError(msg(e))
      return false
    }
  }, [reload])
  return { state, error: error.startsWith('load:') ? error.slice(5) : error, action, reload }
}
export type Finder = ReturnType<typeof useModelFinder>

export const modelFolder = (p: string) => {
  const i = Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\'))
  if (i < 0) return ''
  if (i === 0 || (i === 2 && p[1] === ':')) return p.slice(0, i + 1)
  return p.slice(0, i)
}
export const modelQuant = (name: string) => {
  const base = name.split(/[\\/]/).pop() || name
  const m = base.match(/(?:^|[^a-z0-9])(IQ[0-9](?:_[a-z0-9]+)*|Q[0-9](?:_[a-z0-9]+)*|FP(?:16|32|8|4)|BF16|INT[248]|AWQ|GPTQ|MXFP4|NVFP4|[248]-?bit)(?=$|[^a-z0-9])/i)
  return m ? m[1].toUpperCase().replace('-', '') : ''
}
export const modelSize = (n: number) => {
  if (!n) return '0 B'
  if (n >= 1024 ** 3) return (n / 1024 ** 3).toFixed(2) + ' GB'
  if (n >= 1024 ** 2) return (n / 1024 ** 2).toFixed(1) + ' MB'
  if (n >= 1024) return (n / 1024).toFixed(1) + ' KB'
  return n + ' B'
}
const formatGroup = (f: string) => f.toLowerCase() === 'gguf' ? 'gguf' : f.toLowerCase() === 'safetensors' ? 'safetensors' : 'other'
const inRange = (value: number | undefined, min: string, max: string) => {
  if (min !== '' && (value === undefined || value < Number(min))) return false
  if (max !== '' && (value === undefined || value > Number(max))) return false
  return true
}
function under(path: string, folder: string) {
  if (!folder) return true
  const win = /^[a-z]:[\\/]|^\\\\/i.test(folder)
  const norm = (s: string) => win ? s.replace(/\//g, '\\').toLowerCase() : s
  const p = norm(path), f = norm(folder)
  return p === f || p.startsWith(f.endsWith('/') || f.endsWith('\\') ? f : f + (win ? '\\' : '/'))
}
const initialFilters = { name: '', format: '', min: '', max: '', quant: '', folder: '', sort: 'name', image: false }
const modified = (m: LocalModel) => m.modified_ns ? m.modified_ns / 1e6 : (m.modified_ms || 0)

export function onlineModelOwned(item: { name: string; id: string; hub: string }, library: LocalModel[]) {
  const clean = (s: string) => s.toLowerCase()
  const target = clean(item.id || item.name)
  return library.some((m) => {
    if (clean(m.model_id || '') === target || clean(m.name) === target) return true
    // Hugging Face snapshots store repositories as models--owner--name.
    if (m.path.toLowerCase().split(/[\\/]/).includes('models--' + target.replace('/', '--'))) return true
    if (item.hub === 'ollama') {
      const p = m.path.toLowerCase().replace(/\\/g, '/')
      return p.includes('/manifests/') && (p.includes('/' + target.split(':')[0] + '/'))
    }
    return false
  })
}

function FolderPicker({ onClose, onPick, disabled }: { onClose: () => void; onPick: (p: string) => void; disabled: boolean }) {
  const t = useT()
  const [browse, setBrowse] = useState<Browse | null>(null)
  const [path, setPath] = useState('')
  const [error, setError] = useState('')
  const [waiting, setWaiting] = useState(false)
  const seq = useRef(0)
  const open = useCallback(async (p: string) => {
    const n = ++seq.current
    setWaiting(true)
    setError('')
    try {
      const b = await api.get<Browse>(BASE + '/browse' + (p ? '?path=' + encodeURIComponent(p) : ''))
      if (n === seq.current) { setBrowse(b); setPath(b.path) }
    } catch (e) { if (n === seq.current) setError(msg(e)) }
    finally { if (n === seq.current) setWaiting(false) }
  }, [])
  useEffect(() => { void open('') }, [open])
  const dialog = useRef<HTMLDivElement>(null)
  useEffect(() => { dialog.current?.focus() }, [])
  return (
    <div className="ml-overlay" onKeyDown={(e) => { if (e.key === 'Escape') onClose() }}>
      <div className="ml-dialog ml-card" role="dialog" aria-modal="true" aria-label={t('Choose a folder')} tabIndex={-1} ref={dialog} data-model-folder-picker>
        <div className="ml-between"><h2>{t('Choose a folder')}</h2><button type="button" className="ml-button" onClick={onClose}>{t('Close')}</button></div>
        <form className="ml-row" onSubmit={(e) => { e.preventDefault(); void open(path.trim()) }}>
          <input className="ml-grow" aria-label={t('Folder path')} value={path} onChange={(e) => setPath(e.target.value)} data-model-folder-path />
          <button type="submit" className="ml-button">{t('Open folder')}</button>
        </form>
        <div className="ml-row">
          <button type="button" className="ml-button" disabled={!browse?.parent} onClick={() => browse && void open(browse.parent)}>{t('Up one folder')}</button>
          {browse && <button type="button" className="ml-button" onClick={() => void open(browse.home)}>{t('Home folder')}</button>}
          {browse?.roots?.map((r) => <button type="button" key={r} className="ml-button" onClick={() => void open(r)}>{r}</button>)}
        </div>
        {error && <p role="alert" className="ml-error">{t(error)}</p>}
        <div className="ml-folder-choices" aria-busy={waiting}>
          {(browse?.folders ?? []).map((f) => <button type="button" key={f.path} className="ml-choice" onClick={() => void open(f.path)}>{f.name}</button>)}
          {browse && !browse.folders?.length && <p className="ml-muted">{t('No subfolders')}</p>}
        </div>
        <div className="ml-row ml-end">
          <button type="button" className="ml-button" onClick={onClose}>{t('Cancel')}</button>
          <button type="button" className="ml-button ml-primary" disabled={disabled || waiting || !path.trim()} onClick={() => onPick(path.trim())} data-model-folder-confirm>{t('Use this folder')}</button>
        </div>
      </div>
    </div>
  )
}

export default function MyModels({ finder, t, active }: { finder: Finder; t: (s: string) => string; active: boolean }) {
  const { state, error, action } = finder
  const [picker, setPicker] = useState(false)
  const [pending, setPending] = useState(false)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [filters, setFilters] = useState(initialFilters)
  const [hideLibrary, setHideLibrary] = useState(true)
  const [hideDuplicates, setHideDuplicates] = useState(false)
  const [minimum, setMinimum] = useState('100')
  const [localError, setLocalError] = useState('')
  const [limit, setLimit] = useState(200)
  const previousScan = useRef('')
  const previousStatus = useRef('')
  const set = (key: keyof typeof initialFilters, value: string | boolean) => setFilters((f) => ({ ...f, [key]: value }))

  useEffect(() => {
    if (state) setMinimum(String(state.min_size_mb ?? 100))
  }, [state?.min_size_mb]) // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => {
    if (!state) return
    if (previousScan.current !== state.scan_id) {
      previousScan.current = state.scan_id
      setSelected(new Set())
    }
    if ((previousStatus.current === 'adding') && state.status !== 'adding') setSelected(new Set())
    previousStatus.current = state.status
  }, [state])

  const folders = state?.folders ?? []
  const library = state?.library ?? []
  const results = state?.results ?? []
  const busy = pending || isBusy(state)

  const folderOptions = useMemo(() => {
    const s = new Set<string>()
    for (const list of [state?.library ?? [], state?.results ?? []]) for (const m of list) {
      s.add(modelFolder(m.path))
      for (const f of state?.folders ?? []) if (under(m.path, f.path)) s.add(f.path)
    }
    s.delete('')
    return [...s].sort((a, b) => a.localeCompare(b))
  }, [state])
  const quantOptions = useMemo(() => [...new Set([...(state?.library ?? []), ...(state?.results ?? [])].map((m) => modelQuant(m.name)).filter(Boolean))].sort(), [state])

  const apply = useCallback((list: LocalModel[]) => {
    const q = filters.name.trim().toLowerCase()
    return list.filter((m) =>
      (!q || m.name.toLowerCase().includes(q)) &&
      (!filters.format || formatGroup(m.type) === filters.format) &&
      inRange(m.size_bytes / 1024 ** 2, filters.min, filters.max) &&
      (!filters.quant || (filters.quant === '__unknown' ? !modelQuant(m.name) : modelQuant(m.name) === filters.quant)) &&
      under(m.path, filters.folder) &&
      (!filters.image || m.image)
    ).sort((a, b) => {
      const name = a.name.localeCompare(b.name)
      switch (filters.sort) {
        case 'name-desc': return -name
        case 'size': return b.size_bytes - a.size_bytes || name
        case 'size-asc': return a.size_bytes - b.size_bytes || name
        case 'date': return modified(b) - modified(a) || name
        case 'date-asc': return modified(a) - modified(b) || name
        case 'folder': return modelFolder(a.path).localeCompare(modelFolder(b.path)) || name
        default: return name
      }
    })
  }, [filters])

  const shownLibrary = useMemo(() => apply(state?.library ?? []), [apply, state])
  const shownResults = useMemo(() => apply((state?.results ?? []).filter((m) => (!hideLibrary || !m.in_library) && (!hideDuplicates || !m.duplicate_of))), [apply, state, hideLibrary, hideDuplicates])
  const selectable = shownResults.filter((m) => !m.in_library)
  const chosen = selectable.filter((m) => selected.has(m.id))
  const hiddenSelected = [...selected].filter((id) => !selectable.some((m) => m.id === id)).length

  const perform = async (name: string, body: Record<string, unknown> = {}) => {
    setPending(true)
    setLocalError('')
    try { return await action(name, body) }
    finally { setPending(false) }
  }
  const saveMinimum = async () => {
    const n = Number(minimum)
    if (minimum.trim() === '' || !Number.isFinite(n) || n < 0 || n > 1000000) {
      setLocalError('Enter a minimum size of 0 MB or more.')
      return false
    }
    if (!state || n === state.min_size_mb) return true
    return action('/options', { min_size_mb: n })
  }
  const scan = async () => {
    setPending(true)
    setLocalError('')
    try {
      if (await saveMinimum()) {
        setSelected(new Set())
        await action('/scan')
      }
    } finally { setPending(false) }
  }
  const addFolder = async (path: string) => {
    if (await perform('/folders/add', { path })) setPicker(false)
  }

  const details = (m: LocalModel) => <>
    <td>{m.type || t('Other')}
      {m.image && m.kind && <div className="ml-muted" data-local-model-kind={m.kind}>{t(m.kind)}{m.image_family ? ' · ' + m.image_family : ''}</div>}
    </td>
    <td>{m.size_bytes >= 0 ? modelSize(m.size_bytes) : '—'}</td>
    <td>{modelQuant(m.name) || '—'}</td>
    <td>{modified(m) ? new Date(modified(m)).toLocaleDateString() : '—'}</td>
  </>
  const head = (check: boolean) => <thead><tr>
    {check && <th><span className="ml-sr">{t('Select')}</span></th>}
    <th>{t('Name')}</th><th>{t('Format')}</th><th>{t('Size')}</th><th>{t('Quantization')}</th><th>{t('Date')}</th><th>{t('Status')}</th>
  </tr></thead>

  return (
    <div className="ml-stack" hidden={!active} role="tabpanel" id="models-panel-mine" aria-labelledby="models-main-mine" data-my-models>
      <section className="ml-card" data-model-finder>
        <div className="ml-between">
          <div>
            <h2>{t('Models on this computer')}</h2>
            <p className="ml-muted">{t('Scanning only looks for model files. Selected files are added where they are, without copying or moving them.')}</p>
          </div>
          <div className="ml-row">
            <button type="button" className="ml-button ml-primary" disabled={!state || busy} onClick={() => void scan()} data-model-find>
              {state?.scanned ? t('Scan again') : t('Find models on this computer')}
            </button>
            <button type="button" className="ml-button" disabled={!state || busy} onClick={() => setPicker(true)} data-model-add-folder>{t('Add folder…')}</button>
          </div>
        </div>

        {(error || localError) && <p role="alert" className="ml-error">{t(localError || error)}</p>}

        <details className="ml-search-folders" open data-model-search-folders>
          <summary>{t('Search folders')} ({folders.filter((f) => f.enabled).length}/{folders.length})</summary>
          <ul className="ml-folder-list">
            {folders.map((f) => <li key={f.path} className="ml-between" data-model-search-folder={f.path} data-enabled={f.enabled ? 'true' : 'false'}>
              <label className="ml-check ml-grow">
                <input type="checkbox" checked={f.enabled} disabled={busy} onChange={(e) => void perform('/folders/toggle', { path: f.path, enabled: e.target.checked })} aria-label={t('Search this folder') + ': ' + f.path} />
                <span><strong>{t(f.label)}</strong> <span className="ml-path">{f.path}</span></span>
              </label>
              <span className="ml-row">
                {f.default ? <span className="ml-muted">{f.enabled ? t('Default') : t('Off')}</span> :
                  <button type="button" className="ml-button" disabled={busy} onClick={() => {
                    void perform('/folders/remove', { path: f.path })
                    if (filters.folder === f.path) set('folder', '')
                  }} aria-label={t('Remove') + ': ' + f.path}>{t('Remove')}</button>}
              </span>
            </li>)}
          </ul>
        </details>

        <div className="ml-row">
          <label className="ml-check">{t('Skip files smaller than (MB)')}
            <input className="ml-small" type="number" min="0" step="any" value={minimum} disabled={!state || busy}
              onChange={(e) => setMinimum(e.target.value)} onBlur={() => void saveMinimum()}
              onKeyDown={(e) => { if (e.key === 'Enter') (e.target as HTMLInputElement).blur() }}
              data-model-min-scan />
          </label>
          {isBusy(state) && <button type="button" className="ml-button" onClick={() => void action('/cancel')} data-model-find-cancel>{t('Cancel')}</button>}
        </div>
        {state && state.status !== 'idle' && <div role="status" className="ml-stack-small" data-model-find-status={state.status}>
          {isBusy(state) && <progress aria-label={t('Scan progress')} max={Math.max(1, state.roots)} value={state.status === 'scanning' && state.roots_done > 0 ? state.roots_done : undefined} />}
          <span>{t(state.status === 'scanning' ? 'Scanning…' : state.status === 'adding' ? 'Adding selected models…' : state.status === 'cancelled' ? 'Scan cancelled' : 'Scan complete')}
            {' · '}{t('Folders scanned')}: {state.folders_scanned}{' · '}{t('Files found')}: {results.length}
            {state.added > 0 && ' · ' + t('Added') + ': ' + state.added}
          </span>
          {isBusy(state) && state.current && <span className="ml-muted ml-path">{state.current}</span>}
        </div>}
        {(state?.errors ?? []).length > 0 && <details open>
          <summary>{t('Scan and import notices')} ({state?.errors?.length})</summary>
          <ul className="ml-notices">{state?.errors?.map((e, i) => <li key={i}>{e}</li>)}</ul>
        </details>}
      </section>

      <section className="ml-card" data-local-model-filters>
        <div className="ml-between"><h2>{t('Filter and sort my models')}</h2>
          {!filters.image && <button type="button" className="ml-button" onClick={() => set('image', true)} data-local-filter="image" aria-pressed="false">{t('Image')}</button>}
          {filters.image && <button type="button" className="ml-button" onClick={() => set('image', false)} data-local-filter="image" aria-pressed="true">✓ {t('Image')}</button>}
          <button type="button" className="ml-button" onClick={() => setFilters(initialFilters)}>{t('Reset filters')}</button>
        </div>
        <div className="ml-filters">
          <label>{t('Name')}<input type="search" value={filters.name} onChange={(e) => set('name', e.target.value)} placeholder={t('Filter by name')} data-local-filter="name" /></label>
          <label>{t('Format')}<select value={filters.format} onChange={(e) => set('format', e.target.value)} data-local-filter="format">
            <option value="">{t('All formats')}</option><option value="gguf">GGUF</option><option value="safetensors">{SAFETENSORS_LABEL}</option><option value="other">{t('Other')}</option>
          </select></label>
          <label>{t('Minimum size (MB)')}<input type="number" min="0" step="any" value={filters.min} onChange={(e) => set('min', e.target.value)} data-local-filter="min" /></label>
          <label>{t('Maximum size (MB)')}<input type="number" min="0" step="any" value={filters.max} onChange={(e) => set('max', e.target.value)} data-local-filter="max" /></label>
          <label>{t('Quantization')}<select value={filters.quant} onChange={(e) => set('quant', e.target.value)} data-local-filter="quant">
            <option value="">{t('All quantizations')}</option>{quantOptions.map((q) => <option key={q} value={q}>{q}</option>)}<option value="__unknown">{t('Unknown')}</option>
          </select></label>
          <label>{t('Folder')}<select value={filters.folder} onChange={(e) => set('folder', e.target.value)} data-local-filter="folder">
            <option value="">{t('All folders')}</option>{folderOptions.map((f) => <option key={f} value={f}>{f}</option>)}
          </select></label>
          <label>{t('Sort by')}<select value={filters.sort} onChange={(e) => set('sort', e.target.value)} data-local-filter="sort">
            <option value="name">{t('Name (A–Z)')}</option><option value="name-desc">{t('Name (Z–A)')}</option>
            <option value="size">{t('Size (largest first)')}</option><option value="size-asc">{t('Size (smallest first)')}</option>
            <option value="date">{t('Date (newest first)')}</option><option value="date-asc">{t('Date (oldest first)')}</option>
            <option value="folder">{t('Folder')}</option>
          </select></label>
        </div>
      </section>

      <section className="ml-card" data-owned-models>
        <h2>{t('In your library')} ({shownLibrary.length}/{library.length})</h2>
        {shownLibrary.length === 0 ? <p className="ml-muted">{library.length ? t('No models match these filters.') : t('No models in your library yet. Find models on this computer or use Find new models.')}</p> :
          <div className="ml-table-wrap"><table className="ml-table">{head(false)}<tbody>
            {applyLimit(shownLibrary, limit).map((m) => <tr key={m.id} data-owned-model={m.path}>
              <td><div className="ml-name">{m.name}</div><div className="ml-path ml-muted">{m.path}</div></td>
              {details(m)}
              <td>{m.status === 'missing' && t('File missing')}
                {m.status === 'verified' && <Link className="ml-link" to={'/models?tab=downloads&setup=' + encodeURIComponent(m.id)} onClick={() => window.dispatchEvent(new CustomEvent('model-server-setup', { detail: m.id }))}>{t('Set up and start')}</Link>}
                {m.status !== 'missing' && m.status !== 'verified' && t('In library')}</td>

            </tr>)}
          </tbody></table></div>}
      </section>

      {state?.scanned && <section className="ml-card" data-found-local-models>
        <div className="ml-between"><h2>{t('Found on this computer')} ({shownResults.length}/{results.length})</h2>
          <div className="ml-row">
            <label className="ml-check"><input type="checkbox" checked={hideLibrary} onChange={(e) => setHideLibrary(e.target.checked)} data-local-hide-library />{t('Hide already in library')}</label>
            <label className="ml-check"><input type="checkbox" checked={hideDuplicates} onChange={(e) => setHideDuplicates(e.target.checked)} data-local-hide-duplicates />{t('Hide duplicates')}</label>
          </div>
        </div>
        <div className="ml-row">
          <button type="button" className="ml-button" disabled={busy || selectable.length === 0} data-local-select-all
            onClick={() => setSelected((old) => new Set([...old, ...selectable.map((m) => m.id)]))}>{t('Select all shown')}</button>
          <button type="button" className="ml-button" disabled={busy || chosen.length === 0} data-local-clear
            onClick={() => setSelected((old) => { const next = new Set(old); for (const m of shownResults) next.delete(m.id); return next })}>{t('Clear')}</button>
          <button type="button" className="ml-button ml-primary" disabled={busy || chosen.length === 0} data-local-add-selected
            onClick={() => void perform('/add', { ids: chosen.map((m) => m.id) })}>{t('Add selected')} ({chosen.length})</button>
          {hiddenSelected > 0 && <span className="ml-muted">{t('Hidden selected files will not be added')}: {hiddenSelected}</span>}
        </div>
        {shownResults.length === 0 ? <p className="ml-muted">{state.status === 'scanning' ? t('Scanning…') : results.length ? t('No models match these filters.') : t('No model files found. Try another folder or a smaller minimum scan size.')}</p> :
          <div className="ml-table-wrap"><table className="ml-table">{head(true)}<tbody>
            {shownResults.slice(0, limit).map((m) => <tr key={m.id} data-found-model={m.path}>
              <td><input type="checkbox" aria-label={t('Select') + ': ' + m.name + ' — ' + m.path} checked={!m.in_library && selected.has(m.id)} disabled={busy || !!m.in_library}
                onChange={(e) => { const checked = e.target.checked; setSelected((old) => { const next = new Set(old); if (checked) next.add(m.id); else next.delete(m.id); return next }) }} /></td>
              <td><div className="ml-name">{m.name}</div><div className="ml-path ml-muted">{m.path}</div></td>
              {details(m)}
              <td>{m.in_library && <span className="ml-badge">{t('In library')}</span>}
                {m.duplicate_of && <div className="ml-muted" title={m.duplicate_of}>{t('Duplicate')}<div className="ml-path">{m.duplicate_of}</div></div>}
                {!m.in_library && !m.duplicate_of && '—'}</td>
            </tr>)}
          </tbody></table></div>}
      </section>}
      {(shownLibrary.length > limit || shownResults.length > limit) && <button type="button" className="ml-button" onClick={() => setLimit((n) => n + 200)}>{t('Show more models')}</button>}
      {picker && <FolderPicker onClose={() => setPicker(false)} onPick={(p) => void addFolder(p)} disabled={busy} />}
    </div>
  )
}
function applyLimit<T>(list: T[], limit: number) { return list.slice(0, limit) }
