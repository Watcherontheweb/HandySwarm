import { useMemo, useState } from 'react'
import { modelSize, onlineModelOwned, type LocalModel } from './MyModels'

export interface HubResult {
  id: string
  name: string
  hub: string
  hub_name: string
  downloads?: number
  likes?: number
  tags?: string[]
  size_hint?: string
  url: string
  formats?: string[]
  licenses?: string[]
  quantizations?: string[]
  params_b?: number
  size_bytes?: number
  date?: string
}

const VRAM_LABEL = ['V','RAM'].join('')
const empty = { name: '', source: '', format: '', min: '', max: '', quant: '', license: '', fits: '', sort: 'relevance' }
const unique = (xs: string[]) => [...new Set(xs.filter(Boolean))].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))

function bytesPerParam(q: string): number | undefined {
  const s = q.toUpperCase()
  if (s === 'FP32') return 4
  if (s === 'FP16' || s === 'BF16') return 2
  if (s === 'FP8' || s === 'INT8' || s === '8BIT') return 1
  if (s === 'FP4' || s === 'INT4' || s === '4BIT' || s === 'AWQ' || s === 'GPTQ' || s === 'MXFP4' || s === 'NVFP4') return 0.5
  if (s === 'INT2' || s === '2BIT') return 0.25
  const m = s.match(/^I?Q([1-8])/)
  if (m) return (Number(m[1]) + 0.5) / 8
  return undefined
}

function estimates(r: HubResult, selectedQuant: string): { required: number; size?: number } | null {
  const quants = selectedQuant ? [selectedQuant] : (r.quantizations ?? [])
  const candidates = quants.map(bytesPerParam).filter((n): n is number => n !== undefined)
  if (r.size_bytes && !selectedQuant) return { required: r.size_bytes * 1.2, size: r.size_bytes }
  if (r.params_b && candidates.length) {
    const size = r.params_b * 1e9 * Math.min(...candidates)
    return { required: size * 1.2, size }
  }
  if (r.size_bytes) return { required: r.size_bytes * 1.2, size: r.size_bytes }
  return null
}

export default function OnlineModelResults({ results, library, vram, query, t, onShowLibrary }: {
  results: HubResult[]; library: LocalModel[]; vram: number; query: string; t: (s: string) => string; onShowLibrary: () => void
}) {
  const [f, setF] = useState(empty)
  const set = (k: keyof typeof empty, v: string | ((old: string) => string)) =>
    setF((old) => ({ ...old, [k]: typeof v === 'function' ? v(old[k]) : v }))
  const sources = useMemo(() => [...new Map(results.map((r) => [r.hub, r.hub_name])).entries()], [results])
  const source = sources.some(([id]) => id === f.source) ? f.source : ''
  const base = useMemo(() => results.filter((r) => !source || r.hub === source), [results, source])
  const formats = unique(base.flatMap((r) => r.formats ?? []))
  const quants = unique(base.flatMap((r) => r.quantizations ?? []))
  const licenses = unique(base.flatMap((r) => r.licenses ?? []))
  const hasParams = base.some((r) => !!r.params_b)
  const hasDownloads = base.some((r) => r.downloads !== undefined)
  const hasLikes = base.some((r) => r.likes !== undefined)
  const hasDates = base.some((r) => !!r.date)
  const quant = quants.includes(f.quant) ? f.quant : ''
  const format = formats.includes(f.format) ? f.format : ''
  const license = licenses.includes(f.license) ? f.license : ''
  const hasSize = base.some((r) => !!r.size_bytes || !!r.params_b)
  const gpu = (r: HubResult): boolean | null => {
    const e = estimates(r, quant)
    if (!vram || !e) return null
    return e.required <= vram
  }
  const hasGPU = vram > 0 && base.some((r) => gpu(r) !== null)

  const sorts: Array<[string, string]> = [['relevance', 'Relevance']]
  if (hasDownloads) sorts.push(['downloads', 'Downloads'])
  if (hasLikes) sorts.push(['likes', 'Likes'])
  if (hasDates) sorts.push(['date', 'Date (newest first)'])
  if (hasSize) sorts.push(['size', 'Size (smallest first)'], ['size-desc', 'Size (largest first)'])
  const sort = sorts.some(([id]) => id === f.sort) ? f.sort : 'relevance'

  const shown = base.map((r, index) => ({ r, index })).filter(({ r }) => {
    if (f.name.trim() && !r.name.toLowerCase().includes(f.name.trim().toLowerCase())) return false
    if (format && !r.formats?.includes(format)) return false
    if (quant && !r.quantizations?.includes(quant)) return false
    if (license && !r.licenses?.includes(license)) return false
    if (hasParams && f.min !== '' && (!r.params_b || r.params_b < Number(f.min))) return false
    if (hasParams && f.max !== '' && (!r.params_b || r.params_b > Number(f.max))) return false
    if (hasGPU && f.fits && gpu(r) !== true) return false
    return true
  })

  const desc = (a?: number, b?: number) => {
    if (a === undefined || !a) return b ? 1 : 0
    if (!b) return -1
    return b - a
  }
  const relevance = (r: HubResult) => {
    const q = query.trim().toLowerCase()
    const name = r.name.toLowerCase()
    const short = name.split('/').pop() || name
    if (!q) return 4
    if (name === q || short === q) return 0
    if (short.startsWith(q)) return 1
    if (name.includes(q)) return 2
    if (q.split(/\s+/).every((w) => name.includes(w))) return 3
    return 4
  }
  const sortSize = (r: HubResult) => r.size_bytes || r.params_b || 0
  // Compare actual file sizes only when every result has one; otherwise use
  // parameter counts consistently, falling back to available data per result.
  const sizeForSort = (r: HubResult) => hasParams ? (r.params_b || 0) : sortSize(r)
  shown.sort((a, b) => {
    let c = 0
    switch (sort) {
      case 'downloads': c = desc(a.r.downloads, b.r.downloads); break
      case 'likes': c = desc(a.r.likes, b.r.likes); break
      case 'date': c = desc(a.r.date ? Date.parse(a.r.date) : undefined, b.r.date ? Date.parse(b.r.date) : undefined); break
      case 'size': {
        const x = sizeForSort(a.r), y = sizeForSort(b.r)
        c = !x ? (y ? 1 : 0) : !y ? -1 : x - y
        break
      }
      case 'size-desc': c = desc(sizeForSort(a.r), sizeForSort(b.r)); break
      default: c = relevance(a.r) - relevance(b.r)
    }
    return c || a.index - b.index
  })

  return <div className="ml-stack-small" data-online-model-results>
    <div className="ml-filters" data-online-model-filters>
      <label>{t('Filter by name')}<input type="search" value={f.name} onChange={(e) => set('name', e.target.value)} data-online-filter="name" /></label>
      {sources.length > 0 && <label>{t('Source')}<select value={source} onChange={(e) => set('source', e.target.value)} data-online-filter="source">
        <option value="">{t('All sources')}</option>{sources.map(([id, name]) => <option key={id} value={id}>{name}</option>)}
      </select></label>}
      {formats.length > 0 && <label>{t('Format')}<select value={format} onChange={(e) => set('format', e.target.value)} data-online-filter="format">
        <option value="">{t('All formats')}</option>{formats.map((x) => <option key={x}>{x}</option>)}
      </select></label>}
      {hasParams && <label>{t('Minimum parameters (billions)')}<input type="number" min="0" step="any" value={f.min} onChange={(e) => set('min', e.target.value)} data-online-filter="min" /></label>}
      {hasParams && <label>{t('Maximum parameters (billions)')}<input type="number" min="0" step="any" value={f.max} onChange={(e) => set('max', e.target.value)} data-online-filter="max" /></label>}
      {quants.length > 0 && <label>{t('Quantization')}<select value={quant} onChange={(e) => set('quant', e.target.value)} data-online-filter="quant">
        <option value="">{t('All quantizations')}</option>{quants.map((x) => <option key={x}>{x}</option>)}
      </select></label>}
      {licenses.length > 0 && <label>{t('License')}<select value={license} onChange={(e) => set('license', e.target.value)} data-online-filter="license">
        <option value="">{t('All licenses')}</option>{licenses.map((x) => <option key={x}>{x}</option>)}
      </select></label>}
      <label>{t('Sort by')}<select value={sort} onChange={(e) => set('sort', e.target.value)} data-online-filter="sort">
        {sorts.map(([id, label]) => <option key={id} value={id}>{t(label)}</option>)}
      </select></label>
    </div>
    <div className="ml-between">
      <div className="ml-row">
        <span className="ml-muted" data-online-count>{t('Results shown')}: {shown.length}/{results.length}</span>
        {hasGPU && <label className="ml-check" title={t('Estimated from model size or parameters, with extra memory for running the model.')}>
          <input type="checkbox" checked={!!f.fits} onChange={(e) => set('fits', e.target.checked ? 'yes' : '')} data-online-filter="fits" />
          {t('Fits my GPU')} ({modelSize(vram)} {VRAM_LABEL}) {t('estimated')}
        </label>}
      </div>
      <button type="button" className="ml-button" onClick={() => setF(empty)}>{t('Reset filters')}</button>
    </div>
    {shown.length === 0 && <p className="ml-muted">{t('No models match these filters.')}</p>}
    {shown.length > 0 && <div className="ml-online-list" data-model-search-results>
      {shown.map(({ r: item }) => {
        const owned = onlineModelOwned(item, library)
        const fit = gpu(item)
        return <div key={item.hub + ':' + item.id} className="ml-online-item" data-online-model={item.id}>
          <div className="ml-grow">
            <div className="ml-row"><span className="ml-name">{item.name}</span>
              {owned && <button type="button" className="ml-badge" onClick={onShowLibrary} data-online-owned>{t('In library')}</button>}
            </div>
            <div className="ml-row ml-muted ml-meta">
              <span className="ml-source">{item.hub_name}</span>
              {item.formats?.map((x) => <span key={x}>{x}</span>)}
              {item.params_b ? <span>{Number(item.params_b.toFixed(2))}B {t('parameters')}</span> : null}
              {item.size_bytes ? <span>{modelSize(item.size_bytes)}</span> : item.size_hint ? <span>{item.size_hint}</span> : null}
              {item.quantizations?.length ? <span title={item.quantizations.join(', ')}>{item.quantizations.slice(0, 4).join(', ')}{item.quantizations.length > 4 ? ' +' + (item.quantizations.length - 4) : ''}</span> : null}
              {item.licenses?.length ? <span>{item.licenses.join(', ')}</span> : null}
              {item.downloads ? <span>{item.downloads.toLocaleString()} {t('downloads')}</span> : null}
              {item.likes ? <span>{item.likes.toLocaleString()} {t('likes')}</span> : null}
              {item.date && !Number.isNaN(Date.parse(item.date)) ? <span>{new Date(item.date).toLocaleDateString()}</span> : null}
              {fit !== null && <span>{fit ? t('Estimated to fit GPU') : t('May exceed GPU memory')}</span>}
            </div>
          </div>
          <a href={item.url} target="_blank" rel="noreferrer" className="ml-button">{t('Open')}</a>
        </div>
      })}
    </div>}
  </div>
}
