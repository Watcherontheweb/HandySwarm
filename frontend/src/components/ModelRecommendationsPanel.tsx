import { Check, ChevronDown, ChevronRight, Copy, Cpu, RefreshCw, Sparkles } from '../lib/icons'
import { useCallback, useEffect, useState } from 'react'
import { getLocale, useT } from '../lib/i18n'
import { ModelDownloadButton } from './ModelDownloads'
import { Link } from '../lib/router'
import { recommendationFitLabel, recommendationMemory, recommendationName, recommendationNote, recommendationReason } from '../lib/recommendationText'
import {
  capabilitiesIn,
  capabilityLabel,
  fmtMB,
  loadRecommendations,
  recommendationsFor,
  splitByFit,
  type HardwareFitRecommendation,
  type LoadedRecommendations,
  type ModelRecommendationEntry,
} from '../lib/nodeRecommendationsApi'

export interface ModelRecommendationsViewProps {
  loaded: LoadedRecommendations | null
  loading: boolean
  error: string | null
  capability: string
  onCapability: (c: string) => void
  showLarger: boolean
  onToggleLarger: () => void
  onRefresh: () => void
  copied?: string | null
  onCopy?: (source: string) => void
  t: (s: string) => string
}

function SourceRef({ source, copied, onCopy, t }: { source: string; copied?: string | null; onCopy?: (s: string) => void; t: (s: string) => string }) {
  return (
    <div className="mt-2 flex flex-wrap items-center gap-2 text-xs text-text-2">
      <span>{t('Source:')}</span>
      <code className="rounded bg-bg-2 px-1.5 py-0.5 font-mono text-text-1" data-rec-source>{source}</code>
      {onCopy && (
        <button
          type="button"
          onClick={() => onCopy(source)}
          className="inline-flex items-center gap-1 rounded border border-line bg-bg-2 px-1.5 py-0.5 text-text-1 hover:bg-bg-3"
          data-rec-copy={source}
        >
          <Copy size={11} />
          {copied === source ? t('Copied') : t('Copy')}
        </button>
      )}
    </div>
  )
}

function ModelMeta({ m, t }: { m: ModelRecommendationEntry; t: (s: string) => string }) {
  return (
    <div className="mt-1 flex flex-wrap gap-x-4 gap-y-1 text-xs text-text-2">
      <span data-rec-memory>{recommendationMemory(m)}</span>
      <span>{t('License:')} <span className="text-text-1">{m.license}</span></span>
      {m.quantization_note && <span>{recommendationNote(m.quantization_note)}</span>}
    </div>
  )
}

function FitCard({ r, copied, onCopy, t }: { r: HardwareFitRecommendation; copied?: string | null; onCopy?: (s: string) => void; t: (s: string) => string }) {
  const tone = r.fit_level === 'vram_optimal' ? 'border-success/40 bg-success/10 text-success'
    : r.fit_level === 'vram_tight' ? 'border-warn/40 bg-warn/10 text-warn'
      : 'border-line bg-bg-2 text-text-1'
  return (
    <li className="rounded-xl border border-line bg-bg-1 p-4" data-rec-fit={r.model.model_id} data-rec-fit-level={r.fit_level}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="text-sm font-semibold text-text-0">{recommendationName(r.model.display_name)}</div>
        <span className={'inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-medium ' + tone} data-rec-badge>
          <Check size={12} />
          {recommendationFitLabel(r.fit_level, t)}
        </span>
      </div>
      <ModelMeta m={r.model} t={t} />
      <p className="mt-2 text-sm text-text-1">{recommendationReason(r.fit_reason)}</p>
      <SourceRef source={r.model.source_url} copied={copied} onCopy={onCopy} t={t} />
      <ModelDownloadButton modelId={r.model.model_id} />
    </li>
  )
}

function LargerCard({ r, copied, onCopy, t }: { r: HardwareFitRecommendation; copied?: string | null; onCopy?: (s: string) => void; t: (s: string) => string }) {
  return (
    <li className="rounded-xl border border-line bg-bg-2 p-4" data-rec-larger={r.model.model_id} data-rec-fit-level={r.fit_level}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="text-sm font-semibold text-text-1">{recommendationName(r.model.display_name)}</div>
        <span className="inline-flex items-center gap-1 rounded-full border border-warn/40 bg-warn/10 px-2 py-0.5 text-xs font-medium text-warn" data-rec-badge>
          {t('Needs larger hardware')}
        </span>
      </div>
      <ModelMeta m={r.model} t={t} />
      <p className="mt-2 text-sm text-text-2">{recommendationReason(r.fit_reason)}</p>
      <SourceRef source={r.model.source_url} copied={copied} onCopy={onCopy} t={t} />
      <ModelDownloadButton modelId={r.model.model_id} />
    </li>
  )
}

function UnscoredCard({ m, copied, onCopy, t }: { m: ModelRecommendationEntry; copied?: string | null; onCopy?: (s: string) => void; t: (s: string) => string }) {
  return (
    <li className="rounded-xl border border-line bg-bg-1 p-4" data-rec-unscored={m.model_id}>
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="text-sm font-semibold text-text-0">{recommendationName(m.display_name)}</div>
        <span className="rounded-full border border-line bg-bg-2 px-2 py-0.5 text-xs font-medium text-text-2">{t('Fit not checked')}</span>
      </div>
      <ModelMeta m={m} t={t} />
      <SourceRef source={m.source_url} copied={copied} onCopy={onCopy} t={t} />
      <ModelDownloadButton modelId={m.model_id} />
    </li>
  )
}

function hardwareLine(loaded: LoadedRecommendations, t: (s: string) => string): string {
  const hosts = (loaded.data.hosts ?? []).filter((h) => !h.offline && ((h.available_vram_mb ?? 0) > 0 || (h.available_ram_mb ?? 0) > 0))
  if (loaded.hardwareFrom === 'none' || hosts.length === 0) {
    return t('No hardware budget is known yet, so fit cannot be checked. Requirements are listed for each model.')
  }
  const parts = hosts.map((h) => {
    const segs: string[] = []
    if ((h.available_vram_mb ?? 0) > 0) segs.push(fmtMB(h.available_vram_mb) + ' ' + t('GPU memory'))
    if ((h.available_ram_mb ?? 0) > 0) segs.push(fmtMB(h.available_ram_mb!) + ' ' + t('RAM'))
    return segs.join(', ')
  })
  const src = loaded.hardwareFrom === 'registered_hosts' ? t('from your registered swarm machines')
    : loaded.hardwareFrom === 'manual' ? t('as entered')
      : t('detected on this machine')
  return getLocale() === 'zh'
    ? t('Scored against') + '：' + parts.join(' · ') + '（' + src + '）。'
    : t('Scored against') + ' ' + parts.join(' · ') + ' (' + src + ').'
}

export function ModelRecommendationsView({
  loaded, loading, error, capability, onCapability, showLarger, onToggleLarger, onRefresh, copied, onCopy, t,
}: ModelRecommendationsViewProps) {
  const data = loaded?.data ?? null
  const caps = capabilitiesIn(data)
  const unscored = !!loaded && (loaded.hardwareFrom === 'none' || !(data?.hosts ?? []).some((h) => !h.offline))
  const list = recommendationsFor(data, capability)
  const { fits, larger } = splitByFit(list)
  const unscoredEntries = unscored && data ? (data.entries ?? []).filter((e) => (e.capabilities ?? []).includes(capability)) : []
  const empty = !!loaded && !error && (unscored ? unscoredEntries.length === 0 : list.length === 0)

  return (
    <section className="space-y-5" data-models-recommendations-panel>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold text-text-0">
            <Sparkles size={18} className="text-accent" />
            {t('Model Recommendations')}
          </h2>
          <p className="mt-1 text-sm text-text-2">
            {t('Suggestions matched to your hardware. A model downloads only after you review its details and confirm.')}
          </p>
          <Link className="mt-1 inline-block text-sm underline" to="/models?tab=downloads">{t('View downloads and servers')}</Link>
          {loaded && (
            <p className="mt-1 flex items-center gap-1.5 text-xs text-text-2" data-rec-hardware>
              <Cpu size={13} />
              {hardwareLine(loaded, t)}
              {data?.recommendation_catalog && (
                <span data-rec-catalog>
                  {' · '}{t('Catalog:')} {data.recommendation_catalog.source === 'builtin_offline_baseline' ? t('built-in offline list') : t('signed catalog')} ({data.recommendation_catalog.entry_count})
                </span>
              )}
            </p>
          )}
        </div>
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="inline-flex items-center gap-2 rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
          data-rec-refresh
        >
          <RefreshCw size={14} className={loading ? 'animate-spin' : ''} />
          {t('Refresh')}
        </button>
      </div>

      {error && (
        <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger" data-rec-error>
          {t('Could not load model recommendations:')} {error}
        </div>
      )}
      {data?.load_warning && (
        <div role="status" className="rounded-lg border border-warn/40 bg-warn/10 px-4 py-3 text-sm text-warn">{data.load_warning}</div>
      )}

      {loading && !loaded && <p className="text-sm text-text-2" data-rec-loading>{t('Loading recommendations…')}</p>}

      {caps.length > 0 && (
        <div className="flex flex-wrap gap-2" role="group" aria-label={t('Capability')} data-rec-caps>
          {caps.map((c) => (
            <button
              key={c}
              type="button"
              aria-pressed={capability === c}
              onClick={() => onCapability(c)}
              data-rec-cap={c}
              className={'rounded-full border px-3 py-1 text-sm font-medium transition-colors ' + (capability === c ? 'border-accent bg-accent text-white' : 'border-line bg-bg-1 text-text-1 hover:bg-bg-3')}
            >
              {t(capabilityLabel(c))}
            </button>
          ))}
        </div>
      )}

      {empty && (
        <p className="rounded-lg border border-line bg-bg-1 px-4 py-3 text-sm text-text-2" data-rec-empty>
          {caps.length === 0 ? t('The recommendation catalog is empty.') : t('No recommendations for this capability yet.')}
        </p>
      )}

      {loaded && !error && unscored && unscoredEntries.length > 0 && (
        <ul className="space-y-3" data-rec-unscored-list>
          {unscoredEntries.map((m) => <UnscoredCard key={m.model_id} m={m} copied={copied} onCopy={onCopy} t={t} />)}
        </ul>
      )}

      {loaded && !error && !unscored && (
        <>
          <div data-rec-fits>
            <h3 className="mb-2 text-sm font-semibold text-text-0">
              {t('Fits this machine')} <span className="font-normal text-text-2">({fits.length})</span>
            </h3>
            {fits.length === 0 ? (
              <p className="rounded-lg border border-line bg-bg-1 px-4 py-3 text-sm text-text-2" data-rec-none-fit>
                {t('No model for this capability fits this machine.')}
              </p>
            ) : (
              <ul className="space-y-3">
                {fits.map((r) => <FitCard key={r.model.model_id} r={r} copied={copied} onCopy={onCopy} t={t} />)}
              </ul>
            )}
          </div>

          {larger.length > 0 && (
            <div data-rec-larger-section>
              <button
                type="button"
                onClick={onToggleLarger}
                aria-expanded={showLarger}
                className="flex items-center gap-1.5 text-sm font-semibold text-text-1 hover:text-text-0"
                data-rec-larger-toggle
              >
                {showLarger ? <ChevronDown size={15} /> : <ChevronRight size={15} />}
                {t('Needs larger hardware')} <span className="font-normal text-text-2">({larger.length})</span>
              </button>
              {showLarger && (
                <ul className="mt-2 space-y-3">
                  {larger.map((r) => <LargerCard key={r.model.model_id} r={r} copied={copied} onCopy={onCopy} t={t} />)}
                </ul>
              )}
            </div>
          )}
        </>
      )}
    </section>
  )
}

export default function ModelRecommendationsPanel() {
  const t = useT()
  const [loaded, setLoaded] = useState<LoadedRecommendations | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [capability, setCapability] = useState('code')
  const [showLarger, setShowLarger] = useState(false)
  const [copied, setCopied] = useState<string | null>(null)

  const refresh = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const res = await loadRecommendations()
      setLoaded(res)
      const caps = capabilitiesIn(res.data)
      setCapability((cur) => (caps.length === 0 || caps.includes(cur) ? cur : caps[0]))
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => { void refresh() }, [refresh])

  const onCopy = (source: string) => {
    try {
      void navigator.clipboard?.writeText(source).then(() => {
        setCopied(source)
        setTimeout(() => setCopied(null), 1500)
      }).catch(() => {})
    } catch { /* clipboard unavailable */ }
  }

  return (
    <ModelRecommendationsView
      loaded={loaded}
      loading={loading}
      error={error}
      capability={capability}
      onCapability={(c) => { setCapability(c); setShowLarger(false) }}
      showLarger={showLarger}
      onToggleLarger={() => setShowLarger((v) => !v)}
      onRefresh={() => void refresh()}
      copied={copied}
      onCopy={onCopy}
      t={t}
    />
  )
}

