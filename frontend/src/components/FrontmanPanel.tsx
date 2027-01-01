import { readableMessage } from '../lib/displayLabels'
import { useCallback, useEffect, useState } from 'react'
import { ArrowRight, ChevronDown, ChevronRight, Compass, Cpu, Sparkles } from '../lib/icons'
import Toggle from './Toggle'
import FrontmanBackgroundToggle from './FrontmanBackgroundToggle'
import { useT } from '../lib/i18n'
import { LEAD_MODEL_LABEL } from '../lib/swarmChat'
import {
  fetchFrontmanConfig,
  previewFrontmanRoute,
  saveFrontmanConfig,
  type FrontmanConfigResponse,
  type FrontmanDecision,
  type SpecialistCategory,
  type SpecialistConfig,
} from '../lib/nodeFrontmanApi'

const ALL_CATEGORIES: Array<{ id: SpecialistCategory; label: string }> = [
  { id: 'research', label: 'Research' },
  { id: 'coding', label: 'Coding' },
  { id: 'reasoning', label: 'Deep Reasoning' },
]

export function FrontmanRouteBadge({ decision, t }: { decision: FrontmanDecision; t?: (s: string) => string }) {
  const tr = t ?? ((s: string) => s)
  if (decision.delegated) {
    return (
      <span
        className="inline-flex items-center gap-1 rounded-full bg-accent/15 px-2.5 py-0.5 text-xs font-semibold text-accent"
        data-frontman-decision="specialist"
      >
        <Sparkles size={12} />
        {tr(LEAD_MODEL_LABEL)}
        <ArrowRight size={11} />
        {decision.role_label}
        {decision.model ? ' · ' + decision.model : ''}
      </span>
    )
  }
  if (decision.fallback) {
    return (
      <span
        className="inline-flex items-center gap-1 rounded-full bg-warning/15 px-2.5 py-0.5 text-xs font-semibold text-warning"
        data-frontman-decision="fallback"
      >
        <Compass size={12} />
        {tr('Lead model (fallback)')}
        {decision.model ? ' · ' + decision.model : ''}
      </span>
    )
  }
  return (
    <span
      className="inline-flex items-center gap-1 rounded-full bg-bg-3 px-2.5 py-0.5 text-xs font-semibold text-text-1"
      data-frontman-decision="frontman"
    >
      <Compass size={12} />
      {tr(LEAD_MODEL_LABEL)}
      {decision.model ? ' · ' + decision.model : ''}
    </span>
  )
}

export interface FrontmanPanelViewProps {
  config: FrontmanConfigResponse | null
  frontmanModel: string
  frontmanEngine: string
  systemPrompt: string
  specialists: SpecialistConfig[]
  autoDelegate: boolean
  minHeavyChars: number
  allowOverride: boolean
  fallbackToFrontman: boolean
  categories: SpecialistCategory[]
  advancedOpen: boolean
  testPrompt: string
  preview: FrontmanDecision | null
  busy?: boolean
  error?: string | null
  notice?: string | null
  onFrontmanModel?: (v: string) => void
  onFrontmanEngine?: (v: string) => void
  onSystemPrompt?: (v: string) => void
  onSpecialistChange?: (id: string, patch: Partial<SpecialistConfig>) => void
  onAutoDelegate?: (v: boolean) => void
  onMinHeavyChars?: (v: number) => void
  onAllowOverride?: (v: boolean) => void
  onFallback?: (v: boolean) => void
  onToggleCategory?: (cat: SpecialistCategory) => void
  onToggleAdvanced?: () => void
  onTestPrompt?: (v: string) => void
  onPreviewRoute?: () => void
  onSave?: () => void
  t?: (s: string) => string
}

export function FrontmanPanelView(p: FrontmanPanelViewProps) {
  const t = p.t ?? ((s: string) => s)
  const readyCount = p.specialists.filter((s) => s.enabled && (s.model?.trim() || s.engine_id?.trim())).length
  const engineOpts = p.config?.engines ?? []
  const selectedEngine = p.config?.selected_engine || 'llama.cpp'

  return (
    <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-5" data-frontman-panel>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-base font-semibold text-text-0">
          <Compass size={18} className="text-accent" />
          {t('Lead model (Default v1 Role)')}
        </div>
        <span className="inline-flex items-center gap-1.5 rounded-full border border-line bg-bg-2 px-2.5 py-0.5 text-xs text-text-1" data-frontman-status>
          <Cpu size={12} className="text-accent" />
          {readyCount > 0
            ? t('Lead model active · {n} specialist(s) ready').replace('{n}', String(readyCount))
            : t('Lead model active · direct mode (no specialists assigned)')}
        </span>
      </div>

      <p className="text-xs text-text-2">
        {t('Your lead model is a fast, command-friendly assistant that answers everyday prompts directly and delegates heavy research, coding, or deep-reasoning tasks to smarter specialist models so heavy compute is used only where needed.')}
      </p>

      <FrontmanBackgroundToggle />

      {/* Everyday up-front controls */}
      <div className="grid gap-4 md:grid-cols-2">
        <div className="rounded-xl border border-line bg-bg-2 p-4 space-y-3">
          <div className="text-sm font-semibold text-text-0">{t('Lead model (Everyday & Commands)')}</div>
          <label className="block space-y-1 text-xs text-text-2">
            <span>{t('Lead model name (fast default)')}</span>
            <input
              type="text"
              value={p.frontmanModel}
              onChange={(e) => p.onFrontmanModel?.(e.target.value)}
              placeholder={t('e.g. qwen3-4b-instruct (blank = engine default)')}
              data-frontman-model-input
              className="w-full rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs text-text-0 outline-none focus:border-accent"
            />
          </label>
          <div className="flex items-center justify-between pt-1">
            <div>
              <div className="text-xs font-medium text-text-0">{t('Auto-delegate heavy tasks')}</div>
              <div className="text-[11px] text-text-2">{t('Route research, coding, and deep reasoning to specialists')}</div>
            </div>
            <Toggle checked={p.autoDelegate} onChange={(v) => p.onAutoDelegate?.(v)} />
          </div>
        </div>

        <div className="rounded-xl border border-line bg-bg-2 p-4 space-y-2.5">
          <div className="text-sm font-semibold text-text-0">{t('Specialist Models (Heavy Compute)')}</div>
          {p.specialists.map((spec) => (
            <div key={spec.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-bg-1 px-2.5 py-2" data-frontman-specialist={spec.id}>
              <Toggle checked={spec.enabled} onChange={(v) => p.onSpecialistChange?.(spec.id, { enabled: v })} />
              <div className="min-w-[8.5rem] text-xs font-medium text-text-0">{t(spec.label)}</div>
              <input
                type="text"
                value={spec.model ?? ''}
                onChange={(e) => p.onSpecialistChange?.(spec.id, { model: e.target.value })}
                placeholder={t('Model name (optional)')}
                data-frontman-specialist-model={spec.id}
                className="flex-1 min-w-[10rem] rounded-md border border-line bg-bg-2 px-2 py-1 text-xs text-text-0 outline-none focus:border-accent"
              />
            </div>
          ))}
        </div>
      </div>

      {/* Save + Route Preview */}
      <div className="flex flex-wrap items-center gap-2">
        <button
          type="button"
          disabled={p.busy}
          onClick={() => p.onSave?.()}
          data-frontman-save
          className="rounded-lg bg-accent px-3.5 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
        >
          {t('Save Lead Model Settings')}
        </button>
        {p.notice && <span className="text-xs text-success" data-frontman-notice>{p.notice}</span>}
        {p.error && <span className="text-xs text-danger" data-frontman-error>{readableMessage(p.error)}</span>}
      </div>

      <div className="rounded-xl border border-line bg-bg-2 p-3.5 space-y-2.5">
        <div className="text-xs font-semibold text-text-0">{t('Test Routing')}</div>
        <div className="flex flex-wrap gap-2">
          <input
            type="text"
            value={p.testPrompt}
            onChange={(e) => p.onTestPrompt?.(e.target.value)}
            placeholder={t('Try: "Refactor this Go function" or "/research solar batteries" or "What time is sunset?"')}
            data-frontman-test-input
            className="flex-1 min-w-[14rem] rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs text-text-0 outline-none focus:border-accent"
          />
          <button
            type="button"
            disabled={p.busy || !p.testPrompt.trim()}
            onClick={() => p.onPreviewRoute?.()}
            data-frontman-test-btn
            className="rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
          >
            {t('Preview Route')}
          </button>
        </div>
        {p.preview && (
          <div className="flex flex-wrap items-center gap-2 pt-1 text-xs text-text-2" data-frontman-preview-result>
            <FrontmanRouteBadge decision={p.preview} t={t} />
            <span>{readableMessage(p.preview.reason)}</span>
          </div>
        )}
      </div>

      {/* Advanced / Routing Rules */}
      <div className="border-t border-line pt-3">
        <button
          type="button"
          onClick={() => p.onToggleAdvanced?.()}
          data-frontman-advanced-toggle
          className="inline-flex items-center gap-1.5 text-xs font-medium text-text-2 hover:text-text-0"
        >
          {p.advancedOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
          {t('Advanced / Routing Rules')}
        </button>

        {p.advancedOpen && (
          <div className="mt-3 space-y-4 rounded-xl border border-line bg-bg-2 p-4 text-xs" data-frontman-advanced>
            <div className="grid gap-3 md:grid-cols-2">
              <label className="block space-y-1 text-text-2">
                <span>{t('Lead model engine binding')}</span>
                <select
                  value={p.frontmanEngine}
                  onChange={(e) => p.onFrontmanEngine?.(e.target.value)}
                  data-frontman-engine-select
                  className="w-full rounded-lg border border-line bg-bg-1 px-2.5 py-1.5 text-xs text-text-0 outline-none"
                >
                  <option value="">{t('Node default')} ({selectedEngine})</option>
                  {engineOpts.map((e) => (
                    <option key={e.id} value={e.id}>{e.name}</option>
                  ))}
                </select>
              </label>

              <label className="block space-y-1 text-text-2">
                <span>{t('Long analytical prompt threshold (chars)')}</span>
                <input
                  type="number"
                  min={40}
                  max={4000}
                  value={p.minHeavyChars}
                  onChange={(e) => p.onMinHeavyChars?.(Number(e.target.value) || 220)}
                  data-frontman-min-chars
                  className="w-full rounded-lg border border-line bg-bg-1 px-2.5 py-1.5 text-xs text-text-0 outline-none"
                />
              </label>
            </div>

            <div className="space-y-2">
              <div className="font-medium text-text-0">{t('Specialist engine bindings')}</div>
              <div className="grid gap-2 md:grid-cols-3">
                {p.specialists.map((spec) => (
                  <label key={spec.id} className="block space-y-1 text-text-2">
                    <span>{t(spec.label)}</span>
                    <select
                      value={spec.engine_id ?? ''}
                      onChange={(e) => p.onSpecialistChange?.(spec.id, { engine_id: e.target.value })}
                      data-frontman-specialist-engine={spec.id}
                      className="w-full rounded-lg border border-line bg-bg-1 px-2 py-1.5 text-xs text-text-0 outline-none"
                    >
                      <option value="">{t('Same as Lead model')}</option>
                      {engineOpts.map((e) => (
                        <option key={e.id} value={e.id}>{e.name}</option>
                      ))}
                    </select>
                  </label>
                ))}
              </div>
            </div>

            <div className="space-y-2">
              <div className="font-medium text-text-0">{t('Auto-delegate categories')}</div>
              <div className="flex flex-wrap gap-3">
                {ALL_CATEGORIES.map((c) => {
                  const active = p.categories.includes(c.id)
                  return (
                    <label key={c.id} className="inline-flex items-center gap-1.5 text-text-1 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={active}
                        onChange={() => p.onToggleCategory?.(c.id)}
                        data-frontman-category={c.id}
                      />
                      <span>{t(c.label)}</span>
                    </label>
                  )
                })}
              </div>
            </div>

            <div className="flex flex-wrap gap-6">
              <div className="flex items-center gap-2">
                <Toggle checked={p.allowOverride} onChange={(v) => p.onAllowOverride?.(v)} />
                <span className="text-text-1">{t('Allow explicit overrides (/research, /code, /deep, /lead)')}</span>
              </div>
              <div className="flex items-center gap-2">
                <Toggle checked={p.fallbackToFrontman} onChange={(v) => p.onFallback?.(v)} />
                <span className="text-text-1">{t('Fall back to Lead model if specialist is unavailable')}</span>
              </div>
            </div>

            <label className="block space-y-1 text-text-2">
              <span>{t('Lead model system prompt')}</span>
              <textarea
                rows={2}
                value={p.systemPrompt}
                onChange={(e) => p.onSystemPrompt?.(e.target.value)}
                data-frontman-system-prompt
                className="w-full rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs text-text-0 outline-none"
              />
            </label>

            <p className="text-[11px] text-text-2">
              {t('Lead model is the default shipping role for v1. Switchable alternate interaction modes are planned for a future v2 release.')}
            </p>
          </div>
        )}
      </div>
    </section>
  )
}

export default function FrontmanPanel() {
  const t = useT()
  const [config, setConfig] = useState<FrontmanConfigResponse | null>(null)
  const [frontmanModel, setFrontmanModel] = useState('')
  const [frontmanEngine, setFrontmanEngine] = useState('')
  const [systemPrompt, setSystemPrompt] = useState('')
  const [specialists, setSpecialists] = useState<SpecialistConfig[]>([])
  const [autoDelegate, setAutoDelegate] = useState(true)
  const [minHeavyChars, setMinHeavyChars] = useState(220)
  const [allowOverride, setAllowOverride] = useState(true)
  const [fallbackToFrontman, setFallbackToFrontman] = useState(true)
  const [categories, setCategories] = useState<SpecialistCategory[]>(['research', 'coding', 'reasoning'])
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [testPrompt, setTestPrompt] = useState('')
  const [preview, setPreview] = useState<FrontmanDecision | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const applyConfig = useCallback((c: FrontmanConfigResponse) => {
    setConfig(c)
    setFrontmanModel(c.frontman.model ?? '')
    setFrontmanEngine(c.frontman.engine_id ?? '')
    setSystemPrompt(c.frontman.system_prompt ?? '')
    setSpecialists(c.specialists ?? [])
    setAutoDelegate(c.routing.auto_delegate)
    setMinHeavyChars(c.routing.min_heavy_chars)
    setAllowOverride(c.routing.allow_explicit_override)
    setFallbackToFrontman(c.routing.fallback_to_frontman)
    setCategories(c.routing.categories ?? ['research', 'coding', 'reasoning'])
  }, [])

  useEffect(() => {
    let alive = true
    fetchFrontmanConfig()
      .then((c) => { if (alive) applyConfig(c) })
      .catch((e: unknown) => { if (alive) setError(e instanceof Error ? e.message : t('Failed to load Lead model settings')) })
    return () => { alive = false }
  }, [applyConfig])

  const onSpecialistChange = (id: string, patch: Partial<SpecialistConfig>) => {
    setSpecialists((prev) => prev.map((s) => (s.id === id ? { ...s, ...patch } : s)))
  }

  const onToggleCategory = (cat: SpecialistCategory) => {
    setCategories((prev) => (prev.includes(cat) ? prev.filter((c) => c !== cat) : [...prev, cat]))
  }

  const onSave = async () => {
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      const saved = await saveFrontmanConfig({
        frontman: { engine_id: frontmanEngine, model: frontmanModel, system_prompt: systemPrompt },
        specialists,
        routing: {
          auto_delegate: autoDelegate,
          min_heavy_chars: minHeavyChars,
          allow_explicit_override: allowOverride,
          fallback_to_frontman: fallbackToFrontman,
          categories,
        },
      })
      applyConfig(saved)
      setNotice(t('Lead model settings saved.'))
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : t('Could not save Lead model settings'))
    } finally {
      setBusy(false)
    }
  }

  const onPreviewRoute = async () => {
    if (!testPrompt.trim()) return
    setBusy(true)
    setError(null)
    try {
      const res = await previewFrontmanRoute(testPrompt)
      setPreview(res.decision)
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : t('Could not preview route'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <FrontmanPanelView
      config={config}
      frontmanModel={frontmanModel}
      frontmanEngine={frontmanEngine}
      systemPrompt={systemPrompt}
      specialists={specialists}
      autoDelegate={autoDelegate}
      minHeavyChars={minHeavyChars}
      allowOverride={allowOverride}
      fallbackToFrontman={fallbackToFrontman}
      categories={categories}
      advancedOpen={advancedOpen}
      testPrompt={testPrompt}
      preview={preview}
      busy={busy}
      error={error}
      notice={notice}
      onFrontmanModel={setFrontmanModel}
      onFrontmanEngine={setFrontmanEngine}
      onSystemPrompt={setSystemPrompt}
      onSpecialistChange={onSpecialistChange}
      onAutoDelegate={setAutoDelegate}
      onMinHeavyChars={setMinHeavyChars}
      onAllowOverride={setAllowOverride}
      onFallback={setFallbackToFrontman}
      onToggleCategory={onToggleCategory}
      onToggleAdvanced={() => setAdvancedOpen((v) => !v)}
      onTestPrompt={setTestPrompt}
      onPreviewRoute={onPreviewRoute}
      onSave={onSave}
      t={t}
    />
  )
}
