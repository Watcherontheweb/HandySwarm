import { readableMessage, readableValue } from '../lib/displayLabels'
import { useDockInstances, isUnsandboxedRunning } from './SandboxBadge'
import { ShieldCheck } from '../lib/icons'
import { useCallback, useEffect, useState } from 'react'
import { useT, t as translate } from '../lib/i18n'
import {
  fetchRefusalRouting,
  previewRefusalRouting,
  updateRefusalRouting,
  type RefusalDecision,
  type RefusalMode,
  type RefusalRoutingStatus,
} from '../lib/nodeRefusalRoutingApi'

export function RefusalRoutingPanelView({
  status,
  busy,
  slotDraft,
  onSlotDraft,
  onSave,
  previewText,
  onPreviewText,
  onPreview,
  preview,
  error,
  t,
}: {
  status: RefusalRoutingStatus | null
  busy?: boolean
  slotDraft: string
  onSlotDraft: (v: string) => void
  onSave: (patch: { enabled?: boolean; slot_models?: string[]; mode?: RefusalMode; show_indicator?: boolean }) => void
  previewText: string
  onPreviewText: (v: string) => void
  onPreview: () => void
  preview: RefusalDecision | null
  error?: string | null
  t: (s: string) => string
}) {
  const cfg = status?.config
  return (
    <div className="space-y-6" data-refusal-routing-panel>
      <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4">
        <div className="flex items-center gap-2 text-base font-semibold text-text-0">
          <ShieldCheck size={18} className="text-accent" />
          {t('Refusal-aware routing')}
        </div>
        <p className="text-xs text-text-2">
          {t('Send chunks that safety-aligned models often refuse (security analysis, dark or mature fiction, blunt troubleshooting) to an admin-assigned abliterated local model. Off until an admin assigns a model.')}
        </p>
        <p className="text-xs text-text-1" data-refusal-boundary>
          {t('Choosing this model only changes which model writes the reply. It does not change the existing tool permissions, prompt-injection checks, signed approvals or spend caps.')}
        </p>
          <DockSandboxCounts />
        {error && <p className="text-xs text-danger">{error}</p>}
        {cfg && (
          <>
            <div className="flex flex-wrap items-center gap-3 text-sm">
              <span className="text-text-2">{t('Status')}:</span>
              <span data-refusal-enabled className={cfg.enabled ? 'text-success' : 'text-text-1'}>
                {cfg.enabled ? t('On') : t('Off')}
              </span>
              <span className="text-text-2">{t('Slot model')}:</span>
              <span data-refusal-slot className="text-text-0">{cfg.slot_model || t('Unassigned')}</span>
            </div>
            <label className="block text-xs text-text-2">
              {t('Abliterated local model id')}
              <input
                value={slotDraft}
                onChange={(e) => onSlotDraft(e.target.value)}
                data-refusal-slot-input
                className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0"
              />
            </label>
            <label className="block text-xs text-text-2">
              {t('Routing mode')}
              <select
                value={cfg.mode}
                disabled={busy}
                onChange={(e) => onSave({ mode: e.target.value as RefusalMode })}
                data-refusal-mode
                className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0"
              >
                <option value="fallback_first">{t('Try the planned model first, re-route only if it refuses (proposed default)')}</option>
                <option value="pre_dispatch">{t('Send flagged chunks straight to the slot model')}</option>
              </select>
            </label>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={busy || !slotDraft.trim()}
                onClick={() => onSave({ enabled: true, slot_models: [slotDraft.trim()] })}
                data-refusal-enable
                className="rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50"
              >
                {t('Assign slot and turn on')}
              </button>
              <button
                type="button"
                disabled={busy || !cfg.enabled}
                onClick={() => onSave({ enabled: false })}
                data-refusal-disable
                className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0 disabled:opacity-50"
              >
                {t('Turn off')}
              </button>
              <label className="inline-flex items-center gap-1.5 text-xs text-text-1">
                <input
                  type="checkbox"
                  checked={cfg.show_indicator}
                  disabled={busy}
                  onChange={(e) => onSave({ show_indicator: e.target.checked })}
                  data-refusal-indicator-toggle
                />
                {t('Show a small marker on chunks routed to the slot')}
              </label>
            </div>
            <p className="text-xs text-text-2">
              {t('Profiles blocked from the slot')}: {cfg.blocked_ranks.map(profileRankLabel).join(', ') || t('none')}
            </p>
          </>
        )}
      </section>

      <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-3">
        <div className="text-sm font-semibold text-text-0">{t('Check a task')}</div>
        <textarea
          value={previewText}
          onChange={(e) => onPreviewText(e.target.value)}
          data-refusal-preview-input
          rows={3}
          className="w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-sm text-text-0"
        />
        <button
          type="button"
          disabled={busy || !previewText.trim()}
          onClick={onPreview}
          data-refusal-preview
          className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0 disabled:opacity-50"
        >
          {t('Check routing')}
        </button>
        {preview && (
          <p className="text-xs text-text-1" data-refusal-preview-result>
            {preview.route_to_slot ? t('Would route to the slot model') : t('Stays on the planned model')}
            {' · '}{readableMessage(preview.reason)}
            {preview.categories.length > 0 ? ' · ' + preview.categories.map(readableValue).join(', ') : ''}
            {preview.route_to_slot && preview.indicator && (
              <span className="ml-2 rounded-full bg-bg-3 px-2 py-0.5 text-[10px] text-text-2" data-refusal-indicator>
                {t('abliterated slot')}
              </span>
            )}
          </p>
        )}
        <p className="text-xs text-text-2">{t('The node records only category labels and counts, never the task text.')}</p>
      </section>

      {status && (
        <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-2" data-refusal-counters>
          <div className="text-sm font-semibold text-text-0">{t('Local counters')}</div>
          <p className="text-xs text-text-1">
            {t('Routed to slot')}: {status.counters.routed_to_slot} · {t('Refusal fallbacks')}: {status.counters.refusal_fallbacks} · {t('Blocked by profile')}: {status.counters.blocked_by_profile}
          </p>
          <p className="text-xs text-text-2">
            {Object.entries(status.counters.flagged_by_category).map(([k, v]) => k + ': ' + v).join(' · ')}
          </p>
        </section>
      )}
    </div>
  )
}

export default function RefusalRoutingPanel() {
  const t = useT()
  const [status, setStatus] = useState<RefusalRoutingStatus | null>(null)
  const [slotDraft, setSlotDraft] = useState('')
  const [previewText, setPreviewText] = useState('')
  const [preview, setPreview] = useState<RefusalDecision | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const refresh = useCallback(async () => {
    try {
      const s = await fetchRefusalRouting()
      setStatus(s)
      setSlotDraft((d) => d || s.config.slot_model)
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Could not load refusal routing'))
    }
  }, [t])

  useEffect(() => { void refresh() }, [refresh])

  const run = async (fn: () => Promise<void>) => {
    setBusy(true)
    setError(null)
    try {
      await fn()
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Action failed'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <RefusalRoutingPanelView
      status={status}
      busy={busy}
      slotDraft={slotDraft}
      onSlotDraft={setSlotDraft}
      onSave={(patch) => void run(async () => { setStatus(await updateRefusalRouting(patch)) })}
      previewText={previewText}
      onPreviewText={setPreviewText}
      onPreview={() => void run(async () => { setPreview((await previewRefusalRouting(previewText)).decision) })}
      preview={preview}
      error={error}
      t={t}
    />
  )
}

/** Display label for an account profile rank such as "minor". */
export function profileRankLabel(rank: string): string {
  const labels: Record<string, string> = { minor: 'Minor account', adult: 'Adult account', human: 'Person', agent: 'Bot', kid: 'Kid account', guardian: 'Guardian' }
  const key = rank.trim().toLowerCase()
  return labels[key] ? translate(labels[key]) : readableValue(rank)
}

function DockSandboxCounts() {
  const t = useT()
  const list = useDockInstances()
  const running = list.filter((i) => i.state === 'running')
  const sb = running.filter((i) => i.verified_mode === 'sandboxed').length
  const un = running.filter(isUnsandboxedRunning).length
  return (
    <p className="text-xs text-text-2" data-refusal-sandbox-counts>
      {t('Docked agents running now: {sandboxed} sandboxed, {unsandboxed} unsandboxed or not confirmed.', { sandboxed: sb, unsandboxed: un })}
    </p>
  )
}
