import { fillText } from '../lib/translatedMessage'
import { readableMessage } from '../lib/displayLabels'
import { Activity, ChevronDown, ChevronRight, Cpu, FlaskConical, GraduationCap, Laptop, ListOrdered, Network, RefreshCw, Server } from '../lib/icons'
import AddComputerModal from '../components/AddComputerModal'
import { fetchLanDiscovery, fetchRemoteJobPolicy, fetchRemoteModelsStatus, runRemoteModelAction, setExternalModelHandover, unpairLanComputer, updateRemoteJobPolicy, type RemoteJobPolicyResponse, type RemoteModelsStatusResponse } from '../lib/nodeSwarmOverviewApi'
import { useCallback, useEffect, useRef, useState } from 'react'
import { useT } from '../lib/i18n'
import { modelSourceLabel } from '../lib/plainLabels'
import { BACKEND } from '../lib/api'
import {
  fetchSwarmOverview,
  swarmStatusLabel,
  type SwarmOverviewMachine,
  type SwarmOverviewResponse,
} from '../lib/nodeSwarmOverviewApi'

export const SWARM_OVERVIEW_POLL_OPTIONS = [0, 5, 15, 60] as const
export type SwarmOverviewFilter = 'all' | 'online' | 'unknown' | 'working' | 'queued'

export interface SwarmOverviewBodyProps {
  data: SwarmOverviewResponse | null
  loading: boolean
  error: string | null
  advancedOpen: boolean
  filter: SwarmOverviewFilter
  pollSec: number
  mockMode: boolean
  onRefresh: () => void
  onToggleAdvanced: () => void
  onFilter: (f: SwarmOverviewFilter) => void
  onPoll: (sec: number) => void
  now?: number
}

export function matchesFilter(m: SwarmOverviewMachine, f: SwarmOverviewFilter): boolean {
  switch (f) {
    case 'online':
      return m.connection === 'online'
    case 'unknown':
      return m.connection !== 'online'
    case 'working':
      return m.workload === 'busy' || m.workload === 'benchmarking' || m.workload === 'training'
    case 'queued':
      return m.queue.known && m.queue.count > 0
    default:
      return true
  }
}

function tone(m: SwarmOverviewMachine): string {
  if (m.workload === 'training') return 'bg-accent/15 text-accent'
  if (m.workload === 'benchmarking') return 'bg-accent/15 text-accent'
  if (m.workload === 'busy') return 'bg-warning/15 text-warning'
  if (m.connection === 'online') return 'bg-success/15 text-success'
  return 'bg-bg-3 text-text-2'
}

function agoText(ms: number | null, now: number, t: (s: string) => string): string {
  if (ms == null) return t('Never reported')
  const s = Math.max(0, Math.round((now - ms) / 1000))
  if (s < 5) return t('Just now')
  if (s < 60) return fillText(t('{n} seconds ago'), { n: s })
  const m = Math.round(s / 60)
  if (m < 60) return fillText(t('{n} minutes ago'), { n: m })
  return fillText(t('{n} hours ago'), { n: Math.round(m / 60) })
}

function modelText(m: SwarmOverviewMachine, t: (s: string) => string): string {
  const md = m.model
  if (md.kind === 'training') return t('Training') + (md.name ? ': ' + md.name : '')
  if (md.kind === 'benchmark') return t('Benchmark running') + (md.name ? ' (' + md.name + ')' : '')
  if (md.kind === 'model') {
    const extra = md.models.length > 1 ? ' (+' + (md.models.length - 1) + ')' : ''
    return (md.name ?? md.models[0] ?? t('Model loaded')) + extra
  }
  if (md.kind === 'none') return t('No model loaded')
  return t('Unknown')
}

function ModelIcon({ kind }: { kind: string }) {
  if (kind === 'training') return <GraduationCap size={15} />
  if (kind === 'benchmark') return <FlaskConical size={15} />
  return <Cpu size={15} />
}

export function SwarmOverviewBody(p: SwarmOverviewBodyProps) {
  const t = useT()
  const [addOpen, setAddOpen] = useState(false)
  const [jobPolicy, setJobPolicy] = useState<RemoteJobPolicyResponse | null>(null)
  const [allowedInput, setAllowedInput] = useState('')
  const [maxConcInput, setMaxConcInput] = useState(1)
  const [policyMsg, setPolicyMsg] = useState<string | null>(null)

  const loadJobPolicy = useCallback(async () => {
    try {
      const res = await fetchRemoteJobPolicy()
      setJobPolicy(res)
      setAllowedInput((res.policy.allowed_models ?? []).join(', '))
      setMaxConcInput(res.policy.max_concurrent || 1)
    } catch { /* ignore */ }
  }, [])

  const [remoteModels, setRemoteModels] = useState<RemoteModelsStatusResponse | null>(null)
  const [pendingModelAction, setPendingModelAction] = useState<{
    machineId: string
    machineLabel: string
    action: 'start' | 'stop' | 'swap'
    profileId: string
    stopProfileIds?: string[]
  } | null>(null)
  const [modelActionBusy, setModelActionBusy] = useState(false)
  const [modelActionFeedback, setModelActionFeedback] = useState<{ tone: 'ok' | 'err'; text: string } | null>(null)

  const loadRemoteModels = useCallback(async () => {
    try {
      const res = await fetchRemoteModelsStatus()
      setRemoteModels(res)
    } catch { /* ignore */ }
  }, [])

  useEffect(() => { void loadJobPolicy(); void loadRemoteModels() }, [loadJobPolicy, loadRemoteModels, p.data])
  const [canManagePairing, setCanManagePairing] = useState(true)
  useEffect(() => {
    fetchLanDiscovery().then((d) => setCanManagePairing(d.can_manage_pairing !== false)).catch(() => {})
  }, [])
  const now = p.now ?? Date.now()
  const machines = (p.data?.machines ?? []).filter((m) => matchesFilter(m, p.filter))
  const s = p.data?.summary
  const cards: Array<[string, string, string | number, string]> = [
    ['machines', t('Machines'), s?.machines ?? '–', 'text-text-0'],
    ['online', t('Online'), s?.online ?? '–', 'text-success'],
    ['unknown', t('Status unknown'), s?.unknown ?? '–', 'text-text-2'],
    ['working', t('Working now'), s ? s.busy + s.benchmarking + s.training : '–', 'text-accent'],
    ['queued', t('Queued items'), s?.queued_items ?? '–', 'text-text-0'],
  ]
  return (
    <div className="flex-1 overflow-y-auto bg-bg-2 p-6" data-swarm-overview-page>
      <div className="mx-auto max-w-6xl space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="flex items-center gap-2 text-2xl font-bold text-text-0">
              <Network size={24} className="text-accent" />
              {t('Overview')}
            </h1>
            <p className="mt-1 text-sm text-text-2">
              {t('Every machine in your swarm at a glance: whether it is reachable, what model or job it is running, what it is doing now, and what is waiting for it.')}
            </p>
          </div>
          <div className="flex items-center gap-2">
            {canManagePairing && <button
              type="button"
              onClick={() => setAddOpen(true)}
              className="inline-flex items-center gap-2 rounded-lg bg-text-0 px-3.5 py-2 text-sm font-semibold text-bg-0 hover:opacity-90"
              data-add-computer-btn
            >
              <Laptop size={15} />
              {t('Add a Computer')}
            </button>}
            <button
              type="button"
              onClick={p.onRefresh}
              disabled={p.loading}
              className="inline-flex items-center gap-2 rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
              data-swarm-overview-refresh
            >
              <RefreshCw size={15} className={p.loading ? 'animate-spin' : ''} />
              {t('Refresh')}
            </button>
          </div>
        </div>

        {p.mockMode && (
          <div role="status" className="rounded-lg border border-warning/40 bg-warning/10 px-4 py-2 text-sm text-text-1" data-swarm-overview-mock>
            {t('Demo mode: this page shows sample machines, not a real swarm.')}
          </div>
        )}
        {p.error && (
          <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger" data-swarm-overview-error>
            {readableMessage(p.error)}
          </div>
        )}

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
          {cards.map(([id, label, value, cls]) => (
            <div key={id} className="rounded-xl border border-line bg-bg-1 p-4" data-swarm-overview-card={id}>
              <div className="text-xs uppercase tracking-wide text-text-2">{label}</div>
              <div className={'mt-1 text-lg font-bold ' + cls}>{value}</div>
            </div>
          ))}
        </div>

        {p.data && machines.length === 0 && (
          <div className="rounded-xl border border-line bg-bg-1 p-6 text-center text-sm text-text-2" data-swarm-overview-empty>
            {p.data.machines.length === 0 ? t('No machines reported yet.') : t('No machines match this filter.')}
          </div>
        )}

        <div className="grid gap-4 md:grid-cols-2">
          {machines.map((m) => (
            <div key={(m.local ? 'local:' : 'peer:') + m.node_id} className="rounded-xl border border-line bg-bg-1 p-4 space-y-3" data-swarm-overview-machine={m.local ? 'local' : 'peer'} data-workload={m.workload} data-connection={m.connection}>
              <div className="flex items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="flex items-center gap-2 font-semibold text-text-0">
                    <Server size={16} className="text-text-2" />
                    <span className="truncate">{t(m.label)}</span>
                    {m.local && <span className="rounded bg-bg-3 px-1.5 py-0.5 text-xs text-text-2" data-swarm-overview-local-marker>{t('(this computer)')}</span>}
                  </div>
                  <div className="mt-0.5 text-xs text-text-2">{t('Last seen')}: {agoText(m.last_seen_ms, now, t)}</div>
                </div>
                <span className={'shrink-0 rounded-full px-2.5 py-1 text-xs font-medium ' + tone(m)} data-swarm-overview-status>
                  {t(swarmStatusLabel(m))}
                </span>
              </div>

              <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1.5 text-sm">
                <dt className="flex items-center gap-1.5 text-text-2"><ModelIcon kind={m.model.kind} />{t('Model / job')}</dt>
                <dd className="text-text-0" data-swarm-overview-model>{modelText(m, t)}</dd>
                {!m.local && (
                  <>
                    <dt className="flex items-center gap-1.5 text-text-2">{t('Work sharing')}</dt>
                    <dd className="text-text-0" data-swarm-overview-work-sharing>
                      {m.accepts_remote_jobs === true && m.models_visible !== false
                        ? t('Accepting work')
                        : m.models_visible === false
                          ? t('Paired, but not accepting work (model visibility off)')
                          : t('Paired, but not accepting work')}
                    </dd>
                  </>
                )}
                <dt className="flex items-center gap-1.5 text-text-2"><Activity size={15} />{t('Doing now')}</dt>
                <dd className="text-text-0" data-swarm-overview-activity>{t(m.activity)}</dd>
                <dt className="flex items-center gap-1.5 text-text-2"><ListOrdered size={15} />{t('Queued')}</dt>
                <dd className="text-text-0" data-swarm-overview-queue>
                  {!m.queue.known ? (
                    <span className="text-text-2">{t('Not reported')}</span>
                  ) : m.queue.count === 0 ? (
                    t('Nothing queued')
                  ) : (
                    <>
                      <span className="font-medium">{m.queue.count}</span>
                      <ul className="mt-1 list-disc pl-5 text-text-1">
                        {m.queue.items.slice(0, 5).map((q, i) => (
                          <li key={(q.id ?? '') + i}>{t(q.label)}</li>
                        ))}
                        {m.queue.items.length > 5 && <li className="list-none text-text-2">{fillText(t('+{n} more'), { n: m.queue.items.length - 5 })}</li>}
                      </ul>
                    </>
                  )}
                </dd>
              </dl>


          {p.advancedOpen && (
                <div className="rounded-lg border border-line bg-bg-2 p-3 text-xs text-text-1 space-y-1" data-swarm-overview-details>
                  <div><span className="text-text-2">{t('Node ID')}:</span> <code>{m.node_id || t('(not assigned)')}</code></div>
                  <div><span className="text-text-2">{t('Known from')}:</span> {m.sources.join(', ') || '–'}</div>
                  <div><span className="text-text-2">{t('Connection')}:</span> {m.connection} · <span className="text-text-2">{t('Workload')}:</span> {m.workload}</div>
                  <div><span className="text-text-2">{t('Model source')}:</span> {modelSourceLabel(m.model.source)}{m.model.engine ? ' · ' + m.model.engine : ''}</div>
                  {m.model.models.length > 0 && <div><span className="text-text-2">{t('Models listed')}:</span> {m.model.models.join(', ')}</div>}
                  {m.node_status && <div><span className="text-text-2">{t('Authority-log status')}:</span> {m.node_status}</div>}
                  {m.hardware && (
                    <div>
                      <span className="text-text-2">{t('Hardware')}:</span>{' '}
                      {[m.hardware.gpu_class, m.hardware.runtime, m.hardware.cpu_cores ? m.hardware.cpu_cores + ' CPU' : '', m.hardware.vram_bytes ? Math.round(m.hardware.vram_bytes / 2 ** 30) + ' ' + t('GB VRAM') : ''].filter(Boolean).join(' · ')}
                    </div>
                  )}
                  {m.last_seen_note && <div className="text-text-2">{t(m.last_seen_note)}</div>}
                  {!m.queue.known && m.queue.note && <div className="text-text-2">{t(m.queue.note)}</div>}
                  {m.queue.known && m.queue.note && <div className="text-text-2">{t(m.queue.note)}</div>}
                  {m.engines && m.engines.length > 0 && (
                    <table className="mt-1 w-full" data-swarm-overview-engines>
                      <thead className="text-text-2"><tr><th className="text-left font-normal">{t('Engine')}</th><th className="text-left font-normal">{t('Endpoint')}</th><th className="text-left font-normal">{t('Reachable')}</th><th className="text-left font-normal">{t('Models')}</th></tr></thead>
                      <tbody>
                        {m.engines.map((e) => (
                          <tr key={e.id}>
                            <td>{e.name ?? e.id}{e.selected ? ' ★' : ''}</td>
                            <td><code>{e.endpoint || '–'}</code></td>
                            <td>{e.reachable ? t('yes') : t('no')}</td>
                            <td>{e.models.length ? e.models.join(', ') : '–'}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  )}
                </div>
              )}
            </div>
          ))}
        </div>

        {p.data && p.data.notes.length > 0 && (
          <ul className="space-y-1 text-xs text-text-2" data-swarm-overview-notes>
            {p.data.notes.map((n) => <li key={n}>{t(n)}</li>)}
          </ul>
        )}

        {canManagePairing && jobPolicy && (
          <div className="rounded-xl border border-line bg-bg-1 p-4 space-y-3" data-remote-job-permissions>
            <div>
              <h2 className="text-sm font-semibold text-text-0">{t('Work sharing on this computer')}</h2>
              <p className="text-xs text-text-2">{t('Permissions are per paired computer and start off. Turn on both to let a paired computer see your models and send jobs here.')}</p>
            </div>
            {policyMsg && <div className="text-xs text-success" data-remote-job-policy-msg>{policyMsg}</div>}
            {jobPolicy.paired_peers.length === 0 ? (
              <div className="text-xs text-text-2">{t('No paired computers yet. Use Add a Computer to pair one.')}</div>
            ) : (
              <div className="space-y-2">
                {jobPolicy.paired_peers.map((peer) => (
                  <div key={peer.node_id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-line bg-bg-2 px-3 py-2 text-xs" data-peer-perm-row={peer.node_id}>
                    <div>
                      <div className="font-semibold text-text-0">{peer.display_name}</div>
                      <div className="text-text-2 font-mono">{peer.addr}</div>
                    </div>
                    <div className="flex flex-wrap items-center gap-4">
                      <label className="inline-flex items-center gap-1.5 text-text-1 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={peer.permissions.see_models}
                          data-peer-see-models={peer.node_id}
                          onChange={async (e) => {
                            await updateRemoteJobPolicy({ peer_node_id: peer.node_id, see_models: e.target.checked })
                            setPolicyMsg(t('Saved.'))
                            await loadJobPolicy()
                            p.onRefresh()
                          }}
                        />
                        {t('See my models')}
                      </label>
                      <label className="inline-flex items-center gap-1.5 text-text-1 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={peer.permissions.send_jobs}
                          data-peer-send-jobs={peer.node_id}
                          onChange={async (e) => {
                            await updateRemoteJobPolicy({ peer_node_id: peer.node_id, send_jobs: e.target.checked })
                            setPolicyMsg(t('Saved.'))
                            await loadJobPolicy()
                            p.onRefresh()
                          }}
                        />
                        {t('Send jobs here')}
                      </label>
                      <label className="inline-flex items-center gap-1.5 text-text-1 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={!!peer.permissions.control_models}
                          data-peer-control-models={peer.node_id}
                          onChange={async (e) => {
                            await updateRemoteJobPolicy({ peer_node_id: peer.node_id, control_models: e.target.checked })
                            setPolicyMsg(t('Saved.'))
                            await loadJobPolicy()
                            await loadRemoteModels()
                            p.onRefresh()
                          }}
                        />
                        {t('Control my models')}
                      </label>
                      <button
                        type="button"
                        data-peer-unpair={peer.node_id}
                        onClick={async () => {
                          await unpairLanComputer(peer.node_id)
                          setPolicyMsg(t('Unpaired.'))
                          await loadJobPolicy()
                          p.onRefresh()
                        }}
                        className="rounded border border-danger/40 px-2 py-1 text-danger hover:bg-danger/10"
                      >
                        {t('Unpair')}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
            <div className="flex flex-wrap items-end gap-3 border-t border-line pt-3 text-xs">
              <label className="flex flex-col gap-1 text-text-2">
                {t('Allowed models (blank = all local models)')}
                <input
                  type="text"
                  value={allowedInput}
                  onChange={(e) => setAllowedInput(e.target.value)}
                  placeholder={t('e.g. model-a, model-b')}
                  className="input text-xs w-64"
                  data-remote-job-allowed-models
                />
              </label>
              <label className="flex flex-col gap-1 text-text-2">
                {t('Max concurrent jobs')}
                <input
                  type="number"
                  min={1}
                  max={16}
                  value={maxConcInput}
                  onChange={(e) => setMaxConcInput(Math.max(1, Number(e.target.value) || 1))}
                  className="input text-xs w-20"
                  data-remote-job-max-concurrent
                />
              </label>
              <button
                type="button"
                data-remote-job-save-limits
                onClick={async () => {
                  const list = allowedInput.split(',').map((s) => s.trim()).filter(Boolean)
                  await updateRemoteJobPolicy({ allowed_models: list, set_allowed_models: true, max_concurrent: maxConcInput })
                  setPolicyMsg(t('Limits saved.'))
                  await loadJobPolicy()
                }}
                className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 font-medium text-text-0 hover:bg-bg-3"
              >
                {t('Save limits')}
              </button>
            </div>
          </div>
        )}

        {remoteModels && (
          <div className="rounded-xl border border-line bg-bg-1 p-4 space-y-3" data-remote-models-panel>
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-text-0">{t('Models & servers across your swarm')}</h2>
                <p className="text-xs text-text-2">{t('Each computer manages only its own models. Paired computers need Control my models turned on before Start, Stop, or Swap requests are accepted.')}</p>
              </div>
              <button
                type="button"
                onClick={() => { void loadRemoteModels() }}
                className="rounded border border-line bg-bg-2 px-2.5 py-1 text-xs text-text-1 hover:bg-bg-3"
                data-remote-models-refresh
              >
                {t('Refresh models')}
              </button>
            </div>

            {pendingModelAction && (
              <div className="rounded-lg border border-warn/50 bg-warn/10 p-3 text-xs space-y-2" data-model-confirm>
                <div className="font-semibold text-text-0">
                  {pendingModelAction.action === 'start' && (t('Confirm Start') + ': ' + pendingModelAction.profileId + ' on ' + pendingModelAction.machineLabel)}
                  {pendingModelAction.action === 'stop' && (t('Confirm Stop') + ': ' + pendingModelAction.profileId + ' on ' + pendingModelAction.machineLabel)}
                  {pendingModelAction.action === 'swap' && (t('Confirm Swap') + ': ' + pendingModelAction.profileId + ' on ' + pendingModelAction.machineLabel)}
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    disabled={modelActionBusy}
                    data-model-confirm-yes
                    onClick={async () => {
                      const act = pendingModelAction
                      setModelActionBusy(true)
                      setModelActionFeedback({ tone: 'ok', text: act.action.toUpperCase() + ' ' + act.profileId + ' on ' + act.machineLabel + '...' })
                      try {
                        const res = await runRemoteModelAction({
                          machine_id: act.machineId,
                          action: act.action,
                          profile_id: act.profileId,
                          stop_profile_ids: act.stopProfileIds,
                        })
                        if (res.status === 'succeeded') {
                          setModelActionFeedback({ tone: 'ok', text: act.action + ' ' + act.profileId + ' on ' + act.machineLabel + ': succeeded' })
                        } else {
                          setModelActionFeedback({ tone: 'err', text: act.action + ' ' + act.profileId + ' on ' + act.machineLabel + ': ' + res.status + ' (' + (res.reason || res.error || 'refused') + ')' })
                        }
                      } catch (err) {
                        setModelActionFeedback({ tone: 'err', text: err instanceof Error ? err.message : String(err) })
                      } finally {
                        setModelActionBusy(false)
                        setPendingModelAction(null)
                        await loadRemoteModels()
                        p.onRefresh()
                      }
                    }}
                    className="rounded bg-accent px-3 py-1 font-medium text-white hover:opacity-90 disabled:opacity-50"
                  >
                    {modelActionBusy ? t('Working...') : t('Confirm')}
                  </button>
                  <button
                    type="button"
                    disabled={modelActionBusy}
                    data-model-confirm-no
                    onClick={() => setPendingModelAction(null)}
                    className="rounded border border-line bg-bg-2 px-3 py-1 text-text-1 hover:bg-bg-3"
                  >
                    {t('Cancel')}
                  </button>
                </div>
              </div>
            )}

            {modelActionBusy && (
              <div className="text-xs text-accent" data-model-progress>{t('Applying model change on target machine...')}</div>
            )}

            {modelActionFeedback && (
              <div
                className={modelActionFeedback.tone === 'ok' ? 'text-xs text-success' : 'text-xs text-danger'}
                data-model-feedback
              >
                {modelActionFeedback.text}
              </div>
            )}

            <div className="space-y-3">
              {remoteModels.machines.map((mach) => {
                const runningProfiles = (mach.inventory.profiles || []).filter((pr) => pr.running)
                return (
                  <div key={mach.machine_id} className="rounded-lg border border-line bg-bg-2 p-3 space-y-2 text-xs" data-remote-model-machine={mach.machine_id}>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="font-semibold text-text-0">
                        {mach.label} {mach.is_local ? '(' + t('This computer') + ')' : ''}
                      </div>
                      <div className="text-text-2">
                        {mach.online
                          ? t('Online') + ' · ' + mach.inventory.busy_jobs + ' ' + t('busy') + ' · ' + mach.inventory.queued_jobs + ' ' + t('queued')
                          : mach.fetch_error || t('Offline or model visibility off')}
                      </div>
                    </div>

                    {(mach.inventory.external_models || []).length > 0 && (
                      <div className="space-y-1">
                        {(mach.inventory.external_models || []).map((em) => (
                          <div key={em.model_id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-line bg-bg-1 px-2.5 py-1.5" data-external-model-row={em.model_id}>
                            <div>
                              <span className="font-medium text-text-0">{em.model_id}</span>{' '}
                              <span className="rounded bg-warn/20 px-1.5 py-0.5 text-[11px] text-warn">
                                {em.handed_over ? t('Handed over (started outside HandySwarm)') : t('Started outside HandySwarm')}
                              </span>
                            </div>
                            {mach.is_local && remoteModels.can_manage && (
                              <button
                                type="button"
                                data-external-handover={em.model_id}
                                onClick={async () => {
                                  await setExternalModelHandover(em.model_id, !em.handed_over)
                                  await loadRemoteModels()
                                }}
                                className="rounded border border-line bg-bg-2 px-2 py-0.5 text-text-1 hover:bg-bg-3"
                              >
                                {em.handed_over ? t('Revoke handover') : t('Hand over to HandySwarm')}
                              </button>
                            )}
                          </div>
                        ))}
                      </div>
                    )}

                    {(mach.inventory.profiles || []).length === 0 ? (
                      <div className="text-text-2">
                        {mach.online ? t('No launch profiles registered on this machine yet.') : t('Turn on See my models or Control my models on that computer to inspect its models.')}
                      </div>
                    ) : (
                      <div className="space-y-1.5">
                        {(mach.inventory.profiles || []).map((prof) => (
                          <div key={prof.worker_id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-line bg-bg-1 px-2.5 py-1.5" data-model-profile-row={mach.machine_id + ':' + prof.worker_id}>
                            <div className="gap-2">
                              <span className="font-medium text-text-0">{prof.worker_id}</span>
                              {prof.model_id && <span className="text-text-2">({prof.model_id})</span>}
                              <span className={prof.running ? 'rounded bg-success/20 px-1.5 py-0.5 text-[11px] text-success' : 'rounded bg-bg-3 px-1.5 py-0.5 text-[11px] text-text-2'}>
                                {prof.state}
                              </span>
                            </div>
                            {remoteModels.can_manage && mach.online && (
                              <div className="flex items-center gap-1.5">
                                {!prof.running && (
                                  <button
                                    type="button"
                                    disabled={modelActionBusy}
                                    data-model-start={mach.machine_id + ':' + prof.worker_id}
                                    onClick={() => setPendingModelAction({
                                      machineId: mach.machine_id,
                                      machineLabel: mach.label,
                                      action: 'start',
                                      profileId: prof.worker_id,
                                    })}
                                    className="rounded border border-line bg-bg-2 px-2 py-0.5 text-text-0 hover:bg-bg-3 disabled:opacity-50"
                                  >
                                    {t('Start')}
                                  </button>
                                )}
                                {prof.running && (
                                  <button
                                    type="button"
                                    disabled={modelActionBusy}
                                    data-model-stop={mach.machine_id + ':' + prof.worker_id}
                                    onClick={() => setPendingModelAction({
                                      machineId: mach.machine_id,
                                      machineLabel: mach.label,
                                      action: 'stop',
                                      profileId: prof.worker_id,
                                      stopProfileIds: [prof.worker_id],
                                    })}
                                    className="rounded border border-danger/40 px-2 py-0.5 text-danger hover:bg-danger/10 disabled:opacity-50"
                                  >
                                    {t('Stop')}
                                  </button>
                                )}
                                {!prof.running && runningProfiles.length > 0 && (
                                  <button
                                    type="button"
                                    disabled={modelActionBusy}
                                    data-model-swap={mach.machine_id + ':' + prof.worker_id}
                                    onClick={() => setPendingModelAction({
                                      machineId: mach.machine_id,
                                      machineLabel: mach.label,
                                      action: 'swap',
                                      profileId: prof.worker_id,
                                      stopProfileIds: runningProfiles.map((rp) => rp.worker_id),
                                    })}
                                    className="rounded border border-accent/50 px-2 py-0.5 text-accent hover:bg-accent/10 disabled:opacity-50"
                                  >
                                    {t('Swap')}
                                  </button>
                                )}
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                )
              })}
            </div>
          </div>
        )}

        <div className="rounded-xl border border-line bg-bg-1">
          <button type="button" onClick={p.onToggleAdvanced} className="flex w-full items-center gap-2 px-4 py-3 text-sm font-medium text-text-1 hover:text-text-0" aria-expanded={p.advancedOpen} data-swarm-overview-advanced-toggle>
            {p.advancedOpen ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
            {t('Advanced / Details')}
          </button>
          {p.advancedOpen && (
            <div className="flex flex-wrap gap-6 border-t border-line px-4 py-3 text-sm" data-swarm-overview-advanced>
              <label className="flex items-center gap-2 text-text-1">
                {t('Show machines')}
                <select value={p.filter} onChange={(e) => p.onFilter(e.target.value as SwarmOverviewFilter)} className="rounded border border-line bg-bg-2 px-2 py-1 text-text-0" data-swarm-overview-filter>
                  <option value="all">{t('All')}</option>
                  <option value="online">{t('Online')}</option>
                  <option value="unknown">{t('Status unknown')}</option>
                  <option value="working">{t('Working now')}</option>
                  <option value="queued">{t('With queued work')}</option>
                </select>
              </label>
              <label className="flex items-center gap-2 text-text-1">
                {t('Auto-refresh')}
                <select value={p.pollSec} onChange={(e) => p.onPoll(Number(e.target.value))} className="rounded border border-line bg-bg-2 px-2 py-1 text-text-0" data-swarm-overview-poll>
                  {SWARM_OVERVIEW_POLL_OPTIONS.map((o) => (
                    <option key={o} value={o}>{o === 0 ? t('Off') : o + ' ' + t('seconds')}</option>
                  ))}
                </select>
              </label>
              {p.data && <div className="text-text-2">{t('Snapshot taken')}: {new Date(p.data.generated_at_ms).toLocaleTimeString()}</div>}
            </div>
          )}
        </div>
      </div>
      {addOpen && <AddComputerModal onClose={() => setAddOpen(false)} onPaired={() => { setAddOpen(false); p.onRefresh() }} />}
    </div>
  )
}

export default function SwarmOverviewPage() {
  const [data, setData] = useState<SwarmOverviewResponse | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [advancedOpen, setAdvancedOpen] = useState(false)
  const [filter, setFilter] = useState<SwarmOverviewFilter>('all')
  const [pollSec, setPollSec] = useState(0)
  const seq = useRef(0)

  const load = useCallback(async () => {
    const id = ++seq.current
    setLoading(true)
    try {
      const d = await fetchSwarmOverview()
      if (id !== seq.current) return
      setData(d)
      setError(null)
    } catch (e) {
      if (id !== seq.current) return
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      if (id === seq.current) setLoading(false)
    }
  }, [])

  useEffect(() => {
    void load()
  }, [load])

  useEffect(() => {
    if (!pollSec) return
    const h = window.setInterval(() => void load(), pollSec * 1000)
    return () => window.clearInterval(h)
  }, [pollSec, load])

  return (
    <SwarmOverviewBody
      data={data}
      loading={loading}
      error={error}
      advancedOpen={advancedOpen}
      filter={filter}
      pollSec={pollSec}
      mockMode={BACKEND === 'mock'}
      onRefresh={() => void load()}
      onToggleAdvanced={() => setAdvancedOpen((v) => !v)}
      onFilter={setFilter}
      onPoll={setPollSec}
    />
  )
}
