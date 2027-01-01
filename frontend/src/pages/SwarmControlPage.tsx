import { friendlyName, readableMessage, readableValue, auditActionLabel } from '../lib/displayLabels'
import { Activity, Boxes, Cpu, Mic, Play, Plus, RefreshCw, ShieldAlert, ShieldCheck, Square, Trash2 } from '../lib/icons'
import { useCallback, useEffect, useRef, useState } from 'react'
import { useLocation } from '../lib/router'
import { useT } from '../lib/i18n'
import { dockDescription, dockStage } from '../lib/dockLabels'
import { referenceLabel } from '../lib/referenceLabels'
import { protocolPresetLabel } from '../lib/plainLabels'
import RefusalRoutingPanel from '../components/RefusalRoutingPanel'
import BringYourOwnAgentPanel from '../components/BringYourOwnAgentPanel'
import TeamBoardPanel from '../components/TeamBoardPanel'
import PermissionsPanel from '../components/PermissionsPanel'
import AgentActionsSetting from '../components/AgentActionsSetting'
import { CloudSetupPermissions } from '../components/CloudSetup'
import SwarmOverviewPage from './SwarmOverviewPage'
import PairedComputersPanel from '../components/PairedComputersPanel'
import ModelLinesPanel from '../components/ModelLinesPanel'
import {
  checkGuardHalted,
  fetchProtocolPresets,
  fetchStandingGrants,
  fetchSwarmLifecycleStatus,
  fetchVoiceCatalog,
  fetchVoiceConfig,
  fetchWatchdogAlerts,
  releaseGuardHalt,
  swapSwarmModel,
  updateVoiceConfig,
  type GuardHaltedResponse,
  type GuardReleaseRequest,
  type StandingGrantItem,
  type SwarmLifecycleStatus,
  type SwarmLifecycleSwapRequest,
  type VoiceCatalogResponse,
  type VoiceConfig,
  type VoiceConfigPatch,
  type WatchdogAlert,
} from '../lib/nodeControlApi'
import {
  approveCustomAgent,
  checkByoaAgentHealth,
  denyCustomAgent,
  fetchDockStatus,
  installReferenceAdapter,
  pinDockInstanceModel,
  registerByoaAgent,
  removeByoaAgent,
  removeDockInstance,
  setDockMode,
  spawnDockInstance,
  startDockInstance,
  restartDockInstance,
  stopDockInstance,
  submitCustomAgent,
  updateByoaAgent,
  type DockAdapterInstallRecord,
  type DockByoaConfig,
  type DockByoaHealth,
  type DockCustomAgentApprovalRequest,
  type DockCustomAgentRequest,
  type DockRoutingMode,
  type DockSpawnRequest,
  type DockSandboxMode,
  type DockStatusResponse,
} from '../lib/nodeDockApi'
import { fetchDockSandbox } from '../lib/nodeDockApi'
import { SandboxBadge, isUnsandboxedRunning } from '../components/SandboxBadge'
import { DockLookupGrant } from '../components/DockLookupGrant'
import { SandboxModeRow, UnsandboxedConfirmDialog } from '../components/SandboxModeRow'

export type SwarmControlTab = 'overview' | 'swarm' | 'board' | 'routing' | 'dock' | 'voice' | 'grants' | 'guardrails'

export interface SwarmControlViewData {
  lifecycle: SwarmLifecycleStatus | null
  dock?: DockStatusResponse | null
  alerts: WatchdogAlert[]
  voiceCatalog: VoiceCatalogResponse | null
  voiceConfig: VoiceConfig | null
  grants: StandingGrantItem[]
  presets: string[]
}

export interface SwarmControlBodyProps {
  tab: SwarmControlTab
  onTab: (tab: SwarmControlTab) => void
  data: SwarmControlViewData
  loading: boolean
  busy: boolean
  error: string | null
  notice: string | null
  guardResult: GuardHaltedResponse | null
  onRefresh: () => void
  onSwapModel: (req: SwarmLifecycleSwapRequest) => void
  onUpdateVoice: (patch: VoiceConfigPatch) => void
  onCheckGuard: (runId: string) => void
  onReleaseGuard: (req: GuardReleaseRequest) => void
  onSetDockMode?: (mode: DockRoutingMode) => void
  onSpawnDockInstance?: (req: DockSpawnRequest) => void
  onStartDockInstance?: (instanceId: string, mode?: DockSandboxMode, confirm?: string) => void
  onRestartDockInstance?: (instanceId: string, mode: DockSandboxMode, confirm?: string) => void
  onStopDockInstance?: (instanceId: string) => void
  onPinDockModel?: (instanceId: string, model: string) => void
  onRemoveDockInstance?: (instanceId: string) => void
  onInstallReference?: (adapterType: string) => void
  onSubmitCustomAgent?: (req: DockCustomAgentRequest) => void
  onApproveCustomAgent?: (adapterType: string, req: DockCustomAgentApprovalRequest) => void
  onDenyCustomAgent?: (adapterType: string, reason?: string) => void
  byoaHealthById?: Record<string, DockByoaHealth>
  onRegisterByoaAgent?: (req: DockByoaConfig) => void
  onUpdateByoaAgent?: (id: string, req: DockByoaConfig) => void
  onRemoveByoaAgent?: (id: string) => void
  onCheckByoaHealth?: (id: string) => void
  t: (s: string) => string
}

const TABS: Array<{ id: SwarmControlTab; label: string }> = [
  { id: 'overview', label: 'Computers & Overview' },
  { id: 'swarm', label: 'Running Models' },
  { id: 'guardrails', label: 'Workflow' },
  { id: 'board', label: 'Team Board' },
  { id: 'routing', label: 'Refusal Routing' },
  { id: 'dock', label: 'Agent Dock' },
  { id: 'grants', label: 'Permissions' },
]

export function SwarmControlPageBody({
  tab,
  onTab,
  data,
  loading,
  busy,
  error,
  notice,
  guardResult,
  onRefresh,
  onSwapModel,
  onUpdateVoice,
  onCheckGuard,
  onReleaseGuard,
  onSetDockMode,
  onSpawnDockInstance,
  onStartDockInstance,
  onRestartDockInstance,
  onStopDockInstance,
  onPinDockModel,
  onRemoveDockInstance,
  onInstallReference,
  onSubmitCustomAgent,
  onApproveCustomAgent,
  onDenyCustomAgent,
  byoaHealthById,
  onRegisterByoaAgent,
  onUpdateByoaAgent,
  onRemoveByoaAgent,
  onCheckByoaHealth,
  t,
}: SwarmControlBodyProps) {
  const vc = data.voiceConfig
  const [listenMode, setListenMode] = useState(vc?.listen_mode ?? 'ptt')
  const [wakeWord, setWakeWord] = useState(vc?.wake_word ?? 'hey skein')
  const [muted, setMuted] = useState(vc?.muted ?? false)
  const [selectedVoice, setSelectedVoice] = useState(vc?.selected_voice_id ?? 'browser-default')
  const [ttsEndpoint, setTtsEndpoint] = useState(vc?.tts_endpoint ?? '')
  const [sttEndpoint, setSttEndpoint] = useState(vc?.stt_endpoint ?? '')
  const [byoVoice, setByoVoice] = useState(vc?.byo_voice_id ?? '')
  // The body mounts before the saved voice settings arrive, so fill the form once they load.
  const voiceFilled = useRef(false)
  useEffect(() => {
    if (!vc || voiceFilled.current) return
    voiceFilled.current = true
    setListenMode(vc.listen_mode ?? 'ptt')
    setWakeWord(vc.wake_word ?? 'hey skein')
    setMuted(!!vc.muted)
    setSelectedVoice(vc.selected_voice_id ?? 'browser-default')
    setTtsEndpoint(vc.tts_endpoint ?? '')
    setSttEndpoint(vc.stt_endpoint ?? '')
    setByoVoice(vc.byo_voice_id ?? '')
  }, [vc])

  const [runIdQuery, setRunIdQuery] = useState('run-demo-halt-1')
  const [relIncident, setRelIncident] = useState('')
  const [relSigner, setRelSigner] = useState('')
  const [relSig, setRelSig] = useState('')

  const dock = data.dock ?? null
  const dockMode: DockRoutingMode = dock?.mode ?? 'single_dynamic'
  const dockAdapters = dock?.adapters ?? []
  const dockInstances = dock?.instances ?? []
  const availableDockModels = Array.from(new Set([
    ...(dock?.available_models ?? []),
    ...(data.lifecycle?.profiles ?? []).map((p) => p.worker_id),
  ])).filter(Boolean)

  const [spawnAdapter, setSpawnAdapter] = useState('hermes')
  const [spawnName, setSpawnName] = useState('')
  const [spawnModel, setSpawnModel] = useState('')
  const [pinDrafts, setPinDrafts] = useState<Record<string, string>>({})
  // Sandbox choice is never remembered as Unsandboxed: it resets to Sandboxed.
  const [spawnSandbox, setSpawnSandbox] = useState<DockSandboxMode>('sandboxed')
  const [pendingUnsandboxed, setPendingUnsandboxed] = useState<null | { kind: 'spawn' | 'start' | 'restart'; id?: string }>(null)
  const [canUnsandboxed, setCanUnsandboxed] = useState(false)
  const [startModes, setStartModes] = useState<Record<string, DockSandboxMode>>({})
  useEffect(() => {
    let alive = true
    fetchDockSandbox().then((s) => { if (alive) setCanUnsandboxed(!!s.can_launch_unsandboxed) }).catch(() => { if (alive) setCanUnsandboxed(false) })
    return () => { alive = false }
  }, [data.dock])
  const dockCatalog = dock?.catalog ?? []
  const referenceAdapters = dockCatalog.filter((c) => c.kind === 'reference')
  const customAdapters = dockCatalog.filter((c) => c.kind === 'custom')
  const byoaAgents = data.dock?.custom_agents ?? []
  const [customId, setCustomId] = useState('')
  const [customLabel, setCustomLabel] = useState('')
  const [customEntry, setCustomEntry] = useState('')
  const [customSha, setCustomSha] = useState('')
  const [customCaps, setCustomCaps] = useState('dock.adapter, tools.read_file')
  const [approvalSigner, setApprovalSigner] = useState('owner-1')
  const [approvalSig, setApprovalSig] = useState('')

  const profiles = data.lifecycle?.profiles ?? []
  const running = data.lifecycle?.running_models ?? []
  const auditLog = data.lifecycle?.audit_log ?? []

  return (
    <div className="flex-1 overflow-y-auto bg-bg-2 p-6" data-swarm-page>
      <div className="mx-auto max-w-6xl space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="flex items-center gap-2 text-2xl font-bold text-text-0">
              <Cpu size={24} className="text-accent" />
              {t('Swarm')}
            </h1>
            <p className="mt-1 text-sm text-text-2">
              {t('Computers & Overview')}
            </p>
          </div>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading || busy}
            className="inline-flex items-center gap-2 rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
            data-swarm-refresh
          >
            <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
            {t('Refresh')}
          </button>
        </div>

        {error && (
          <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger" data-swarm-error>
            {error}
          </div>
        )}
        {notice && (
          <div role="status" className="rounded-lg border border-success/40 bg-success/10 px-4 py-3 text-sm text-success" data-swarm-notice>
            {notice}
          </div>
        )}

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-xl border border-line bg-bg-1 p-4">
            <div className="text-xs uppercase tracking-wide text-text-2">{t('Running Workers')}</div>
            <div className="mt-1 text-lg font-bold text-text-0" data-swarm-running-count>{running.length} / {profiles.length}</div>
            <div className="mt-0.5 text-xs text-text-2">{t('Lifecycle profiles')}</div>
          </div>
          <div className="rounded-xl border border-line bg-bg-1 p-4">
            <div className="text-xs uppercase tracking-wide text-text-2">{t('Watchdog Alerts')}</div>
            <div className="mt-1 text-lg font-bold text-text-0">{data.alerts.length}</div>
            <div className="mt-0.5 text-xs text-text-2">{t('Active escalations')}</div>
          </div>
          <div className="rounded-xl border border-line bg-bg-1 p-4">
            <div className="text-xs uppercase tracking-wide text-text-2">{t('Permissions')}</div>
            <div className="mt-1 text-lg font-bold text-text-0">{data.grants.length}</div>
            <div className="mt-0.5 text-xs text-text-2">{t('Active permissions')}</div>
          </div>
          <div className="rounded-xl border border-line bg-bg-1 p-4">
            <div className="text-xs uppercase tracking-wide text-text-2">{t('Voice Mode')}</div>
            <div className="mt-1 text-lg font-bold text-text-0">{vc?.muted ? t('voice.muted') : (listenModeLabel(vc?.listen_mode, t))}</div>
            <div className="mt-0.5 text-xs text-text-2">{data.voiceCatalog?.bundled_count ?? 0} {t('bundled weights')}</div>
          </div>
        </div>

        <div className="flex flex-wrap gap-2 border-b border-line pb-2" role="tablist">
          {TABS.map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              onClick={() => onTab(item.id)}
              data-swarm-tab={item.id}
              className={`rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${tab === item.id ? 'bg-accent text-white' : 'bg-bg-1 text-text-1 hover:bg-bg-3'}`}
            >
              {t(item.label)}
            </button>
          ))}
        </div>

        {tab === 'overview' && <><PairedComputersPanel /><SwarmOverviewPage /></>}

        {tab === 'swarm' && (
          <div className="space-y-6" data-swarm-lifecycle-panel>
            <ModelLinesPanel />
            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4">
              <div className="flex items-center gap-2 text-base font-semibold text-text-0">
                <Activity size={18} className="text-accent" />
                {t('Model Lifecycle Profiles')}
              </div>
              {profiles.length === 0 ? (
                <p className="text-sm text-text-2">{t('No model launch profiles registered yet.')}</p>
              ) : (
                <div className="divide-y divide-line rounded-lg border border-line bg-bg-2">
                  {profiles.map((p) => {
                    const active = running.find((r) => r.worker_id === p.worker_id)
                    return (
                      <div key={p.worker_id} className="flex flex-wrap items-center justify-between gap-3 p-3">
                        <div>
                          <div className="font-medium text-text-0">
                            {p.worker_id}{' '}
                            <span className={`ml-2 rounded-full px-2 py-0.5 text-xs ${active ? 'bg-success/20 text-success' : 'bg-bg-3 text-text-2'}`}>
                              {active ? `${readableValue(active.state)} (PID ${active.pid})` : t('stopped')}
                            </span>
                          </div>
                          <div className="text-xs text-text-2 font-mono">{p.health_url} · {p.binary_path}</div>
                        </div>
                        <div className="flex gap-2">
                          {active ? (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => onSwapModel({ action: 'stop', stop_worker_ids: [p.worker_id] })}
                              className="rounded-lg border border-danger/40 px-3 py-1.5 text-xs font-medium text-danger hover:bg-danger/10"
                            >
                              {t('Stop')}
                            </button>
                          ) : (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => onSwapModel({ action: 'start', start_worker_id: p.worker_id })}
                              className="rounded-lg bg-accent px-3 py-1.5 text-xs font-medium text-white hover:opacity-90"
                            >
                              {t('Start')}
                            </button>
                          )}
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}

              <div className="space-y-2">
                <div className="text-sm font-semibold text-text-0">{t('Watchdog Alerts')}</div>
                {data.alerts.length === 0 ? (
                  <p className="text-xs text-text-2">{t('No active watchdog alerts.')}</p>
                ) : (
                  <ul className="space-y-2">
                    {data.alerts.map((a, i) => (
                      <li key={a.id ?? i} className="rounded-lg border border-danger/40 bg-danger/10 px-3 py-2 text-xs text-danger">
                        {a.project_id ?? 'project'}: {readableMessage(a.reason ?? a.message ?? 'alert')}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              {auditLog.length > 0 && (
                <div className="space-y-2">
                  <div className="text-sm font-semibold text-text-0">{t('Recent Lifecycle Audit')}</div>
                  <div className="rounded-lg border border-line bg-bg-2 p-3 text-xs text-text-2 space-y-1 font-mono">
                    {auditLog.slice(0, 6).map((ev, i) => (
                      <div key={`${ev.timestamp}-${i}`}>{ev.timestamp} · {auditActionLabel(ev.action)} · {friendlyName(ev.worker_id)}</div>
                    ))}
                  </div>
                </div>
              )}
            </section>
          </div>
        )}

        {tab === 'board' && <TeamBoardPanel />}

        {tab === 'routing' && <RefusalRoutingPanel />}

        {tab === 'dock' && (
          <div className="space-y-6" data-dock-panel>
            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2 text-base font-semibold text-text-0">
                  <Boxes size={18} className="text-accent" />
                  {t('Agent Concurrency & Brain Assignment Mode')}
                </div>
                <span className="inline-flex items-center gap-1.5 rounded-full border border-success/40 bg-success/10 px-2.5 py-0.5 text-xs font-medium text-success" data-dock-policy-badge>
                  <ShieldCheck size={13} />
                  {t('Node Policy & Approvals Apply')}
                </span>
              </div>
              <p className="text-sm text-text-2">
                {t('Choose whether one docked agent dynamically uses the strongest available swarm model, or run multiple independent agent instances concurrently with each pinned to its own model.')}
              </p>
              <div className="grid gap-3 md:grid-cols-2">
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => onSetDockMode?.('single_dynamic')}
                  data-dock-mode-btn="single_dynamic"
                  className={`rounded-xl border p-4 text-left transition-colors ${dockMode === 'single_dynamic' ? 'border-accent bg-accent/10' : 'border-line bg-bg-2 hover:bg-bg-3'}`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-semibold text-text-0">{t('Single-Agent Dynamic Brain (Default)')}</span>
                    {dockMode === 'single_dynamic' && (
                      <span className="rounded-full bg-accent px-2 py-0.5 text-xs font-medium text-white">{t('Active')}</span>
                    )}
                  </div>
                  <p className="mt-1 text-xs text-text-2">
                    {t('One agent dynamically takes control of whichever swarm model is strongest and most available via the router pool.')}
                  </p>
                </button>
                <button
                  type="button"
                  disabled={busy}
                  onClick={() => onSetDockMode?.('multi_pinned')}
                  data-dock-mode-btn="multi_pinned"
                  className={`rounded-xl border p-4 text-left transition-colors ${dockMode === 'multi_pinned' ? 'border-accent bg-accent/10' : 'border-line bg-bg-2 hover:bg-bg-3'}`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-sm font-semibold text-text-0">{t('Multi-Agent Mode (Pinned Models)')}</span>
                    {dockMode === 'multi_pinned' && (
                      <span className="rounded-full bg-accent px-2 py-0.5 text-xs font-medium text-white">{t('Active')}</span>
                    )}
                  </div>
                  <p className="mt-1 text-xs text-text-2">
                    {t('Spawn multiple independent instances (same or different adapters) concurrently, each pinned to its own model.')}
                  </p>
                </button>
              </div>
            </section>

            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-dock-onetap-install>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-base font-semibold text-text-0">
                  {t('Choose an Agent — Built-In or Bring Your Own')}
                </div>
                <span className="text-xs text-text-2">
                  {t('Headless under node permissions; native UI stays off by default.')}
                </span>
              </div>
              <div className="grid gap-3 md:grid-cols-3">
                {(referenceAdapters.length > 0
                  ? referenceAdapters
                  : ([
                      { adapter_type: 'hermes', label: 'Hermes', description: 'Headless Hermes reference adapter.', kind: 'reference', state: 'available', native_ui_enabled: false, policy_enforced: true },
                      { adapter_type: 'openclaw', label: 'OpenClaw', description: 'Headless OpenClaw reference adapter.', kind: 'reference', state: 'available', native_ui_enabled: false, policy_enforced: true },
                      { adapter_type: 'opencode', label: 'OpenCode', description: 'Headless OpenCode reference adapter.', kind: 'reference', state: 'available', native_ui_enabled: false, policy_enforced: true },
                    ] as DockAdapterInstallRecord[])
                ).map((ref) => (
                  <div key={ref.adapter_type} className="rounded-xl border border-line bg-bg-2 p-4 flex flex-col justify-between gap-3" data-dock-ref-card={ref.adapter_type}>
                    <div className="space-y-1">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-text-0">{ref.label}</span>
                        <span className={`rounded-full px-2.5 py-0.5 text-xs font-medium ${ref.state === 'ready' ? 'bg-success/15 text-success' : ref.state === 'failed' ? 'bg-danger/15 text-danger' : 'bg-bg-3 text-text-1'}`} data-dock-ref-state={ref.adapter_type}>
                          {readableValue(ref.state)}
                        </span>
                      </div>
                      <p className="text-xs text-text-2">{dockDescription(ref)}</p>
                      {ref.stage_message && <p className="text-xs text-text-1">{dockStage(ref.stage_message)}</p>}
                      {ref.last_error && <p className="text-xs text-danger">{ref.last_error}</p>}
                    </div>
                    <button
                      type="button"
                      disabled={busy || ref.state === 'downloading' || ref.state === 'integrating'}
                      onClick={() => onInstallReference?.(ref.adapter_type)}
                      data-dock-install-btn={ref.adapter_type}
                      className="rounded-lg bg-accent px-3 py-2 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
                    >
                      {ref.state === 'ready'
                        ? `${t('Re-verify')} ${ref.label}`
                        : ref.state === 'failed'
                          ? `${t('Retry Install')} ${ref.label}`
                          : `${t('Install')} ${ref.label}`}
                    </button>
                  </div>
                ))}
                <div
                  className="rounded-xl border-2 border-accent/50 bg-accent/5 p-4 flex flex-col justify-between gap-3"
                  data-dock-byoa-hero-card
                >
                  <div className="space-y-1">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-semibold text-text-0">{t('Bring Your Own Agent')}</span>
                      <span className="rounded-full bg-accent px-2.5 py-0.5 text-xs font-medium text-white">
                        {byoaAgents.length > 0 ? String(byoaAgents.length) + ' ' + t('connected') : t('Open Dock')}
                      </span>
                    </div>
                    <p className="text-xs text-text-2">
                      {t('Write your own local HTTP or script agent in any language—no Hermes or OpenClaw needed. Hard safety guardrails stay enforced.')}
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      const el = document.querySelector<HTMLInputElement>('[data-byoa-name]')
                      el?.scrollIntoView?.({ behavior: 'smooth', block: 'center' })
                      el?.focus?.()
                    }}
                    data-dock-byoa-cta
                    className="rounded-lg bg-accent px-3 py-2 text-xs font-semibold text-white hover:opacity-90"
                  >
                    {t('Add Your Own Agent')}
                  </button>
                </div>
              </div>
            </section>

            <BringYourOwnAgentPanel
              agents={byoaAgents}
              modelEndpointAddr={data.dock?.model_endpoint_addr}
              busy={busy}
              healthById={byoaHealthById ?? {}}
              onRegister={onRegisterByoaAgent}
              onUpdate={onUpdateByoaAgent}
              onRemove={onRemoveByoaAgent}
              onCheckHealth={onCheckByoaHealth}
              t={t}
            />

            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-dock-custom-agent>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-base font-semibold text-text-0">
                  {t('Add a Custom Agent (Default-Deny Signed Approval)')}
                </div>
                <span className="rounded-full border border-line bg-bg-2 px-2.5 py-0.5 text-xs text-text-1">
                  {t('0 capabilities until signed admin approval')}
                </span>
              </div>
              <p className="text-xs text-text-2">
                {t('Submit any Universal Agent Dock harness or adapter. Capabilities are strictly default-deny: any grant not requested by the adapter is dropped, and any request not explicitly signed by an admin is dropped.')}
              </p>
              <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-5">
                <input
                  type="text"
                  value={customId}
                  onChange={(e) => setCustomId(e.target.value)}
                  placeholder={t('adapter-id (e.g. my-harness)')}
                  data-dock-custom-id
                  className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-xs text-text-0"
                />
                <input
                  type="text"
                  value={customLabel}
                  onChange={(e) => setCustomLabel(e.target.value)}
                  placeholder={t('Display Label')}
                  data-dock-custom-label
                  className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-xs text-text-0"
                />
                <input
                  type="text"
                  value={customEntry}
                  onChange={(e) => setCustomEntry(e.target.value)}
                  placeholder={t('Entrypoint binary/path')}
                  data-dock-custom-entry
                  className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-xs text-text-0"
                />
                <input
                  type="text"
                  value={customSha}
                  onChange={(e) => setCustomSha(e.target.value)}
                  placeholder={t('64-char SHA-256 checksum')}
                  data-dock-custom-sha
                  className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-xs text-text-0"
                />
                <input
                  type="text"
                  value={customCaps}
                  onChange={(e) => setCustomCaps(e.target.value)}
                  placeholder={t('Requested capabilities (comma-separated)')}
                  data-dock-custom-caps
                  className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-xs text-text-0"
                />
              </div>
              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={busy || !customId.trim() || !customEntry.trim() || !customSha.trim()}
                  onClick={() => {
                    onSubmitCustomAgent?.({
                      adapter_type: customId.trim(),
                      label: customLabel.trim() || customId.trim(),
                      entrypoint: customEntry.trim(),
                      expected_sha256: customSha.trim(),
                      requested_capabilities: customCaps.split(',').map((s) => s.trim()).filter(Boolean),
                    })
                    setCustomId('')
                    setCustomLabel('')
                    setCustomEntry('')
                    setCustomSha('')
                  }}
                  data-dock-custom-submit
                  className="rounded-lg bg-accent px-4 py-2 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50"
                >
                  {t('Add Custom Agent (Pending Approval)')}
                </button>
              </div>

              {customAdapters.length > 0 && (
                <div className="space-y-2 pt-2" data-dock-custom-list>
                  {customAdapters.map((ca) => (
                    <div key={ca.adapter_type} className="rounded-lg border border-line bg-bg-2 p-3 space-y-2" data-dock-custom-item={ca.adapter_type}>
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-sm text-text-0">{ca.label}</span>
                          <code className="rounded bg-bg-3 px-1.5 py-0.5 text-xs text-text-1">{ca.adapter_type}</code>
                          <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${ca.state === 'ready' ? 'bg-success/15 text-success' : ca.state === 'pending_approval' ? 'bg-accent/15 text-accent' : 'bg-danger/15 text-danger'}`}>
                            {readableValue(ca.state)}
                          </span>
                        </div>
                        <span className="text-xs text-text-2">
                          {t('Approved')}: {(ca.approved_capabilities ?? []).length > 0 ? (ca.approved_capabilities ?? []).join(', ') : t('none (default-deny)')}
                        </span>
                      </div>
                      <div className="text-xs text-text-2">
                        {t('Requested')}: {(ca.requested_capabilities ?? []).join(', ') || t('none')}
                      </div>
                      {ca.state === 'pending_approval' && (
                        <div className="flex flex-wrap items-center gap-2 pt-1">
                          <input
                            type="text"
                            value={approvalSigner}
                            onChange={(e) => setApprovalSigner(e.target.value)}
                            placeholder={t('Admin signer')}
                            className="rounded border border-line bg-bg-1 px-2 py-1 text-xs text-text-0"
                          />
                          <input
                            type="text"
                            value={approvalSig}
                            onChange={(e) => setApprovalSig(e.target.value)}
                            placeholder={t('Signed approval token/signature')}
                            className="min-w-[180px] flex-1 rounded border border-line bg-bg-1 px-2 py-1 text-xs text-text-0"
                          />
                          <button
                            type="button"
                            disabled={busy || !approvalSigner.trim() || !approvalSig.trim()}
                            onClick={() => onApproveCustomAgent?.(ca.adapter_type, {
                              signer: approvalSigner.trim(),
                              signature: approvalSig.trim(),
                              granted_capabilities: ca.requested_capabilities ?? [],
                            })}
                            data-dock-custom-approve={ca.adapter_type}
                            className="rounded bg-success/20 px-2.5 py-1 text-xs font-semibold text-success hover:bg-success/30 disabled:opacity-50"
                          >
                            {t('Sign & Approve')}
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => onDenyCustomAgent?.(ca.adapter_type, 'denied by admin')}
                            data-dock-custom-deny={ca.adapter_type}
                            className="rounded bg-danger/15 px-2.5 py-1 text-xs font-semibold text-danger hover:bg-danger/25 disabled:opacity-50"
                          >
                            {t('Deny')}
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </section>

            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4">
              <div className="flex items-center gap-2 text-base font-semibold text-text-0">
                <Plus size={18} className="text-accent" />
                {t('Spawn Docked Agent Instance')}
              </div>
              <div className="grid gap-3 sm:grid-cols-4">
                <label className="block text-xs text-text-2">
                  {t('Adapter')}
                  <select
                    value={spawnAdapter}
                    onChange={(e) => setSpawnAdapter(e.target.value)}
                    data-dock-spawn-adapter
                    className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0"
                  >
                    {(dockAdapters.length > 0 ? dockAdapters : [{ adapter_type: 'hermes', label: 'Hermes', description: '' }, { adapter_type: 'openclaw', label: 'OpenClaw', description: '' }, { adapter_type: 'opencode', label: 'OpenCode', description: '' }]).map((a) => (
                      <option key={a.adapter_type} value={a.adapter_type}>{a.label}</option>
                    ))}
                  </select>
                </label>
                <label className="block text-xs text-text-2">
                  {t('Display Name (optional)')}
                  <input
                    type="text"
                    value={spawnName}
                    onChange={(e) => setSpawnName(e.target.value)}
                    placeholder={t('e.g. Hermes Reviewer')}
                    data-dock-spawn-name
                    className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0"
                  />
                </label>
                <label className="block text-xs text-text-2">
                  {dockMode === 'multi_pinned' ? t('Pinned Model (required)') : t('Pinned Model (optional)')}
                  <input
                    type="text"
                    list="dock-available-models"
                    value={spawnModel}
                    onChange={(e) => setSpawnModel(e.target.value)}
                    placeholder={availableDockModels[0] ?? t('model-id')}
                    data-dock-spawn-model
                    className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0"
                  />
                  <datalist id="dock-available-models">
                    {availableDockModels.map((m) => <option key={m} value={m} />)}
                  </datalist>
                </label>
              </div>
              <SandboxModeRow mode={spawnSandbox} onChange={setSpawnSandbox} canUnsandboxed={canUnsandboxed} capability={dock?.sandbox ?? null} />
              <div className="flex justify-end">
                <button
                  type="button"
                  disabled={busy || (dockMode === 'multi_pinned' && !spawnModel.trim()) || (spawnSandbox === 'sandboxed' && !!dock?.sandbox && !dock.sandbox.sandbox_available)}
                  onClick={() => {
                    if (spawnSandbox === 'unsandboxed') { setPendingUnsandboxed({ kind: 'spawn' }); return }
                    onSpawnDockInstance?.({
                      adapter_type: spawnAdapter,
                      display_name: spawnName.trim() || undefined,
                      pinned_model: spawnModel.trim() || undefined,
                      auto_start: true,
                      mode: 'sandboxed',
                    })
                    setSpawnName('')
                  }}
                  data-dock-spawn-submit
                  data-spawn-mode={spawnSandbox}
                  className={`inline-flex items-center justify-center gap-1.5 rounded-lg px-5 py-2.5 text-sm font-semibold hover:opacity-90 disabled:opacity-50 ${spawnSandbox === 'unsandboxed' ? 'bg-warn text-black' : 'bg-success text-black'}`}
                >
                  {spawnSandbox === 'unsandboxed' ? <ShieldAlert size={16} /> : <ShieldCheck size={16} />}
                  {spawnSandbox === 'unsandboxed' ? t('Spawn Unsandboxed…') : t('Spawn Sandboxed')}
                </button>
              </div>
              {pendingUnsandboxed && (
                <UnsandboxedConfirmDialog
                  busy={busy}
                  onCancel={() => setPendingUnsandboxed(null)}
                  onConfirm={() => {
                    const p = pendingUnsandboxed
                    setPendingUnsandboxed(null)
                    if (p.kind === 'spawn') {
                      onSpawnDockInstance?.({
                        adapter_type: spawnAdapter,
                        display_name: spawnName.trim() || undefined,
                        pinned_model: spawnModel.trim() || undefined,
                        auto_start: true,
                        mode: 'unsandboxed',
                        confirm: 'UNSANDBOXED',
                      })
                      setSpawnName('')
                      setSpawnSandbox('sandboxed')
                    } else if (p.kind === 'start' && p.id) {
                      onStartDockInstance?.(p.id, 'unsandboxed', 'UNSANDBOXED')
                      setStartModes((m) => ({ ...m, [p.id!]: 'sandboxed' }))
                    } else if (p.kind === 'restart' && p.id) {
                      onRestartDockInstance?.(p.id, 'unsandboxed', 'UNSANDBOXED')
                    }
                  }}
                />
              )}
            </section>

            <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4">
              <div className="flex items-center justify-between">
                <div className="text-base font-semibold text-text-0">
                  {t('Docked Agent Instances')} ({dockInstances.length})
                </div>
                <span className="text-xs text-text-2" data-dock-sandbox-counts>
                  {dockInstances.filter((i) => i.state === 'running' && i.verified_mode === 'sandboxed').length} {t('sandboxed')}, {dockInstances.filter(isUnsandboxedRunning).length} {t('unsandboxed')}
                </span>
              </div>
              {dockInstances.filter(isUnsandboxedRunning).length > 0 && (
                <div className="flex items-center gap-2 rounded-lg border-2 border-warn bg-warn/15 px-3 py-2 text-sm font-semibold text-warn" role="alert" data-dock-unsandboxed-banner>
                  <ShieldAlert size={18} aria-hidden />
                  {dockInstances.filter(isUnsandboxedRunning).length} {t('agent(s) running unsandboxed or not confirmed sandboxed, possibly with full access to this computer.')}
                </div>
              )}
              {dockInstances.length === 0 ? (
                <p className="text-sm text-text-2" data-dock-empty>
                  {t('No agent instances spawned yet. Spawn an adapter instance above to start.')}
                </p>
              ) : (
                <div className="space-y-3" data-dock-instances-list>
                  {dockInstances.map((inst) => {
                    const draftPin = pinDrafts[inst.instance_id] ?? inst.pinned_model ?? ''
                    return (
                      <div key={inst.instance_id} className={`rounded-lg border bg-bg-2 p-4 space-y-3 ${inst.state === 'running' && inst.verified_mode === 'sandboxed' ? 'border-l-4 border-l-success border-line' : inst.state === 'running' ? 'border-2 border-warn bg-warn/10' : 'border-line'}`} data-dock-instance={inst.instance_id}>

                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-semibold text-text-0">{inst.display_name}</span>
                            <code className="rounded bg-bg-3 px-1.5 py-0.5 text-xs text-text-1">{inst.instance_id}</code>
                            <span className="rounded-full bg-bg-3 px-2 py-0.5 text-xs text-text-1">{inst.adapter_type}</span>
                            <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${inst.state === 'running' ? 'bg-success/15 text-success' : 'bg-bg-3 text-text-2'}`}>
                              {readableValue(inst.state)}
                            </span>
                            <SandboxBadge inst={inst} />
                            {inst.state === 'running' && inst.verified_mode !== 'sandboxed' && inst.started_at && (
                              <span className="text-xs text-warn" data-dock-unsandboxed-since={inst.instance_id}>{t('Running unsandboxed since')} {new Date(inst.started_at).toLocaleTimeString()}</span>
                            )}
                            {inst.state !== 'running' && inst.sandbox_blockers?.includes('no_agent_program') && (
                              <span className="text-xs text-text-2" data-dock-no-program>{t('No agent program found for this adapter on this computer, so nothing was started.')}</span>
                            )}
                            <span className="rounded-full border border-line px-2 py-0.5 text-xs text-text-1">
                              {inst.effective_routing === 'pinned' ? `${t('Pinned')}: ${inst.pinned_model || t('unassigned')}` : t('Dynamic Swarm Pool')}
                            </span>
                          </div>
                          <div className="flex items-center gap-2">
                            {inst.state === 'running' ? (
                              <button
                                type="button"
                                disabled={busy}
                                onClick={() => onStopDockInstance?.(inst.instance_id)}
                                data-dock-stop={inst.instance_id}
                                className="inline-flex items-center gap-1 rounded-lg border border-line bg-bg-1 px-2.5 py-1 text-xs font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
                              >
                                <Square size={12} />
                                {t('Stop')}
                              </button>
                            ) : (
                              <button
                                type="button"
                                disabled={busy || ((startModes[inst.instance_id] ?? 'sandboxed') === 'sandboxed' && !!dock?.sandbox && !dock.sandbox.sandbox_available)}
                                onClick={() => {
                                  const m = startModes[inst.instance_id] ?? 'sandboxed'
                                  if (m === 'unsandboxed') { setPendingUnsandboxed({ kind: 'start', id: inst.instance_id }); return }
                                  onStartDockInstance?.(inst.instance_id, 'sandboxed')
                                }}
                                data-dock-start={inst.instance_id}
                                className="inline-flex items-center gap-1 rounded-lg bg-accent px-2.5 py-1 text-xs font-medium text-white hover:opacity-90 disabled:opacity-50"
                              >
                                <Play size={12} />
                                {t('Start')}
                              </button>
                            )}
                            {inst.state === 'running' && inst.verified_mode === 'sandboxed' && canUnsandboxed && (
                              <button type="button" disabled={busy} onClick={() => setPendingUnsandboxed({ kind: 'restart', id: inst.instance_id })} data-dock-restart-unsandboxed={inst.instance_id}
                                className="inline-flex items-center gap-1 rounded-lg border border-warn/60 bg-warn/10 px-2.5 py-1 text-xs font-medium text-warn hover:bg-warn/20 disabled:opacity-50">
                                {t('Restart as Unsandboxed…')}
                              </button>
                            )}
                            {inst.state === 'running' && inst.verified_mode !== 'sandboxed' && (
                              <button type="button" disabled={busy || (!!dock?.sandbox && !dock.sandbox.sandbox_available)} onClick={() => onRestartDockInstance?.(inst.instance_id, 'sandboxed')} data-dock-restart-sandboxed={inst.instance_id}
                                className="inline-flex items-center gap-1 rounded-lg border border-success/60 bg-success/10 px-2.5 py-1 text-xs font-medium text-success hover:bg-success/20 disabled:opacity-50">
                                {t('Restart as Sandboxed')}
                              </button>
                            )}
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => onRemoveDockInstance?.(inst.instance_id)}
                              data-dock-remove={inst.instance_id}
                              className="inline-flex items-center gap-1 rounded-lg border border-danger/40 bg-danger/10 px-2.5 py-1 text-xs font-medium text-danger hover:bg-danger/20 disabled:opacity-50"
                            >
                              <Trash2 size={12} />
                              {t('Remove')}
                            </button>
                          </div>
                        </div>
                        {canUnsandboxed && <DockLookupGrant instanceId={inst.instance_id} running={inst.state === 'running'} />}
                        {inst.state !== 'running' && (
                          <div data-dock-start-mode={inst.instance_id}>
                            <SandboxModeRow compact mode={startModes[inst.instance_id] ?? 'sandboxed'} onChange={(m) => setStartModes((d) => ({ ...d, [inst.instance_id]: m }))} canUnsandboxed={canUnsandboxed} capability={dock?.sandbox ?? null} />
                          </div>
                        )}
                        <div className="flex flex-wrap items-center gap-2">
                          <input
                            type="text"
                            list="dock-available-models"
                            value={draftPin}
                            onChange={(e) => setPinDrafts((prev) => ({ ...prev, [inst.instance_id]: e.target.value }))}
                            placeholder={dockMode === 'multi_pinned' ? t('Assigned model ID') : t('Leave blank for dynamic pool')}
                            data-dock-pin-input={inst.instance_id}
                            className="min-w-[200px] flex-1 rounded-lg border border-line bg-bg-1 px-2.5 py-1.5 text-xs text-text-0"
                          />
                          <button
                            type="button"
                            disabled={busy || (dockMode === 'multi_pinned' && !draftPin.trim())}
                            onClick={() => onPinDockModel?.(inst.instance_id, draftPin.trim())}
                            data-dock-pin-save={inst.instance_id}
                            className="rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
                          >
                            {draftPin.trim() ? t('Pin Model') : t('Use Dynamic Pool')}
                          </button>
                        </div>
                      </div>
                    )
                  })}
                </div>
              )}
            </section>
          </div>
        )}

        {tab === 'voice' && (
          <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-swarm-voice-panel>
            <div className="flex items-center gap-2 text-base font-semibold text-text-0">
              <Mic size={18} className="text-accent" />
              {t('Local Voice Controls')}
            </div>
            <p className="text-sm text-text-2">
              {data.voiceCatalog?.license_note ?? t('Curated voices are strictly MIT, Apache-2.0, or CC0-1.0 and are never bundled.')}
            </p>
            <div className="grid gap-3 sm:grid-cols-2">
              <label className="space-y-1 text-xs text-text-2">
                <span>{t('Listen Mode')}</span>
                <select value={listenMode} onChange={(e) => setListenMode(e.target.value)} className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0">
                  <option value="ptt">{t('Push to talk')}</option>
                  <option value="wake_word">{t('Wake word')}</option>
                  <option value="always_on">{t('Always listening')}</option>
                </select>
              </label>
              <label className="space-y-1 text-xs text-text-2">
                <span>{t('Selected Voice')}</span>
                <select value={selectedVoice} onChange={(e) => setSelectedVoice(e.target.value)} className="w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0">
                  {(data.voiceCatalog?.voices ?? []).map((v) => (
                    <option key={v.id} value={v.id}>{v.name} ({v.license})</option>
                  ))}
                </select>
              </label>
              <input value={wakeWord} onChange={(e) => setWakeWord(e.target.value)} placeholder={t('Wake word')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
              <input value={byoVoice} onChange={(e) => setByoVoice(e.target.value)} placeholder={t('Optional BYO voice ID')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
              <input value={sttEndpoint} onChange={(e) => setSttEndpoint(e.target.value)} placeholder={t('Local STT endpoint (127.0.0.1)')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 font-mono" />
              <input value={ttsEndpoint} onChange={(e) => setTtsEndpoint(e.target.value)} placeholder={t('Local TTS endpoint (127.0.0.1)')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 font-mono" />
            </div>
            <div className="flex flex-wrap items-center gap-4">
              <label className="inline-flex items-center gap-2 text-sm text-text-1">
                <input type="checkbox" checked={muted} onChange={(e) => setMuted(e.target.checked)} />
                {t('Mute talk-back')}
              </label>
              <button
                type="button"
                disabled={busy}
                onClick={() => onUpdateVoice({
                  listen_mode: listenMode,
                  wake_word: wakeWord,
                  muted,
                  selected_voice_id: selectedVoice,
                  stt_endpoint: sttEndpoint,
                  tts_endpoint: ttsEndpoint,
                  byo_voice_id: byoVoice,
                })}
                className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50"
              >
                {t('Save Voice Settings')}
              </button>
            </div>
          </section>
        )}

        {tab === 'grants' && (
          <>
            <PermissionsPanel initial={data.grants} loading={loading} t={t} onChanged={onRefresh} />
            <div className="mt-4"><AgentActionsSetting /><CloudSetupPermissions /></div>
          </>
        )}

        {tab === 'guardrails' && (
          <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-swarm-guardrails-panel>
            <div className="flex items-center gap-2 text-base font-semibold text-text-0">
              <ShieldAlert size={18} className="text-accent" />
              {t('Workflow')}
            </div>
            <p className="text-sm text-text-2">{t('Workflow currently shows the safeguards and presets that protect bots from harmful instructions in messages and files. Here you can stop or resume protected work.')}</p>
            <div className="flex flex-wrap gap-2">
              {data.presets.map((p) => (
                <span key={p} className="rounded-full border border-line bg-bg-2 px-3 py-1 text-xs font-medium text-text-0">
                  {protocolPresetLabel(p)}
                </span>
              ))}
            </div>
            <div className="flex flex-wrap gap-3">
              <select aria-label={t('Run to check')} value={runIdQuery === 'run-demo-halt-1' ? 'run-demo-halt-1' : 'custom'} onChange={(e) => setRunIdQuery(e.target.value === 'custom' ? '' : 'run-demo-halt-1')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0">
                <option value="run-demo-halt-1">{t('Sample safety check')}</option>
                <option value="custom">{t('Another run…')}</option>
              </select>
              {runIdQuery !== 'run-demo-halt-1' && <input aria-label={t('Run ID to inspect')} value={runIdQuery} onChange={(e) => setRunIdQuery(e.target.value)} placeholder={t('Run ID to inspect')} className="flex-1 min-w-[220px] rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />}
              <button
                type="button"
                disabled={busy || !runIdQuery.trim()}
                onClick={() => onCheckGuard(runIdQuery.trim())}
                className="rounded-lg border border-line bg-bg-2 px-4 py-2 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
              >
                {t('Check Halt Status')}
              </button>
            </div>
            {guardResult && (
              <div className="rounded-lg border border-line bg-bg-2 p-3 text-sm text-text-0">
                <strong>{guardResult.run_id === 'run-demo-halt-1' ? t('Sample safety check') : t('Selected run')}:</strong> {guardResult.halted ? t('HALTED by injection guard') : t('Not halted')}
                <details className="mt-1 text-[11px] text-text-2"><summary className="cursor-pointer">{t('Details')}</summary>{referenceLabel('run', guardResult.run_id)}</details>
              </div>
            )}
            <div className="border-t border-line pt-4 space-y-3">
              <div className="text-sm font-semibold text-text-0">{t('Signed Admin Release')}</div>
              <div className="grid gap-3 sm:grid-cols-3">
                <input value={relIncident} onChange={(e) => setRelIncident(e.target.value)} placeholder={t('Incident ID')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 font-mono" />
                <input value={relSigner} onChange={(e) => setRelSigner(e.target.value)} placeholder={t('Signer principal')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0" />
                <input value={relSig} onChange={(e) => setRelSig(e.target.value)} placeholder={t('Your signature')} className="rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0 font-mono" />
              </div>
              <button
                type="button"
                disabled={busy || !relIncident.trim() || !relSigner.trim() || !relSig.trim()}
                onClick={() => onReleaseGuard({
                  incident_id: relIncident.trim(),
                  run_id: runIdQuery.trim(),
                  action: 1,
                  signer: relSigner.trim(),
                  sig: relSig.trim(),
                })}
                className="rounded-lg bg-accent px-4 py-2 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50"
              >
                {t('Submit Signed Release')}
              </button>
            </div>
          </section>
        )}
      </div>
    </div>
  )
}

export default function SwarmControlPage() {
  const t = useT()
  const [tab, setTab] = useState<SwarmControlTab>(() => {
    const q = typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('tab') : null
    const all: SwarmControlTab[] = ['overview', 'swarm', 'board', 'routing', 'dock', 'voice', 'grants', 'guardrails']
    return (all.find((x) => x === q) ?? 'overview')
  })
  const { search: swarmSearch } = useLocation()
  useEffect(() => {
    const q = new URLSearchParams(swarmSearch).get('tab') as SwarmControlTab | null
    const all: SwarmControlTab[] = ['overview', 'swarm', 'board', 'routing', 'dock', 'voice', 'grants', 'guardrails']
    if (q && all.includes(q)) setTab(q)
  }, [swarmSearch])
  const [data, setData] = useState<SwarmControlViewData>({
    lifecycle: null,
    dock: null,
    alerts: [],
    voiceCatalog: null,
    voiceConfig: null,
    grants: [],
    presets: [],
  })
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [guardResult, setGuardResult] = useState<GuardHaltedResponse | null>(null)
  const [byoaHealthById, setByoaHealthById] = useState<Record<string, DockByoaHealth>>({})

  const refresh = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [lifecycle, dockStatus, alertsRes, voiceCatalog, voiceConfig, grantsRes, presetsRes] = await Promise.all([
        fetchSwarmLifecycleStatus(),
        fetchDockStatus().catch(() => null),
        fetchWatchdogAlerts(),
        fetchVoiceCatalog(),
        fetchVoiceConfig(),
        fetchStandingGrants().catch(() => ({ grants: [] })),
        fetchProtocolPresets().catch(() => ({ presets: [] })),
      ])
      setData({
        lifecycle,
        dock: dockStatus,
        alerts: alertsRes.active_alerts ?? [],
        voiceCatalog,
        voiceConfig,
        grants: grantsRes.grants ?? [],
        presets: presetsRes.presets ?? [],
      })
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Failed to load swarm and node controls'))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => { void refresh() }, [refresh])

  const runAction = async (fn: () => Promise<void>, okMsg: string) => {
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      await fn()
      setNotice(okMsg)
      await refresh()
    } catch (e) {
      const raw = e instanceof Error ? e.message : ''
      if (raw === 'model_pin_required' || raw.includes('model_pin_required')) {
        setError(t('Pick a model for this agent first. Multi-agent mode needs each agent to have its own model.'))
      } else {
        setError(raw || t('Action failed'))
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <SwarmControlPageBody
      tab={tab}
      onTab={setTab}
      data={data}
      loading={loading}
      busy={busy}
      error={error}
      notice={notice}
      guardResult={guardResult}
      onRefresh={() => void refresh()}
      onSwapModel={(req) => void runAction(async () => { await swapSwarmModel(req) }, t('Lifecycle action completed.'))}
      onUpdateVoice={(patch) => void runAction(async () => { await updateVoiceConfig(patch) }, t('Voice settings saved.'))}
      onCheckGuard={(runId) => void runAction(async () => { setGuardResult(await checkGuardHalted(runId)) }, t('Guard status checked.'))}
      onReleaseGuard={(req) => void runAction(async () => { await releaseGuardHalt(req) }, t('Signed guard release submitted.'))}
      onSetDockMode={(mode) => void runAction(async () => { await setDockMode(mode) }, t('Agent dock routing mode updated.'))}
      onSpawnDockInstance={(req) => void runAction(async () => { await spawnDockInstance(req) }, t('Agent instance spawned.'))}
      onStartDockInstance={(id, mode, confirm) => void runAction(async () => { await startDockInstance(id, mode ?? 'sandboxed', confirm) }, t('Agent instance started.'))}
      onRestartDockInstance={(id, mode, confirm) => void runAction(async () => { await restartDockInstance(id, mode, confirm) }, t('Agent instance restarted.'))}
      onStopDockInstance={(id) => void runAction(async () => { await stopDockInstance(id) }, t('Agent instance stopped.'))}
      onPinDockModel={(id, model) => void runAction(async () => { await pinDockInstanceModel(id, model) }, t('Instance model assignment updated.'))}
      onRemoveDockInstance={(id) => void runAction(async () => { await removeDockInstance(id) }, t('Agent instance removed.'))}
      onInstallReference={(adapter) => void runAction(async () => { await installReferenceAdapter(adapter) }, t('Reference adapter installed and ready.'))}
      onSubmitCustomAgent={(req) => void runAction(async () => { await submitCustomAgent(req) }, t('Custom agent submitted for signed admin approval.'))}
      onApproveCustomAgent={(id, req) => void runAction(async () => { await approveCustomAgent(id, req) }, t('Custom agent approved and ready.'))}
      onDenyCustomAgent={(id, reason) => void runAction(async () => { await denyCustomAgent(id, reason) }, t('Custom agent denied.'))}
      byoaHealthById={byoaHealthById}
      onRegisterByoaAgent={(req) => void runAction(async () => { await registerByoaAgent(req) }, t('Custom agent added to Bring Your Own Agent dock.'))}
      onUpdateByoaAgent={(id, req) => void runAction(async () => { await updateByoaAgent(id, req) }, t('Custom agent updated.'))}
      onRemoveByoaAgent={(id) => void runAction(async () => { await removeByoaAgent(id); setByoaHealthById((prev) => { const next = { ...prev }; delete next[id]; return next }) }, t('Custom agent removed.'))}
      onCheckByoaHealth={(id) => void runAction(async () => { const res = await checkByoaAgentHealth(id); setByoaHealthById((prev) => ({ ...prev, [id]: res.health })) }, t('Custom agent connection checked.'))}
      t={t}
    />
  )
}

/** Plain-English name for a voice listening mode. */
function listenModeLabel(mode: string | undefined, t: (s: string) => string): string {
  if (!mode) return t('off')
  const map: Record<string, string> = { ptt: 'Push to talk', push_to_talk: 'Push to talk', wake_word: 'Wake word', continuous: 'Always listening', open: 'Always listening' }
  return t(map[mode] ?? mode.replace(/_/g, ' '))
}
