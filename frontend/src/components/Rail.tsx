import { SWARM_CHAT_LABEL, SWARM_CHAT_PATH } from '../lib/swarmChat'
import { Bot, MessageSquare, Boxes, Folder, GitBranch, GraduationCap, HelpCircle, LayoutGrid, Mic, Moon, Network, Plus, Settings, ShieldCheck, Sun, Users, PanelLeft } from '../lib/icons'
import { Fragment, useEffect, useState, type ReactNode } from 'react'
import { api, BACKEND } from '../lib/api'
import { endSecondaryTour, initSecondaryPanel, restoreSecondaryPanel, secondaryRevision, setSecondaryHost, setSecondaryPanel, stageSecondaryPanel, usePanelState, useSecondaryPanel, type SecondaryPanel } from '../lib/secondaryPanel'
import { createPortal } from 'react-dom'
import { Link, NavLink, useLocation, useMatch } from '../lib/router'
import { useStore } from '../store'
import type { Guild, LayoutItem } from '../lib/types'
import { initials } from '../lib/format'
import { STORAGE_PREFIX } from '../lib/brand'
import { toggleTheme, useTheme } from '../lib/theme'
import { useT } from '../lib/i18n'
import GeneralSettingsModal from './GeneralSettingsModal'
import Modal from './Modal'
import { type CreateWorkspace } from './CreateWorkspaceForm'
import HelpModal from './HelpModal'
import { openSupport } from '../lib/support'
import DirectMessagesRail from './DirectMessagesRail'
import WorkspaceManagerModal, { OPEN_WORKSPACE_MANAGER } from './WorkspaceManagerModal'
import { CollapsePanelButton } from './CollapsePanelButton'
import { TOUR_STAGE, TOUR_END, type TourStage } from '../lib/featureTour'
import HandySwarmLogo from './HandySwarmLogo'
import FlamingSpeedometer from './FlamingSpeedometer'

/**
 * Clean, uncluttered workspace rail. Keeps the main interaction window calm with only core chat/workspace controls
 * visible at a glance, plus a single Windows & Tools launcher that opens each dedicated view cleanly on demand.
 */
type FolderItem = Extract<LayoutItem, { kind: 'folder' }>
const OPEN_KEY = `${STORAGE_PREFIX}folderOpen`
const loadOpen = (): Record<string, boolean> => { try { return JSON.parse(localStorage.getItem(OPEN_KEY) ?? '{"f-projects":true}') as Record<string, boolean> } catch { return {} } }

export default function Rail({ onCreateWorkspace }: { onNewAgentChat?: () => void; onCreateWorkspace?: CreateWorkspace }) {
  const t = useT()
  const layout = useStore((s) => s.layout)
  const guilds = useStore((s) => s.guilds)
  const pending = useStore((s) => Object.values(s.approvals).filter((a) => a.status === 'pending' && a.approver_id === s.meId).length)
  const activeJobs = useStore((s) => Object.values(s.jobs).filter((j) => j.status === 'active').length)
  const location = useLocation()
  const match = useMatch('/channels/:guildId/*')
  const guildId = match?.params.guildId
  const theme = useTheme()
  const [open, setOpen] = useState(loadOpen)
  const [launcherOpen, setLauncherOpen] = usePanelState('tools')
  const meId = useStore((s) => s.meId)
  const secondary = useSecondaryPanel()
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [helpOpen, setHelpOpen] = useState(false)
  const chatOnly = useStore((s) => s.chatAccess.chatOnly)
  const [workspaceManager, setWorkspaceManager] = useState<'list' | 'add' | null>(null)
  const [addPrompt, setAddPrompt] = useState(false)
  useEffect(() => {
    const onOpen = (e: Event) => {
      if (chatOnly) return
      setWorkspaceManager((e as CustomEvent<{ add?: boolean }>).detail?.add ? 'add' : 'list')
    }
    window.addEventListener(OPEN_WORKSPACE_MANAGER, onOpen)
    return () => window.removeEventListener(OPEN_WORKSPACE_MANAGER, onOpen)
  }, [chatOnly])
  useEffect(() => {
    const stage = (e: Event) => {
      const d = (e as CustomEvent<TourStage>).detail
      if (d.closeAll) { setSettingsOpen(false); setHelpOpen(false) }
      stageSecondaryPanel(!!d.launcher)
    }
    window.addEventListener(TOUR_STAGE, stage)
    window.addEventListener(TOUR_END, endSecondaryTour)
    return () => {
      window.removeEventListener(TOUR_STAGE, stage)
      window.removeEventListener(TOUR_END, endSecondaryTour)
    }
  }, [])
  useEffect(() => {
    if (!meId) return
    let alive = true
    let writes = Promise.resolve()
    initSecondaryPanel(meId, (p) => {
      if (BACKEND !== 'go') return
      writes = writes.then(async () => { await api.put('/users/@me/prefs', { secondary_panel: p || 'closed' }) }).catch(() => { /* The choice remains saved on this device. */ })
    })
    if (BACKEND === 'go') {
      const rev = secondaryRevision()
      void api.get<{ secondary_panel?: string }>('/users/@me/prefs').then((p) => {
        if (alive && p.secondary_panel) restoreSecondaryPanel(meId, rev, p.secondary_panel, true)
      }).catch(() => { /* Use the choice saved on this device. */ })
    }
    return () => { alive = false }
  }, [meId])
  const shown: SecondaryPanel = chatOnly && secondary === 'tools' ? '' : secondary
  useEffect(() => {
    if (shown !== 'tools' && shown !== 'rooms') return
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape' && (!shown || shown === 'tools')) setSecondaryPanel('') }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  }, [shown])
  useEffect(() => {
    const root = document.documentElement
    if (shown && shown !== 'rooms') root.setAttribute('data-secondary-open', shown)
    else root.removeAttribute('data-secondary-open')
    if (shown === 'rooms') root.setAttribute('data-sidebar-open', '')
    else root.removeAttribute('data-sidebar-open')
    return () => { root.removeAttribute('data-secondary-open'); root.removeAttribute('data-sidebar-open') }
  }, [shown])
  const toggleFolder = (id: string) => setOpen((o) => { const n = { ...o, [id]: !o[id] }; try { localStorage.setItem(OPEN_KEY, JSON.stringify(n)) } catch { /* ignore */ } return n })

  const renderGuild = (g: Guild) => {
    const active = guildId === g.id
    return (
      <NavLink key={g.id} to={'/channels/' + g.id} aria-label={g.name} title={g.name} className={'group relative flex w-full flex-col items-center rounded-lg py-1 ' + (active ? 'bg-bg-3' : 'hover:bg-bg-3')} data-guild-icon={g.id}>
        <Pill active={active} tip={g.name}>
          <div className={'h-8 w-8 text-xs overflow-hidden rounded-lg flex items-center justify-center text-white font-semibold transition-all duration-200 ' + (active ? '' : 'opacity-80 group-hover:opacity-100')} style={{ background: g.icon_color }}>
            {initials(g.name)}
          </div>
        </Pill>
        <span className="mt-0.5 block w-full truncate px-1 text-center text-[10px] leading-tight text-text-1">{g.name}</span>
      </NavLink>
    )
  }

  const renderFolder = (f: FolderItem) => {
    const members = f.guilds.map((g) => guilds[g]).filter((g): g is Guild => !!g)
    const isOpen = !!open[f.id]
    const anyActive = f.guilds.includes(guildId ?? '')
    const tint = f.color ?? '#7d8394'
    return (
      <div key={f.id} className={`relative rounded-2xl transition-colors ${isOpen ? 'bg-bg-3 py-1 -my-1' : ''}`} data-folder={f.id} data-folder-open={isOpen ? 'true' : 'false'}>
        <button type="button" onClick={() => toggleFolder(f.id)} className="group relative block" data-folder-tile aria-expanded={isOpen}>
          <Pill active={!isOpen && anyActive} tip={f.name}>
            <div className={`h-12 w-12 rounded-2xl flex items-center justify-center transition-all duration-200 ${isOpen ? 'hover:bg-bg-4' : ''}`} style={{ background: isOpen ? undefined : `${tint}33` }}>
              {isOpen ? <Folder size={24} style={{ color: tint }} /> : (
                <div className="grid grid-cols-2 gap-1 p-1.5">
                  {members.slice(0, 4).map((g) => <span key={g.id} className="h-4 w-4 rounded-full flex items-center justify-center text-[8px] font-bold text-white" style={{ background: g.icon_color }}>{initials(g.name).slice(0, 1)}</span>)}
                </div>
              )}
            </div>
          </Pill>
        </button>
        {isOpen && <div className="mt-2 flex flex-col items-center gap-2 pb-2 px-1" data-folder-contents>{members.map((g) => renderGuild(g))}</div>}
      </div>
    )
  }

  const windowGroups: Array<{ title: string; band: string; items: Array<{ to: string; label: string; desc: string; attr: string; icon: ReactNode; badge?: number }> }> = [
    {
      title: t('Core & Swarm'),
      band: 'bg-bg-3',
      items: [
        { to: '/swarm', label: t('Swarm'), desc: t('Computers & Overview'), attr: 'data-swarm-link', icon: <Network size={18} /> },
        { to: '/routing', label: t('Task Routing'), desc: t('Choose how HandySwarm picks a computer and model for each task.'), attr: 'data-routing-link', icon: <GitBranch size={18} />, badge: activeJobs },
        { to: '/household', label: t('Household & Sync'), desc: t('Household & Sync'), attr: 'data-household-link', icon: <Users size={18} /> },
      ],
    },
    {
      title: t('Models & Voice'),
      band: 'bg-bg-1',
      items: [
        { to: '/models', label: t('Model Library'), desc: t('Model Library'), attr: 'data-models-link', icon: <Boxes size={18} /> },
        { to: '/voice', label: t('Voice'), desc: t('Voice'), attr: 'data-voice-link', icon: <Mic size={18} /> },
      ],
    },
    {
      title: t('Benchmarks & Training'),
      band: 'bg-bg-3',
      items: [
        { to: '/bench', label: t('Benchmark Lab'), desc: t('Benchmark Lab'), attr: 'data-bench-link', icon: <FlamingSpeedometer size={26} /> },
        { to: '/training', label: t('Training Suite'), desc: t('Training Suite'), attr: 'data-training-link', icon: <GraduationCap size={18} /> },
      ],
    },
    {
      title: t('Security'),
      band: 'bg-bg-1',
      items: [
        { to: '/approvals', label: t('Approvals for the whole app'), desc: t('Requests waiting for your decision across HandySwarm'), attr: 'data-approvals-link', icon: <ShieldCheck size={18} />, badge: pending },
        { to: '/permissions', label: t('Permissions & Workflow'), desc: t('Overview for the whole app, each workspace and each bot'), attr: 'data-permissions-link', icon: <ShieldCheck size={18} /> },
      ],
    },
  ]

  return (
    <>
    <nav aria-label={t('Workspaces')} className="relative w-[84px] shrink-0 bg-bg-0 border-r border-line flex flex-col items-center py-3 gap-2.5 overflow-y-auto overflow-x-visible" data-guild-bar>
      {!chatOnly && <div className="flex flex-col items-center"><NavLink to="/office" className="group relative flex flex-col items-center" data-home-link>
        {({ isActive }) => (
          <Pill active={isActive} unread={pending > 0} tip={t('Overview')}>
            <div className={`h-12 w-12 flex items-center justify-center transition-all duration-200 rounded-2xl border ${isActive ? 'border-text-0 bg-bg-3' : 'border-line bg-bg-1 group-hover:border-text-2 group-hover:bg-bg-3'}`}>
              <HandySwarmLogo size={28} />
            </div>
            {pending > 0 && <Badge n={pending} />}
          </Pill>
        )}
      </NavLink>
      <RailLabel>{t('Overview')}</RailLabel></div>}

      {!chatOnly && <div className="flex flex-col items-center"><NavLink to="/bots" className="group relative flex flex-col items-center" aria-label={t('Bot Control')} data-bots-link>
        {({ isActive }) => (
          <Pill active={isActive} tip={t('Bot Control')}>
            <div className={'h-12 w-12 rounded-2xl flex items-center justify-center transition-all duration-200 ' + (isActive ? 'bg-accent text-white' : 'bg-bg-3 text-text-0 group-hover:bg-accent group-hover:text-white')}><Bot size={20} /></div>
          </Pill>
        )}
      </NavLink>
      <RailLabel>{t('Bot Control')}</RailLabel></div>}

      {!chatOnly && <div className="relative flex flex-col items-center">
        <button
          type="button"
          onClick={() => setLauncherOpen((v) => !v)}
          aria-expanded={launcherOpen}
          aria-label={t('Open windows & tools')}
          data-windows-launcher-btn
          className="group relative flex flex-col items-center"
        >
          <Pill active={launcherOpen} tip={t('Windows & tools')}>
            <div className={`h-12 w-12 rounded-2xl flex items-center justify-center transition-all duration-200 ${launcherOpen ? 'bg-accent text-white' : 'bg-bg-3 text-text-1 group-hover:bg-accent group-hover:text-white'}`}>
              <LayoutGrid size={20} />
            </div>
            {(pending + activeJobs) > 0 && <Badge n={pending + activeJobs} tone="bg-success text-black" />}
          </Pill>
        </button>
        <RailLabel strong>{t('Tools')}</RailLabel>

      </div>}

      <div className="h-px w-8 bg-line my-1" />
      <DirectMessagesRail />
      {!chatOnly && <div className="flex flex-col items-center shrink-0"><NavLink to={SWARM_CHAT_PATH} className="group relative flex flex-col items-center" aria-label={t(SWARM_CHAT_LABEL)} data-swarm-chat-link>
        {({ isActive }) => (
          <Pill active={isActive} tip={t(SWARM_CHAT_LABEL)}>
            <div className={'h-12 w-12 rounded-2xl flex items-center justify-center transition-all duration-200 ' + (isActive ? 'bg-accent text-white' : 'bg-accent/20 text-text-0 border border-line group-hover:bg-accent group-hover:text-white')}><MessageSquare size={20} /></div>
          </Pill>
        )}
      </NavLink>
      <RailLabel strong>{t(SWARM_CHAT_LABEL)}</RailLabel></div>}

      <section className="w-full shrink-0 px-1 flex flex-col items-center gap-1" aria-label={t('Workspaces')} data-rail-workspaces>
        <button type="button" onClick={() => { if (!chatOnly) setWorkspaceManager('list') }} className="w-full text-center text-[11px] leading-tight font-bold uppercase tracking-wide text-text-0 break-words" aria-label={t('Workspaces')} title={t('Manage workspaces')} data-workspace-current>
          {t('Workspaces')}
        </button>
        <div className="self-stretch ms-1 ps-1 border-s border-line flex flex-col items-center gap-1" data-rail-workspace-list>
          {layout.map((it) => {
            if (it.kind === 'folder') return renderFolder(it)
            const g = guilds[it.id]
            return g ? renderGuild(g) : null
          })}
          {Object.values(guilds).filter((g) => !layout.some((it) => it.kind === 'folder' ? it.guilds.includes(g.id) : it.id === g.id)).map((g) => renderGuild(g))}
          {!chatOnly && onCreateWorkspace && (
            <button type="button" onClick={() => setAddPrompt(true)} className="group relative flex w-full flex-col items-center rounded-lg py-1 hover:bg-bg-3" aria-label={t('Add new workspace')} title={t('Add new workspace')} data-rail-add-workspace>
              <div className="h-8 w-8 rounded-lg border border-dashed border-line bg-transparent text-text-1 flex items-center justify-center group-hover:border-text-2 group-hover:text-text-0">
                <Plus size={16} />
              </div>
              <span className="mt-0.5 block w-full px-1 text-center text-[10px] leading-tight text-text-2">{t('Add new workspace')}</span>
            </button>
          )}
        </div>
      </section>

      {guildId && guildId !== '@me' || location.pathname.startsWith('/settings/') ? <button
        type="button"
        className="md:hidden group relative flex flex-col items-center"
        aria-label={t('Show or hide the sidebar')}
        data-sidebar-drawer-toggle
        aria-expanded={secondary === 'rooms'}
        onClick={() => setSecondaryPanel(secondary === 'rooms' ? '' : 'rooms')}
      >
        <div className="h-10 w-10 rounded-xl bg-bg-3 text-text-1 flex items-center justify-center"><PanelLeft size={18} /></div>
        <RailLabel>{t('Sidebar')}</RailLabel>
      </button> : null}
      <div className="mt-auto" />
      <button type="button" onClick={toggleTheme} className="group relative" aria-label={theme === 'dark' ? t('Switch to light theme') : t('Switch to dark theme')} data-theme-toggle={theme}>
        <Pill tip={theme === 'dark' ? t('Light theme') : t('Dark theme')}>
          <div className="h-10 w-10 rounded-xl bg-bg-3 text-text-1 flex items-center justify-center group-hover:bg-bg-4 group-hover:text-text-0">{theme === 'dark' ? <Sun size={18} /> : <Moon size={18} />}</div>
        </Pill>
      </button>
      {!chatOnly && <button type="button" onClick={() => setSettingsOpen(true)} className="group relative" aria-label={t('General Settings')} data-general-settings-btn>
        <Pill tip={t('General Settings')}>
          <div className="h-10 w-10 rounded-xl bg-bg-3 text-text-1 flex items-center justify-center group-hover:bg-bg-4 group-hover:text-text-0"><Settings size={19} /></div>
        </Pill>
      </button>}
      <button type="button" onClick={() => setHelpOpen(true)} className="group relative" aria-label={t('Help')} data-help-btn>
        <Pill tip={t('Help')}>
          <div className="h-11 w-11 rounded-2xl bg-accent text-white flex items-center justify-center shadow-md transition-all duration-200 group-hover:brightness-110 group-hover:scale-105"><HelpCircle size={24} strokeWidth={2.4} /></div>
        </Pill>
      </button>
      <button type="button" onClick={() => openSupport('bug')} aria-label={t('Report a bug')} className="w-12 rounded-md px-1 py-1 text-center text-[10px] leading-tight text-text-2 hover:bg-bg-3 hover:text-text-0" data-rail-report-bug>
        {t('Report a bug')}
      </button>
      {settingsOpen && <GeneralSettingsModal onClose={() => setSettingsOpen(false)} />}
      {helpOpen && <HelpModal onClose={() => setHelpOpen(false)} />}
      {addPrompt && !chatOnly && onCreateWorkspace && (
        <WorkspaceNamePrompt onCreate={onCreateWorkspace} onClose={() => setAddPrompt(false)} />
      )}
      {workspaceManager && !chatOnly && (
        <WorkspaceManagerModal initialAdd={workspaceManager === 'add'} onClose={() => setWorkspaceManager(null)} onCreate={onCreateWorkspace} />
      )}
    </nav>
    <div className="secondary-dock" data-secondary-dock={shown || 'closed'} data-open={shown && shown !== 'rooms' ? 'true' : 'false'}>
      <div className="secondary-dock-inner overflow-y-auto overscroll-contain" ref={setSecondaryHost}>
        {launcherOpen && (
          <div className="secondary-panel-content space-y-2.5" data-windows-launcher>
            <div className="flex items-center justify-between px-2 pb-2 border-b border-line">
              <span className="text-xs font-bold uppercase tracking-wider text-text-1">{t('Windows & Tools')}</span>
              <CollapsePanelButton />
            </div>
            {windowGroups.map((grp) => (
              <div key={grp.title} className={`rounded-xl border border-line p-2 space-y-1 ${grp.band}`} data-launcher-group>
                <div className="px-2 pt-0.5 pb-1 text-[10px] font-bold uppercase tracking-wider text-text-2">{grp.title}</div>
                {grp.items.map((w) => (
                  <Fragment key={w.to}>
                  <NavLink
                    key={w.to}
                    to={w.to}
                    {...{ [w.attr]: true }}
                    className={({ isActive }) =>
                      `flex items-start gap-3 rounded-lg px-2.5 py-2 transition-colors ${isActive ? 'bg-text-0 text-bg-0' : 'text-text-0 hover:bg-bg-4'}`
                    }
                  >
                    <span className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-line/60 bg-bg-0/60 text-current">
                      {w.icon}
                    </span>
                    <span className="min-w-0 flex-1">
                      <span className="block text-sm font-medium leading-tight">{w.label}</span>
                      {w.desc !== w.label && <span className="mt-0.5 block whitespace-normal break-words text-[11px] leading-snug opacity-75">{w.desc}</span>}
                    </span>
                    {w.badge ? <span className="rounded-full bg-danger px-1.5 py-0.5 text-[10px] font-bold text-white">{w.badge}</span> : null}
                  </NavLink>
                  {w.to === '/swarm' && location.pathname === '/swarm' && (
                    <div className="secondary-subpages">
                      {SWARM_SUBPAGES.map(([id, label]) => (
                        <Link key={id} to={'/swarm?tab=' + id} className="rounded-lg px-2.5 py-1.5 text-sm text-text-1 hover:bg-bg-4" data-swarm-subpage={id}>{t(label)}</Link>
                      ))}
                    </div>
                  )}
                  </Fragment>
                ))}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
    </>
  )
}

const SWARM_SUBPAGES: Array<[string, string]> = [
  ['overview', 'Computers & Overview'],
  ['swarm', 'Running Models'],
  ['guardrails', 'Workflow'],
  ['board', 'Team Board'],
  ['routing', 'Refusal Routing'],
  ['dock', 'Agent Dock'],
  ['grants', 'Permissions'],
]


function WorkspaceNamePrompt({ onCreate, onClose }: { onCreate: CreateWorkspace; onClose: () => void }) {
  const t = useT()
  const [name, setName] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const submit = async () => {
    if (!name.trim() || busy) return
    setBusy(true)
    setError(null)
    try {
      await onCreate(name.trim(), 'blank', false)
      onClose()
    } catch (e) {
      setError(t((e as Error).message))
      setBusy(false)
    }
  }
  return (
    <Modal title={t('Add new workspace')} onClose={onClose}>
      <form className="flex flex-col gap-3" data-workspace-name-prompt onSubmit={(e) => { e.preventDefault(); void submit() }}>
        <label className="flex flex-col gap-1 text-sm text-text-1">
          {t('Workspace name')}
          <input autoFocus required maxLength={40} value={name} onChange={(e) => setName(e.target.value)} disabled={busy}
            className="w-full min-w-0 bg-bg-0 border border-line rounded-lg px-2 py-1 text-sm text-text-0" data-workspace-name />
        </label>
        {error && <p className="text-xs text-danger" role="alert">{error}</p>}
        <div className="flex justify-end gap-2">
          <button type="button" onClick={onClose} disabled={busy} className="rounded-lg border border-line px-3 py-1 text-sm text-text-1">{t('Cancel')}</button>
          <button type="submit" disabled={busy || !name.trim()} className="rounded-lg bg-accent px-3 py-1 text-sm font-semibold text-white disabled:opacity-50" data-workspace-create>{t('Create workspace')}</button>
        </div>
      </form>
    </Modal>
  )
}

function Pill({ active, unread, tip, children }: { active?: boolean; unread?: boolean; tip: string; children: ReactNode }) {
  const [rect, setRect] = useState<DOMRect | null>(null)
  return (
    <div className="relative flex items-center" onMouseEnter={(e) => setRect(e.currentTarget.getBoundingClientRect())} onMouseLeave={() => setRect(null)} onClick={() => setRect(null)}>
      <span data-pill={active ? 'active' : unread ? 'unread' : 'none'} className={`absolute -start-3 w-1 rounded-e-full bg-text-0 transition-all duration-200 ${active ? 'h-10' : unread ? 'h-2 group-hover:h-5' : 'h-0 group-hover:h-5'}`} />
      {children}
      {rect && createPortal(
        <span role="tooltip" className="pointer-events-none fixed z-[170] whitespace-nowrap rounded-lg bg-bg-0 border border-line px-3 py-1.5 text-sm font-semibold text-text-0 shadow-xl pop" style={{ left: rect.right + 14, top: rect.top + rect.height / 2, transform: 'translateY(-50%)' }}>{tip}</span>,
        document.body,
      )}
    </div>
  )
}

/** Visible caption under a far-left rail icon, so the icon is understandable without hovering. */
function RailLabel({ children, strong }: { children: ReactNode; strong?: boolean }) {
  return <span className={'mt-1 block max-w-[80px] whitespace-normal break-words text-center text-[11px] leading-tight ' + (strong ? 'font-bold text-text-0' : 'font-medium text-text-1')} data-rail-label aria-hidden>{children}</span>
}

function Badge({ n, tone = 'bg-danger text-white' }: { n: number; tone?: string }) {
  return <span className={`absolute -bottom-1 -right-1 min-w-5 h-5 px-1 rounded-full text-[11px] font-bold flex items-center justify-center ring-[3px] ring-bg-0 ${tone}`}>{n > 99 ? '99+' : n}</span>
}
