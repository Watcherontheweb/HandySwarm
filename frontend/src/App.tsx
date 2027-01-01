import { useEffect, useState, type ReactNode } from 'react'
import { Navigate, Route, Routes, useLocation, useNavigate, useParams } from './lib/router'
import { useStore } from './store'
import Rail from './components/Rail'
import { GuildSidebar } from './components/Sidebar'
import ChatView from './components/ChatView'
import NewAgentChat from './components/NewAgentChat'
import RolesSettings from './pages/RolesSettings'
import JobQueue from './pages/JobQueue'
import AgentDetail from './pages/AgentDetail'
import BotControlPage from './pages/BotControlPage'
import ApprovalsPage from './pages/ApprovalsPage'
import HouseholdPage from './pages/HouseholdPage'
import ModelsPage from './pages/ModelsPage'
import BenchPage from './pages/BenchPage'
import TrainingSuitePage from './pages/TrainingSuitePage'
import SwarmControlPage from './pages/SwarmControlPage'
import SwarmChatPage from './pages/SwarmChatPage'
import { SWARM_CHAT_PATH } from './lib/swarmChat'
import SwarmOfficePage from './pages/SwarmOfficePage'
import SetupWizardPage from './pages/SetupWizardPage'
import PermissionsOverviewPage from './pages/PermissionsOverviewPage'
import VoicePage from './pages/VoicePage'
import TaskRoutingPage from './pages/TaskRoutingPage'
import BenchmarkReminderPopup from './components/BenchmarkReminderPopup'
import LanDiscoveryBanner from './components/LanDiscoveryBanner'
import TailnetLinkPrompt from './components/TailnetLinkPrompt'
import FastSwitchOffer from './components/FastSwitchOffer'
import { useT } from './lib/i18n'
import { api } from './lib/api'
import type { Guild } from './lib/types'
import type { NewWorkspaceType } from './components/CreateWorkspaceForm'
import { chatOnlyHome, chatOnlyPathAllowed } from './lib/chatOnly'

/** Add workspace: creates the workspace on this computer, then reloads so every panel sees it. */
async function createWorkspace(name: string, template: NewWorkspaceType, addBots: boolean): Promise<void> {
  const g = await api.post<Guild>('/guilds', { name, template, add_bots: addBots })
  location.assign('/channels/' + g.id)
}

/** Layout: rail | sidebar(+user panel) | main. */
export default function App() {
  const t = useT()
  const ready = useStore((s) => s.ready)
  const chatOnly = useStore((s) => s.chatAccess.chatOnly)
  const [newChat, setNewChat] = useState(false)
  if (!ready) return <div className="h-full flex items-center justify-center text-text-2">{t('Connecting…')}</div>
  return (
    <div className="h-full flex flex-col overflow-hidden bg-bg-0 text-text-0" data-chat-only={chatOnly ? 'true' : undefined}>
      <TailnetLinkPrompt />
      <div className="flex flex-1 min-h-0 overflow-hidden" data-app-body>
      <Rail onNewAgentChat={() => setNewChat(true)} onCreateWorkspace={createWorkspace} />
      <ChatOnlyGate>
      <Routes>
        <Route path="/office" element={chatOnly ? <ChatHome /> : <Shell side={null}><SwarmOfficePage /></Shell>} />
        <Route path="/channels/@me/:channelId?" element={<Shell side={null}><HomeMain onNewBotChat={() => setNewChat(true)} /></Shell>} />
        <Route path="/channels/:guildId/:channelId?" element={<GuildRoute />} />
        <Route path="/settings/:guildId/:tab" element={<GuildSettingsRoute />} />
        <Route path="/bots" element={<Shell side={null}><BotControlPage /></Shell>} />
        <Route path="/bots/:botId" element={<Shell side={null}><BotControlPage /></Shell>} />
        <Route path="/jobs" element={<Shell side={null}><JobQueue /></Shell>} />
        <Route path="/permissions" element={<Shell side={null}><PermissionsOverviewPage /></Shell>} />
        <Route path="/approvals" element={<Shell side={null}><ApprovalsPage /></Shell>} />
        <Route path="/household" element={<Shell side={null}><HouseholdPage /></Shell>} />
        <Route path="/models" element={<Shell side={null}><ModelsPage /></Shell>} />
        <Route path="/routing" element={<Shell side={null}><TaskRoutingPage /></Shell>} />
        <Route path="/voice" element={<Shell side={null}><VoicePage /></Shell>} />
        <Route path="/bench" element={<Shell side={null}><BenchPage /></Shell>} />
        <Route path="/training" element={<Shell side={null}><TrainingSuitePage /></Shell>} />
        <Route path="/swarm-overview" element={<Navigate to="/swarm" replace />} />
        <Route path={SWARM_CHAT_PATH} element={chatOnly ? <ChatHome /> : <Shell side={null}><SwarmChatPage /></Shell>} />
        <Route path="/swarm" element={<Shell side={null}><SwarmControlPage /></Shell>} />
        <Route path="/setup" element={<Shell side={null}><SetupWizardPage /></Shell>} />
        <Route path="/agents/:agentId" element={<Shell side={null}><AgentDetail /></Shell>} />
        <Route path="*" element={chatOnly ? <ChatHome /> : <Navigate to="/office" replace />} />
      </Routes>
      </ChatOnlyGate>
      {newChat && !chatOnly && <NewAgentChat onClose={() => setNewChat(false)} />}
      <BenchmarkReminderPopup />
      <LanDiscoveryBanner />
      <FastSwitchOffer />
      </div>
    </div>
  )
}

function Shell({ side, children }: { side: ReactNode; children: ReactNode }) {
  return (
    <>
      {side}
      <div className="flex flex-1 min-w-0">{children}</div>
    </>
  )
}

/** Chat-only people (not administrators) are sent back to chat from any other page, including by typed address. */
function ChatOnlyGate({ children }: { children: ReactNode }) {
  const chatOnly = useStore((s) => s.chatAccess.chatOnly)
  const meId = useStore((s) => s.meId)
  const channels = useStore((s) => s.channels)
  const guilds = useStore((s) => s.guilds)
  const roles = useStore((s) => s.roles)
  const members = useStore((s) => s.members)
  const users = useStore((s) => s.users)
  const { pathname } = useLocation()
  if (chatOnly && (pathname === '/' || !chatOnlyPathAllowed(pathname, { meId, guilds, roles, members, users }))) return <Navigate to={chatOnlyHome(channels, guilds)} replace />
  return <>{children}</>
}

function ChatHome() {
  const channels = useStore((s) => s.channels)
  const guilds = useStore((s) => s.guilds)
  return <Navigate to={chatOnlyHome(channels, guilds)} replace />
}

export function HomeMain({ onNewBotChat }: { onNewBotChat?: () => void }) {
  const t = useT()
  const { channelId } = useParams()
  if (channelId) return <ChatView channelId={channelId} />
  return (
    <div className="flex-1 flex flex-col items-center justify-center gap-3 bg-bg-2 px-6 text-center text-text-1" data-bot-chat-empty>
      <p>{t('No bot chat is open. Pick a bot on the left, or start a new chat with a bot.')}</p>
      <button type="button" data-empty-new-bot-chat className="rounded-md bg-accent px-3 py-1.5 text-sm font-semibold text-white" onClick={() => onNewBotChat?.()}>{t('New bot chat')}</button>
    </div>
  )
}

function GuildRoute() {
  const { guildId = '', channelId } = useParams()
  const navigate = useNavigate()
  const guild = useStore((s) => s.guilds[guildId])
  const first = useStore((s) => Object.values(s.channels).filter((c) => c.guild_id === guildId && c.kind === 'text').sort((a, b) => a.position - b.position)[0]?.id)
  useEffect(() => { if (guild && !channelId && first) navigate(`/channels/${guildId}/${first}`, { replace: true }) }, [guild, channelId, first, guildId, navigate])
  if (!guild) return <Navigate to="/office" replace />
  return <Shell side={<GuildSidebar guildId={guildId} />}>{channelId ? <ChatView channelId={channelId} /> : !first ? <EmptyWorkspace /> : null}</Shell>
}

function EmptyWorkspace() {
  const t = useT()
  return <div className="p-6 text-sm text-text-2" data-workspace-empty>{t('This workspace has no rooms yet. Use Create room in the sidebar to add one.')}</div>
}

function GuildSettingsRoute() {
  const { guildId = '' } = useParams()
  return <Shell side={<GuildSidebar guildId={guildId} />}><RolesSettings /></Shell>
}
