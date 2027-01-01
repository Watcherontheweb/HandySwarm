import { ManageWorkspacesButton, openWorkspaceManager } from './WorkspaceManagerModal'
import type { Channel, User } from '../lib/types'
import {
  Archive, ArchiveRestore, Bot, ChevronDown, ChevronRight, Fingerprint, FolderKanban, Hash,
  ListChecks, LogOut, Pencil, Plus, ScrollText, Shield, SlidersHorizontal, Trash2, UserRoundCog, Users,
} from '../lib/icons'
import { useState, type ReactNode } from 'react'
import { NavLink, useNavigate, useParams } from '../lib/router'
import { dmPartner, useStore } from '../store'
import { useBotRuntime } from '../lib/botRuntime'
import Avatar, { AgentBadge } from './Avatar'
import { api } from '../lib/api'
import { devSignIn, session, signOut } from '../lib/session'
import IdleLockSetting from './IdleLockSetting'
import PendingPanel from './PendingPanel'
import { useT } from '../lib/i18n'
import { effectivePerms } from '../lib/guardrails'
import { EMPTY_ROLES, P, has } from '../lib/perms'
import { CreateRoomDialog, EditRoomDialog } from './RoomDialogs'
import Confirm from './Confirm'
import BotSettingsModal from './BotSettingsModal'
import { botPermitted, delegatedSettingsTabAllowed } from '../lib/chatOnly'
import PasskeySetup from './PasskeySetup'
import { setSecondaryPanel } from '../lib/secondaryPanel'
import Modal from './Modal'
import { SWARM_CHAT_LABEL, SWARM_CHAT_PATH } from '../lib/swarmChat'

/** Workspace room list and the home list of bot chats. */

function SettingsMenuItem({ icon, children, onClick }: { icon: ReactNode; children: ReactNode; onClick: () => void }) {
  return (
    <button type="button" onClick={onClick} className="w-full flex items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left text-text-1 hover:bg-accent hover:text-white">
      {children}{icon}
    </button>
  )
}

function agentInitial(name: string): string {
  return name.replace(/^Mr /, '')[0]
}

function RoomRow({ room, guildId, users, canManage, onEdit, onDelete }: {
  room: Channel
  guildId: string
  users: Record<string, User>
  canManage: boolean
  onEdit: (room: Channel) => void
  onDelete: (room: Channel) => void
}) {
  const t = useT()
  const agents = (room.agent_ids ?? []).map((id) => users[id]).filter(Boolean)
  const multi = agents.length >= 2
  return (
    <div data-channel-item={room.id}>
      <NavLink
        to={'/channels/' + guildId + '/' + room.id}
        className={({ isActive }) => 'group flex items-center gap-1.5 rounded-md px-2 py-1.5 text-[15px] ' + (isActive ? 'bg-bg-4 text-text-0' : 'text-text-2 hover:bg-bg-3 hover:text-text-1')}
        data-room-multi-agent={multi ? 'true' : undefined}
      >
        {multi ? <Bot size={18} className="shrink-0 text-agent" /> : <Hash size={18} className="shrink-0" />}
        <span className="min-w-0 flex-1 truncate">{room.name}</span>
        {canManage && (
          <span className="flex shrink-0 items-center gap-0.5 opacity-0 group-hover:opacity-100 focus-within:opacity-100">
            <button type="button" onClick={(event) => { event.preventDefault(); event.stopPropagation(); onEdit(room) }} className="rounded p-0.5 text-text-2 hover:text-text-0" title={t('Edit room')} aria-label={t('Edit room')} data-room-edit={room.id}><Pencil size={14} /></button>
            <button type="button" onClick={(event) => { event.preventDefault(); event.stopPropagation(); onDelete(room) }} className="rounded p-0.5 text-text-2 hover:text-danger" title={t('Delete room')} aria-label={t('Delete room')} data-room-delete={room.id}><Trash2 size={14} /></button>
          </span>
        )}
        {agents.length > 0 && (
          <span className="flex -space-x-1.5" title={t('Agents here: {names}', { names: agents.map((agent) => agent.display_name).join(', ') })}>
            {agents.slice(0, 3).map((agent) => (
              <span key={agent.id} className="h-4 w-4 rounded-[28%] ring-2 ring-bg-1 text-[7px] font-bold text-white flex items-center justify-center" style={{ background: agent.avatar_color }}>{agentInitial(agent.display_name)}</span>
            ))}
            {agents.length > 3 && <span className="h-4 min-w-4 px-0.5 rounded-[28%] ring-2 ring-bg-1 bg-bg-4 text-[8px] font-bold text-text-1 flex items-center justify-center">+{agents.length - 3}</span>}
          </span>
        )}
      </NavLink>
    </div>
  )
}

export function GuildSidebar({ guildId }: { guildId: string }) {
  const t = useT()
  const guild = useStore((state) => state.guilds[guildId])
  const channels = useStore((state) => state.channels)
  const users = useStore((state) => state.users)
  const collapsed = useStore((state) => state.collapsed)
  const toggleCollapsed = useStore((state) => state.toggleCollapsed)
  const pushToast = useStore((state) => state.pushToast)
  const chatOnly = useStore((state) => state.chatAccess.chatOnly)
  const meId = useStore((state) => state.meId)
  const guildRoles = useStore((state) => state.roles[guildId] ?? EMPTY_ROLES)
  const guildMembers = useStore((state) => state.members[guildId])
  const { channelId } = useParams()
  const navigate = useNavigate()
  const [menuOpen, setMenuOpen] = useState(false)
  const [creating, setCreating] = useState<{ parent: string | null } | null>(null)
  const [editingRoom, setEditingRoom] = useState<Channel | null>(null)
  const [deletingRoom, setDeletingRoom] = useState<Channel | null>(null)

  const effective = guild && meId && guildMembers?.[meId]
    ? effectivePerms({ guild, roles: guildRoles, members: guildMembers, users }, meId).effective
    : 0
  const canRolesTab = !chatOnly || delegatedSettingsTabAllowed('roles', effective)
  const canMembersTab = !chatOnly || delegatedSettingsTabAllowed('members', effective)
  const canAuditTab = !chatOnly || delegatedSettingsTabAllowed('audit', effective)
  const hasSettingsMenu = !chatOnly || canRolesTab || canMembersTab || canAuditTab
  const canManageRooms = Boolean(guild && meId && guildMembers?.[meId] && (guild.owner_id === meId || has(effective, P.MANAGE_ROOMS) || has(effective, P.ADMINISTRATOR)))

  if (!guild) return null

  const rooms = Object.values(channels).filter((channel) => channel.guild_id === guildId).sort((left, right) => left.position - right.position)
  const categories = rooms.filter((channel) => channel.kind === 'category')
  const loose = rooms.filter((channel) => channel.kind === 'text' && !channel.parent_id)

  const renderRoom = (room: Channel) => (
    <RoomRow key={room.id} room={room} guildId={guildId} users={users} canManage={canManageRooms} onEdit={setEditingRoom} onDelete={setDeletingRoom} />
  )

  return (
    <aside aria-label={t('Rooms')} className="w-[240px] shrink-0 bg-bg-1 flex flex-col min-w-0 max-md:hidden" data-rooms-sidebar>
      <button type="button" className="secondary-mobile-collapse rounded p-1 text-text-1 hover:bg-bg-3" onClick={() => setSecondaryPanel('')} aria-label={t('Collapse the side panel')} title={t('Collapse the side panel')}>‹</button>
      <div className="relative">
        <button onClick={() => setMenuOpen((open) => !open)} className="h-12 w-full px-4 flex items-center justify-between font-bold border-b border-line hover:bg-bg-3 transition text-left" data-guild-header>
          <span className="truncate">{guild.name}</span>
          <ChevronDown size={18} className={'text-text-1 transition ' + (menuOpen ? 'rotate-180' : '')} />
        </button>
        {menuOpen && hasSettingsMenu && (
          <>
            <div className="fixed inset-0 z-30" onClick={() => setMenuOpen(false)} />
            <div className="pop absolute left-2 right-2 top-full mt-1 z-40 rounded-xl bg-bg-0 border border-line shadow-2xl p-2 space-y-1 text-sm" onClick={() => setMenuOpen(false)}>
              {canRolesTab && <SettingsMenuItem icon={<Shield size={16} />} onClick={() => navigate('/settings/' + guildId + '/roles')}>{t('Roles & hierarchy')}</SettingsMenuItem>}
              {canMembersTab && <SettingsMenuItem icon={<Users size={16} />} onClick={() => navigate('/settings/' + guildId + '/members')}>{t('Members & roles')}</SettingsMenuItem>}
              {canAuditTab && <SettingsMenuItem icon={<ScrollText size={16} />} onClick={() => navigate('/settings/' + guildId + '/audit')}>{t('Audit log')}</SettingsMenuItem>}
              {!chatOnly && <SettingsMenuItem icon={<ListChecks size={16} />} onClick={() => navigate('/jobs')}>{t('Job queue')}</SettingsMenuItem>}
            </div>
          </>
        )}
      </div>
      <div className="flex-1 overflow-y-auto px-2 py-3 space-y-3" data-room-list>
        {canManageRooms && (
          <div className="flex items-center justify-between px-1 text-[11px] font-bold uppercase tracking-wider text-text-2">
            <span>{t('Rooms')}</span>
            <button type="button" onClick={() => setCreating({ parent: null })} className="rounded p-0.5 hover:text-text-0" title={t('Create room')} aria-label={t('Create room')} data-room-create><Plus size={16} /></button>
          </div>
        )}
        {loose.length > 0 && <div className="space-y-0.5">{loose.map(renderRoom)}</div>}
        {categories.map((category) => {
          const open = !collapsed[category.id]
          const children = rooms.filter((channel) => channel.parent_id === category.id && channel.kind === 'text')
          const visible = children.filter((channel) => open || channel.id === channelId)
          return (
            <div key={category.id} data-category={category.id} data-category-open={open ? '1' : '0'}>
              <button type="button" onClick={() => toggleCollapsed(category.id)} aria-expanded={open} className="group flex w-full items-center gap-1 rounded-md px-1 py-1 text-[11px] font-bold uppercase tracking-wider text-text-2 hover:text-text-1" data-category-header>
                <ChevronDown size={12} className={'transition ' + (open ? '' : '-rotate-90')} aria-hidden />
                <span className="truncate flex-1 text-left">{t(category.name)}</span>
                {canManageRooms && (
                  <span className="flex items-center gap-0.5 opacity-0 group-hover:opacity-100 focus-within:opacity-100">
                    <span role="button" tabIndex={0} onClick={(event) => { event.stopPropagation(); setCreating({ parent: category.id }) }} className="rounded p-0.5 hover:text-text-0" title={t('Create room')} aria-label={t('Create room')} data-room-create-in={category.id}><Plus size={14} /></span>
                    <span role="button" tabIndex={0} onClick={(event) => { event.stopPropagation(); setEditingRoom(category) }} className="rounded p-0.5 hover:text-text-0" title={t('Edit room')} aria-label={t('Edit room')} data-room-edit={category.id}><Pencil size={12} /></span>
                    <span role="button" tabIndex={0} onClick={(event) => { event.stopPropagation(); setDeletingRoom(category) }} className="rounded p-0.5 hover:text-danger" title={t('Delete category')} aria-label={t('Delete category')} data-room-delete={category.id}><Trash2 size={12} /></span>
                  </span>
                )}
              </button>
              <div className="ml-1 mt-0.5 space-y-0.5 min-h-1">{visible.map(renderRoom)}</div>
            </div>
          )
        })}
      </div>
      <UserPanel />
      {creating && <CreateRoomDialog guildId={guildId} parentId={creating.parent} categories={categories} onClose={() => setCreating(null)} />}
      {editingRoom && <EditRoomDialog room={editingRoom} onClose={() => setEditingRoom(null)} />}
      {deletingRoom && (
        <Confirm
          title={deletingRoom.kind === 'category' ? t('Delete category') : t('Delete room')}
          body={deletingRoom.kind === 'category'
            ? t('Delete the category {name}? Its rooms stay and move out of the category.', { name: deletingRoom.name })
            : t('Delete #{name}? It disappears from the room list.', { name: deletingRoom.name })}
          confirmLabel={t('Delete')}
          danger
          onClose={() => setDeletingRoom(null)}
          onConfirm={() => { void api.delete('/channels/' + deletingRoom.id).catch((error: Error) => pushToast(error.message, 'error')) }}
        />
      )}
    </aside>
  )
}

/** Home sidebar: direct chats with bots, then shared workspaces. */
export function HomeSidebar() {
  const t = useT()
  const navigate = useNavigate()
  const meId = useStore((state) => state.meId)
  const users = useStore((state) => state.users)
  const channels = useStore((state) => state.channels)
  const guilds = useStore((state) => state.guilds)
  const applyEvent = useStore((state) => state.applyEvent)
  const chatAccess = useStore((state) => state.chatAccess)
  const pushToast = useStore((state) => state.pushToast)
  const chatOnly = chatAccess.chatOnly

  const [editingBot, setEditingBot] = useState<User | null>(null)
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null)
  const [archivedOpen, setArchivedOpen] = useState(false)

  const bots = Object.values(users)
    .filter((u) => u.account_type === 'agent' && botPermitted(chatAccess, u))
    .sort((left, right) => left.display_name.localeCompare(right.display_name))
  const activeBots = bots.filter((bot) => !bot.agent?.archived)
  const archivedBots = bots.filter((bot) => Boolean(bot.agent?.archived))
  const workspaces = Object.values(guilds).sort((left, right) => left.name.localeCompare(right.name))

  const directChatFor = (botId: string) => Object.values(channels).find((channel) => channel.kind === 'dm' && dmPartner(channel, meId) === botId)

  const openBotChat = async (bot: User) => {
    const existing = directChatFor(bot.id)
    if (existing) {
      navigate('/channels/@me/' + existing.id)
      return
    }
    try {
      const created = await api.post<Channel>('/users/@me/channels', { recipient_id: bot.id })
      navigate('/channels/@me/' + created.id)
    } catch (error) {
      pushToast((error as Error).message, 'error')
    }
  }

  const setArchived = async (bot: User, archived: boolean) => {
    try {
      const updated = await api.patch<User>('/agents/' + bot.id, { archived })
      applyEvent({ t: 'USER_UPDATE', d: updated })
      pushToast(archived ? t('Bot archived') : t('Bot restored'))
    } catch (error) {
      pushToast((error as Error).message, 'error')
    }
  }

  const deleteBot = async (bot: User) => {
    try {
      await api.delete('/agents/' + bot.id)
      applyEvent({ t: 'USER_DELETE', d: { id: bot.id } })
      setConfirmDeleteId(null)
      pushToast(t('Bot deleted'))
    } catch (error) {
      pushToast((error as Error).message, 'error')
    }
  }

  return (
    <aside className="w-[260px] shrink-0 bg-bg-1 border-r border-line flex flex-col overflow-hidden max-md:hidden" data-home-sidebar>
      <div className="flex-1 overflow-y-auto p-2.5 space-y-4">
        {!chatOnly && <NavLink to={SWARM_CHAT_PATH} data-sidebar-swarm-chat className="block rounded-lg border border-line bg-bg-3 px-3 py-2 text-sm font-semibold text-text-0 hover:bg-bg-4">{t(SWARM_CHAT_LABEL)}</NavLink>}
        <section className="space-y-1" data-bot-chats-section>
          <div className="flex items-center justify-between px-2 py-0.5">
            <span className="text-[10px] font-bold uppercase tracking-wider text-text-2">{t('Direct Bot Chats')}</span>
          </div>

          {activeBots.length === 0 && (
            <div className="rounded-lg border border-dashed border-line px-3 py-3 text-xs text-text-2 text-center">
              {t('No bots yet. Create one to start chatting.')}
              {!chatOnly && (
                <button type="button" data-empty-create-bot className="mt-2 rounded-md bg-accent px-2.5 py-1 text-xs font-semibold text-white" onClick={() => document.querySelector<HTMLElement>('[data-bots-link]')?.click()}>
                  {t('Create a bot')}
                </button>
              )}
            </div>
          )}

          {activeBots.map((bot) => {
            const dm = directChatFor(bot.id)
            return (
              <div key={bot.id} className="group rounded-lg hover:bg-bg-3 transition-colors" data-bot-row={bot.id}>
                <div className="flex items-center gap-2 px-2 py-1.5">
                  <button type="button" onClick={() => void openBotChat(bot)} className="flex min-w-0 flex-1 items-center gap-2.5 text-left" data-dm-row={dm?.id ?? bot.id}>
                    <Avatar user={bot} size={30} presence />
                    <span className="min-w-0 flex-1 leading-tight">
                      <span className="flex items-center gap-1.5 truncate text-sm font-medium text-text-0">
                        {bot.display_name}
                        <AgentBadge small />
                      </span>
                      <BotSidebarTitle bot={bot} />
                    </span>
                  </button>
                  {!chatOnly && (
                    <div className="flex shrink-0 items-center gap-0.5 opacity-0 group-hover:opacity-100 focus-within:opacity-100 transition-opacity">
                      <button type="button" onClick={() => setEditingBot(bot)} title={t('Bot Settings & Personality')} aria-label={t('Bot Settings & Personality')} className="rounded p-1 text-text-2 hover:bg-bg-4 hover:text-text-0"><SlidersHorizontal size={13} /></button>
                      <button type="button" onClick={() => void setArchived(bot, true)} title={t('Archive')} aria-label={t('Archive')} className="rounded p-1 text-text-2 hover:bg-bg-4 hover:text-text-0"><Archive size={13} /></button>
                      <button type="button" onClick={() => setConfirmDeleteId(confirmDeleteId === bot.id ? null : bot.id)} title={t('Delete')} aria-label={t('Delete')} className="rounded p-1 text-text-2 hover:bg-danger/20 hover:text-danger"><Trash2 size={13} /></button>
                    </div>
                  )}
                </div>
                {confirmDeleteId === bot.id && (
                  <div className="mx-2 mb-2 flex items-center justify-between gap-2 rounded-md border border-danger/40 bg-danger/10 px-2 py-1 text-[11px]">
                    <span className="truncate text-danger font-medium">{t('Delete {name}?', { name: bot.display_name })}</span>
                    <div className="flex items-center gap-1 shrink-0">
                      <button type="button" onClick={() => void deleteBot(bot)} className="rounded bg-danger px-1.5 py-0.5 text-white font-semibold">{t('Delete')}</button>
                      <button type="button" onClick={() => setConfirmDeleteId(null)} className="rounded border border-line bg-bg-1 px-1.5 py-0.5 text-text-1">{t('Cancel')}</button>
                    </div>
                  </div>
                )}
              </div>
            )
          })}

          {!chatOnly && archivedBots.length > 0 && (
            <div className="pt-1">
              <button type="button" onClick={() => setArchivedOpen((open) => !open)} className="w-full flex items-center gap-1.5 px-2 py-1 text-[11px] font-medium text-text-2 hover:text-text-0">
                {archivedOpen ? <ChevronDown size={12} /> : <ChevronRight size={12} />}
                {t('Archived')} ({archivedBots.length})
              </button>
              {archivedOpen && (
                <div className="space-y-1 pl-2 pt-0.5">
                  {archivedBots.map((bot) => (
                    <div key={bot.id} className="flex items-center justify-between gap-2 rounded-md px-2 py-1 text-xs text-text-2 hover:bg-bg-3">
                      <span className="truncate">{bot.display_name}</span>
                      <div className="flex items-center gap-1 shrink-0">
                        <button type="button" onClick={() => void setArchived(bot, false)} title={t('Restore')} className="rounded p-1 text-text-2 hover:text-text-0"><ArchiveRestore size={13} /></button>
                        <button type="button" onClick={() => void deleteBot(bot)} title={t('Delete')} className="rounded p-1 text-text-2 hover:text-danger"><Trash2 size={13} /></button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}
        </section>

        <section className="space-y-1 border-t border-line pt-3" data-workspaces-section>
          <div className="flex items-center justify-between px-2 py-0.5">
            <h2 className="text-xs font-bold uppercase tracking-wider text-text-0">{t('Workspaces')}</h2>
            {!chatOnly && <ManageWorkspacesButton onClick={() => openWorkspaceManager(false)} />}
          </div>
          <div className="ms-3 ps-2 border-s border-line space-y-1">
          {workspaces.length === 0 && (
            <div className="px-2 py-1 text-xs text-text-2" data-no-workspaces>
              <p>{t('No workspaces yet')}</p>
              {!chatOnly && <button type="button" className="mt-1 text-success font-semibold" onClick={() => openWorkspaceManager(true)}>{t('Add workspace')}</button>}
            </div>
          )}
          {workspaces.map((workspace) => (
            <NavLink
              key={workspace.id}
              to={'/channels/' + workspace.id}
              className={({ isActive }) => 'flex items-center gap-2.5 rounded-lg px-2 py-1.5 text-sm font-medium transition-colors ' + (isActive ? 'bg-bg-4 text-text-0' : 'text-text-1 hover:bg-bg-3')}
            >
              <span className="flex h-6 w-6 shrink-0 items-center justify-center rounded-md text-[10px] font-bold text-white" style={{ background: workspace.icon_color }}>
                <FolderKanban size={13} />
              </span>
              <span className="truncate">{workspace.name}</span>
            </NavLink>
          ))}
          </div>
        </section>
      </div>
      <UserPanel />
      {editingBot && <BotSettingsModal bot={editingBot} onClose={() => setEditingBot(null)} />}
    </aside>
  )
}

function UserPanel() {
  const t = useT()
  const me = useStore((state) => (state.meId ? state.users[state.meId] : undefined))
  const users = useStore((state) => state.users)
  const pushToast = useStore((state) => state.pushToast)
  const chatOnly = useStore((state) => state.chatAccess.chatOnly)
  const [passkeysOpen, setPasskeysOpen] = useState(false)
  if (!me) return null

  const people = Object.values(users).filter((user) => user.account_type === 'human')
  const goMode = import.meta.env.VITE_SKEIN_BACKEND === 'go'
  const canSwitch = !goMode || session.probe.dev_login

  const actAs = async (id: string) => {
    try {
      if (goMode) {
        await devSignIn(id)
        return
      }
      await api.post('/dev/act-as', { user_id: id })
      pushToast(t('Now viewing as {name}', { name: users[id].display_name }))
    } catch (error) {
      pushToast((error as Error).message, 'error')
    }
  }

  return (
    <>
      {goMode && !chatOnly && <div className="shrink-0 border-t border-line bg-bg-0/40 px-2 py-2 empty:hidden" data-idle-lock-panel><IdleLockSetting /></div>}
      {goMode && !chatOnly && <div className="shrink-0 border-t border-line bg-bg-0/40 px-2 py-2 empty:hidden" data-pending-panel><PendingPanel /></div>}
      <div className="h-[58px] shrink-0 border-t border-line bg-bg-0/40 px-2 flex items-center gap-2" data-user-panel>
        <Avatar user={me} size={34} presence />
        <div className="min-w-0 flex-1 leading-tight">
          <div className="truncate text-sm font-semibold">{me.display_name}</div>
          <div className="truncate text-[11px] text-text-2">{me.is_minor ? t('Minor account') : t('Person')}</div>
        </div>
        {canSwitch && (
          <label className="relative flex h-7 w-7 shrink-0 items-center justify-center rounded text-text-2 hover:bg-bg-3 hover:text-text-0" title={goMode ? t('Development sign-in: switch persona') : t('Mock only: view the app as another person to see the guardrails from their seat')}>
            <UserRoundCog size={16} />
            <select aria-label={t('View as')} className="absolute inset-0 h-full w-full cursor-pointer opacity-0" value={me.id} onChange={(event) => void actAs(event.target.value)} data-act-as>
              {people.map((person) => <option key={person.id} value={person.id}>{person.display_name}</option>)}
            </select>
          </label>
        )}
        {goMode && chatOnly && (
          <button type="button" className="rounded p-1 text-text-2 hover:text-text-0" title={t('Passkey')} aria-label={t('Passkey')} onClick={() => setPasskeysOpen(true)} data-user-passkeys-btn><Fingerprint size={15} /></button>
        )}
        {goMode && <button className="rounded p-1 text-text-2 hover:text-text-0" title={t('Sign out')} aria-label={t('Sign out')} onClick={() => void signOut()} data-sign-out><LogOut size={15} /></button>}
      </div>
      {passkeysOpen && (
        <Modal title={t('Passkey')} onClose={() => setPasskeysOpen(false)}>
          <div className="px-6 pb-6" data-user-passkeys-modal><PasskeySetup /></div>
        </Modal>
      )}
    </>
  )
}

function BotSidebarTitle({ bot }: { bot: User }) {
  const t = useT()
  const runtime = useBotRuntime(bot)
  return (
    <span className="block truncate text-[11px] text-text-2">
      {runtime?.badgeKey === 'no_model' ? t('No model loaded') : runtime?.badgeKey === 'unknown' ? t('Unknown') : bot.agent?.title}
    </span>
  )
}
