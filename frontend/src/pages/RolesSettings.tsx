import { auditSentenceTemplate } from '../lib/auditSentences'
import { fillMessage } from '../lib/translatedMessage'
import { ArrowDown, ArrowUp, Bot, Check, ChevronLeft, Copy, Crown, Lock, Plus, ScrollText, Shield, ShieldCheck, Sparkles, Trash2, UserPlus, UserRound, Users, X } from '../lib/icons'
import { useEffect, useMemo, useState, type ReactNode } from 'react'
import { NavLink, useNavigate, useParams } from '../lib/router'
import { useStore, useWorld } from '../store'
import type { AuditEntry, Role, RoleScope, TemplateId, User } from '../lib/types'
import { P, PERMS, ROLE_COLORS, bclear, bor, has, permNames, sortedRoles, type PermGroup } from '../lib/perms'
import { canAssignRole, canEditRole, canGrantBit, canMoveRole, effectivePerms, effectiveRank, routeApproval, type World } from '../lib/guardrails'
import { TEMPLATES } from '../lib/templates'
import { api } from '../lib/api'
import { delegatedSettingsTabAllowed } from '../lib/chatOnly'
import { ago } from '../lib/format'
import Avatar, { AgentBadge, MinorBadge } from '../components/Avatar'
import Toggle from '../components/Toggle'
import Modal from '../components/Modal'
import ApprovalCard from '../components/ApprovalCard'
import { getLocale, t as translate, useLocale, useT } from '../lib/i18n'
import { auditActionLabel, auditDetailLabel, auditTargetLabel } from '../lib/displayLabels'
import ChatAccessTab from './ChatAccessTab'

/** Workspace settings pages for roles, members, templates, guardrails, approvals, and audit. */

type SettingsTab = 'overview' | 'roles' | 'members' | 'chat' | 'templates' | 'guardrails' | 'approvals' | 'audit'

const SETTINGS_TABS: { id: SettingsTab; label: string; icon: ReactNode }[] = [
  { id: 'overview', label: 'Overview', icon: <Sparkles size={16} /> },
  { id: 'roles', label: 'Roles & hierarchy', icon: <Shield size={16} /> },
  { id: 'members', label: 'Members & roles', icon: <Users size={16} /> },
  { id: 'chat', label: 'Chat access', icon: <Users size={16} /> },
  { id: 'templates', label: 'Templates', icon: <Sparkles size={16} /> },
  { id: 'guardrails', label: 'Guardrails', icon: <ShieldCheck size={16} /> },
  { id: 'approvals', label: 'Approvals', icon: <UserRound size={16} /> },
  { id: 'audit', label: 'Audit log', icon: <ScrollText size={16} /> },
]

function errorText(error: unknown): string {
  return (error as Error).message
}

function GuardrailChip({ icon, children }: { icon: ReactNode; children: ReactNode }) {
  return <span className="inline-flex items-center gap-1 rounded-full border border-line bg-bg-3 px-2.5 py-0.5 text-[11px] font-semibold text-text-0" data-guardrail-chip>{icon}{children}</span>
}

function translateReason(reason: string): string {
  let m = /^(.+) acts for (.+) \(a minor\), so only their guardian may approve$/.exec(reason)
  if (m) return translate('{agent} acts for {person} (a minor), so only their guardian may approve', { agent: m[1], person: m[2] })
  m = /^(.+) is a minor, so only their guardian may approve$/.exec(reason)
  if (m) return translate('{person} is a minor, so only their guardian may approve', { person: m[1] })
  m = /^(.+) acts for (.+)$/.exec(reason)
  if (m) return translate('{agent} acts for {person}', { agent: m[1], person: m[2] })
  return translate(reason)
}

function GuardrailReason({ reason }: { reason?: string }) {
  useLocale()
  if (!reason) return null
  return <span className="inline-flex items-center gap-1 text-[11px] text-warn" data-why><Lock size={10} />{translateReason(reason)}</span>
}

export default function RolesSettings() {
  const t = useT()
  const { guildId = '', tab = 'roles' } = useParams()
  const navigate = useNavigate()
  const w = useWorld(guildId)
  const world = w
  const meId = useStore((state) => state.meId)
  const chatOnly = useStore((state) => state.chatAccess.chatOnly)

  if (!world || !meId) {
    return (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 p-6 text-center text-text-2" data-workspace-missing>
        <div className="text-base font-semibold text-text-0">{t('This workspace could not be found')}</div>
        <p className="max-w-md text-sm">{t('It may have been removed, or the link points to a workspace that does not exist on this computer.')}</p>
        <div className="flex flex-wrap justify-center gap-2">
          <button type="button" onClick={() => navigate('/permissions')} className="rounded-md bg-accent px-3 py-1.5 text-sm font-semibold text-white" data-missing-to-permissions>{t('Open Permissions & Workflow')}</button>
          <button type="button" onClick={() => navigate('/office')} className="rounded-md border border-line bg-bg-3 px-3 py-1.5 text-sm text-text-0" data-missing-to-office>{t('Back to Overview')}</button>
        </div>
      </div>
    )
  }

  const me = world.users[meId]
  const myEffective = effectivePerms(world, meId).effective
  const visibleTabs = chatOnly ? SETTINGS_TABS.filter((item) => delegatedSettingsTabAllowed(item.id, myEffective)) : SETTINGS_TABS
  const topRole = sortedRoles(world.roles).find((role) => world.members[meId]?.roles.includes(role.id))

  return (
    <div className="flex flex-1 min-w-0 bg-bg-2">
      <nav className="w-[232px] shrink-0 bg-bg-1 px-3 py-5 flex flex-col gap-0.5" aria-label={t('Settings sections')}>
        <button onClick={() => navigate('/channels/' + guildId)} className="mb-3 flex items-center gap-1 px-2 text-xs font-bold uppercase tracking-wider text-text-2 hover:text-text-0"><ChevronLeft size={14} />{world.guild.name}</button>
        {visibleTabs.map((item) => (
          <NavLink key={item.id} to={'/settings/' + guildId + '/' + item.id} className={({ isActive }) => 'flex items-center gap-2 rounded-md px-2.5 py-1.5 text-[15px] ' + (isActive ? 'bg-bg-4 text-text-0' : 'text-text-2 hover:bg-bg-3 hover:text-text-1')} data-settings-tab={item.id}>{item.icon}{t(item.label)}</NavLink>
        ))}
      </nav>
      <main className="flex-1 min-w-0 overflow-y-auto px-8 py-6">
        <div className="mb-5 flex flex-wrap items-center gap-2 rounded-xl border border-line bg-bg-1 px-4 py-2.5 text-sm" data-acting-as>
          <span className="text-text-2">{t('Acting as')}</span>
          <Avatar user={me} size={22} />
          <b>{me.display_name}</b>
          {world.guild.owner_id === me.id
            ? <span className="inline-flex items-center gap-1 text-warn"><Crown size={13} />{t('owner')}</span>
            : <span className="text-text-2">· {(topRole?.name ? t(topRole.name) : t('@everyone'))} ({t('rank {n}', { n: effectiveRank(world, me.id) })})</span>}
          {me.is_minor && <MinorBadge />}
          <span className="ml-auto flex flex-wrap gap-1.5">
            <GuardrailChip icon={<Bot size={12} />}>{t('Agents capped at their human')}</GuardrailChip>
            <GuardrailChip icon={<Lock size={12} />}>{t('No granting ≥ your own role')}</GuardrailChip>
            <GuardrailChip icon={<ScrollText size={12} />}>{t('Every change audited')}</GuardrailChip>
            <GuardrailChip icon={<UserRound size={12} />}>{t('Child approvals → guardian only')}</GuardrailChip>
          </span>
        </div>
        {tab === 'overview' && <WorkspaceOverviewTab world={world} guildId={guildId} />}
        {(tab === 'roles' || (tab !== 'overview' && tab !== 'access' && tab !== 'chat' && tab !== 'members' && tab !== 'templates' && tab !== 'guardrails' && tab !== 'approvals' && tab !== 'audit')) && <RoleEditorTab world={world} meId={meId} />}
        {tab === 'members' && <><WorkspaceOverview guildId={guildId} /><MemberRolesTab world={world} meId={meId} /></>}
        {tab === 'chat' && <ChatAccessTab w={w} />}
        {tab === 'access' && <ChatAccessTab w={w} />}
        {tab === 'templates' && <TemplatePickerTab world={world} meId={meId} />}
        {tab === 'guardrails' && <GuardrailSummaryTab world={world} />}
        {tab === 'approvals' && <WorkspaceApprovalsTab guildId={guildId} />}
        {tab === 'audit' && <WorkspaceAuditTab world={world} />}
      </main>
    </div>
  )
}

type RoleDraft = { name: string; color: string | null; permissions: number; hoist: boolean; scope: RoleScope }

function draftFromRole(role: Role): RoleDraft {
  return { name: role.name, color: role.color, permissions: role.permissions, hoist: role.hoist, scope: role.scope }
}

function builtInRole(world: World, role: Role): boolean {
  if (role.id === world.guild.id) return true
  if (role.id.startsWith(world.guild.id + '-r-')) return true
  return TEMPLATES.some((template) => template.roles.some((item) => role.id === 'r-' + item.key))
}

function RoleEditorTab({ world, meId }: { world: World; meId: string }) {
  const t = useT()
  const pushToast = useStore((state) => state.pushToast)
  const ordered = sortedRoles(world.roles)
  const [selected, setSelected] = useState<string>(ordered[0]?.id ?? world.guild.id)
  const role = world.roles[selected] ?? ordered[0]
  const [draft, setDraft] = useState<RoleDraft | null>(role ? draftFromRole(role) : null)
  const [busy, setBusy] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)

  useEffect(() => {
    setDraft(role ? draftFromRole(role) : null)
  }, [role?.id, role?.permissions, role?.name, role?.color, role?.hoist, role?.scope]) // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => { setConfirmDelete(false) }, [role?.id])

  if (!role || !draft) return null

  const edit = canEditRole(world, meId, role)
  const lockedBuiltIn = builtInRole(world, role)
  const dirty = draft.name !== role.name || draft.color !== role.color || draft.permissions !== role.permissions || draft.hoist !== role.hoist || draft.scope !== role.scope
  const holders = Object.values(world.members).filter((member) => member.roles.includes(role.id)).map((member) => world.users[member.user_id])
  const highestPosition = Math.max(0, ...ordered.map((item) => item.position))
  const canCreate = canEditRole(world, meId, { ...role, id: 'probe', position: 1 })

  const save = async () => {
    setBusy(true)
    try {
      await api.patch('/guilds/' + world.guild.id + '/roles/' + role.id, draft)
      pushToast(t('Role saved'))
    } catch (error) {
      pushToast(errorText(error), 'error')
    } finally {
      setBusy(false)
    }
  }

  const move = async (target: Role, direction: 1 | -1) => {
    try {
      await api.patch('/guilds/' + world.guild.id + '/roles/' + target.id, { position: target.position + direction })
    } catch (error) {
      pushToast(errorText(error), 'error')
    }
  }

  const create = async () => {
    try {
      const created = await api.post<Role>('/guilds/' + world.guild.id + '/roles', { name: 'new role' })
      setSelected(created.id)
    } catch (error) {
      pushToast(errorText(error), 'error')
    }
  }

  const removeRole = async () => {
    setBusy(true)
    try {
      await api.delete('/guilds/' + world.guild.id + '/roles/' + role.id)
      setConfirmDelete(false)
      setSelected(ordered.find((item) => item.id !== role.id)?.id ?? world.guild.id)
      pushToast(t('Role deleted'))
    } catch (error) {
      pushToast(errorText(error), 'error')
    } finally {
      setBusy(false)
    }
  }

  return (
    <div>
      <h1 className="text-xl font-bold">{t('Roles & hierarchy')}</h1>
      <p className="text-sm text-text-2 mt-1">{t('Use roles to group your members and assign permissions. Roles higher in the list outrank those below.')}</p>
      <div className="mt-6 flex gap-6">
        <div className="w-64 shrink-0" data-role-list>
          <button onClick={create} disabled={!canCreate.ok} title={canCreate.ok ? undefined : canCreate.reason} className="btn-primary w-full mb-3"><Plus size={16} /> {t('Create Role')}</button>
          <div className="space-y-0.5">
            {ordered.map((item) => {
              const editable = canEditRole(world, meId, item).ok
              const up = canMoveRole(world, meId, item, item.position + 1)
              const down = canMoveRole(world, meId, item, item.position - 1)
              return (
                <div key={item.id} className={'group flex items-center gap-2 rounded-md px-2 py-1.5 cursor-pointer ' + (selected === item.id ? 'bg-bg-4 text-text-0' : 'text-text-1 hover:bg-bg-3')} onClick={() => setSelected(item.id)} data-role-row={item.name}>
                  <span className={'h-3 w-3 shrink-0 ' + (item.scope === 'agent' ? 'rounded-[3px]' : 'rounded-full')} style={{ background: item.color ?? '#7d8394' }} />
                  <span className="min-w-0 flex-1 truncate text-sm font-medium">{t(item.name)}</span>
                  {item.scope === 'agent' && <Bot size={12} className="text-agent" aria-label={t('Agent-only role')} />}
                  {item.scope === 'human' && <UserRound size={12} className="text-human" aria-label={t('Human-only role')} />}
                  {!editable && <Lock size={12} className="text-text-2" aria-label={t('Locked for you')} />}
                  {item.id !== world.guild.id && editable && (
                    <span className="hidden group-hover:flex">
                      <button type="button" disabled={!up.ok || item.position >= highestPosition} title={up.ok ? t('Move up') : t(up.reason)} onClick={(event) => { event.stopPropagation(); void move(item, 1) }} className="p-0.5 text-text-2 hover:text-text-0 disabled:opacity-30"><ArrowUp size={13} /></button>
                      <button type="button" disabled={!down.ok} title={down.ok ? t('Move down') : down.reason} onClick={(event) => { event.stopPropagation(); void move(item, -1) }} className="p-0.5 text-text-2 hover:text-text-0 disabled:opacity-30"><ArrowDown size={13} /></button>
                    </span>
                  )}
                </div>
              )
            })}
          </div>
        </div>

        <div className="flex-1 min-w-0 relative pb-20" data-role-editor={role.name}>
          <div className="flex flex-wrap items-center gap-2">
            <h2 className="text-lg font-bold">{t('Edit role — {name}', { name: t(role.name) })}</h2>
            {!edit.ok && <span className="ml-2"><GuardrailReason reason={edit.reason} /></span>}
            {!lockedBuiltIn && edit.ok && (
              <div className="ml-auto flex items-center gap-2">
                {!confirmDelete ? (
                  <button type="button" disabled={busy} onClick={() => setConfirmDelete(true)} className="inline-flex items-center gap-1.5 rounded-md border border-danger/40 bg-danger/10 px-2.5 py-1 text-xs font-semibold text-danger hover:bg-danger/20 disabled:opacity-50" data-delete-role>
                    <Trash2 size={13} /> {t('Delete role')}
                  </button>
                ) : (
                  <div className="flex items-center gap-1.5 rounded-md border border-danger/50 bg-danger/10 px-2.5 py-1 text-xs" data-delete-role-confirm>
                    <span className="text-text-0 font-medium">{t('Delete {name}?', { name: t(role.name) })}</span>
                    <button type="button" disabled={busy} onClick={() => void removeRole()} className="rounded bg-danger px-2 py-0.5 font-semibold text-white hover:opacity-90 disabled:opacity-50" data-delete-role-yes>{t('Confirm delete')}</button>
                    <button type="button" disabled={busy} onClick={() => setConfirmDelete(false)} className="rounded bg-bg-3 px-2 py-0.5 text-text-1 hover:bg-bg-4" data-delete-role-cancel>{t('Cancel')}</button>
                  </div>
                )}
              </div>
            )}
          </div>
          <div className="text-xs text-text-2 mt-0.5">{holders.length ? t('Held by {names}', { names: holders.map((user) => user.display_name).join(', ') }) : t('Nobody holds this role')}</div>
          {role.id === world.guild.id && (
            <p className="mt-2 text-xs text-text-2 max-w-2xl">{t('Applies to members who do not have another role assigned. Once a member has a role (such as Parent or Child), that role controls their permissions.')}</p>
          )}
          <div className="mt-4 grid grid-cols-2 gap-4 max-w-2xl">
            <div>
              <label className="label">{t('Role name')}</label>
              <input className="input" value={draft.name} disabled={!edit.ok || role.id === world.guild.id} onChange={(event) => setDraft({ ...draft, name: event.target.value })} />
            </div>
            <div>
              <label className="label">{t('Who can hold it')}</label>
              <select className="input" value={draft.scope} disabled={!edit.ok || role.id === world.guild.id} onChange={(event) => setDraft({ ...draft, scope: event.target.value as RoleScope })} data-role-scope>
                <option value="any">{t('Anyone')}</option>
                <option value="human">{t('People only')}</option>
                <option value="agent">{t('Agents only')}</option>
              </select>
            </div>
            <div className="col-span-2">
              <label className="label">{t('Role colour')}</label>
              <div className="flex flex-wrap gap-1.5">
                {ROLE_COLORS.map((color) => (
                  <button key={color} type="button" disabled={!edit.ok} onClick={() => setDraft({ ...draft, color })} className={'h-7 w-7 rounded-md ' + (draft.color === color ? 'ring-2 ring-text-0 ring-offset-2 ring-offset-bg-2' : '') + ' disabled:opacity-40'} style={{ background: color }} aria-label={color} />
                ))}
              </div>
            </div>
            <div className="col-span-2 flex items-center justify-between rounded-lg bg-bg-1 px-3 py-2.5">
              <div><div className="text-[15px] font-medium">{t('Show separately in the member list')}</div><div className="text-sm text-text-2">{t('Within the Humans or Agents section — never across them.')}</div></div>
              <Toggle checked={draft.hoist} disabled={!edit.ok} onChange={(value) => setDraft({ ...draft, hoist: value })} label={t('Hoist')} />
            </div>
          </div>

          <h3 className="label mt-6">{t('Permissions')}</h3>
          {(['Workspace', 'Rooms', 'Agents & jobs', 'Family & safety'] as PermGroup[]).map((group) => (
            <div key={group} className="mb-5 max-w-3xl" data-perm-group={group}>
              <div className="text-xs font-bold uppercase tracking-wider text-text-2 mb-2 mt-4">{t('{group} permissions', { group: t(group) })}</div>
              <div className="divide-y divide-line">
                {PERMS.filter((permission) => permission.group === group).map((permission) => {
                  const bit = P[permission.key]
                  const on = has(draft.permissions, bit)
                  const verdict = on ? edit : canGrantBit(world, meId, { ...role, scope: draft.scope }, bit)
                  return (
                    <div key={permission.key} className="py-3 flex items-start justify-between gap-4" data-perm={permission.key}>
                      <div className="min-w-0">
                        <div className="text-[15px] font-medium flex items-center gap-1.5">{t(permission.label)}{permission.humanOnly && <span className="rounded bg-human/15 px-1 text-[9px] font-bold uppercase text-human">{t('Human only')}</span>}</div>
                        <div className="text-sm text-text-2">{t(permission.desc)}</div>
                        {!verdict.ok && <GuardrailReason reason={verdict.reason} />}
                      </div>
                      <Toggle checked={on} disabled={!verdict.ok} label={t(permission.label)} onChange={(next) => setDraft({ ...draft, permissions: next ? bor(draft.permissions, bit) : bclear(draft.permissions, bit) })} />
                    </div>
                  )
                })}
              </div>
            </div>
          ))}
          {dirty && (
            <div className="sticky bottom-4 rounded-xl bg-bg-0 border border-line shadow-2xl px-4 py-3 flex items-center gap-3 fade-in max-w-3xl">
              <span className="text-sm flex-1">{t('Careful — you have unsaved changes!')}</span>
              <button type="button" className="btn-ghost" onClick={() => setDraft(draftFromRole(role))}>{t('Reset')}</button>
              <button className="btn-primary bg-success hover:bg-success/80 text-black" disabled={busy || !draft.name.trim()} onClick={() => void save()}>{t('Save Changes')}</button>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
function MemberRolesTab({ world, meId }: { world: World; meId: string }) {
  const t = useT()
  const pushToast = useStore((s) => s.pushToast)
  const [adding, setAdding] = useState<string | null>(null)
  const [inviting, setInviting] = useState(false)
  const canInvite = has(effectivePerms(world, meId).effective, P.INVITE_MEMBERS)
  const roles = sortedRoles(world.roles).filter((r) => r.id !== world.guild.id)
  const members = Object.values(world.members)
  const act = async (uid: string, rid: string, give: boolean) => {
    try { await (give ? api.put(`/guilds/${world.guild.id}/members/${uid}/roles/${rid}`) : api.delete(`/guilds/${world.guild.id}/members/${uid}/roles/${rid}`)); setAdding(null) } catch (e) { pushToast(errorText(e), 'error') }
  }
  const block = (kind: 'human' | 'agent') => members.filter((m) => world.users[m.user_id].account_type === kind).map((m) => {
    const u = world.users[m.user_id]
    const eff = effectivePerms(world, u.id)
    return (
      <div key={u.id} className="flex items-start gap-3 rounded-lg px-3 py-2.5 hover:bg-bg-1" data-member-roles={u.id}>
        <Avatar user={u} size={36} />
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5 font-semibold">{u.display_name}{u.account_type === 'agent' && <AgentBadge small />}{u.is_minor && <MinorBadge />}{world.guild.owner_id === u.id && <Crown size={13} className="text-warn" />}</div>
          {u.account_type === 'agent' && <div className="text-xs text-text-2">{t('Acts for {name}', { name: eff.owner?.display_name ?? '—' })}{eff.clipped ? <span className="text-warn"> · {t('{n} role permissions inactive (capped): {list}', { n: permNames(eff.clipped).length, list: permNames(eff.clipped).join(', ') })}</span> : <span> · {t('within its owner\'s permissions')}</span>}</div>}
          {u.is_minor && <div className="text-xs text-text-2">{t('Guardian: {name}', { name: world.users[u.guardian_id ?? '']?.display_name ?? '—' })}</div>}
          {u.account_type === 'human' && <AccountTypeControls guildId={world.guild.id} user={u} meId={meId} ownerId={world.guild.owner_id} />}
          <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
            {m.roles.map((rid) => world.roles[rid]).filter(Boolean).map((r) => {
              const v = canAssignRole(world, meId, u.id, r, false)
              return (
                <span key={r.id} className="inline-flex items-center gap-1 rounded-full bg-bg-3 px-2 py-0.5 text-xs" data-role-chip={r.name}>
                  <span className="h-2 w-2 rounded-full" style={{ background: r.color ?? '#7d8394' }} />{t(r.name)}
                  <button type="button" disabled={!v.ok} title={v.ok ? t('Remove role') : t(v.reason)} onClick={() => void act(u.id, r.id, false)} className="text-text-2 hover:text-danger disabled:opacity-30"><X size={11} /></button>
                </span>
              )
            })}
            <button type="button" onClick={() => setAdding(adding === u.id ? null : u.id)} className="inline-flex items-center gap-0.5 rounded-full border border-dashed border-line px-2 py-0.5 text-xs text-text-2 hover:text-text-0"><Plus size={11} />{t('Role')}</button>
          </div>
          {adding === u.id && (
            <div className="pop mt-2 max-w-md rounded-lg border border-line bg-bg-0 p-1.5" data-role-picker>
              {roles.filter((r) => !m.roles.includes(r.id)).map((r) => {
                const v = canAssignRole(world, meId, u.id, r, true)
                return (
                  <button key={r.id} type="button" disabled={!v.ok} onClick={() => void act(u.id, r.id, true)} className="w-full flex items-center gap-2 rounded px-2 py-1.5 text-left text-sm hover:bg-bg-3 disabled:hover:bg-transparent disabled:opacity-60">
                    <span className="h-2.5 w-2.5 rounded-full" style={{ background: r.color ?? '#7d8394' }} />
                    <span className="flex-1">{t(r.name)}</span>
                    {v.ok ? <Check size={13} className="text-success" /> : <GuardrailReason reason={v.reason} />}
                  </button>
                )
              })}
            </div>
          )}
        </div>
      </div>
    )
  })
  return (
    <div className="max-w-4xl">
      <div className="flex items-start gap-3">
        <div className="flex-1">
          <h1 className="text-xl font-bold">{t('Members & roles')}</h1>
          <p className="text-sm text-text-2 mt-1">{t('People and agents are listed separately. Account type is fixed and is not a role.')}</p>
        </div>
        {canInvite && <button type="button" onClick={() => setInviting(true)} className="inline-flex items-center gap-1.5 rounded-md bg-accent px-3 py-1.5 text-sm font-semibold text-white hover:brightness-110" data-create-invite><UserPlus size={15} />{t('Invite a person')}</button>}
      </div>
      {inviting && <InviteModal world={world} meId={meId} onClose={() => setInviting(false)} />}
      <h3 className="mt-5 mb-1 text-[12px] font-extrabold uppercase tracking-wider text-human">{t('Humans')}</h3>
      {block('human')}
      <div className="my-4 h-px bg-line" />
      <h3 className="mb-1 text-[12px] font-extrabold uppercase tracking-wider text-agent">{t('Agents')}</h3>
      {block('agent')}
      <AddBotToWorkspace world={world} meId={meId} />
    </div>
  )
}

// ---------------------------------------------------------------- invites
interface CreatedInvite { id: string; token: string; minor: boolean; guardian_id: string; expires_at: string }

/**
 * Create a single-use, time-limited invite. A minor's invite must name a human guardian: an adult person in this
 * workspace, and only the workspace owner may name someone other than themself. The server enforces and audits the
 * same rules; the code is shown once here and stored only as a hash.
 */
function InviteModal({ world, meId, onClose }: { world: World; meId: string; onClose: () => void }) {
  const t = useT()
  const [minor, setMinor] = useState(false)
  const [guardian, setGuardian] = useState('')
  const [ttl, setTtl] = useState(72)
  const [err, setErr] = useState<string | null>(null)
  const [made, setMade] = useState<CreatedInvite | null>(null)
  const [copied, setCopied] = useState(false)
  const isOwner = world.guild.owner_id === meId
  const adults = Object.values(world.members).map((m) => world.users[m.user_id]).filter((u) => u && u.account_type === 'human' && !u.is_minor)
  const why = (uid: string) => uid !== meId && !isOwner ? t('Only the workspace owner can name someone else') : undefined
  const create = async () => {
    setErr(null)
    try { setMade(await api.post<CreatedInvite>(`/guilds/${world.guild.id}/invites`, minor ? { minor, guardian_id: guardian, ttl_hours: ttl } : { minor, ttl_hours: ttl })) } catch (e) { setErr(errorText(e)) }
  }
  const link = made ? `${location.origin}/?invite=${encodeURIComponent(made.token)}` : ''
  const copy = () => { void navigator.clipboard?.writeText(link).then(() => setCopied(true), () => setCopied(false)) }
  return (
    <Modal title={t('Invite a person')} subtitle={world.guild.name} onClose={onClose} width="max-w-lg">
      {!made ? (
        <div className="space-y-4" data-invite-form>
          <div className="flex items-center justify-between gap-3 rounded-lg bg-bg-2 px-3 py-2.5">
            <div><div className="font-semibold">{t('Kid account')}</div><div className="text-xs text-text-2">{t('Their agents\' requests and approvals route to their guardian.')}</div></div>
            <span data-invite-minor><Toggle label={t('Kid account')} checked={minor} onChange={(v: boolean) => { setMinor(v); setGuardian(v && !isOwner ? meId : '') }} /></span>
          </div>
          {minor && (
            <div data-guardian-picker>
              <div className="mb-1 text-xs font-bold uppercase tracking-wider text-text-2">{t('Guardian (required)')}</div>
              <div className="space-y-1">
                {adults.map((u) => {
                  const r = why(u.id)
                  return (
                    <label key={u.id} className={`flex items-center gap-3 rounded-md px-2 py-1.5 ${r ? 'opacity-60' : 'hover:bg-bg-3 cursor-pointer'}`} data-guardian-option={u.id}>
                      <input type="radio" name="guardian" disabled={!!r} checked={guardian === u.id} onChange={() => setGuardian(u.id)} />
                      <Avatar user={u} size={26} /><span className="flex-1 text-sm font-medium">{u.display_name}</span><GuardrailReason reason={r} />
                    </label>
                  )
                })}
              </div>
              <p className="mt-1 text-xs text-text-2">{t('Only adult people can be guardians, never an agent.')}</p>
            </div>
          )}
          <label className="flex items-center gap-2 text-sm">
            <span className="text-text-2">{t('Expires after')}</span>
            <select value={ttl} onChange={(e) => setTtl(Number(e.target.value))} className="rounded bg-bg-3 px-2 py-1" data-invite-ttl>
              {[1, 24, 72, 168].map((h) => <option key={h} value={h}>{h === 1 ? t('1 hour') : h === 168 ? t('7 days') : t('{n} hours', { n: h })}</option>)}
            </select>
            <span className="text-xs text-text-2">· {t('single use')}</span>
          </label>
          {err && <p className="text-sm text-danger" role="alert">{err}</p>}
          {minor && (
            <p className="rounded-md border border-line bg-bg-2 px-3 py-2 text-xs text-text-2" data-minor-default-note>
              {t('New Kid accounts start with no rooms and no bots until an administrator grants them in Chat Access.')}
            </p>
          )}
          <div className="flex justify-end gap-2">
            <button type="button" onClick={onClose} className="rounded-md px-3 py-1.5 text-sm text-text-1 hover:bg-bg-3">{t('Cancel')}</button>
            <button type="button" disabled={minor && !guardian} onClick={() => void create()} className="rounded-md bg-accent px-3 py-1.5 text-sm font-semibold text-white disabled:opacity-50" data-invite-submit>{t('Create invite')}</button>
          </div>
        </div>
      ) : (
        <div className="space-y-3" data-invite-created>
          <p className="text-sm">{made.minor ? t('Kid invite · guardian {name}', { name: world.users[made.guardian_id]?.display_name ?? '—' }) : t('Adult invite')} · {t('expires {when}', { when: new Date(made.expires_at).toLocaleString() })}</p>
          <div className="rounded-lg border border-line bg-bg-0 p-3">
            <div className="text-xs font-bold uppercase tracking-wider text-text-2">{t('Invite code')}</div>
            <code className="mt-1 block break-all text-[13px]" data-invite-token>{made.token}</code>
          </div>
          <button type="button" onClick={copy} className="inline-flex items-center gap-1.5 rounded-md bg-bg-3 px-3 py-1.5 text-sm hover:bg-bg-4" data-invite-copy><Copy size={14} />{copied ? t('Link copied') : t('Copy invite link')}</button>
          <p className="text-xs text-text-2">{t('Shown once. Send it privately; anyone holding it can join until it is used or expires.')}</p>
          <div className="flex justify-end"><button type="button" onClick={onClose} className="rounded-md bg-accent px-3 py-1.5 text-sm font-semibold text-white">{t('Done')}</button></div>
        </div>
      )}
    </Modal>
  )
}

// ---------------------------------------------------------------- templates
interface Preview { template: TemplateId; removes: string[]; roles: { name: string; color: string; position: number; scope: RoleScope; note: string | null }[]; rooms: { folder: string; name: string; exists: boolean }[]; assignments: { user_id: string; role: string }[] }

function TemplatePickerTab({ world, meId }: { world: World; meId: string }) {
  const t = useT()
  const pushToast = useStore((s) => s.pushToast)
  const [pick, setPick] = useState<TemplateId | ''>(() => TEMPLATES.find((x) => x.id === world.guild.template)?.id ?? '')
  const [preview, setPreview] = useState<Preview | null>(null)
  const [busy, setBusy] = useState(false)
  useEffect(() => { if (!pick) { setPreview(null); return }; let live = true; api.get<Preview>(`/guilds/${world.guild.id}/templates/${pick}/preview`).then((p) => { if (live) setPreview(p) }).catch((e) => pushToast(errorText(e), 'error')); return () => { live = false } }, [pick, world.guild.id, world.guild.template, pushToast])
  const owner = world.guild.owner_id === meId
  const apply = async () => { setBusy(true); try { await api.post(`/guilds/${world.guild.id}/templates/${pick}/apply`); pushToast(t('Template applied')) } catch (e) { pushToast(errorText(e), 'error') } finally { setBusy(false) } }
  return (
    <div className="max-w-5xl">
      <h1 className="text-xl font-bold">{t('Templates')}</h1>
      <p className="text-sm text-text-2 mt-1">{t('Start from a ready-made role ladder and room layout. Preview first; nothing changes until you apply.')}</p>
      <div className="mt-5 grid grid-cols-3 gap-3">
        {TEMPLATES.map((tp) => (
          <button key={tp.id} type="button" onClick={() => setPick(tp.id)} className={`rounded-xl border-2 p-4 text-left transition ${pick === tp.id ? 'border-accent bg-accent/10' : 'border-line bg-bg-1 hover:border-text-2'}`} data-template-card={tp.id}>
            <div className="flex items-center justify-between"><span className="font-bold">{t(tp.name)}</span>{world.guild.template === tp.id && <span className="rounded bg-success/20 px-1.5 text-[10px] font-bold uppercase text-success">{t('Current')}</span>}</div>
            <div className="mt-1 text-xs text-text-2">{t(tp.blurb)}</div>
            <div className="mt-2 text-[11px] font-semibold text-accent">★ {t(tp.highlight)}</div>
          </button>
        ))}
      </div>
      {preview && (
        <div className="mt-5 grid grid-cols-3 gap-4 rounded-xl border border-line bg-bg-1 p-4" data-template-preview={preview.template}>
          <div>
            <div className="label">{t('Role ladder (top outranks bottom)')}</div>
            {preview.roles.map((r) => (
              <div key={r.name} className="py-1">
                <div className="flex items-center gap-2 text-sm"><span className="w-4 text-right text-[11px] tabular-nums text-text-2">{r.position}</span><span className={`h-2.5 w-2.5 ${r.scope === 'agent' ? 'rounded-[2px]' : 'rounded-full'}`} style={{ background: r.color }} /><b>{t(r.name)}</b>{r.scope === 'agent' && <Bot size={12} className="text-agent" />}{r.scope === 'human' && <UserRound size={12} className="text-human" />}</div>
                {r.note && <div className="ml-6 text-[11px] text-text-2">{t(r.note)}</div>}
              </div>
            ))}
            <div className="py-1 flex items-center gap-2 text-sm text-text-2"><span className="w-4 text-right text-[11px]">0</span>{t('@everyone')}</div>
          </div>
          <div>
            <div className="label">{t('Rooms')}</div>
            {preview.rooms.map((r) => <div key={r.name} className="py-0.5 text-sm"><span className="text-text-2">{t(r.folder)} /</span> #{r.name} {r.exists ? <span className="text-[11px] text-text-2">({t('kept')})</span> : <span className="text-[11px] text-success">+ {t('new')}</span>}</div>)}
            {preview.removes.length > 0 && <><div className="label mt-3">{t('Replaces roles')}</div><div className="text-xs text-text-2">{preview.removes.map(name => t(name)).join(', ')}</div></>}
          </div>
          <div>
            <div className="label">{t('Members will get')}</div>
            {preview.assignments.map((a) => { const u = world.users[a.user_id]; return <div key={a.user_id} className="flex items-center gap-2 py-0.5 text-sm"><Avatar user={u} size={18} /><span className="flex-1 truncate">{u.display_name}</span><span className="text-text-1">{t(a.role)}</span></div> })}
          </div>
          <div className="col-span-3 flex items-center gap-3 border-t border-line pt-3">
            <button className="btn-primary" disabled={!owner || busy} onClick={() => void apply()} data-apply-template>{t('Apply {name} template', { name: t(TEMPLATES.find((x) => x.id === pick)?.name ?? '') })}</button>
            {!owner && <GuardrailReason reason={t('Only the workspace owner can replace the role ladder')} />}
            <span className="text-xs text-text-2">{t('Applying is recorded in the audit log.')}</span>
          </div>
        </div>
      )}
    </div>
  )
}

// ---------------------------------------------------------------- guardrails
function GuardrailSummaryTab({ world }: { world: World }) {
  const t = useT()
  const agents = Object.values(world.members).map((m) => world.users[m.user_id]).filter((u) => u.account_type === 'agent')
  const minors = Object.values(world.members).map((m) => world.users[m.user_id]).filter((u) => u.is_minor)
  const rules = [
    ['Account type is fixed', 'Set when the account is made. Not a role, not a label; an agent can never appear in the people list.'],
    ['Agents are capped at their human', "An agent's effective permissions are its role permissions AND its owner's effective permissions; its rank sits below its owner."],
    ['Human-only powers', 'Administrator, Manage Roles and Approve Child Requests can never be held by an agent.'],
    ['No granting at or above your own role', 'You may only edit, move or hand out roles strictly below your highest role, and only grant permissions you hold yourself.'],
    ['Child approvals route to the guardian only', "Requests from a minor, or from an agent acting for a minor, go to that child's guardian — never to another adult and never to an agent."],
    ['Every change is audited', 'Allowed and blocked attempts both land in the audit log with who, what and why.'],
  ]
  return (
    <div className="max-w-5xl">
      <h1 className="text-xl font-bold">{t('Guardrails')}</h1>
      <p className="text-sm text-text-2 mt-1">{t('These safety rules are enforced by HandySwarm on the server. This page explains what they allow and block.')}</p>
      <div className="mt-4 grid grid-cols-2 gap-3">
        {rules.map(([h, d]) => <div key={h} className="rounded-xl border border-line bg-bg-1 p-3"><div className="flex items-center gap-1.5 font-semibold"><ShieldCheck size={15} className="text-success" />{t(h)}</div><div className="mt-1 text-sm text-text-2">{t(d)}</div></div>)}
      </div>
      <h2 className="mt-7 text-lg font-bold">{t('Agent permission ceilings')}</h2>
      <table className="mt-2 w-full text-sm" data-ceiling-table>
        <thead className="text-left text-[11px] uppercase tracking-wider text-text-2"><tr><th className="py-2">{t('Agent')}</th><th>{t('Acts for')}</th><th>{t('From roles')}</th><th>{t('Effective')}</th><th>{t('Inactive (capped)')}</th></tr></thead>
        <tbody className="divide-y divide-line">
          {agents.map((a) => {
            const e = effectivePerms(world, a.id)
            return (
              <tr key={a.id}>
                <td className="py-2"><span className="flex items-center gap-2"><Avatar user={a} size={22} />{a.display_name}</span></td>
                <td>{e.owner?.display_name ?? '—'}{e.owner?.is_minor && <span className="ml-1"><MinorBadge /></span>}</td>
                <td className="tabular-nums">{permNames(e.own).length}</td>
                <td className="tabular-nums font-semibold text-success">{permNames(e.effective).length}</td>
                <td className="text-xs text-warn">{permNames(e.clipped).map(name => t(name)).join(getLocale() === 'zh' ? '、' : ', ') || <span className="text-text-2">{t('none')}</span>}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
      {minors.length > 0 && <>
        <h2 className="mt-7 text-lg font-bold">{t('Approval routing')}</h2>
        <div className="mt-2 space-y-1 text-sm">
          {[...minors, ...agents].map((u) => { const r = routeApproval(world, u.id); return <div key={u.id} className="flex items-center gap-2"><Avatar user={u} size={20} /><b>{u.display_name}</b><span className="text-text-2">→</span><span className="text-human font-semibold">{r.approver?.display_name ?? t('blocked')}</span><span className="text-xs text-text-2">({translateReason(r.why)})</span></div> })}
        </div>
      </>}
    </div>
  )
}

// ---------------------------------------------------------------- approvals
function WorkspaceApprovalsTab({ guildId }: { guildId: string }) {
  const t = useT()
  const wsName = useStore((s) => s.guilds[guildId]?.name ?? '')
  const approvals = useStore((s) => s.approvals)
  const list = useMemo(() => Object.values(approvals).filter((a) => a.guild_id === guildId), [approvals, guildId])
  return (
    <div className="max-w-3xl">
      <h1 className="text-xl font-bold">{t('Approvals for this workspace')}</h1>
      <p className="text-sm text-text-2 mt-1">{getLocale() === 'zh'
          ? t('Here you can see requests from {name} that need a person to approve them. Requests from minors are sent only to their guardian.', { name: wsName })
          : <>{t('Only requests made in {name}.', { name: wsName })} {t('Requests that needed a person. A minor\'s requests are routed to their guardian only.')}</>}</p>
      <div className="mt-4 space-y-3">{list.length ? list.map((a) => <ApprovalCard key={a.id} approvalId={a.id} />) : <div className="text-sm text-text-2">{t('No approvals yet.')}</div>}</div>
    </div>
  )
}

// ---------------------------------------------------------------- audit
function WorkspaceAuditTab({ world }: { world: World }) {
  const t = useT()
  const entries = useStore((s) => s.audit[world.guild.id]) as AuditEntry[] | undefined
  const loadAudit = useStore((s) => s.loadAudit)
  const meId = useStore((s) => s.meId)
  useEffect(() => { void loadAudit(world.guild.id) }, [world.guild.id, meId, loadAudit])
  const allowed = meId ? has(effectivePerms(world, meId).effective, P.VIEW_AUDIT_LOG) : false
  return (
    <div className="max-w-4xl">
      <h1 className="text-xl font-bold">{t('Audit log')}</h1>
      <p className="text-sm text-text-2 mt-1">{t('Every role, permission, template and approval change — including attempts the guardrails blocked.')}</p>
      {!allowed ? <div className="mt-4"><GuardrailReason reason={t('You need View Audit Log')} /></div> : (
        <div className="mt-4 divide-y divide-line rounded-xl border border-line bg-bg-1" data-audit-log>
          {(entries ?? []).map((e) => {
            const actor = world.users[e.actor_id]
            const names = new Map<string, string>()
            for (const u of Object.values(world.users)) names.set(u.id, u.display_name)
            for (const role of Object.values(world.roles)) names.set(role.id, t(role.name))
            names.set(world.guild.id, world.guild.name)
            for (const tpl of TEMPLATES) names.set(tpl.id, t(tpl.name))
            return (
              <div key={e.id} className="flex items-start gap-3 px-4 py-2.5 text-sm" data-audit={e.outcome}>
                {actor && <Avatar user={actor} size={24} />}
                <div className="min-w-0 flex-1">
                  <div>{fillMessage(auditSentenceTemplate(e.action, !!auditTargetLabel(e.target, names), t), {
                    actor: <b>{actor?.display_name ?? t('System')}</b>,
                    target: <b>{auditTargetLabel(e.target, names)}</b>,
                    action: <span className="text-xs text-text-1">{auditActionLabel(e.action)}</span>,
                  }).map((part, i) => typeof part === 'string' ? <span key={'text-' + i} className="text-xs text-text-1">{part}</span> : part)}</div>
                  <div className="text-xs text-text-2">{auditDetailLabel(e.detail)}</div>
                </div>
                <span className={`rounded px-1.5 py-0.5 text-[10px] font-bold uppercase ${e.outcome === 'allowed' ? 'bg-success/15 text-success' : 'bg-danger/15 text-danger'}`}>{t(e.outcome === 'allowed' ? 'Allowed' : 'Blocked')}</span>
                <span className="w-16 text-right text-xs text-text-2">{ago(e.created_at)}</span>
              </div>
            )
          })}
          {entries && entries.length === 0 && <div className="px-4 py-3 text-sm text-text-2">{t('Nothing yet.')}</div>}
        </div>
      )}
    </div>
  )
}

/** Lets the owner add one of their own bots to this workspace, so it can answer here and when mentioned in its rooms. */
function AddBotToWorkspace({ world, meId }: { world: World; meId: string }) {
  const t = useT()
  const pushToast = useStore((s) => s.pushToast)
  const [mine, setMine] = useState<{ id: string; display_name: string; workspace_ids: string[] }[]>([])
  const [pick, setPick] = useState('')
  const [busy, setBusy] = useState(false)
  const load = () => api.get<{ agents: { id: string; display_name: string; workspace_ids: string[] }[] }>('/agents/mine').then((r) => setMine(r.agents ?? [])).catch(() => setMine([]))
  useEffect(() => { void load() }, [world.guild.id, Object.keys(world.members).length])
  const isOwner = world.guild.owner_id === meId
  const missing = mine.filter((a) => !world.members[a.id])
  if (!isOwner || mine.length === 0) return null
  const add = async () => {
    if (!pick) return
    setBusy(true)
    try {
      await api.post('/guilds/' + world.guild.id + '/agents', { agent_id: pick })
      pushToast(t('Bot added to this workspace.'))
      setPick('')
      await load()
    } catch (e) { pushToast(errorText(e), 'error') } finally { setBusy(false) }
  }
  return (
    <div className="mt-4 rounded-lg border border-line bg-bg-1 p-3" data-add-bot-to-workspace>
      <div className="text-sm font-semibold text-text-0">{t('Add one of your bots to this workspace')}</div>
      <p className="mt-0.5 text-xs text-text-2">{t('A bot can only answer in a workspace it belongs to. New bots join your workspaces automatically; use this if a bot was left out.')}</p>
      {missing.length === 0 ? (
        <p className="mt-2 text-xs text-text-1" data-all-bots-in>{t('All of your bots are in this workspace.')}</p>
      ) : (
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <select value={pick} onChange={(e) => setPick(e.target.value)} aria-label={t('Bot to add')} className="rounded-md border border-line bg-bg-2 px-2 py-1.5 text-sm text-text-0" data-add-bot-select>
            <option value="">{t('Choose a bot')}</option>
            {missing.map((a) => <option key={a.id} value={a.id}>{a.display_name}</option>)}
          </select>
          <button type="button" disabled={!pick || busy} onClick={() => void add()} className="rounded-md bg-accent px-3 py-1.5 text-sm font-semibold text-white disabled:opacity-50" data-add-bot-btn>{t('Add bot')}</button>
        </div>
      )}
    </div>
  )
}

/** Account type label (Administrator, Standard User or Kid) and, for Kid accounts, whether file uploads are allowed. */
function AccountTypeControls({ guildId, user, meId, ownerId }: { guildId: string; user: User; meId: string; ownerId: string }) {
  const t = useT()
  const pushToast = useStore((s) => s.pushToast)
  const [kidUploads, setKidUploads] = useState(false)
  const admin = meId === ownerId
  const profile = user.account_profile ?? (user.is_minor ? 'kid' : 'standard')
  const label = profile === 'kid' ? t('Kid') : profile === 'administrator' ? t('Administrator') : t('Standard User')
  useEffect(() => {
    if (profile !== 'kid') return
    void api.get<{ kid_attachments: Record<string, boolean> }>(`/guilds/${guildId}/account-profiles`).then((r) => setKidUploads(!!r.kid_attachments?.[user.id])).catch(() => undefined)
  }, [guildId, user.id, profile])
  return (
    <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-text-2" data-account-type={profile}>
      <span className="rounded-full border border-line px-2 py-0.5">{t('Account type')}: <b className="text-text-1">{label}</b></span>
      {profile === 'kid' && admin && (
        <label className="flex items-center gap-1">
          <input type="checkbox" checked={kidUploads} onChange={(e) => { const v = e.target.checked; setKidUploads(v); void api.put(`/guilds/${guildId}/members/${user.id}/account-profile`, { kid_attachments: v }).catch((err: Error) => pushToast(err.message, 'error')) }} data-kid-attachments={user.id} />
          {t('Allow file uploads')}
        </label>
      )}
      {user.id !== meId && user.id !== ownerId && (
        <button type="button" onClick={() => { if (window.confirm(t('Remove {name} from this workspace?', { name: user.display_name }))) void api.delete(`/guilds/${guildId}/members/${user.id}`).then(() => location.reload()).catch((err: Error) => pushToast(err.message, 'error')) }} className="text-danger hover:underline" data-remove-member={user.id}>{t('Remove from workspace')}</button>
      )}
    </div>
  )
}

/** Workspace name, for people with Manage Workspace. */
function WorkspaceOverviewTab({ world, guildId }: { world: World; guildId: string }) {
  const t = useT()
  const navigate = useNavigate()
  const members = Object.values(world.members)
  const humans = members.filter((m) => world.users[m.user_id]?.account_type !== 'agent').length
  const bots = members.filter((m) => world.users[m.user_id]?.account_type === 'agent').length
  const roles = Object.keys(world.roles).length
  const channels = useStore((state) => Object.values(state.channels).filter((c) => c.guild_id === guildId && c.kind === 'text').length)
  return (
    <div className="space-y-4" data-workspace-overview-tab>
      <div>
        <h2 className="text-xl font-bold text-text-0">{world.guild.name}</h2>
        <p className="mt-0.5 text-sm text-text-2">{t('Workspace summary and key settings.')}</p>
      </div>
      <WorkspaceOverview guildId={guildId} />
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-xl border border-line bg-bg-1 p-4">
          <div className="text-xs uppercase tracking-wide text-text-2">{t('People')}</div>
          <div className="mt-1 text-2xl font-bold text-text-0">{humans}</div>
        </div>
        <div className="rounded-xl border border-line bg-bg-1 p-4">
          <div className="text-xs uppercase tracking-wide text-text-2">{t('Bots')}</div>
          <div className="mt-1 text-2xl font-bold text-text-0">{bots}</div>
        </div>
        <div className="rounded-xl border border-line bg-bg-1 p-4">
          <div className="text-xs uppercase tracking-wide text-text-2">{t('Roles')}</div>
          <div className="mt-1 text-2xl font-bold text-text-0">{roles}</div>
        </div>
        <div className="rounded-xl border border-line bg-bg-1 p-4">
          <div className="text-xs uppercase tracking-wide text-text-2">{t('Rooms')}</div>
          <div className="mt-1 text-2xl font-bold text-text-0">{channels}</div>
        </div>
      </div>
      <div className="rounded-xl border border-line bg-bg-1 p-4 space-y-2">
        <div className="text-sm font-semibold text-text-0">{t('Quick links')}</div>
        <div className="flex flex-wrap gap-2">
          <button type="button" onClick={() => navigate('/settings/' + guildId + '/roles')} className="rounded-md border border-line bg-bg-2 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3">{t('Roles & hierarchy')}</button>
          <button type="button" onClick={() => navigate('/settings/' + guildId + '/members')} className="rounded-md border border-line bg-bg-2 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3">{t('Members & roles')}</button>
          <button type="button" onClick={() => navigate('/settings/' + guildId + '/chat')} className="rounded-md border border-line bg-bg-2 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3">{t('Chat access')}</button>
          <button type="button" onClick={() => navigate('/settings/' + guildId + '/guardrails')} className="rounded-md border border-line bg-bg-2 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3">{t('Guardrails')}</button>
          <button type="button" onClick={() => navigate('/settings/' + guildId + '/audit')} className="rounded-md border border-line bg-bg-2 px-3 py-1.5 text-xs font-medium text-text-0 hover:bg-bg-3">{t('Audit log')}</button>
        </div>
      </div>
    </div>
  )
}

export function WorkspaceOverview({ guildId }: { guildId: string }) {
  const t = useT()
  const guild = useStore((s) => s.guilds[guildId])
  const pushToast = useStore((s) => s.pushToast)
  const [name, setName] = useState(guild?.name ?? '')
  if (!guild) return null
  return (
    <div className="mb-4 flex items-end gap-2 rounded-lg border border-line bg-bg-1 p-3" data-workspace-overview>
      <label className="flex-1 text-sm">{t('Workspace name')}<input value={name} onChange={(e) => setName(e.target.value)} className="input mt-1" data-workspace-name /></label>
      <button type="button" onClick={() => { void api.patch(`/guilds/${guildId}`, { name }).then(() => pushToast(t('Workspace saved'))).catch((e: Error) => pushToast(e.message, 'error')) }} className="rounded-md bg-accent px-3 py-1.5 text-sm font-semibold text-white" data-workspace-save>{t('Save')}</button>
    </div>
  )
}
