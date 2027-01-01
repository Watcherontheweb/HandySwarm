import { useEffect, useState } from 'react'
import { MessageSquare } from '../lib/icons'
import { api } from '../lib/api'
import { useStore } from '../store'
import type { World } from '../lib/guardrails'
import Avatar, { MinorBadge } from '../components/Avatar'
import { useT } from '../lib/i18n'

/**
 * Chat access: for each person in this workspace who is not an administrator, which rooms of this workspace they may
 * enter and which bots they may have a direct chat with. People who are not administrators only see chat.
 */
interface Entry { user_id: string; rooms: string[]; rooms_limited: boolean; bots: string[]; bots_limited: boolean }

export default function ChatAccessTab({ w }: { w: World }) {
  const t = useT()
  const users = useStore((s) => s.users)
  const channels = useStore((s) => s.channels)
  const pushToast = useStore((s) => s.pushToast)
  const [entries, setEntries] = useState<Entry[] | null>(null)
  const [error, setError] = useState<string | null>(null)
  const rooms = Object.values(channels).filter((c) => c.guild_id === w.guild.id && c.kind === 'text').sort((a, b) => a.position - b.position)
  const bots = Object.values(users).filter((u) => u.account_type === 'agent' && !u.agent?.archived).sort((a, b) => a.display_name.localeCompare(b.display_name))

  const load = async () => {
    try {
      const r = await api.get<{ members: Entry[] }>('/guilds/' + w.guild.id + '/chat-access')
      setEntries(r.members)
      setError(null)
    } catch (e) {
      setError((e as Error).message)
    }
  }
  useEffect(() => { void load() }, [w.guild.id])

  const save = async (uid: string, body: Record<string, unknown>) => {
    try {
      const r = await api.put<Entry>('/guilds/' + w.guild.id + '/chat-access/' + uid, body)
      setEntries((es) => (es ?? []).map((e) => (e.user_id === uid ? r : e)))
      pushToast(t('Chat access saved'))
    } catch (e) {
      pushToast((e as Error).message, 'error')
    }
  }

  return (
    <div className="max-w-4xl" data-chat-access-tab>
      <h1 className="flex items-center gap-2 text-xl font-bold"><MessageSquare size={20} />{t('Chat access')}</h1>
      <p className="text-sm text-text-2 mt-1">{t('People who are not administrators only see chat. Choose which rooms of this workspace each of them may enter, and which bots they may have a direct chat with. Administrators always have full access.')}</p>
      {error && <p className="mt-4 text-sm text-danger" role="alert" data-chat-access-error>{error}</p>}
      {entries && entries.length === 0 && <p className="mt-4 text-sm text-text-1" data-chat-access-empty>{t('Everyone in this workspace is an administrator, so there is nobody to limit.')}</p>}
      <div className="mt-4 space-y-4">
        {(entries ?? []).map((e) => {
          const u = users[e.user_id] ?? w.users[e.user_id]
          if (!u) return null
          const roomOn = (id: string) => !e.rooms_limited || e.rooms.includes(id)
          const botOn = (id: string) => !e.bots_limited || e.bots.includes(id)
          const toggleRoom = (id: string) => {
            const cur = rooms.filter((r) => roomOn(r.id)).map((r) => r.id)
            const next = cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id]
            void save(e.user_id, { rooms: next })
          }
          const toggleBot = (id: string) => {
            const cur = bots.filter((b) => botOn(b.id)).map((b) => b.id)
            const next = cur.includes(id) ? cur.filter((x) => x !== id) : [...cur, id]
            void save(e.user_id, { bots: next })
          }
          return (
            <div key={e.user_id} className="rounded-xl border border-line bg-bg-1 p-4" data-chat-access-member={e.user_id}>
              <div className="flex items-center gap-2 font-semibold"><Avatar user={u} size={28} />{u.display_name}{u.is_minor && <MinorBadge />}</div>
              <div className="mt-3 grid gap-4 md:grid-cols-2">
                <div data-chat-access-rooms>
                  <div className="flex items-center justify-between text-xs font-bold uppercase tracking-wider text-text-2">
                    <span>{t('Rooms they may enter')}</span>
                    {e.rooms_limited && <button type="button" className="normal-case font-medium text-accent" onClick={() => void save(e.user_id, { rooms_all: true })} data-chat-access-rooms-all>{t('Allow every room')}</button>}
                  </div>
                  {!e.rooms_limited && <p className="mt-1 text-xs text-text-2">{t('No limit saved yet: every room of their workspaces.')}</p>}
                  <div className="mt-1.5 space-y-1">
                    {rooms.map((r) => (
                      <label key={r.id} className="flex items-center gap-2 text-sm">
                        <input type="checkbox" checked={roomOn(r.id)} onChange={() => toggleRoom(r.id)} data-chat-access-room={r.id} />
                        <span># {r.name}</span>
                      </label>
                    ))}
                  </div>
                </div>
                <div data-chat-access-bots>
                  <div className="flex items-center justify-between text-xs font-bold uppercase tracking-wider text-text-2">
                    <span>{t('Bots they may talk with')}</span>
                    {e.bots_limited && <button type="button" className="normal-case font-medium text-accent" onClick={() => void save(e.user_id, { bots_all: true })} data-chat-access-bots-all>{t('Allow every bot')}</button>}
                  </div>
                  {!e.bots_limited && <p className="mt-1 text-xs text-text-2">{t('No limit saved yet: every bot they can see.')}</p>}
                  <div className="mt-1.5 space-y-1">
                    {bots.map((b) => (
                      <label key={b.id} className="flex items-center gap-2 text-sm">
                        <input type="checkbox" checked={botOn(b.id)} onChange={() => toggleBot(b.id)} data-chat-access-bot={b.id} />
                        <span>{b.display_name}</span>
                      </label>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          )
        })}
      </div>
    </div>
  )
}
