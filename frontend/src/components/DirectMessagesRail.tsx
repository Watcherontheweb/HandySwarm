import { useEffect, useRef, useState } from 'react'
import { createPortal } from 'react-dom'
import Modal from './Modal'
import { MessageSquare, Plus } from '../lib/icons'
import { api, BACKEND } from '../lib/api'
import { useT } from '../lib/i18n'
import { initials } from '../lib/format'
import { useLocation, useNavigate } from '../lib/router'
import { useStore } from '../store'
import { botPermitted } from '../lib/chatOnly'
import type { Channel } from '../lib/types'
import { directConversations, type DirectContact } from '../lib/directMessages'
import { setSecondaryPanel, usePanelState, useSecondaryHost } from '../lib/secondaryPanel'
import { CollapsePanelButton } from './CollapsePanelButton'

export default function DirectMessagesRail() {
  const t = useT()
  const navigate = useNavigate()
  const location = useLocation()
  const users = useStore((s) => s.users)
  const channels = useStore((s) => s.channels)
  const meId = useStore((s) => s.meId)
  const access = useStore((s) => s.chatAccess)
  const [open, setOpen] = usePanelState('direct')
  const host = useSecondaryHost()
  const [picking, setPicking] = useState(false)
  const [contacts, setContacts] = useState<DirectContact[]>([])
  const [loading, setLoading] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [tip, setTip] = useState<DOMRect | null>(null)
  const root = useRef<HTMLDivElement>(null)
  const request = useRef(0)

  const load = async () => {
    const n = ++request.current
    setLoading(true)
    setError(null)
    try {
      let list: DirectContact[]
      if (BACKEND === 'go') {
        list = (await api.get<{ contacts: DirectContact[] }>('/users/@me/private-contacts')).contacts ?? []
      } else {
        list = Object.values(useStore.getState().users)
          .filter((u) => u.id !== meId && ((u.account_type === 'agent' && !u.agent?.archived && botPermitted(access, u)) || u.account_type === 'human'))
          .map((u) => ({ id: u.id, display_name: u.display_name, avatar_color: u.avatar_color, account_type: u.account_type }))
      }
      if (n === request.current) setContacts(list)
    } catch {
      if (n === request.current) { setContacts([]); setError(t('Could not load your direct messages. Try again.')) }
    } finally {
      if (n === request.current) setLoading(false)
    }
  }

  useEffect(() => {
    if (!open) return
    void load()
    const key = (e: KeyboardEvent) => { if (e.key === 'Escape') setOpen(false) }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
    // Load conversations whenever the docked panel opens, including after a reload.
  }, [open])

  const chats = directConversations(channels, users, meId, contacts)
  const active = location.pathname.startsWith('/channels/@me/') && chats.some((c) => location.pathname === '/channels/@me/' + c.channel.id)

  const start = async (c: DirectContact) => {
    setBusy(true)
    setError(null)
    try {
      const ch = await api.post<Channel>('/users/@me/channels', { recipient_id: c.id })
      useStore.setState((s) => ({ channels: { ...s.channels, [ch.id]: ch } }))
      setPicking(false)
      setOpen(false)
      setSecondaryPanel('direct')
      navigate('/channels/@me/' + ch.id)
    } catch {
      setError(t('Could not open this direct message. You may no longer have permission to message this contact.'))
      if (BACKEND === 'go') {
        void api.get<{ contacts: DirectContact[] }>('/users/@me/private-contacts').then((r) => setContacts(r.contacts ?? [])).catch(() => setContacts([]))
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div ref={root} className="relative w-full flex flex-col items-center" data-direct-messages>
      <button type="button" aria-label={t('Direct Messages')} title={t('Direct Messages')} aria-expanded={open} data-direct-messages-btn className="group relative flex flex-col items-center"
        onMouseEnter={(e) => setTip(e.currentTarget.getBoundingClientRect())} onMouseLeave={() => setTip(null)}
        onClick={() => { setTip(null); if (!open) void load(); setOpen(!open) }}>
        <div className={'h-10 w-10 rounded-xl border flex items-center justify-center transition-colors ' + (active || open ? 'border-text-0 bg-bg-3 text-text-0' : 'border-line bg-bg-1 text-text-1 hover:bg-bg-3')}>
          <MessageSquare size={19} />
        </div>
        <span className="mt-1 block max-w-[80px] text-center text-[11px] leading-tight font-medium text-text-1" style={{ whiteSpace: 'normal', overflowWrap: 'anywhere' }} data-rail-label aria-hidden>{t('Direct Messages')}</span>
      </button>
      {tip && createPortal(<span role="tooltip" className="pointer-events-none fixed z-[170] whitespace-nowrap rounded-lg bg-bg-0 border border-line px-3 py-1.5 text-sm font-semibold text-text-0 shadow-2xl" style={{ left: tip.right + 14, top: tip.top }}>{t('Direct Messages')}</span>, document.body)}
      {open && host && createPortal(
        <div className="secondary-panel-content flex flex-col gap-1" data-direct-messages-menu>
          <div className="flex items-center justify-between gap-2 px-2 py-1">
            <span className="text-xs font-bold uppercase tracking-wide text-text-2">{t('Direct Messages')}</span>
            <CollapsePanelButton />
          </div>
          <button type="button" data-direct-new onClick={() => { setOpen(false); setPicking(true); void load() }} className="flex items-center gap-1 px-2 py-2 rounded-lg text-left text-sm font-medium text-text-0 hover:bg-bg-3">
            <Plus size={16} />{t('New direct message')}
          </button>
          {loading && <p className="px-2 py-1 text-xs text-text-2">{t('Loading…')}</p>}
          {error && <p role="alert" className="px-2 py-1 text-xs text-danger">{error}</p>}
          {!loading && !error && chats.length === 0 && <p className="px-2 py-1 text-xs text-text-2">{t('No direct messages yet.')}</p>}
          {chats.map((c) => (
            <button key={c.channel.id} type="button" data-direct-chat={c.channel.id} onClick={() => { navigate('/channels/@me/' + c.channel.id) }}
              className="flex items-center gap-2 px-2 py-1.5 rounded-lg text-left text-sm text-text-0 hover:bg-bg-3">
              <span className="h-6 w-6 shrink-0 rounded-full flex items-center justify-center text-[10px] font-semibold text-white" style={{ background: users[c.partner]?.avatar_color || '#555' }}>{initials(c.name)}</span>
              <span className="truncate flex-1">{c.name}</span>
              <span className="text-[10px] text-text-2">{c.type === 'agent' ? t('Bot') : t('Person')}</span>
            </button>
          ))}
        </div>,
        host,
      )}
      {picking && (
        <Modal title={t('New direct message')} onClose={() => setPicking(false)}>
          <div className="space-y-4" data-direct-picker>
            <p className="text-xs text-text-2">{t('Choose a person or a bot. Only you and the person you choose can see this conversation.')}</p>
            {loading && <p className="text-xs text-text-2">{t('Loading…')}</p>}
            {error && <p role="alert" className="text-xs text-danger">{error}</p>}
            {!loading && contacts.length === 0 && !error && <p className="text-sm text-text-2">{t('There is no one you can message right now.')}</p>}
            {(['human', 'agent'] as const).map((kind) => {
              const group = contacts.filter((c) => c.account_type === kind)
              if (!group.length) return null
              return (
                <section key={kind} className="space-y-1">
                  <h3 className="text-xs font-bold uppercase tracking-wide text-text-2">{kind === 'human' ? t('People contacts') : t('Bots')}</h3>
                  {group.map((c) => (
                    <button key={c.id} type="button" disabled={busy || loading} data-direct-contact={c.id} onClick={() => void start(c)} className="w-full flex items-center gap-2 px-2 py-2 rounded-lg text-left text-sm text-text-0 hover:bg-bg-3 disabled:opacity-60">
                      <span className="h-7 w-7 shrink-0 rounded-full flex items-center justify-center text-[10px] font-semibold text-white" style={{ background: c.avatar_color || '#555' }}>{initials(c.display_name)}</span>
                      <span className="truncate">{c.display_name}</span>
                    </button>
                  ))}
                </section>
              )
            })}
          </div>
        </Modal>
      )}
    </div>
  )
}
