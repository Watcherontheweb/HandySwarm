import { Search, X } from '../lib/icons'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { useNavigate } from '../lib/router'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { localizedReply } from '../lib/systemReplies'
import { formatTime } from '../lib/format'
import { findTerms, searchTerms } from '../lib/searchHighlight'
import { useStore } from '../store'
import type { Message } from '../lib/types'

interface Hit extends Message { channel_name: string; guild_id?: string }

function Marked({ text, terms }: { text: string; terms: string[] }) {
  const ranges = findTerms(text, terms)
  if (ranges.length === 0) return <>{text}</>
  const parts: ReactNode[] = []
  let cursor = 0
  ranges.forEach(([start, end], index) => {
    if (start > cursor) parts.push(text.slice(cursor, start))
    parts.push(<mark key={index} className="rounded bg-warn/40 text-text-0">{text.slice(start, end)}</mark>)
    cursor = end
  })
  if (cursor < text.length) parts.push(text.slice(cursor))
  return <>{parts}</>
}

/** Search messages in this room or the whole workspace. The server only returns rooms this person may read. */
export default function SearchPanel({ channelId, guildId, onClose }: { channelId: string; guildId: string | null; onClose: () => void }) {
  const t = useT()
  const navigate = useNavigate()
  const users = useStore((s) => s.users)
  const [q, setQ] = useState('')
  const [scope, setScope] = useState<'room' | 'workspace'>('room')
  const [hits, setHits] = useState<Hit[]>([])
  const [total, setTotal] = useState(0)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  useEffect(() => {
    const query = q.trim()
    if (!query) {
      setHits([])
      setTotal(0)
      return
    }
    let alive = true
    setBusy(true)
    const timer = setTimeout(() => {
      const params = new URLSearchParams({ q: query })
      if (scope === 'room' || !guildId) params.set('channel_id', channelId)
      else params.set('guild_id', guildId)
      api.get<{ total: number; results: Hit[] }>('/search?' + params.toString())
        .then((result) => {
          if (!alive) return
          setHits(result.results ?? [])
          setTotal(result.total ?? 0)
          setErr(null)
        })
        .catch((error: Error) => { if (alive) setErr(error.message) })
        .finally(() => { if (alive) setBusy(false) })
    }, 250)
    return () => {
      alive = false
      clearTimeout(timer)
    }
  }, [q, scope, channelId, guildId])

  const closeRef = useRef(onClose)
  closeRef.current = onClose
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== 'Escape' || event.defaultPrevented || event.isComposing) return
      // Let dialogs and menus above the search panel handle Escape first.
      if (document.querySelector('[role="dialog"][aria-modal="true"], [data-context-menu], [data-lightbox], [data-crop-dialog]')) return
      event.preventDefault()
      closeRef.current()
      document.querySelector<HTMLElement>('[data-search-btn]')?.focus()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  const terms = searchTerms(q)
  const jump = (hit: Hit) => {
    navigate(hit.guild_id ? '/channels/' + hit.guild_id + '/' + hit.channel_id : '/channels/@me/' + hit.channel_id)
    setTimeout(() => {
      const el = document.querySelector('[data-message="' + CSS.escape(hit.id) + '"]')
      if (!el) return
      el.scrollIntoView({ block: 'center' })
      el.classList.add('ring-2', 'ring-accent')
      setTimeout(() => el.classList.remove('ring-2', 'ring-accent'), 2000)
    }, 400)
  }

  const scopeClass = (active: boolean) => active ? 'bg-bg-4 text-text-0' : 'text-text-2 hover:text-text-0'

  return (
    <aside className="w-[340px] shrink-0 border-l border-line bg-bg-1 flex flex-col min-h-0" aria-label={t('Search')} data-search-panel>
      <div className="h-12 shrink-0 px-3 flex items-center justify-between border-b border-line bg-bg-0">
        <span className="text-sm font-semibold flex items-center gap-1.5"><Search size={15} />{t('Search')}</span>
        <button type="button" onClick={onClose} className="rounded p-1 text-text-2 hover:text-text-0" aria-label={t('Close search')}><X size={16} /></button>
      </div>
      <div className="p-3 border-b border-line space-y-2">
        <input autoFocus value={q} onChange={(event) => setQ(event.target.value)} placeholder={t('Search messages')} className="input py-1.5 text-sm" data-search-input />
        <div className="flex gap-1 text-xs">
          <button type="button" onClick={() => setScope('room')} aria-pressed={scope === 'room'} className={'rounded-md px-2 py-1 ' + scopeClass(scope === 'room')} data-search-scope="room">{t('This room')}</button>
          {guildId && <button type="button" onClick={() => setScope('workspace')} aria-pressed={scope === 'workspace'} className={'rounded-md px-2 py-1 ' + scopeClass(scope === 'workspace')} data-search-scope="workspace">{t('This workspace')}</button>}
        </div>
      </div>
      <div className="flex-1 overflow-y-auto p-3 space-y-2" data-search-results>
        {busy && <p className="text-xs text-text-2">{t('Searching…')}</p>}
        {err && <p className="text-xs text-danger">{err}</p>}
        {!busy && q.trim() && hits.length === 0 && !err && <p className="text-xs text-text-2" data-search-empty>{t('No messages matched that search.')}</p>}
        {hits.length > 0 && <p className="text-[10px] font-bold uppercase tracking-wider text-text-2">{total === 1 ? t('{n} result', { n: total }) : t('{n} results', { n: total })}</p>}
        {hits.map((hit) => (
          <button key={hit.id} type="button" onClick={() => jump(hit)} className="w-full text-left rounded-lg border border-line bg-bg-3 p-2 hover:bg-bg-4" data-search-hit={hit.id}>
            <div className="flex items-center justify-between gap-2 text-[10px] text-text-2">
              <span className="font-semibold text-text-1">{users[hit.author_id]?.display_name ?? ''} · {hit.channel_name ? '#' + hit.channel_name : t('Direct chat')}</span>
              <span>{formatTime(hit.created_at)}</span>
            </div>
            <p className="mt-0.5 text-xs text-text-0 line-clamp-3"><Marked text={localizedReply(hit.content, users[hit.author_id]?.account_type === 'agent')} terms={terms} /></p>
          </button>
        ))}
      </div>
    </aside>
  )
}
