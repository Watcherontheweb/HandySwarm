import { useEffect, useState } from 'react'
import { useT } from '../lib/i18n'
import { api, BACKEND } from '../lib/api'

interface Name { id: string; name: string; handle?: string; preset: string }

/** Suggests saved web bots while the draft starts with @. Picking one fills in @name. */
export default function WebBotSuggestions({ draft, onPick }: { draft: string; onPick: (v: string) => void }) {
  const t = useT()
  const [bots, setBots] = useState<Name[]>([])
  const active = /^@[^\n]*$/.test(draft) && !draft.includes(' ')
    || /^@[^\n]*$/.test(draft) && draft.length <= 40
  useEffect(() => {
    if (BACKEND !== 'go' || !draft.startsWith('@')) return
    let alive = true
    api.get<{ contacts: Name[] }>('/webbots').then((r) => { if (alive) setBots(r.contacts ?? []) }).catch(() => undefined)
    return () => { alive = false }
  }, [draft.startsWith('@')])
  if (!active || bots.length === 0) return null
  const typed = draft.slice(1).toLowerCase()
  // Hide once a full name is typed and followed by a space (the message is being written).
  const list = bots.filter((b) => {
    const keys = [b.name, b.handle ?? ''].filter(Boolean).map((k) => k.toLowerCase())
    return keys.some((k) => k.startsWith(typed) || typed.startsWith(k + ' '))
  }).filter((b) => {
    const keys = [b.name, b.handle ?? ''].filter(Boolean).map((k) => '@' + k.toLowerCase())
    return !keys.some((k) => draft.toLowerCase().startsWith(k + ' '))
  })
  if (list.length === 0) return null
  return (
    <div className="mb-2 flex flex-wrap items-center gap-2" data-webbot-suggestions>
      <span className="text-xs text-text-2">{t('Web bots:')}</span>
      {list.map((b) => (
        <button key={b.id} type="button" onClick={() => onPick('@' + (b.handle || b.name) + ' ')}
          className="rounded-lg border border-line bg-bg-3 px-2 py-1 text-xs text-text-0 hover:bg-bg-4" data-webbot-suggestion={b.name}>
          @{b.handle || b.name}{b.preset === 'grokbot' ? ' · ' + t('Grok Bot') : ''}
        </button>
      ))}
    </div>
  )
}
