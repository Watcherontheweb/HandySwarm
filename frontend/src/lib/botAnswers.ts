import { useCallback, useEffect, useRef, useState } from 'react'
import { api } from './api'
import type { AgentChoiceId } from './agentLinksApi'

export type AnswerGroup = 'local' | 'paired' | 'api' | 'web'
export interface AnswerOption {
  id: string
  group: AnswerGroup
  label: string
  detail?: string
  status?: string
  disabled?: boolean
  busy?: boolean
  unavailable?: boolean
}
export interface BotAnswers {
  main: string
  tasks: Record<string, string>
}
export const BYOA = '__bring_your_own__'

export const ANSWER_GROUPS: { id: AnswerGroup; label: string }[] = [
  { id: 'local', label: 'Local models' },
  { id: 'paired', label: 'Paired computers' },
  { id: 'api', label: 'API agents' },
  { id: 'web', label: 'Web Bots' },
]

export const ANSWER_CLASSES: { id: string; label: string }[] = [
  { id: 'chat', label: 'General chat' },
  { id: 'code', label: 'Coding' },
  { id: 'writing', label: 'Writing' },
  { id: 'research', label: 'Research' },
  { id: 'analysis', label: 'Analysis' },
  { id: 'reasoning', label: 'Math or reasoning' },
  { id: 'image', label: 'Image requests' },
  { id: 'audio', label: 'Audio requests' },
  { id: 'planning', label: 'Planning' },
  { id: 'summarization', label: 'Summaries' },
  { id: 'translation', label: 'Translation' },
  { id: 'other', label: 'Other questions' },
]

export function groupedAnswers(options: AnswerOption[], query: string, t: (s: string) => string) {
  const q = query.trim().toLocaleLowerCase()
  return ANSWER_GROUPS.map((g) => ({
    ...g,
    options: options.filter((o) => o.group === g.id && (!q || [o.label, o.detail ?? '', t(g.label)].some((s) => s.toLocaleLowerCase().includes(q)))),
  })).filter((g) => g.options.length > 0)
}

export function useBotAnswers(botId?: string) {
  const [value, setValue] = useState<BotAnswers>({ main: '', tasks: {} })
  const [loaded, setLoaded] = useState(!botId)
  const [loadError, setLoadError] = useState(false)
  const current = useRef(value)
  const changed = useRef(false)

  useEffect(() => {
    let alive = true
    const empty = { main: '', tasks: {} }
    current.current = empty
    setValue(empty)
    changed.current = false
    setLoadError(false)
    setLoaded(!botId)
    if (botId) {
      void api.get<BotAnswers>('/agents/' + botId + '/answers').then((a) => {
        if (!alive) return
        const next = { main: a?.main ?? '', tasks: a?.tasks ?? {} }
        current.current = next
        setValue(next)
        setLoaded(true)
      }).catch(() => { if (alive) setLoadError(true) })
    }
    return () => { alive = false }
  }, [botId])

  const change = useCallback((next: BotAnswers) => {
    current.current = next
    changed.current = true
    setValue(next)
  }, [])

  // Include with the bot's normal save. The parent always sends the chosen agent software too.
  const payload = (agent: AgentChoiceId): { answers?: BotAnswers } => {
    if (!changed.current) return {}
    const v = current.current
    return { answers: { main: v.main || 'agent:' + (agent || 'direct'), tasks: v.tasks } }
  }

  const markSaved = () => { changed.current = false }

  return { value, change, loaded, loadError, payload, markSaved }
}

export type BotAnswersState = ReturnType<typeof useBotAnswers>
