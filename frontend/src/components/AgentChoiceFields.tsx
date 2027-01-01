import { useCallback, useEffect, useRef, useState } from 'react'
import AnswerDropdown, { BringYourOwnSetup, loadAnswerOptions } from './AnswerDropdown'
import { type AnswerOption, type BotAnswersState } from '../lib/botAnswers'
import { useT } from '../lib/i18n'
import {
  fetchAgentLinks,
  type AgentChoiceId, type AgentLinkStatus,
} from '../lib/agentLinksApi'
import { fetchDockStatus } from '../lib/nodeDockApi'
import { Link } from '../lib/router'
import { agentDetailText } from '../lib/agentStatusText'

export const AGENT_CHOICES: { id: AgentChoiceId; label: string; blurb: string }[] = [
  { id: 'direct', label: 'Local model', blurb: 'The bot answers straight from your local model. Simple chat, no extra software.' },
  { id: 'hermes', label: 'Hermes', blurb: 'Good for personal assistant work. Needs Hermes running with its API server turned on.' },
  { id: 'opencode', label: 'OpenCode', blurb: 'Good for coding. HandySwarm runs it for this bot in a private folder it can read and edit, with no shell or web access.' },
  { id: 'openclaw', label: 'OpenClaw', blurb: 'Listed, but chats cannot reach OpenClaw yet.' },
]

/** True when a bot answered by this choice can hold a reserved line on the model server. */
export function canHoldLine(agent: AgentChoiceId): boolean {
  return agent === 'direct' || agent === 'opencode'
}

/**
 * "Answers with" and "Own line" choices for one bot. Used when creating a bot and in bot settings.
 * The parent owns the two values; this only reads the live connection and line status from the node.
 */
export default function AgentChoiceFields({
  agent, onAgent, onOwnLine, answers, botId, onNavigate,
}: {
  botId?: string
  onNavigate?: () => void
  agent: AgentChoiceId
  ownLine: boolean
  onAgent: (a: AgentChoiceId) => void
  onOwnLine: (v: boolean) => void
  answers?: BotAnswersState
}) {
  const t = useT()
  const [links, setLinks] = useState<AgentLinkStatus[] | null>(null)
  const [installed, setInstalled] = useState<Record<string, boolean> | null>(null)
  const [extra, setExtra] = useState<AnswerOption[]>([])
  const [setup, setSetup] = useState<{ target: string } | null>(null)
  const setupBefore = useRef<string[]>([])
  const refresh = useCallback(() => loadAnswerOptions().then((list) => { setExtra(list); return list }).catch(() => [] as AnswerOption[]), [])
  useEffect(() => { if (answers) void refresh() }, [!!answers, refresh])

  useEffect(() => {
    void fetchAgentLinks().then(setLinks).catch(() => setLinks([]))
    void fetchDockStatus().then((d) => {
      const m: Record<string, boolean> = {}
      for (const c of d.catalog ?? []) m[c.adapter_type] = c.state === 'ready'
      setInstalled(m)
    }).catch(() => setInstalled(null))
  }, [])

  const status = (id: AgentChoiceId) => links?.find((l) => l.id === id)
  const current = status(agent)
  const main = answers?.value.main || 'agent:' + (agent || 'direct')
  const holdable = canHoldLine(agent) && (!answers?.value.main || answers.value.main.startsWith('local:'))

  const builtin: AnswerOption[] = AGENT_CHOICES.map((c) => {
    const st = status(c.id)
    const missing = c.id !== 'direct' && installed !== null && !installed[c.id]
    return {
      id: 'agent:' + c.id,
      group: c.id === 'direct' ? 'local' : 'api',
      label: t(c.label),
      detail: t(c.blurb),
      disabled: missing,
      status: missing ? t('Not installed') : c.id !== 'direct' && st ? (st.connected ? t('Connected') : t('Not connected')) : undefined,
    }
  })
  const options = [...builtin, ...extra.map((o) => ({ ...o, disabled: o.unavailable }))]
  const selectedMain = options.find((o) => o.id === main)

  function choose(target: string, v: string) {
    if (target) {
      if (!answers) return
      const tasks = { ...answers.value.tasks }
      if (v) tasks[target] = v
      else delete tasks[target]
      answers.change({ ...answers.value, tasks })
      return
    }
    if (v.startsWith('agent:')) {
      const id = v.slice(6) as AgentChoiceId
      onAgent(id)
      if (!canHoldLine(id)) onOwnLine(false)
      answers?.change({ ...answers.value, main: '' })
    } else if (answers) {
      onAgent('direct')
      if (!v.startsWith('local:')) onOwnLine(false)
      answers.change({ ...answers.value, main: v })
    }
  }

  // Record existing choices so a newly added API agent can be selected on return.
  useEffect(() => {
    if (setup) setupBefore.current = extra.map((o) => o.id)
    // Only when the setup dialog opens.
  }, [!!setup])

  return (
    <div className="space-y-3" data-agent-choice-fields>
      <div className="rounded-xl border border-line bg-bg-3 p-3 space-y-2">
        <div className="text-[11px] font-bold uppercase tracking-wider text-text-2">{t('Answers with')}</div>
        <AnswerDropdown
          label={t('Answers with')}
          value={main}
          options={options}
          disabled={!!answers && !answers.loaded}
          onBringYourOwn={() => setSetup({ target: '' })}
          onChange={(v) => choose('', v)}
        />
        {selectedMain?.detail && <p className="text-[11px] text-text-2">{selectedMain.detail}</p>}
        {current && agent !== 'direct' && !current.connected && (
          <div className="rounded-lg border border-line bg-bg-1 px-2.5 py-2 text-[11px] text-text-1" data-agent-detail>{agentDetailText(current.detail)}</div>
        )}
        <p className="text-[11px] text-text-2" data-agent-install-note>
          {t('Only helpers installed in the Agent Dock can be picked here.')}{' '}
          <a href="/swarm?tab=dock" className="text-accent hover:underline" data-agent-dock-link>{t('Open the Agent Dock')}</a>
        </p>
      </div>

      {answers && (
        <div className="rounded-xl border border-line bg-bg-3 p-3" data-answer-advanced>
          <Link to={botId ? '/routing?bot=' + encodeURIComponent(botId) : '/routing'} onClick={onNavigate} className="text-xs text-accent hover:underline" data-answer-routing-link>
            {t('Choose who answers each kind of task in Task Routing')}
          </Link>
        </div>
      )}
      {answers?.loadError && <p role="alert" className="text-xs text-danger">{t('Could not load the saved answer choices. Close and reopen these settings.')}</p>}
      {setup && (
        <BringYourOwnSetup
          onClose={() => { void refresh().then((next) => {
            const before = new Set(setupBefore.current)
            const added = next.filter((o) => !before.has(o.id) && o.group === 'api')
            if (added.length === 1) choose(setup.target, added[0].id)
            setSetup(null)
          }) }}
          onCreated={(id) => {
            choose(setup.target, id)
            void refresh()
            setSetup(null)
          }}
        />
      )}

      <div className="rounded-xl border border-line bg-bg-3 p-3 space-y-2" data-own-line-box>
        <div className="text-[11px] font-bold uppercase tracking-wider text-text-2">{t('Model server lines')}</div>
        <p className="text-[11px] text-text-2">
          {holdable
            ? t('Choose who uses each line on the model server. Unassigned lines are shared.')
            : t('Hermes and OpenClaw connect to the model server on their own, so a line cannot be held for them.')}
        </p>
        <Link to="/swarm?tab=swarm" className="text-xs text-accent hover:underline">{t('View and assign model server lines')}</Link>
      </div>
    </div>
  )
}

