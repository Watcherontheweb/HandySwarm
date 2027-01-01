import { afterEach, describe, expect, it } from 'vitest'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { rawGlob } from './testRaw'
import { getLocale, setLocale, t, type LocaleCode } from './lib/i18n'
import { LOCALE_CATALOGUES } from './lib/locales'
import { LOCALE_EXTRA } from './lib/localeExtra'
import { ZH_EXTRA } from './lib/localeZhExtra'
import { fillMessage, fillText } from './lib/translatedMessage'
import { AUDIT_SENTENCES, auditSentenceTemplate } from './lib/auditSentences'
import { AUDIT_ACTIONS, auditActionLabel } from './lib/displayLabels'
import { IdleLockSettingView } from './components/IdleLockSetting'
import { PendingChangesView } from './components/PendingChanges'
import { SigningPopupView } from './components/SigningPopup'
import { ToolApprovalCardView, type ToolProposal } from './components/ToolApprovalCard'
import VoiceControl from './components/VoiceControl'
import { SwarmOverviewBody, type SwarmOverviewBodyProps } from './pages/SwarmOverviewPage'
import type { SwarmOverviewResponse } from './lib/nodeSwarmOverviewApi'
import { LabSchedulePanel } from './pages/BenchmarkLabPanels'
import { fetchBenchPolicy } from './lib/nodeBenchApi'
import { fetchBenchReminder } from './lib/nodeBenchReminderApi'
import { resetMockNodeState } from './mock/nodeRoutes'
import RolesSettings from './pages/RolesSettings'
import { BrowserRouter, Route, Routes } from './lib/router'
import { useStore } from './store'

const languages = ['zh', 'fr', 'ja', 'ko', 'es', 'de'] as const
const previous = getLocale()
const g = globalThis as unknown as Record<string, unknown>
const initialWindow = g.window
afterEach(() => {
  setLocale(previous)
  if (initialWindow === undefined) delete g.window
  else g.window = initialWindow
})
const noop = () => {}
const sources = rawGlob(import.meta.url, [
  './components/IdleLockSetting.tsx', './components/MessageItem.tsx', './components/PendingChanges.tsx',
  './components/ToolApprovalCard.tsx', './components/SigningPopup.tsx', './components/VoiceControl.tsx',
  './pages/SwarmOverviewPage.tsx', './pages/SwarmControlPage.tsx', './pages/BenchmarkLabPanels.tsx', './pages/RolesSettings.tsx',
]) as Record<string, string>

function translated(locale: Exclude<LocaleCode, 'en'>, key: string): string | undefined {
  const cat = (LOCALE_CATALOGUES[locale] as Record<string, string>)[key]
  const extra: Record<string, string> = locale === 'zh' ? ZH_EXTRA : (LOCALE_EXTRA[locale] ?? {})
  return cat !== undefined && cat !== key ? cat : extra[key] ?? cat
}

const componentKeys = [
  'Raising the limit to {limit} needs your passkey.', 'From {author} for {subject}',
  'Approve this change', 'Decline this change', '{name} wants to run {tool}',
  'escape to {action}', 'enter to {action}', '{n} seconds ago', '{n} minutes ago', '{n} hours ago',
  '+{n} more', 'voice.muted', 'Reminders muted: {muted}', 'Reminders muted: {muted} · Snoozed until {time}',
]

describe('whole-sentence translations in components', () => {
  it('has a separate translation for every component and audit message in all six languages', () => {
    for (const locale of languages) {
      for (const key of [...componentKeys, ...Object.values(AUDIT_SENTENCES), '{actor} recorded an action: {action}[[ (target: {target})§]]']) {
        const value = translated(locale, key)
        expect(value, locale + ': ' + key).toBeTruthy()
        expect(value, locale + ': ' + key).not.toBe(key)
        const ph = (s: string) => (s.match(/\{[^}]+\}/g) ?? []).sort()
        expect(ph(value!), locale + ': ' + key).toEqual(ph(key))
      }
    }
  })

  it('inserts values literally and keeps interactive elements in translated word order', () => {
    expect(fillText('{name} wants to run {tool}', { name: '{tool}', tool: '$&' })).toBe('{tool} wants to run $&')
    const html = renderToStaticMarkup(createElement('div', null, fillMessage('{action} mit Esc', {
      action: createElement('button', { type: 'button' }, 'Abbrechen'),
    })))
    expect(html).toBe('<div><button type="button">Abbrechen</button> mit Esc</div>')
    const editor = sources['./components/MessageItem.tsx']
    expect(editor).toContain("fillMessage(t('escape to {action}')")
    expect(editor).toContain("fillMessage(t('enter to {action}')")
    expect(editor).toContain("onClick={() => setEditing(false)}>{t('cancel')}")
    expect(editor).toContain("onClick={saveEdit}>{t('save')}")
    expect(editor).not.toContain("t('escape to')")
    expect(editor).not.toContain("t('enter to')")
  })

  it('renders idle lock, pending change, approval and signing messages in every language', () => {
    const expected: Record<string, string[]> = {
      en: ['Raising the limit to 1 hour needs your passkey.', 'From Alice for Bob', 'Approve this change', 'Decline this change', 'Butler wants to run rm'],
      de: ['neues Zeitlimit', 'Von Alice für Bob', 'Diese Änderung genehmigen', 'Diese Änderung ablehnen', 'Butler möchte rm ausführen'],
      es: ['Necesitas tu clave de acceso', 'De Alice para Bob', 'Aprobar este cambio', 'Rechazar este cambio', 'Butler quiere ejecutar rm'],
      fr: ['comme nouvelle limite', 'De Alice pour Bob', 'Approuver cette modification', 'Refuser cette modification', 'Butler souhaite exécuter rm'],
      ja: ['新しい制限時間', 'AliceからBobへ', 'この変更を承認する', 'この変更を却下する', 'Butlerがrmを実行しようとしています'],
      ko: ['패스키가 필요합니다', '보낸 사람: Alice, 받는 사람: Bob', '이 변경 사항 승인', '이 변경 사항 거절', 'Butler에서 rm 도구를 실행하려고 합니다'],
      zh: ['需要使用您的通行密钥', '来自 Alice，接收者：Bob', '批准此更改', '拒绝此更改', 'Butler 想要运行 rm'],
    }
    for (const locale of ['en', ...languages] as LocaleCode[]) {
      setLocale(locale)
      const idle = renderToStaticMarkup(<IdleLockSettingView setting={{ limit_ms: 900_000, never: false, never_allowed: true }} error={null} busy={false}
        pending={{ value: '60', label: '1 hour' }} onChange={noop} t={t} />)
      const pending = renderToStaticMarkup(<PendingChangesView view={{
        rows: [{ entry: 'e1', kind: 'peer.depart', author: 'Alice', subject: 'Bob', age: '1 offer since' }],
        notices: [], banners: [], shared: false,
      }} onApprove={noop} onDecline={noop} t={t} />)
      const sign = (decision: 'approve' | 'decline') => renderToStaticMarkup(
        <SigningPopupView request={{ entry: 'e-1', decision }} state={{ status: 'ready' }} onPress={noop} onClose={noop} t={t} />)
      const proposal = { proposal_id: 'p1', agent: 'agent-1', tool: 'rm', argv: [], marks: [], options: ['once'] } as unknown as ToolProposal
      const tool = renderToStaticMarkup(<ToolApprovalCardView proposal={proposal} members={{ 'agent-1': { display_name: 'Butler' } }}
        state={{ status: 'ready' }} reveal={false} minutes={5} onReveal={noop} onMinutes={noop} onApprove={noop} onDeny={noop} t={t} />)
      const rendered = [idle, pending, sign('approve'), sign('decline'), tool]
      rendered.forEach((html, i) => {
        const want = locale === 'de' && i === 0
          ? fillText('Um das neue Zeitlimit „{limit}“ festzulegen, benötigen Sie Ihren Passkey.', { limit: t('1 hour') })
          : expected[locale][i]
        expect(html, locale + ' message ' + i).toContain(want)
        expect(html).not.toMatch(/\{(?:limit|author|subject|name|tool)\}/)
      })
      expect(idle).toContain('data-idle-lock-confirm')
      expect(pending).toContain('data-pending-approve')
      expect(pending).toContain('data-pending-decline')
      expect(sign('approve')).toContain('data-signing-press')
      expect(sign('decline')).not.toContain('data-signing-press')
    }
  })

  it('renders whole time and queue messages on the swarm overview', () => {
    const now = 1_800_000_000_000
    const seconds: Record<string, string> = {
      en: '10 seconds ago', de: 'vor 10 Sekunden', es: 'hace 10 segundos', fr: 'il y a 10 secondes',
      ja: '10秒前', ko: '10초 전', zh: '10 秒前',
    }
    for (const locale of ['en', ...languages] as LocaleCode[]) {
      setLocale(locale)
      const cases: Array<[number, string]> = [
        [10_000, '{n} seconds ago'], [5 * 60_000, '{n} minutes ago'], [2 * 3_600_000, '{n} hours ago'],
      ]
      for (const [age, key] of cases) {
        const data: SwarmOverviewResponse = {
          generated_at_ms: now,
          summary: { machines: 1, online: 1, unknown: 0, busy: 0, benchmarking: 0, training: 0, idle: 1, queued_items: 7 },
          machines: [{
            node_id: 'node-x', label: 'Computer', local: true, sources: ['local'], connection: 'online', workload: 'idle',
            last_seen_ms: now - age, model: { kind: 'none', models: [], source: 'engine_probe' }, activity: 'Idle',
            queue: { known: true, count: 7, items: Array.from({ length: 7 }, (_, i) => ({ kind: 'job', id: String(i), label: 'Task ' + i })) },
            registered_peer: false,
          }],
          notes: [],
        } as SwarmOverviewResponse
        const props: SwarmOverviewBodyProps = {
          data, loading: false, error: null, advancedOpen: false, filter: 'all', pollSec: 0, mockMode: false,
          onRefresh: noop, onToggleAdvanced: noop, onFilter: noop, onPoll: noop, now,
        }
        const html = renderToStaticMarkup(<SwarmOverviewBody {...props} />)
        const n = age === 10_000 ? 10 : age === 300_000 ? 5 : 2
        const time = fillText(translatedOrEnglish(locale, key), { n })
        expect(html, locale + ' ' + key).toContain(time)
        expect(html).toContain(fillText(translatedOrEnglish(locale, '+{n} more'), { n: 2 }))
        if (age === 10_000) expect(html).toContain(seconds[locale])
      }
    }
  })

  it('uses separate translations for muted voice and muted reminders', async () => {
    resetMockNodeState()
    const [pol, reminder] = await Promise.all([fetchBenchPolicy(), fetchBenchReminder()])
    for (const locale of ['en', ...languages] as LocaleCode[]) {
      setLocale(locale)
      const voice = renderToStaticMarkup(<VoiceControl onTranscript={noop} initialConfig={{ muted: true }} />)
      expect(voice, locale).toContain(t('voice.muted'))
      for (const snoozed of [undefined, '2026-12-29']) {
        const r = { ...reminder, muted: true, snoozed_until: snoozed }
        const html = renderToStaticMarkup(<LabSchedulePanel policy={pol.policy} reminder={r} busy={false}
          onSave={noop} onRunSelected={noop} onReminderAction={noop} t={t} />)
        const want = snoozed
          ? t('Reminders muted: {muted} · Snoozed until {time}', { muted: t('yes'), time: snoozed })
          : t('Reminders muted: {muted}', { muted: t('yes') })
        expect(html, locale).toContain(renderToStaticMarkup(<div>{want}</div>).slice(5, -6))
      }
    }
    setLocale('de')
    expect(t('voice.muted')).toBe('Stummgeschaltet')
    expect(t('Reminders muted: {muted}', { muted: t('yes') })).toBe('Erinnerungen deaktiviert: ' + t('yes'))
    expect(sources['./pages/SwarmControlPage.tsx']).toContain("t('voice.muted')")
    expect(sources['./pages/BenchmarkLabPanels.tsx']).not.toContain("t('Muted')")
  })

  it('builds complete audit sentences for known and unknown actions, with and without targets', () => {
    expect(Object.keys(AUDIT_SENTENCES).sort()).toEqual(Object.keys(AUDIT_ACTIONS).sort())
    for (const locale of ['en', ...languages] as LocaleCode[]) {
      setLocale(locale)
      for (const action of [...Object.keys(AUDIT_ACTIONS), 'custom.action', '']) {
        for (const hasTarget of [true, false]) {
          const template = auditSentenceTemplate(action, hasTarget)
          const text = fillText(template, { actor: 'Alice', target: 'Bob', action: auditActionLabel(action) })
          expect(text, locale + ' ' + action).toContain('Alice')
          expect(text.includes('Bob'), locale + ' ' + action).toBe(hasTarget)
          expect(text, locale + ' ' + action).not.toMatch(/[\[\]]|§|\{(?:actor|target|action)\}/)
        }
      }
    }
    setLocale('ja')
    expect(fillText(auditSentenceTemplate('workspace.create', true), { actor: 'Alice', target: 'Home' }))
      .toBe('Aliceがワークスペース「Home」を作成しました')
  })

  it('renders translated audit sentences in workspace settings', () => {
    useStore.setState({
      meId: 'owner',
      users: { owner: { id: 'owner', display_name: 'Test Owner', account_type: 'human', avatar_color: '#333', status: 'online' } },
      guilds: { workspaceX: { id: 'workspaceX', name: 'Test Family', owner_id: 'owner', template: 'family' } },
      roles: { workspaceX: {} },
      members: { workspaceX: { owner: { user_id: 'owner', roles: [] } } },
      audit: { workspaceX: [
        { id: 'a1', guild_id: 'workspaceX', actor_id: 'owner', action: 'workspace.update', target: 'workspaceX', detail: '', outcome: 'allowed', created_at: new Date().toISOString() },
      ] },
    } as never)
    g.window = { location: { pathname: '/settings/workspaceX/audit', search: '', hash: '' }, addEventListener() {}, removeEventListener() {}, matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }) }
    setLocale('ko')
    const html = renderToStaticMarkup(
      <BrowserRouter><Routes><Route path="/settings/:guildId/:tab" element={<RolesSettings />} /></Routes></BrowserRouter>,
    )
    expect(html.replace(/<[^>]+>/g, '')).toContain('Test Owner님이 ‘Test Family’ 작업 공간을 업데이트했습니다')
    expect(html).toContain('<b>Test Owner</b>')
  })
})

function translatedOrEnglish(locale: LocaleCode, key: string): string {
  return locale === 'en' ? key : translated(locale, key)!
}
