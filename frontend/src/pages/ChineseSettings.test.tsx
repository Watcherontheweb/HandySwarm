import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import Rail from '../components/Rail'
import MemberList from '../components/MemberList'
import RolesSettings from './RolesSettings'
import { BrowserRouter, Route, Routes } from '../lib/router'

import { getLocale, setLocale, t, type LocaleCode } from '../lib/i18n'
import { useStore } from '../store'

const g = globalThis as unknown as Record<string, unknown>
let savedWindow: unknown
let savedLocale: LocaleCode

function render(tab = 'guardrails') {
  useStore.setState({
    meId: 'owner',
    users: {
      owner: { id: 'owner', display_name: 'Test Owner', account_type: 'human', avatar_color: '#333', status: 'online' },
      agent: { id: 'agent', display_name: 'Sunshine', account_type: 'agent', owner_id: 'owner', avatar_color: '#333', status: 'online' },
    },
    guilds: { home: { id: 'home', name: 'Test Family', owner_id: 'owner', template: 'family' } },
    roles: { home: { helper: { id: 'helper', name: 'Household Agent', color: '#2dd4bf', position: 1, permissions: 0, scope: 'agent', hoist: true } } },
    members: { home: {
      owner: { user_id: 'owner', roles: [] },
      agent: { user_id: 'agent', roles: ['helper'] },
    } },
    audit: { home: [
      { id: 'a1', guild_id: 'home', actor_id: 'owner', action: 'workspace.update', target: 'home', detail: 'Workspace settings changed', outcome: 'allowed', created_at: new Date().toISOString() },
      { id: 'a2', guild_id: 'home', actor_id: 'owner', action: 'job.dispatch', target: 'Sunshine', detail: '', outcome: 'allowed', created_at: new Date().toISOString() },
    ] },
  } as never)
  ;(g.window as { location: { pathname: string } }).location.pathname = '/settings/home/' + tab
  return renderToStaticMarkup(
    <BrowserRouter>
      <Rail onNewAgentChat={() => {}} />
      <MemberList guildId="home" />
      <Routes><Route path="/settings/:guildId/:tab" element={<RolesSettings />} /></Routes>
    </BrowserRouter>,
  )
}

describe('Chinese navigation and workspace settings', () => {
  beforeEach(() => {
    savedWindow = g.window
    savedLocale = getLocale()
    g.window = { location: { pathname: '/', search: '', hash: '' }, addEventListener() {}, removeEventListener() {}, matchMedia: () => ({ matches: false, addEventListener() {}, removeEventListener() {} }) }
    setLocale('en')
  })
  afterEach(() => {
    setLocale(savedLocale)
    if (savedWindow === undefined) delete g.window
    else g.window = savedWindow
  })

  it('renders the rail and Workspace Settings in Chinese after switching languages', () => {
    const english = render()
    expect(english).toContain('>Overview<')
    expect(english).toContain('>Roles &amp; hierarchy<')
    expect(english).toContain('Account type is fixed')

    setLocale('zh')
    const chinese = render()
    expect(chinese).toContain('>总览<')
    expect(chinese).not.toContain('>Overview<')
    expect(chinese).toContain('>智能体 — 1<')
    expect(chinese).not.toContain('智能体商')
    for (const label of ['Roles & hierarchy', 'Members & roles', 'Templates', 'Guardrails', 'Approvals', 'Audit log']) {
      expect(t(label)).not.toBe(label)
      expect(chinese).toContain(t(label))
    }
    expect(chinese).toContain('账户类型不可更改')
    expect(chinese).not.toContain('Account type is fixed')
    expect(chinese).toContain('清醒')
    expect(chinese).toContain('机器人')
  })

  it('translates templates and audit history and switches back to English', () => {
    setLocale('zh')
    expect(render('templates')).toContain('家庭空间：由父母管理')
    const audit = render('audit')
    expect(audit).toContain('更新了工作区')
    expect(audit).toContain('工作区设置已更改')
    expect(audit).toContain(' 发送了任务')
    expect(audit).not.toContain('workspace.update')
    expect(t('Standing Grants')).toBe('长期授权')

    setLocale('en')
    expect(render('audit')).toContain('updated workspace')
  })
})

