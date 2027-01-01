import { describe, expect, it } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { createElement } from 'react'
import {
  canResumePausedBot,
  canToggleBotTools,
  commandUnavailableReason,
  looksBinaryText,
  normalizeToolStatus,
  toolActionSummary,
} from './chatTools'
import { t } from './i18n'
import ToolCallCard from '../components/ToolCallCard'
import Toggle from '../components/Toggle'
import type { Guild, Member, Role, ToolCall, User } from './types'

const owner: User = { id: 'u-1', username: 'owner', display_name: 'Owner', account_type: 'human', avatar_color: '#111', status: 'online', account_profile: 'administrator' }
const member: User = { id: 'u-2', username: 'member', display_name: 'Member', account_type: 'human', avatar_color: '#222', status: 'online', account_profile: 'standard' }
const child: User = { id: 'u-3', username: 'kid', display_name: 'Miss', account_type: 'human', avatar_color: '#333', status: 'online', is_minor: true, guardian_id: 'u-1', account_profile: 'kid' }
const bot: User = { id: 'a-1', username: 'helper', display_name: 'Helper', account_type: 'agent', avatar_color: '#444', status: 'online', owner_id: 'u-1', agent: { title: 'Helper', model: 'auto', host: 'local', context_window: 8192, output_reservation: 1024, context_used: 0, tools: [] } }
const guilds: Record<string, Guild> = { g1: { id: 'g1', name: 'Home', icon_color: '#555', owner_id: 'u-1' } }
const roles: Record<string, Record<string, Role>> = { g1: {} }
const members: Record<string, Record<string, Member>> = { g1: {} }
const users: Record<string, User> = { 'u-1': owner, 'u-2': member, 'u-3': child, 'a-1': bot }

describe('chatTools permissions and helpers', () => {
  it('allows only adult owner/admin to toggle tools or resume paused bot', () => {
    expect(canToggleBotTools(owner, bot, guilds, roles, members, users)).toBe(true)
    expect(canToggleBotTools(member, bot, guilds, roles, members, users)).toBe(false)
    expect(canToggleBotTools(child, bot, guilds, roles, members, users)).toBe(false)
    expect(canResumePausedBot(owner, bot, guilds, roles, members, users)).toBe(true)
    expect(canResumePausedBot(member, bot, guilds, roles, members, users)).toBe(false)
    expect(canResumePausedBot(child, bot, guilds, roles, members, users)).toBe(false)
  })

  it('maps server-reported capability reasons honestly without platform hardcoding', () => {
    expect(commandUnavailableReason({ workspace_files: true, commands_available: false, commands_reason: 'resource_limits_unavailable', blockers: ['no_prlimit'] }, t)).toContain('Process and memory limits')
    expect(commandUnavailableReason({ workspace_files: true, commands_available: false, commands_reason: 'sandbox_unavailable', blockers: ['no_bwrap'] }, t)).toContain('isolation safeguard')
    expect(commandUnavailableReason({ workspace_files: true, commands_available: false, commands_reason: 'platform_unsupported' }, t)).toContain('not ready')
  })

  it('normalizes all tool states and detects binary output', () => {
    expect(normalizeToolStatus('ok')).toBe('finished')
    expect(normalizeToolStatus('error')).toBe('failed')
    expect(normalizeToolStatus('waiting')).toBe('waiting')
    expect(normalizeToolStatus('expired')).toBe('expired')
    expect(normalizeToolStatus('cancelled')).toBe('cancelled')
    expect(looksBinaryText('hello\u0000world')).toBe(true)
    expect(looksBinaryText('plain utf8 text')).toBe(false)
  })

  it('builds plain one-line summaries', () => {
    const c: ToolCall = { id: '1', name: 'read_file', args: '{"path":"notes.txt"}', status: 'finished' }
    expect(toolActionSummary(c, t)).toContain('notes.txt')
  })
})

describe('ToolCallCard rendering', () => {
  it('renders all 9 tool states with accessible labels', () => {
    const states: ToolCall['status'][] = ['running', 'waiting', 'approved', 'denied', 'expired', 'failed', 'cancelled', 'finished', 'blocked']
    for (const status of states) {
      const html = renderToStaticMarkup(createElement(ToolCallCard, { call: { id: 'tc-' + status, name: 'read_file', args: '{"path":"a.txt"}', status } }))
      expect(html).toContain('data-tool-call="' + status + '"')
      expect(html).toContain('aria-expanded="false"')
    }
  })

  it('shows calm parent-waiting text to a minor and full details to a guardian', () => {
    const call: ToolCall = {
      id: 'tc-w',
      name: 'write_file',
      args: '{"path":"report.md"}',
      status: 'waiting',
      for_minor: true,
      requester_id: 'u-3',
      agent_id: 'a-1',
      action_preview: 'Save report.md in workspace',
    }
    const childHtml = renderToStaticMarkup(createElement(ToolCallCard, { call, viewerIsMinor: true, users }))
    expect(childHtml).toContain('Waiting for a parent to approve this step.')
    expect(childHtml).not.toContain('data-tool-guardian-summary')

    const guardianHtml = renderToStaticMarkup(createElement(ToolCallCard, { call, viewerIsMinor: false, users }))
    expect(guardianHtml).toContain('data-tool-guardian-summary')
    expect(guardianHtml).toContain('Miss')
    expect(guardianHtml).toContain('Helper')
    expect(guardianHtml).toContain('Save report.md in workspace')
  })

  it('shows Cancel button for running calls when job_id and onCancel are provided', () => {
    const html = renderToStaticMarkup(createElement(ToolCallCard, {
      call: { id: 'tc-r', name: 'search_files', args: '{"query":"x"}', status: 'running', job_id: 'j-1' },
      onCancel: () => {},
    }))
    expect(html).toContain('data-tool-cancel="tc-r"')
  })
})

describe('Toggle switch knob positioning', () => {
  it('positions knob at left:2px when off and left:18px when on', () => {
    const offHtml = renderToStaticMarkup(createElement(Toggle, { checked: false, onChange: () => {}, label: 'Tools' }))
    expect(offHtml).toContain('aria-checked="false"')
    expect(offHtml).toContain('left:2px')
    const onHtml = renderToStaticMarkup(createElement(Toggle, { checked: true, onChange: () => {}, label: 'Tools' }))
    expect(onHtml).toContain('aria-checked="true"')
    expect(onHtml).toContain('left:18px')
  })
})
