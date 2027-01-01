import { ZH_EXTRA } from './localeZhExtra'
import { describe, expect, it } from 'vitest'
import { rawGlob } from '../testRaw'
import {
  approvalActionLabel, approvalLevelLabel, approvalPointLabel, hardwareTierLabel, humanizeCode,
  maxOptSettingLabel, modelSourceLabel, protocolPresetLabel, ROUTING_SCORE_NOTE, statusLabel,
  trainingBlockerText, wizardStatusLabel,
} from './plainLabels'
import { LOCALE_CATALOGUES } from './locales'

const sources = rawGlob(import.meta.url, [
  '../pages/TrainingSuitePage.tsx', '../pages/BenchPage.tsx', '../pages/ApprovalsPage.tsx',
  '../pages/SwarmControlPage.tsx', '../pages/SwarmOverviewPage.tsx', '../pages/SetupWizardPage.tsx',
  '../pages/RolesSettings.tsx', '../pages/JobQueue.tsx', '../components/SearchPanel.tsx',
  '../components/AddComputerModal.tsx', '../components/SandboxModeRow.tsx',
], { query: '?raw', import: 'default', eager: true }) as Record<string, string>

function src(name: string): string {
  const hit = Object.entries(sources).find(([k]) => k.endsWith(name))
  if (!hit) throw new Error('missing ' + name)
  return hit[1]
}

describe('plain labels for internal codes', () => {
  it('turns training blockers into plain sentences', () => {
    expect(trainingBlockerText('external_trainer_not_configured')).toBe('No training program is set up yet. Enter the path to your external trainer program in the Training Policy settings above.')
    expect(trainingBlockerText('some_new_blocker')).toBe('Some new blocker')
  })
  it('labels benchmark settings and explains the routing score', () => {
    expect(maxOptSettingLabel('settings.style_weight')).toBe('Writing style weight')
    expect(maxOptSettingLabel('settings.speed_mode')).toBe('Speed mode')
    expect(maxOptSettingLabel('settings.category_order')).toBe('Task category order')
    expect(maxOptSettingLabel('settings.cache_warm')).toBe('Keep the model ready')
    expect(maxOptSettingLabel('settings.idle_batch_size')).toBe('Idle batch size')
    expect(ROUTING_SCORE_NOTE).toContain('benchmark results')
    expect(ROUTING_SCORE_NOTE).not.toContain('routing_score')
  })
  it('labels approval points, guardrail presets, model sources, hardware and wizard status', () => {
    expect(approvalPointLabel('agent.model_change')).toBe("Changing a bot's model")
    expect(approvalLevelLabel('hard_gate')).toBe('Always needs your approval')
    expect(approvalActionLabel('dock.model_change')).toBe('Change model')
    expect(protocolPresetLabel('builtin.single-model')).toBe('Single model')
    expect(modelSourceLabel('engine_probe')).toBe('Checked by asking the local model engine')
    expect(hardwareTierLabel('entry_8gb')).toBe('Entry level (about 8 GB graphics memory)')
    expect(wizardStatusLabel('not_started')).toBe('Not started')
    expect(statusLabel('local_only_minimal')).toBe('Local only, minimal scrubbing')
    expect(humanizeCode('builtin.side-by-side')).toBe('Side by side')
  })
})

describe('v11 UI wording fixes', () => {
  it('uses the plain label helpers on the affected pages', () => {
    expect(src('TrainingSuitePage.tsx')).toContain('trainingBlockerText')
    expect(src('TrainingSuitePage.tsx')).not.toContain('blockers ?? []).join')
    expect(src('BenchPage.tsx')).toContain('ROUTING_SCORE_NOTE')
    expect(src('BenchPage.tsx')).toContain('maxOptSettingLabel')
    expect(src('ApprovalsPage.tsx')).toContain('approvalPointLabel')
    expect(src('SwarmControlPage.tsx')).toContain('protocolPresetLabel')
    expect(src('SwarmOverviewPage.tsx')).toContain('modelSourceLabel')
    expect(src('SetupWizardPage.tsx')).toContain('hardwareTierLabel')
    expect(src('SetupWizardPage.tsx')).toContain('wizardStatusLabel')
  })
  it('counts rooms, shows a failed job once, and pluralizes one search result', () => {
    expect(src('RolesSettings.tsx')).toContain("c.kind === 'text'")
    expect(src('RolesSettings.tsx')).toContain("t('Rooms')")
    expect(src('JobQueue.tsx')).toContain('j.phase === j.status')
    expect(src('SearchPanel.tsx')).toContain("t('{n} result'")
  })
  it('closes the Add a Computer dialog and the unsandboxed confirmation with Escape', () => {
    expect(src('AddComputerModal.tsx')).toContain("event.key !== 'Escape'")
    expect(src('SandboxModeRow.tsx')).toContain("event.key !== 'Escape'")
  })
  it('translates the left rail and general settings into Chinese and falls back to English', () => {
    const zh = { ...ZH_EXTRA, ...LOCALE_CATALOGUES.zh } as Record<string, string>
    expect(zh['Overview']).toBe('总览')
    expect(zh['New bot']).toBe('新机器人')
    expect(zh['Tools']).toBe('工具')
    expect(zh['Sidebar']).toBe('侧边栏')
    expect(zh['General Settings']).toBe('常规设置')
    expect(zh['Rooms']).toBe('房间')
    expect(zh['{n} result']).toBe('{n} 条结果')
    expect(zh['No training program is set up yet. Enter the path to your external trainer program in the Training Policy settings above.']).toMatch(/[\u4e00-\u9fff]/)
    expect((LOCALE_CATALOGUES.en as Record<string, string>)['Overview']).toBe('Overview')
  })
})
