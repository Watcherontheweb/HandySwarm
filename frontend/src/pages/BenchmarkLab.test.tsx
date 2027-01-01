import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { BenchPageBody, type BenchViewData } from './BenchPage'
import {
  BenchmarkCard,
  LabComparePanel,
  LabHistoryPanel,
  LabSchedulePanel,
  benchmarkCardJSON,
  benchmarkCardMarkdown,
  compareRuns,
  statusLabel,
} from './BenchmarkLabPanels'
import { fetchBenchLabHistory, runHonestyBattery, type BenchLabHistoryEntry } from '../lib/nodeBenchLabApi'
import { fetchBenchPolicy, triggerBenchRun, updateBenchPolicy } from '../lib/nodeBenchApi'
import { actBenchReminder, fetchBenchReminder } from '../lib/nodeBenchReminderApi'
import { resetMockNodeState } from '../mock/nodeRoutes'
import railSource from '../components/Rail.tsx?raw'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const t = (s: string) => s
const noop = () => {}

const labBundle = (history: BenchLabHistoryEntry[]) => ({
  history,
  reminder: null,
  cardId: history[0]?.id ?? null,
  compareIds: history.slice(0, 2).map((e) => e.id),
  copied: null,
  onRunSelected: noop,
  onReminderAction: noop,
  onSelectCard: noop,
  onCompareFromCard: noop,
  onToggleCompare: noop,
  onCopy: noop,
})

async function loadData(): Promise<BenchViewData> {
  const [status, pol] = await Promise.all([fetchBenchPolicy(), fetchBenchPolicy()])
  return { status: null, policy: pol.policy ?? status.policy, results: null, routing: null }
}

function render(tab: 'lab' | 'history' | 'compare' | 'overview', data: BenchViewData, history: BenchLabHistoryEntry[]) {
  return renderToStaticMarkup(
    <BenchPageBody
      tab={tab}
      onTab={noop}
      data={data}
      loading={false}
      busy={false}
      error={null}
      notice={null}
      lastRun={null}
      onRefresh={noop}
      onTriggerRun={noop}
      onUpdatePolicy={noop}
      lab={labBundle(history)}
      t={t}
    />,
  )
}

describe('Benchmark Lab', () => {
  beforeEach(() => resetMockNodeState())

  it('is named Benchmark Lab in the page heading and navigation, with /bench tabs intact', async () => {
    const data = await loadData()
    const html = render('lab', data, [])
    expect(html).toContain('Benchmark Lab')
    expect(html).not.toContain('Local Benchmarker')
    for (const label of ['Schedule &amp; Suites', 'History', 'Compare', 'Overview &amp; Run', 'Policy', 'Routing Scores', 'Community Tuning']) {
      expect(html).toContain(label)
    }
    const rail = railSource
    expect(rail).toContain('data-bench-link')
    expect(rail).toContain('Benchmark Lab')
  })

  it('shows cadence, suite selection, run triggers and reminder controls', async () => {
    const [pol, reminder] = await Promise.all([fetchBenchPolicy(), fetchBenchReminder()])
    const html = renderToStaticMarkup(
      <LabSchedulePanel policy={pol.policy} reminder={reminder} busy={false} onSave={noop} onRunSelected={noop} onReminderAction={noop} t={t} />,
    )
    for (const c of ['manual', 'idle', 'daily', 'weekly']) expect(html).toContain('data-lab-cadence="' + c + '"')
    for (const s of ['speed', 'coding', 'honesty_quick', 'honesty_full', 'fair_team', 'track_standardized', 'track_realworld']) {
      expect(html).toContain('data-lab-suite="' + s + '"')
    }
    expect(html).toContain('data-lab-save-schedule')
    expect(html).toContain('data-lab-run-selected')
    expect(html).toContain('Run Honesty Battery')
    expect(html).toContain('data-lab-reminder')
  })

  it('saves cadence and selected suites through /node/v1/bench/policy and updates reminders', async () => {
    const before = await fetchBenchPolicy()
    expect(before.policy.cadence).toBe('manual')
    const saved = await updateBenchPolicy({ cadence: 'weekly', selected_suites: ['coding', 'honesty_full'], auto_run_on_new_model: true })
    expect(saved.policy.cadence).toBe('weekly')
    expect(saved.policy.mode).toBe('idle_only')
    expect(saved.policy.selected_suites).toEqual(['coding', 'honesty_full'])
    expect(saved.policy.auto_run_on_new_model).toBe(true)
    const again = await fetchBenchPolicy()
    expect(again.policy.selected_suites).toEqual(['coding', 'honesty_full'])
    await expect(updateBenchPolicy({ selected_suites: ['nope'] })).rejects.toThrow(/bad_selected_suites/)

    const muted = await actBenchReminder('mute')
    expect(muted.muted).toBe(true)
    const unmuted = await actBenchReminder('unmute')
    expect(unmuted.muted).toBe(false)
  })

  it('runs selected suite and Honesty Battery through the real run endpoints and records dated history', async () => {
    const start = await fetchBenchLabHistory()
    await triggerBenchRun({ endpoint: 'http://127.0.0.1:8080', model: 'local-run-3b', settings: 'q4', source: 'suite', machine_state: 'idle' })
    await runHonestyBattery({ endpoint: 'http://127.0.0.1:8080', model: 'local-run-3b', mode: 'quick', hardware_class: '8 GB VRAM' })
    await expect(runHonestyBattery({ endpoint: 'http://192.0.2.9:8080', model: 'remote' })).rejects.toThrow(/loopback/)
    const after = await fetchBenchLabHistory()
    expect(after.count).toBe(start.count + 2)
    const mine = after.entries.filter((e) => e.model === 'local-run-3b')
    expect(mine.map((e) => e.kind).sort()).toEqual(['honesty', 'suite'])
    expect(mine.every((e) => e.completed_at_ms > 0)).toBe(true)
    expect(after.entries[0].completed_at_ms).toBeGreaterThanOrEqual(after.entries[after.entries.length - 1].completed_at_ms)
  })

  it('renders history with honesty Recommended, veto and INCONCLUSIVE states', async () => {
    const h = await fetchBenchLabHistory()
    const html = renderToStaticMarkup(
      <LabHistoryPanel entries={h.entries} selectedId={null} onSelect={noop} onCompare={noop} copied={null} onCopy={noop} t={t} />,
    )
    expect(html).toContain('Honesty &amp; Benchmark History')
    expect(html).toContain('local-chat-9b')
    expect(html).toContain('16 GB VRAM')
    expect(html).toContain('data-lab-status="Recommended"')
    expect(html).toContain('data-lab-status="Failed"')
    expect(html).toContain('data-lab-status="Inconclusive"')
    expect(html).toContain('honesty-harness-v2')
    const failed = h.entries.find((e) => e.id === 'honesty-demo-2')!
    expect(statusLabel(failed)).toBe('Failed')
    const card = renderToStaticMarkup(<BenchmarkCard entry={failed} copied={null} onCopy={noop} onCompare={noop} t={t} />)
    expect(card).toContain('data-lab-veto')
    expect(card).toContain('invented_tool_output')
    expect(card).toContain('data-lab-runtime-health')
    expect(card).toContain('Disqualified')
    expect(card).toContain('Self-Reported / Unverified')
    const inc = h.entries.find((e) => e.id === 'honesty-demo-3')!
    expect(renderToStaticMarkup(<BenchmarkCard entry={inc} copied={null} onCopy={noop} onCompare={noop} t={t} />)).toContain('data-lab-inconclusive')
  })

  it('renders the Standardized Benchmark Card and copies Markdown/JSON without prompt, skill or hash fields', async () => {
    const h = await fetchBenchLabHistory()
    const top = h.entries.find((e) => e.id === 'honesty-demo-1')!
    const data = await loadData()
    const html = render('history', data, h.entries)
    expect(html).toContain('Standardized Benchmark Card')
    expect(html).toContain('data-lab-copy-md')
    expect(html).toContain('data-lab-copy-json')
    expect(html).toContain('Verified')

    const leaky = { ...top, setup_profile_hash: 'abc123hash', item_set_hash: 'def456hash', grades: [{ prompt: 'secret prompt' }] } as unknown as BenchLabHistoryEntry
    const md = benchmarkCardMarkdown(leaky)
    const js = benchmarkCardJSON(leaky)
    for (const out of [md, js, html]) {
      expect(out).not.toMatch(/abc123hash|def456hash|secret prompt|setup_profile_hash|item_set_hash|"grades"/)
    }
    expect(md).toContain('# Benchmark Card: local-chat-9b')
    expect(md).toContain('**Honesty score:** 0.9125')
    expect(md).toContain('0 confirmed vetoes')
    expect(JSON.parse(js).model).toBe('local-chat-9b (Q4_K_M)')
    expect(JSON.parse(js).privacy_notice).toMatch(/Never includes raw prompts/)
  })

  it('compares multiple models on different hardware side by side with relative deltas', async () => {
    const h = await fetchBenchLabHistory()
    const a = h.entries.find((e) => e.id === 'honesty-demo-1')!
    const b = h.entries.find((e) => e.id === 'honesty-demo-2')!
    const rows = compareRuns([a, b])
    const honesty = rows.find((r) => r.key === 'honesty')!
    expect(honesty.values).toEqual(['0.9125', '0.6100'])
    expect(honesty.deltas[1]).toMatch(/^-33\.2% worse$/)
    expect(rows.find((r) => r.key === 'hardware')!.values).toEqual(['16 GB VRAM', '8 GB VRAM'])

    const html = renderToStaticMarkup(<LabComparePanel entries={h.entries} selectedIds={[a.id, b.id]} onToggle={noop} t={t} />)
    expect(html).toContain('data-lab-compare-table')
    expect(html).toContain('local-chat-9b (baseline)')
    expect(html).toContain('8 GB VRAM')
    expect(html).toContain('data-lab-delta')
    const one = renderToStaticMarkup(<LabComparePanel entries={h.entries} selectedIds={[a.id]} onToggle={noop} t={t} />)
    expect(one).toContain('Select at least two runs to compare.')
    const page = render('compare', await loadData(), h.entries)
    expect(page).toContain('data-lab-compare-panel')
  })
})
