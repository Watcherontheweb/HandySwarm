import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { BenchPageBody, type BenchTab, type BenchViewData } from './BenchPage'
import {
  applyCommunityMaxOpt,
  enableCommunityMaxOpt,
  fetchBenchPolicy,
  fetchBenchResults,
  fetchBenchRouting,
  fetchBenchStatus,
  fetchCommunityMaxOpt,
  fetchCommunityOptimize,
  fetchCommunityScout,
  intakeScoutTip,
  pickCommunityOption,
  revertCommunityMaxOpt,
  sendCommunityBatch,
  testScoutTip,
  triggerBenchRun,
  updateBenchPolicy,
} from '../lib/nodeBenchApi'
import { resetMockNodeState } from '../mock/nodeRoutes'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const t = (s: string) => s
const noop = () => {}

function renderTab(tab: BenchTab, data: BenchViewData) {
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
      t={t}
    />,
  )
}

describe('Local Benchmarker UI & /node/v1/bench/* client', () => {
  beforeEach(() => {
    resetMockNodeState()
  })

  it('fetches status, policy.json, results history, and routing scores and renders all tabs', async () => {
    const [status, polRes, results, routing] = await Promise.all([
      fetchBenchStatus(),
      fetchBenchPolicy(),
      fetchBenchResults(),
      fetchBenchRouting(),
    ])
    expect(status.community_auto_send).toBe(false)
    expect(polRes.policy.mode).toBe('manual_only')
    expect(results.rows.length).toBe(1)
    expect(routing.scores.length).toBe(1)

    const data: BenchViewData = { status, policy: polRes.policy, results, routing }
    expect(renderTab('overview', data)).toContain('Benchmark Lab')
    expect(renderTab('policy', data)).toContain('Benchmark Policy')
    expect(renderTab('results', data)).toContain('local-coder-7b-q4')
    expect(renderTab('routing', data)).toContain('0.88')
  })

  it('updates policy.json and triggers a loopback benchmark run', async () => {
    const updated = await updateBenchPolicy({ mode: 'window', window_start_hour: 2, window_end_hour: 6, max_runs_per_day: 8 })
    expect(updated.policy.mode).toBe('window')
    expect(updated.policy.max_runs_per_day).toBe(8)

    await expect(triggerBenchRun({ endpoint: 'https://192.0.2.50:8080', model: 'bad-remote' })).rejects.toThrow(/loopback/i)

    const run = await triggerBenchRun({
      endpoint: 'http://127.0.0.1:8080',
      model: 'local-test-3b-q4',
      settings: 'ctx4096',
      source: 'suite',
      machine_state: 'idle',
    })
    expect(run.model).toBe('local-test-3b-q4')
    expect(run.asked).toBe(8)

    const after = await fetchBenchResults()
    expect(after.rows.some((r) => r.key.model === 'local-test-3b-q4')).toBe(true)
  })

  it('renders Community Tuning tab and exercises scout, optimize, maxopt, and direct-HTTPS send', async () => {
    const [status, polRes, results, routing, scout, optimize, maxOpt] = await Promise.all([
      fetchBenchStatus(),
      fetchBenchPolicy(),
      fetchBenchResults(),
      fetchBenchRouting(),
      fetchCommunityScout(),
      fetchCommunityOptimize(),
      fetchCommunityMaxOpt(),
    ])
    const data: BenchViewData = { status, policy: polRes.policy, results, routing, scout, optimize, maxOpt }
    const html = renderTab('community', data)
    expect(html).toContain('Scout Tips')
    expect(html).toContain('Daily Optimization')
    expect(html).toContain('Maximum Optimization')
    expect(html).toContain('Direct HTTPS, Stripped Headers')
    expect(html).toContain('zero-IP-logging')

    // Scout intake + idle-time promotion
    await intakeScoutTip('tip-new', 'Enable cache warm on idle')
    await expect(testScoutTip('tip-new', 1500, true)).rejects.toThrow()

    // Daily optimize: safe tweak applies, model option requires passkey approval
    const tweakRes = await pickCommunityOption('opt-speed')
    expect(tweakRes.applied).toBe(true)
    const modelRes = await pickCommunityOption('opt-model')
    expect(modelRes.applied).toBe(false)
    expect(modelRes.needs_passkey_approval).toBe(true)

    // MaxOpt: applying without a server-run A/B test is refused
    await enableCommunityMaxOpt(true, true)
    await expect(applyCommunityMaxOpt('settings.speed_mode', 'fast')).rejects.toThrow()
    expect((await fetchCommunityMaxOpt()).applied ?? []).toHaveLength(0)
    await expect(revertCommunityMaxOpt()).rejects.toThrow()

    // Direct HTTPS send (opt-in required)
    await updateBenchPolicy({ community_share_opt_in: true })
    const sent = await sendCommunityBatch('https://198.51.100.10/collect', false)
    expect(sent.sent).toBe(true)
    expect(sent.transport).toBe('direct_https_stripped')
    expect(sent.headers_stripped).toBe(true)
    expect(sent.no_ip_logging_policy).toBe(true)
  })
})

describe('Legacy Policy tab manual_only option', () => {
  it('renders manual_only option instead of legacy manual value', () => {
    const html = renderToStaticMarkup(
      <BenchPageBody
        tab="policy"
        onTab={() => {}}
        data={{ status: null, policy: null, results: null, routing: null }}
        loading={false}
        busy={false}
        error={null}
        notice={null}
        lastRun={null}
        onRefresh={() => {}}
        onTriggerRun={() => {}}
        onUpdatePolicy={() => {}}
        t={(s) => s}
      />,
    )
    expect(html).toContain('value="manual_only"')
    expect(html).not.toContain('value="manual"')
  })
})
