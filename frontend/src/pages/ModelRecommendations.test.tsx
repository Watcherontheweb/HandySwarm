import { describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { ModelRecommendationsView } from '../components/ModelRecommendationsPanel'
import { ModelsPageBody, type ModelsViewData } from './ModelsPage'
import {
  capabilitiesIn,
  fetchRecommendations,
  loadRecommendations,
  recommendationsFor,
  recommendationsPath,
  splitByFit,
  type HardwareFitRecommendation,
  type LoadedRecommendations,
  type RecommendationsResponse,
} from '../lib/nodeRecommendationsApi'
import { mockRestNodeRequest } from '../mock/nodeRestRoutes'
import { fetchWizardBenchStatus } from '../lib/nodeWizardBenchApi'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const t = (s: string) => s
const noop = () => {}

const entry = (id: string, name: string, caps: string[], minVram: number, recVram: number) => ({
  model_id: id, display_name: name, capabilities: caps, min_vram_mb: minVram, recommended_vram_mb: recVram,
  min_ram_mb: minVram, license: 'Apache-2.0', quality_tier: 3, source_url: 'huggingface.co/example/' + id, bundled: false,
})
const INTELLECT = { ...entry('intellect-4-mxfp8', 'INTELLECT-4 (MXFP8, 284B MoE / 13B active)', ['code', 'planner', 'general'], 303104, 327680), license: 'MIT', source_url: 'huggingface.co/PrimeIntellect/INTELLECT-4' }

const rec = (model: ReturnType<typeof entry>, fit: string, reason: string): HardwareFitRecommendation => ({
  model, fit_level: fit, headroom_mb: 0, fit_reason: reason, runnable: fit !== 'exceeds_hardware',
})

const scored: RecommendationsResponse = {
  recommendation_catalog: { source: 'builtin_offline_baseline', entry_count: 6 },
  hosts: [{ host_id: 'query-host', available_vram_mb: 24576, available_ram_mb: 32768 }],
  host_source: 'query',
  trusted_key_count: 0,
  entries: [],
  recommendations_by_capability: {
    code: [
      rec(entry('qwen2.5-coder-7b-instruct-q4_k_m', 'Qwen2.5-Coder 7B Instruct (Q4_K_M)', ['code'], 6144, 8192), 'vram_optimal', 'Fits comfortably in VRAM on host query-host.'),
      rec(entry('qwen2.5-coder-32b-instruct-q4_k_m', 'Qwen2.5-Coder 32B Instruct (Q4_K_M)', ['code'], 22528, 24576), 'vram_tight', 'Fits in VRAM on host query-host at the minimum.'),
      rec(INTELLECT, 'exceeds_hardware', 'Needs larger hardware than any reported host (minimum 303104 MB VRAM or 327680 MB RAM); not runnable on the current setup.'),
    ],
    planner: [
      rec(entry('qwen2.5-32b-instruct-planner-q4_k_m', 'Qwen2.5 32B Instruct as planner (Q4_K_M)', ['planner'], 22528, 24576), 'vram_tight', 'Fits in VRAM.'),
      rec(entry('qwen2.5-72b-instruct-planner-q4_k_m', 'Qwen2.5 72B Instruct as planner (Q4_K_M)', ['planner'], 45056, 49152), 'exceeds_hardware', 'Needs larger hardware.'),
      rec(INTELLECT, 'exceeds_hardware', 'Needs larger hardware than any reported host; not runnable on the current setup.'),
    ],
    vision: [],
  },
}
const loaded: LoadedRecommendations = { data: scored, hardwareFrom: 'detected_local' }

function view(over: Partial<Parameters<typeof ModelRecommendationsView>[0]> = {}) {
  return renderToStaticMarkup(
    <ModelRecommendationsView
      loaded={loaded}
      loading={false}
      error={null}
      capability="code"
      onCapability={noop}
      showLarger={false}
      onToggleLarger={noop}
      onRefresh={noop}
      t={t}
      {...over}
    />,
  )
}

describe('Model Recommendations panel', () => {
  it('adds an easy-to-find Recommendations tab to the Models page', () => {
    const data: ModelsViewData = { status: null, sources: null, policy: null, machines: [], sorter: null, runnerProbe: null, runnerConfig: null }
    const html = renderToStaticMarkup(
      <ModelsPageBody tab="recommendations" onTab={noop} data={data} loading={false} busy={false} error={null} notice={null}
        lastVerify={null} lastLookup={null} lastSort={null} sandboxPreview={null} onRefresh={noop} onAddSource={noop} onRemoveSource={noop}
        onSetFetchRoute={noop} onVerifyFile={noop} onLookupHash={noop} onAddMachine={noop} onSortTest={noop} onSaveRunnerConfig={noop}
        onPreviewSandbox={noop} t={t} />,
    )
    expect(html).toContain('data-models-tab="recommendations"')
    expect(html).toContain('data-models-recommendations-panel')
  })

  it('shows runnable models up front and tucks models needing larger hardware (INTELLECT-4) underneath', () => {
    const html = view()
    expect(html).toContain('Fits this machine')
    expect(html).toContain('data-rec-fit="qwen2.5-coder-7b-instruct-q4_k_m"')
    expect(html).toContain('Fits comfortably')
    expect(html).toContain('Fits (tight)')
    expect(html).toContain('Needs larger hardware')
    expect(html).toContain('(2)')
    // Collapsed by default: INTELLECT-4 is not rendered until expanded.
    expect(html).not.toContain('data-rec-larger="intellect-4-mxfp8"')
    const fitsBlock = html.slice(html.indexOf('data-rec-fits'), html.indexOf('data-rec-larger-section'))
    expect(fitsBlock).not.toContain('intellect-4-mxfp8')
    expect(html.indexOf('data-rec-fits')).toBeLessThan(html.indexOf('data-rec-larger-section'))

    const open = view({ showLarger: true })
    expect(open).toContain('data-rec-larger="intellect-4-mxfp8"')
    expect(open).toContain('INTELLECT-4 (MXFP8, 284B MoE / 13B active)')
    const largerBlock = open.slice(open.indexOf('data-rec-larger-section'))
    expect(largerBlock).toContain('Needs larger hardware')
    expect(largerBlock).toContain('296 GB')
    expect(largerBlock).toContain('huggingface.co/PrimeIntellect/INTELLECT-4')
    expect(open).not.toContain('href="http')
    expect(open).toContain("A model downloads only after you review its details and confirm.")
    expect(open).toContain('24 GB GPU memory')
  })

  it('switches capabilities with the filter pills', () => {
    const code = view({ capability: 'code' })
    expect(code).toContain('aria-pressed="true" data-rec-cap="code"')
    expect(code).toContain('Qwen2.5-Coder 7B Instruct')
    expect(code).not.toContain('Qwen2.5 72B Instruct as planner')

    const planner = view({ capability: 'planner', showLarger: true })
    expect(planner).toContain('aria-pressed="true" data-rec-cap="planner"')
    expect(planner).toContain('aria-pressed="false" data-rec-cap="code"')
    expect(planner).toContain('Qwen2.5 32B Instruct as planner')
    expect(planner).not.toContain('Qwen2.5-Coder 7B Instruct')
    expect(planner).toContain('data-rec-larger="qwen2.5-72b-instruct-planner-q4_k_m"')
    expect(capabilitiesIn(scored)).toEqual(['code', 'planner', 'vision'])
  })

  it('shows empty, loading, and error states', () => {
    expect(view({ capability: 'vision' })).toContain('No recommendations for this capability yet.')
    expect(view({ loaded: null, loading: true })).toContain('data-rec-loading')
    const err = view({ loaded: null, error: 'recommendations_unavailable' })
    expect(err).toContain('data-rec-error')
    expect(err).toContain('recommendations_unavailable')
    const emptyCatalog: LoadedRecommendations = { data: { ...scored, recommendations_by_capability: {}, entries: [] }, hardwareFrom: 'detected_local' }
    expect(view({ loaded: emptyCatalog })).toContain('The recommendation catalog is empty.')
    const noneFit = view({ capability: 'planner', loaded: { hardwareFrom: 'detected_local', data: { ...scored, recommendations_by_capability: { planner: [rec(INTELLECT, 'exceeds_hardware', 'Needs larger hardware.')] } } } })
    expect(noneFit).toContain('No model for this capability fits this machine.')
  })

  it('never labels models as fitting or too large when no hardware budget is known', () => {
    const unscored: LoadedRecommendations = {
      hardwareFrom: 'none',
      data: { ...scored, hosts: [], host_source: 'none', recommendations_by_capability: undefined, entries: [entry('qwen2.5-coder-7b-instruct-q4_k_m', 'Qwen2.5-Coder 7B Instruct (Q4_K_M)', ['code'], 6144, 8192), INTELLECT] },
    }
    const html = view({ loaded: unscored })
    expect(html).toContain('fit cannot be checked')
    expect(html).toContain('data-rec-unscored="intellect-4-mxfp8"')
    expect(html).toContain('Fit not checked')
    expect(html).not.toContain('Fits this machine')
  })

  it('splits runnable from needs-larger-hardware by the node runnable flag and fit level', () => {
    const { fits, larger } = splitByFit(scored.recommendations_by_capability!.code)
    expect(fits.map((r) => r.model.model_id)).toEqual(['qwen2.5-coder-7b-instruct-q4_k_m', 'qwen2.5-coder-32b-instruct-q4_k_m'])
    expect(larger.map((r) => r.model.model_id)).toEqual(['intellect-4-mxfp8'])
    expect(recommendationsFor(scored, 'planner')).toHaveLength(3)
  })

  it('requests the full list (limit 50) and scores against detected local hardware when no swarm hosts are registered', async () => {
    expect(recommendationsPath()).toBe('/node/v1/swarm/recommendations?limit=50')
    expect(recommendationsPath({ capability: 'code', hostVramMb: 24576, hostRamMb: 32768 })).toBe('/node/v1/swarm/recommendations?limit=50&capability=code&host_vram_mb=24576&host_ram_mb=32768')

    const none = await fetchRecommendations()
    expect(none.host_source).toBe('none')
    expect(none.recommendations_by_capability).toBeUndefined()

    const hw = (await fetchWizardBenchStatus()).hardware
    const res = await loadRecommendations()
    expect(res.hardwareFrom).toBe('detected_local')
    expect(res.data.host_source).toBe('query')
    expect(res.data.hosts?.[0].available_vram_mb).toBe(hw.vram_gb * 1024)
    const caps = capabilitiesIn(res.data)
    expect(caps.slice(0, 3)).toEqual(['code', 'planner', 'general'])
    for (const cap of ['code', 'planner', 'general']) {
      const { fits, larger } = splitByFit(recommendationsFor(res.data, cap))
      expect(larger.some((r) => r.model.model_id === 'intellect-4-mxfp8')).toBe(true)
      expect(fits.some((r) => r.model.model_id === 'intellect-4-mxfp8')).toBe(false)
      expect(fits.length).toBeGreaterThan(0)
    }
    const manual = await loadRecommendations({ vramMb: 8192, ramMb: 16384 })
    expect(manual.hardwareFrom).toBe('manual')
    expect(splitByFit(recommendationsFor(manual.data, 'code')).larger.some((r) => r.model.model_id === 'qwen2.5-coder-32b-instruct-q4_k_m')).toBe(true)
  })

  it('mock route mirrors node validation errors', () => {
    expect(() => mockRestNodeRequest('GET', '/node/v1/swarm/recommendations', new URLSearchParams('limit=99'), {})).toThrow(/invalid_limit/)
    expect(() => mockRestNodeRequest('GET', '/node/v1/swarm/recommendations', new URLSearchParams('capability=Bad!'), {})).toThrow(/invalid_capability/)
  })
})
