import { renderToStaticMarkup } from 'react-dom/server'
import { beforeEach, describe, expect, it } from 'vitest'
import {
  deleteTrainingDatasetItem,
  exportCommunityAdapterBundle,
  exportTrainingDataset,
  fetchTrainingAdapterComparison,
  fetchTrainingAdapters,
  fetchTrainingDataset,
  fetchTrainingPolicy,
  fetchTrainingRuns,
  promoteTrainingAdapter,
  purgeTrainingDatasetRange,
  rollbackTrainingAdapter,
  startTrainingRun,
  updateTrainingPolicy,
} from '../lib/nodeTrainingApi'
import { resetMockNodeState } from '../mock/nodeRoutes'
import { TrainingSuiteBody } from './TrainingSuitePage'

describe('Training Suite UI & /node/v1/training/* client', () => {
  beforeEach(() => {
    resetMockNodeState()
  })

  it('reads defaults (off by default, manual_review, strict) and saves privacy, retention & cap policy', async () => {
    const before = await fetchTrainingPolicy()
    expect(before.policy.enabled).toBe(false)
    expect(before.policy.activation_mode).toBe('manual_review')
    expect(before.policy.anonymization_level).toBe('strict')
    expect(before.policy.retention_mode).toBe('keep_local')
    expect(before.policy.storage_cap_gb).toBe(2.0)
    expect(before.policy.overflow_mode).toBe('rank_by_usefulness')

    const updated = await updateTrainingPolicy({
      enabled: true,
      activation_mode: 'auto_promote_on_pass',
      opted_in_categories: ['coding', 'research'],
      anonymization_level: 'balanced',
      retention_mode: 'purge_after_run',
      storage_cap_gb: 4.5,
      overflow_mode: 'drop_oldest',
    })
    expect(updated.policy.enabled).toBe(true)
    expect(updated.policy.activation_mode).toBe('auto_promote_on_pass')
    expect(updated.policy.anonymization_level).toBe('balanced')
    expect(updated.policy.retention_mode).toBe('purge_after_run')
    expect(updated.policy.storage_cap_gb).toBe(4.5)
    expect(updated.policy.overflow_mode).toBe('drop_oldest')
  })

  it('supports single-item delete, browser-style time-range purge, compare/promote/rollback, and community release bundle', async () => {
    const ds = await fetchTrainingDataset()
    expect(ds.captured_total).toBe(2)

    const del = await deleteTrainingDatasetItem('cap-1')
    expect(del.deleted).toBe(1)
    expect(del.remaining).toBe(1)

    const purged = await purgeTrainingDatasetRange('last_7_days')
    expect(purged.deleted).toBe(1)
    expect(purged.remaining).toBe(0)

    const exp = await exportTrainingDataset('local-q4-coder')
    expect(exp.manifest.dataset_id).toBeTruthy()

    const blocked = await startTrainingRun({ model: 'local-q4-coder', base_quant: 'UD-IQ2_XXS' })
    expect(blocked.run.status).toBe('blocked')
    expect(blocked.run.preflight.blockers).toContain('low_bit_quant_blocked')

    const ads = await fetchTrainingAdapters()
    const id = ads.adapters[0].id

    const cmp = await fetchTrainingAdapterComparison(id)
    expect(cmp.can_promote).toBe(true)
    expect(cmp.can_share_community).toBe(true)
    expect(cmp.advisor_prompt).toContain(id)

    const bundleRes = await exportCommunityAdapterBundle(id)
    expect(bundleRes.bundle.raw_training_data_included).toBe(false)
    expect(bundleRes.bundle.license_compatible).toBe(true)
    expect(bundleRes.bundle.model_card_markdown).toContain('LoRA Adapter')

    const prom = await promoteTrainingAdapter(id)
    expect(prom.adapter.status).toBe('active')
    expect(prom.active[prom.adapter.model]).toBe(id)

    const rb = await rollbackTrainingAdapter(id)
    expect(rb.adapter.status).toBe('rolled_back')
  })

  const renderWith = (
    base: Awaited<ReturnType<typeof fetchTrainingAdapters>>['adapters'][0],
    cmp: Awaited<ReturnType<typeof fetchTrainingAdapterComparison>>,
    adapters: Awaited<ReturnType<typeof fetchTrainingAdapters>>['adapters'],
    polRes: Awaited<ReturnType<typeof fetchTrainingPolicy>>,
    dsRes: Awaited<ReturnType<typeof fetchTrainingDataset>>,
    runsRes: Awaited<ReturnType<typeof fetchTrainingRuns>>,
  ) => {
    void base
    return renderToStaticMarkup(
      <TrainingSuiteBody
        data={{
          policy: polRes.policy,
          dataset: dsRes,
          runs: runsRes.runs,
          preflight: runsRes.preflight,
          adapters,
          active: {},
          comparison: cmp,
          communityBundle: null,
        }}
        loading={false}
        busy={false}
        error={null}
        notice={null}
        onRefresh={() => {}}
        onSavePolicy={() => {}}
        onExportDataset={() => {}}
        onPurgeRange={() => {}}
        onDeleteItem={() => {}}
        onStartRun={() => {}}
        onSelectCompare={() => {}}
        onPromote={() => {}}
        onRollback={() => {}}
        onExportCommunityBundle={() => {}}
        onDiscussAdvisor={() => {}}
        t={(s) => s}
      />,
    )
  }

  it('encourages community sharing only for a significant (>= +5%) improvement', async () => {
    const [polRes, dsRes, runsRes, adsRes] = await Promise.all([
      fetchTrainingPolicy(),
      fetchTrainingDataset(),
      fetchTrainingRuns(),
      fetchTrainingAdapters(),
    ])
    const significant = adsRes.adapters[0]
    const cmpSig = await fetchTrainingAdapterComparison(significant.id)
    // Mock adapter improves +6%: significant, so the proactive nudge appears.
    expect(significant.encourage_community_share).toBe(true)
    expect(cmpSig.encourage_community_share).toBe(true)
    const htmlSig = renderWith(significant, cmpSig, [significant], polRes, dsRes, runsRes)
    expect(htmlSig).toContain('data-community-share-nudge')
    expect(htmlSig).toContain('data-compare-community-share-nudge')
    expect(htmlSig).toContain('data-share-community-adapter')

    // Minor gain (+3%): still exportable manually, but no proactive nudge.
    const minor = {
      ...significant,
      encourage_community_share: false,
      significant_improvement: false,
      can_share_community: true,
      share_nudge_reason: 'Not encouraged: the task-score gain (+3.0%) is below the +5% significant-improvement threshold.',
    }
    const cmpMinor = { ...cmpSig, encourage_community_share: false, significant_improvement: false, share_nudge_reason: minor.share_nudge_reason }
    const htmlMinor = renderWith(minor, cmpMinor, [minor], polRes, dsRes, runsRes)
    expect(htmlMinor).not.toContain('data-community-share-nudge')
    expect(htmlMinor).not.toContain('data-compare-community-share-nudge')
    expect(htmlMinor).not.toContain('data-share-community-adapter')
    expect(htmlMinor).toContain('data-export-community-adapter-quiet')
    expect(htmlMinor).toContain('data-compare-export-community-quiet')
    expect(htmlMinor).toContain('below the +5%')

    // Significant gain but local-only: blocked, no nudge, no export.
    const local = {
      ...significant,
      local_only: true,
      anonymization_level: 'local_only_minimal',
      can_share_community: false,
      encourage_community_share: false,
    }
    const cmpLocal = {
      ...cmpSig,
      local_only: true,
      can_share_community: false,
      encourage_community_share: false,
      community_share_block_reason: 'Blocked: trained with Local-only minimal anonymization.',
    }
    const htmlLocal = renderWith(local, cmpLocal, [local], polRes, dsRes, runsRes)
    expect(htmlLocal).not.toContain('data-community-share-nudge')
    expect(htmlLocal).not.toContain('data-share-community-adapter')
    expect(htmlLocal).not.toContain('data-export-community-adapter-quiet')
    expect(htmlLocal).toContain('data-community-share-blocked')

    // Significant gain but Honesty veto: not shareable, no nudge.
    const veto = { ...significant, can_share_community: false, encourage_community_share: false }
    const cmpVeto = { ...cmpSig, can_share_community: false, encourage_community_share: false }
    const htmlVeto = renderWith(veto, cmpVeto, [veto], polRes, dsRes, runsRes)
    expect(htmlVeto).not.toContain('data-community-share-nudge')
    expect(htmlVeto).not.toContain('data-compare-community-share-nudge')
    expect(htmlVeto).not.toContain('data-share-community-adapter')
  })

  it('labels the community bundle with Apache-2.0 + NOCLAUDE', async () => {
    const ads = await fetchTrainingAdapters()
    const bundleRes = await exportCommunityAdapterBundle(ads.adapters[0].id)
    expect(bundleRes.bundle.license).toBe('Apache-2.0 + NOCLAUDE')
  })

  it('renders scope, anonymization, retention, storage cap, purge bar, and community share card', async () => {
    const [polRes, dsRes, runsRes, adsRes] = await Promise.all([
      fetchTrainingPolicy(),
      fetchTrainingDataset(),
      fetchTrainingRuns(),
      fetchTrainingAdapters(),
    ])
    const cmp = await fetchTrainingAdapterComparison(adsRes.adapters[0].id)
    const bundleRes = await exportCommunityAdapterBundle(adsRes.adapters[0].id)

    const html = renderToStaticMarkup(
      <TrainingSuiteBody
        data={{
          policy: polRes.policy,
          dataset: dsRes,
          runs: runsRes.runs,
          preflight: runsRes.preflight,
          adapters: adsRes.adapters,
          active: adsRes.active,
          comparison: cmp,
          communityBundle: bundleRes.bundle,
        }}
        loading={false}
        busy={false}
        error={null}
        notice={null}
        onRefresh={() => {}}
        onSavePolicy={() => {}}
        onExportDataset={() => {}}
        onPurgeRange={() => {}}
        onDeleteItem={() => {}}
        onStartRun={() => {}}
        onSelectCompare={() => {}}
        onPromote={() => {}}
        onRollback={() => {}}
        onExportCommunityBundle={() => {}}
        onDiscussAdvisor={() => {}}
        t={(s) => s}
      />,
    )

    expect(html).toContain('data-training-suite-page')
    expect(html).toContain('data-training-scope-panel')
    expect(html).toContain('data-training-anonymization-panel')
    expect(html).toContain('data-anonymization-level="strict"')
    expect(html).toContain('data-anonymization-level="balanced"')
    expect(html).toContain('data-anonymization-level="local_only_minimal"')
    expect(html).toContain('data-training-retention-panel')
    expect(html).toContain('data-training-storage-cap-panel')
    expect(html).toContain('data-training-purge-bar')
    expect(html).toContain('data-purge-range="last_hour"')
    expect(html).toContain('data-purge-range="last_7_days"')
    expect(html).toContain('data-share-community-adapter')
    expect(html).toContain('data-community-bundle-card')
  })
})
