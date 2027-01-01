import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderToStaticMarkup } from 'react-dom/server'
import { HouseholdPageBody, type HouseholdTab, type HouseholdViewData } from './HouseholdPage'
import {
  checkConvsyncEntitled,
  fetchGuardianConversations,
  fetchHouseholdStatus,
  fetchNodelinkPins,
  fetchOnboardStatus,
  issueFreshChallenge,
  mintOnboardCodes,
  redeemOnboardCode,
  registerConvsyncConversation,
  registerGuardianKey,
  registerNodelinkPeer,
  verifyFreshness,
  verifyNodelinkPin,
} from '../lib/nodeHouseholdApi'
import { resetMockNodeState } from '../mock/nodeRoutes'

vi.mock('../lib/i18n', async (orig) => ({ ...(await orig<typeof import('../lib/i18n')>()), useT: () => (s: string) => s }))

const t = (s: string) => s
const noop = () => {}

function renderTab(tab: HouseholdTab, data: HouseholdViewData) {
  return renderToStaticMarkup(
    <HouseholdPageBody
      tab={tab}
      onTab={noop}
      data={data}
      loading={false}
      busy={false}
      error={null}
      notice={null}
      minted={null}
      redeemed={null}
      pinVerify={null}
      entitled={null}
      challenge={null}
      freshResult={null}
      onRefresh={noop}
      onMint={noop}
      onRedeem={noop}
      onRegisterGuardianKey={noop}
      onRegisterPeer={noop}
      onVerifyPin={noop}
      onRegisterConvsync={noop}
      onCheckEntitled={noop}
      onIssueChallenge={noop}
      onVerifyFreshness={noop}
      t={t}
    />,
  )
}

describe('Household, Guardian, Onboarding & Sync UI & /node/v1/household/* client', () => {
  beforeEach(() => {
    resetMockNodeState()
  })

  it('mints and redeems onboarding codes via /node/v1/household/onboard/*', async () => {
    const minted = await mintOnboardCodes({
      offer_id: 'offer-alpha',
      devices: 2,
      account: 'member-2',
      allowed_tiers: ['trusted'],
    })
    expect(minted.offer_id).toBe('offer-alpha')
    expect(minted.codes).toHaveLength(2)

    const redeemed = await redeemOnboardCode({
      code: minted.codes[0],
      account: 'member-2',
      tier: 'trusted',
      device: 'laptop-2',
    })
    expect(redeemed.account).toBe('member-2')
    expect(redeemed.tier).toBe('trusted')

    const status = await fetchOnboardStatus()
    expect(status.local_offers).toBe(1)
    expect(status.used_hashes).toBe(1)
  })

  it('stores optional guardian keys, manages nodelink pins, and verifies convsync + freshness', async () => {
    const keyRes = await registerGuardianKey({
      principal: 'guardian-1',
      kind: 'inspection',
      public_key: 'a'.repeat(64),
    })
    expect(keyRes.stored).toBe(true)

    const peer = await registerNodelinkPeer({ node_id: 'node-local-1', addr: '127.0.0.1:9444' })
    expect(peer.pinned).toBe(true)
    expect(peer.addr).toBe('127.0.0.1:9444')

    const verifiedPin = await verifyNodelinkPin({ node_id: 'node-local-1', tailnet_id: 'tailnet-node-1' })
    expect(verifiedPin.ok).toBe(true)

    const conv = await registerConvsyncConversation({ id: 'conv-1', participants: ['owner-1', 'member-2'] })
    expect(conv.entitled).toEqual(['owner-1', 'member-2'])

    const ent = await checkConvsyncEntitled('conv-1')
    expect(ent.entitled).toEqual(['owner-1', 'member-2'])

    const ch = await issueFreshChallenge('action-99')
    expect(ch.action_id).toBe('action-99')
    expect(ch.nonce.length).toBe(32)

    const fresh = await verifyFreshness({ action_id: 'action-99', nonce: ch.nonce, risk: 'high' })
    expect(fresh.ok).toBe(true)
    await expect(verifyFreshness({ action_id: 'action-99', nonce: ch.nonce, risk: 'high' })).rejects.toThrow('nonce_replayed')
  })

  it('renders single-user default notice and all four household tabs cleanly', async () => {
    const [status, onboard, guardian, pins] = await Promise.all([
      fetchHouseholdStatus(),
      fetchOnboardStatus(),
      fetchGuardianConversations(),
      fetchNodelinkPins(),
    ])
    const data: HouseholdViewData = { status, onboard, guardian, pins }

    const onboardHtml = renderTab('onboard', data)
    expect(onboardHtml).toContain('data-household-page')
    expect(onboardHtml).toContain('data-single-user-notice')
    expect(onboardHtml).toContain('data-mint-codes')
    expect(onboardHtml).toContain('data-redeem-code')

    const guardianHtml = renderTab('guardian', data)
    expect(guardianHtml).toContain('data-household-panel="guardian"')
    expect(guardianHtml).toContain('Single-user installs do not require any')

    const nodelinkHtml = renderTab('nodelink', data)
    expect(nodelinkHtml).toContain('data-household-panel="nodelink"')
    expect(nodelinkHtml).toContain('node-local-1')

    const longHex = 'b0bc7502ac52d2d5c00dc66b8eb57d635ba9573940cc80fc9b17cd4ec6746925'
    const longPinHtml = renderTab('nodelink', {
      ...data,
      pins: { ...pins, pins: [{ node_id: longHex, tailnet_id: '', addr: '', public_key: longHex }] },
    })
    expect(longPinHtml).toContain('data-pin-node-id')
    expect(longPinHtml).toContain('data-pin-pubkey')
    expect(longPinHtml).toContain('Show full')
    expect(longPinHtml).toContain('Copy')

    const syncHtml = renderTab('sync', data)
    expect(syncHtml).toContain('data-household-panel="sync"')
    expect(syncHtml).toContain('Check that linked computers are up to date')
  })
})
