import { readableMessage, readableValue } from '../lib/displayLabels'
import { KeyRound, Link2, RefreshCw, Shield, Ticket, Users } from '../lib/icons'
import { useCallback, useEffect, useState } from 'react'
import { useT, t } from '../lib/i18n'
import KidsCompanionPanel from '../components/KidsCompanionPanel'
import { useStore } from '../store'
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
  type ConvsyncEntitledResponse,
  type FreshChallengeResponse,
  type FreshVerifyResponse,
  type GuardianConversationsResponse,
  type HouseholdStatus,
  type NodelinkPinsResponse,
  type NodelinkVerifyPinResponse,
  type OnboardMintResponse,
  type OnboardRedeemResponse,
  type OnboardStatus,
} from '../lib/nodeHouseholdApi'

export type HouseholdTab = 'onboard' | 'guardian' | 'nodelink' | 'sync'

export interface HouseholdViewData {
  status: HouseholdStatus | null
  onboard: OnboardStatus | null
  guardian: GuardianConversationsResponse | null
  pins: NodelinkPinsResponse | null
}

export interface HouseholdBodyProps {
  tab: HouseholdTab
  onTab: (tab: HouseholdTab) => void
  data: HouseholdViewData
  loading: boolean
  busy: boolean
  error: string | null
  notice: string | null
  minted: OnboardMintResponse | null
  redeemed: OnboardRedeemResponse | null
  pinVerify: NodelinkVerifyPinResponse | null
  entitled: ConvsyncEntitledResponse | null
  challenge: FreshChallengeResponse | null
  freshResult: FreshVerifyResponse | null
  onRefresh: () => void
  onMint: (req: { offerId: string; devices: number; account: string; tiers: string[] }) => void
  onRedeem: (req: { code: string; account: string; tier: string; device: string }) => void
  onRegisterGuardianKey: (req: { principal: string; kind: 'participant' | 'inspection'; publicKey: string }) => void
  onRegisterPeer: (nodeId: string, addr: string) => void
  onVerifyPin: (nodeId: string, tailnetId: string) => void
  onRegisterConvsync: (id: string, participants: string[]) => void
  onCheckEntitled: (conversation: string) => void
  onIssueChallenge: (actionId: string) => void
  onVerifyFreshness: (req: { actionId: string; nonce: string; risk: 'high' | 'medium' | 'medium_process' | 'above_chat' }) => void
  t: (s: string) => string
}

const TABS: Array<{ id: HouseholdTab; label: string }> = [
  { id: 'onboard', label: 'Onboarding' },
  { id: 'guardian', label: 'Guardian (Optional)' },
  { id: 'nodelink', label: 'Node-Link Pins' },
  { id: 'sync', label: 'Sync & Freshness' },
]

export function HouseholdPageBody({
  tab,
  onTab,
  data,
  loading,
  busy,
  error,
  notice,
  minted,
  redeemed,
  pinVerify,
  entitled,
  challenge,
  freshResult,
  onRefresh,
  onMint,
  onRedeem,
  onRegisterGuardianKey,
  onRegisterPeer,
  onVerifyPin,
  onRegisterConvsync,
  onCheckEntitled,
  onIssueChallenge,
  onVerifyFreshness,
  t,
}: HouseholdBodyProps) {
  const [offerId, setOfferId] = useState('')
  const [devices, setDevices] = useState('1')
  const [mintAccount, setMintAccount] = useState('')
  const [mintTiers, setMintTiers] = useState('trusted')
  const [redeemCode, setRedeemCode] = useState('')
  const [redeemAccount, setRedeemAccount] = useState('')
  const [redeemTier, setRedeemTier] = useState('trusted')
  const [redeemDevice, setRedeemDevice] = useState('')

  const [gPrincipal, setGPrincipal] = useState('')
  const [gKind, setGKind] = useState<'participant' | 'inspection'>('inspection')
  const [gPubKey, setGPubKey] = useState('')

  const [peerNodeId, setPeerNodeId] = useState('')
  const [peerAddr, setPeerAddr] = useState('')
  const [verifyNodeId, setVerifyNodeId] = useState('')
  const [verifyTailnetId, setVerifyTailnetId] = useState('')

  const [convId, setConvId] = useState('')
  const [convMembers, setConvMembers] = useState('')
  const [entitledConv, setEntitledConv] = useState('')
  const [freshActionId, setFreshActionId] = useState('')
  const [freshNonce, setFreshNonce] = useState('')
  const [freshRisk, setFreshRisk] = useState<'high' | 'medium' | 'medium_process' | 'above_chat'>('high')

  const status = data.status
  const conversations = data.guardian?.conversations ?? []
  const pins = data.pins?.pins ?? []

  return (
    <div className="flex-1 overflow-y-auto bg-bg-2 p-6" data-household-page>
      <div className="mx-auto max-w-6xl space-y-6">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h1 className="flex items-center gap-2 text-2xl font-bold text-text-0">
              <Users size={24} className="text-accent" />
              {t('Household, Guardian & Sync')}
            </h1>
            <p className="mt-1 text-sm text-text-2">
              {t('Single-user by default: household onboarding, optional minor-guardian controls, trusted links to your other computers, and checks that those computers are up to date, are only needed when you add more people or nodes.')}
            </p>
          </div>
          <button
            type="button"
            onClick={onRefresh}
            disabled={loading || busy}
            className="inline-flex items-center gap-2 rounded-lg border border-line bg-bg-1 px-3 py-2 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50"
            data-household-refresh
          >
            <RefreshCw size={15} className={loading ? 'animate-spin' : ''} />
            {t('Refresh')}
          </button>
        </div>

        <div className="rounded-xl border border-accent/30 bg-accent/5 px-4 py-3 text-xs text-text-1" data-single-user-notice>
          {t('Single-user installs work with zero household configuration. Guardian inspection slots and multi-node onboarding are completely optional.')}
        </div>

        {error && (
          <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-4 py-3 text-sm text-danger" data-household-error>
            {error}
          </div>
        )}
        {notice && (
          <div role="status" className="rounded-lg border border-success/40 bg-success/10 px-4 py-3 text-sm text-success" data-household-notice>
            {notice}
          </div>
        )}

        {status && (
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4 lg:grid-cols-6" data-household-summary>
            <StatCard label={t('Household')} value={status.household || t('Single-user')} sub={status.node_id} valueLabel={t('Household ID')} subLabel={t('Computer ID')} />
            <StatCard label={t('Trusted computers')} value={String(status.active_pins)} sub={`${status.registered_peers} ${t('peers set')}`} />
            <StatCard label={t('Onboard Offers')} value={String(status.onboard_offers)} sub={`${data.onboard?.used_hashes ?? 0} ${t('redeemed')}`} />
            <StatCard label={t('Guardian')} value={String(status.guardian_conversations)} sub={t('Admitted rooms')} />
            <StatCard label={t('Synced chats')} value={String(status.convsync_conversations)} sub={t('Encrypted rooms')} />
            <StatCard label={t('Recent checks')} value={String(status.fresh_nonces_tracked)} sub={t('Up-to-date checks')} />
          </div>
        )}

        <div role="tablist" aria-label={t('Household sections')} className="flex flex-wrap gap-2 border-b border-line pb-2">
          {TABS.map((item) => (
            <button
              key={item.id}
              type="button"
              role="tab"
              aria-selected={tab === item.id}
              onClick={() => onTab(item.id)}
              data-household-tab={item.id}
              className={`rounded-lg px-3 py-1.5 text-sm font-medium transition-colors ${
                tab === item.id ? 'bg-accent text-white' : 'bg-bg-1 text-text-1 hover:bg-bg-3 hover:text-text-0'
              }`}
            >
              {t(item.label)}
            </button>
          ))}
        </div>

        {tab === 'onboard' && (
          <section className="grid gap-4 lg:grid-cols-2" data-household-panel="onboard">
            <form
              className="rounded-xl border border-line bg-bg-1 p-4 space-y-3"
              onSubmit={(e) => {
                e.preventDefault()
                onMint({
                  offerId: offerId.trim(),
                  devices: Math.max(1, Number(devices) || 1),
                  account: mintAccount.trim(),
                  tiers: mintTiers.split(',').map((s) => s.trim()).filter(Boolean),
                })
              }}
            >
              <h2 className="flex items-center gap-2 text-sm font-semibold text-text-0">
                <Ticket size={16} className="text-accent" />
                {t('Make One-Time Setup Codes (Admin)')}
              </h2>
              <div className="grid gap-2 sm:grid-cols-2">
                <div>
                  <label htmlFor="onboard-offer-id" className="block text-xs text-text-2">{t('Name for this set of codes')}</label>
                  <input id="onboard-offer-id" type="text" value={offerId} onChange={(e) => setOfferId(e.target.value)} placeholder={t('A name for this offer')} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                </div>
                <div>
                  <label htmlFor="onboard-devices" className="block text-xs text-text-2">{t('Device Count')}</label>
                  <input id="onboard-devices" type="number" min={1} max={16} value={devices} onChange={(e) => setDevices(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                </div>
                <div>
                  <label htmlFor="onboard-account" className="block text-xs text-text-2">{t('Account (optional)')}</label>
                  <input id="onboard-account" type="text" value={mintAccount} onChange={(e) => setMintAccount(e.target.value)} placeholder={t('Who the codes are for (optional)')} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                </div>
                <div>
                  <label htmlFor="onboard-tiers" className="block text-xs text-text-2">{t('Which kinds of computers may join')}</label>
                  <div id="onboard-tiers" role="group" className="mt-1 flex flex-wrap gap-3" data-onboard-tiers>
                    {TIER_CHOICES.map((tier) => {
                      const chosen = mintTiers.split(',').map((s) => s.trim()).filter(Boolean)
                      return (
                        <label key={tier} className="flex items-center gap-1.5 text-xs text-text-0">
                          <input type="checkbox" checked={chosen.includes(tier)} data-onboard-tier={tier} onChange={(e) => {
                            const next = e.target.checked ? [...chosen.filter((c) => c !== tier), tier] : chosen.filter((c) => c !== tier)
                            setMintTiers(next.join(', '))
                          }} />
                          {tierLabel(tier)}
                        </label>
                      )
                    })}
                  </div>
                </div>
              </div>
              <button type="submit" disabled={busy || !offerId.trim()} className="rounded-lg bg-accent px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50" data-mint-codes>
                {t('Mint Codes')}
              </button>
              {minted && (
                <div className="rounded-lg border border-line bg-bg-2 p-3 text-xs space-y-1" data-minted-codes>
                  <div className="font-semibold text-text-0">{t('Minted Codes for')} {minted.offer_id}</div>
                  {minted.codes.map((code) => (
                    <div key={code} className="font-mono text-success">{code}</div>
                  ))}
                </div>
              )}
            </form>

            <form
              className="rounded-xl border border-line bg-bg-1 p-4 space-y-3"
              onSubmit={(e) => {
                e.preventDefault()
                onRedeem({
                  code: redeemCode.trim(),
                  account: redeemAccount.trim(),
                  tier: redeemTier.trim(),
                  device: redeemDevice.trim(),
                })
              }}
            >
              <h2 className="flex items-center gap-2 text-sm font-semibold text-text-0">
                <KeyRound size={16} className="text-accent" />
                {t('Redeem Onboarding Code')}
              </h2>
              <div className="grid gap-2 sm:grid-cols-2">
                <div className="sm:col-span-2">
                  <label htmlFor="redeem-code" className="block text-xs text-text-2">{t('One-Time Code')}</label>
                  <input id="redeem-code" type="text" value={redeemCode} onChange={(e) => setRedeemCode(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 font-mono text-xs text-text-0" />
                </div>
                <div>
                  <label htmlFor="redeem-account" className="block text-xs text-text-2">{t('Account (optional)')}</label>
                  <input id="redeem-account" type="text" value={redeemAccount} onChange={(e) => setRedeemAccount(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                </div>
                <div>
                  <label htmlFor="redeem-device" className="block text-xs text-text-2">{t('Device Name')}</label>
                  <input id="redeem-device" type="text" value={redeemDevice} onChange={(e) => setRedeemDevice(e.target.value)} placeholder={t('A name for this device')} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                </div>
                <div className="sm:col-span-2">
                  <label htmlFor="redeem-tier" className="block text-xs text-text-2">{t('Requested Tier')}</label>
                  <select id="redeem-tier" value={redeemTier} onChange={(e) => setRedeemTier(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0">
                    {TIER_CHOICES.map((tier) => <option key={tier} value={tier}>{tierLabel(tier)}</option>)}
                    {!TIER_CHOICES.includes(redeemTier) && <option value={redeemTier}>{tierLabel(redeemTier)}</option>}
                  </select>
                </div>
              </div>
              <button type="submit" disabled={busy || !redeemCode.trim()} className="rounded-lg bg-accent px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50" data-redeem-code>
                {t('Redeem Code')}
              </button>
              {redeemed && (
                <div className="rounded-lg border border-line bg-bg-2 p-3 text-xs text-text-1" data-redeemed-result>
                  {t('Redeemed')} <strong>{redeemed.offer_id}</strong> · {t('Account')}: {redeemed.account} · {t('Tier')}: {tierLabel(redeemed.tier)}
                </div>
              )}
            </form>
          </section>
        )}

        {tab === 'guardian' && (
          <section className="space-y-4" data-household-panel="guardian">
            <div className="rounded-xl border border-line bg-bg-1 p-4 space-y-3">
              <h2 className="flex items-center gap-2 text-sm font-semibold text-text-0">
                <Shield size={16} className="text-accent" />
                {t('Admitted Guardian Conversations (Optional)')}
              </h2>
              {conversations.length === 0 ? (
                <p className="text-xs text-text-2">{t('No minor-guardian conversations admitted. Single-user installs do not require any.')}</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-line uppercase text-text-2">
                      <tr>
                        <th className="py-2 pr-4">{t('Conversation')}</th>
                        <th className="py-2 pr-4">{t('Participants')}</th>
                        <th className="py-2 pr-4">{t('Slots')}</th>
                        <th className="py-2 pr-4">{t('Policy')}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line/60">
                      {conversations.map((c) => (
                        <tr key={c.conversation}>
                          <td className="py-2 pr-4 font-mono text-text-0">{c.conversation}</td>
                          <td className="py-2 pr-4 text-text-1">{c.participants.join(', ')}</td>
                          <td className="py-2 pr-4 text-text-1">{c.guardian_slots} / {c.slot_count}</td>
                          <td className="py-2 pr-4 font-mono text-text-2">{c.policy_ref || '—'}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <form
              className="rounded-xl border border-line bg-bg-1 p-4 space-y-3"
              onSubmit={(e) => {
                e.preventDefault()
                onRegisterGuardianKey({ principal: gPrincipal.trim(), kind: gKind, publicKey: gPubKey.trim() })
              }}
            >
              <h2 className="text-sm font-semibold text-text-0">{t('Register a Guardian or Participant Device Key (Admin)')}</h2>
              <p className="text-xs text-text-2">{t('Paste the public key shown by the guardian or participant on their own device. It is 64 letters and numbers (0-9 and a-f). It is safe to share: it is not a password and cannot unlock anything by itself. This page cannot create it for you, because the matching private key never leaves their device.')}</p>
              <div className="grid gap-3 sm:grid-cols-3">
                <div>
                  <label htmlFor="guardian-principal" className="block text-xs text-text-2">{t('Person or device name')}</label>
                  <input id="guardian-principal" type="text" value={gPrincipal} onChange={(e) => setGPrincipal(e.target.value)} placeholder="guardian-1" className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                </div>
                <div>
                  <label htmlFor="guardian-kind" className="block text-xs text-text-2">{t('Key Role')}</label>
                  <select id="guardian-kind" value={gKind} onChange={(e) => setGKind(e.target.value as 'participant' | 'inspection')} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0">
                    <option value="inspection">{t('Guardian inspection key')}</option>
                    <option value="participant">{t('Participant key')}</option>
                  </select>
                </div>
                <div>
                  <label htmlFor="guardian-pubkey" className="block text-xs text-text-2">{t('Their public key')}</label>
                  <input id="guardian-pubkey" type="text" value={gPubKey} onChange={(e) => setGPubKey(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 font-mono text-xs text-text-0" />
                </div>
              </div>
              <button type="submit" disabled={busy || !gPrincipal.trim() || !gPubKey.trim()} className="rounded-lg bg-accent px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50">
                {t('Store Key')}
              </button>
            </form>
          </section>
        )}

        {tab === 'nodelink' && (
          <section className="space-y-4" data-household-panel="nodelink">
            <div className="rounded-xl border border-line bg-bg-1 p-4 space-y-3">
              <h2 className="flex items-center gap-2 text-sm font-semibold text-text-0">
                <Link2 size={16} className="text-accent" />
                {t('Trusted computers linked to this household')}
              </h2>
              {pins.length === 0 ? (
                <p className="text-xs text-text-2">{t('No other computers have been linked yet.')}</p>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-line uppercase text-text-2">
                      <tr>
                        <th className="py-2 pr-4">{t('Node ID')}</th>
                        <th className="py-2 pr-4">{t('Tailnet ID')}</th>
                        <th className="py-2 pr-4">{t('Address')}</th>
                        <th className="py-2 pr-4">{t('Public Key')}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line/60">
                      {pins.map((p) => (
                        <tr key={p.node_id}>
                          <td className="py-2 pr-4 align-top max-w-[180px]">
                            {isLongId(p.node_id)
                              ? <IdValue label={t('Node ID')} value={p.node_id} className="font-mono text-text-0" attr="data-pin-node-id" />
                              : <span className="font-mono text-text-0">{p.node_id}</span>}
                          </td>
                          <td className="py-2 pr-4 align-top max-w-[180px]">
                            {p.tailnet_id && isLongId(p.tailnet_id)
                              ? <IdValue label={t('Tailnet ID')} value={p.tailnet_id} className="font-mono text-text-1" attr="data-pin-tailnet-id" />
                              : <span className="font-mono text-text-1">{p.tailnet_id || '—'}</span>}
                          </td>
                          <td className="py-2 pr-4 align-top font-mono text-text-1">{p.addr || '—'}</td>
                          <td className="py-2 pr-4 align-top max-w-[180px]">
                            {p.public_key && isLongId(p.public_key)
                              ? <IdValue label={t('Public Key')} value={p.public_key} className="font-mono text-text-2" attr="data-pin-pubkey" />
                              : <span className="font-mono text-text-2">{p.public_key ? p.public_key.slice(0, 16) + '…' : '—'}</span>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>

            <div className="grid gap-4 lg:grid-cols-2">
              <form
                className="rounded-xl border border-line bg-bg-1 p-4 space-y-3"
                onSubmit={(e) => {
                  e.preventDefault()
                  onRegisterPeer(peerNodeId.trim(), peerAddr.trim())
                }}
              >
                <h2 className="text-sm font-semibold text-text-0">{t('Register Peer Address (Admin)')}</h2>
                <div className="grid gap-2 sm:grid-cols-2">
                  <div>
                    <label htmlFor="peer-node-id" className="block text-xs text-text-2">{t('Computer ID')}</label>
                    <input id="peer-node-id" type="text" value={peerNodeId} onChange={(e) => setPeerNodeId(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                  </div>
                  <div>
                    <label htmlFor="peer-addr" className="block text-xs text-text-2">{t('Peer Address')}</label>
                    <input id="peer-addr" type="text" value={peerAddr} onChange={(e) => setPeerAddr(e.target.value)} placeholder="127.0.0.1:9443" className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 font-mono text-xs text-text-0" />
                  </div>
                </div>
                <button type="submit" disabled={busy || !peerNodeId.trim() || !peerAddr.trim()} className="rounded-lg bg-accent px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50">
                  {t('Save Peer')}
                </button>
              </form>

              <form
                className="rounded-xl border border-line bg-bg-1 p-4 space-y-3"
                onSubmit={(e) => {
                  e.preventDefault()
                  onVerifyPin(verifyNodeId.trim(), verifyTailnetId.trim())
                }}
              >
                <h2 className="text-sm font-semibold text-text-0">{t('Verify Node Pin')}</h2>
                <div className="grid gap-2 sm:grid-cols-2">
                  <div>
                    <label htmlFor="verify-node-id" className="block text-xs text-text-2">{t('Node ID')}</label>
                    <input id="verify-node-id" type="text" value={verifyNodeId} onChange={(e) => setVerifyNodeId(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                  </div>
                  <div>
                    <label htmlFor="verify-tailnet-id" className="block text-xs text-text-2">{t('Tailnet ID')}</label>
                    <input id="verify-tailnet-id" type="text" value={verifyTailnetId} onChange={(e) => setVerifyTailnetId(e.target.value)} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                  </div>
                </div>
                <button type="submit" disabled={busy || !verifyNodeId.trim() || !verifyTailnetId.trim()} className="rounded-lg border border-line bg-bg-2 px-4 py-1.5 text-xs font-semibold text-text-0 hover:bg-bg-3 disabled:opacity-50">
                  {t('Verify Pin')}
                </button>
                {pinVerify && (
                  <div className="rounded-lg border border-success/40 bg-success/10 px-3 py-2 text-xs text-success" data-pin-verified>
                    {t('Verified pin for')} {pinVerify.node_id} ({pinVerify.tailnet_id})
                  </div>
                )}
              </form>
            </div>
          </section>
        )}

        {tab === 'sync' && (
          <section className="grid gap-4 lg:grid-cols-2" data-household-panel="sync">
            <div className="rounded-xl border border-line bg-bg-1 p-4 space-y-4">
              <h2 className="text-sm font-semibold text-text-0">{t('Encrypted chat sync between computers')}</h2>
              <form
                className="space-y-2"
                onSubmit={(e) => {
                  e.preventDefault()
                  onRegisterConvsync(convId.trim(), convMembers.split(',').map((s) => s.trim()).filter(Boolean))
                }}
              >
                <div>
                  <label htmlFor="convsync-id" className="block text-xs text-text-2">{t('Conversation ID')}</label>
                  <input id="convsync-id" type="text" value={convId} onChange={(e) => setConvId(e.target.value)} placeholder="conv-1" className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                </div>
                <div>
                  <label htmlFor="convsync-members" className="block text-xs text-text-2">{t('Participants (comma-separated)')}</label>
                  <input id="convsync-members" type="text" value={convMembers} onChange={(e) => setConvMembers(e.target.value)} placeholder="owner-1, member-2" className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                </div>
                <button type="submit" disabled={busy || !convId.trim() || !convMembers.trim()} className="rounded-lg bg-accent px-4 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50">
                  {t('Register Conversation')}
                </button>
              </form>

              <form
                className="space-y-2 border-t border-line pt-3"
                onSubmit={(e) => {
                  e.preventDefault()
                  onCheckEntitled(entitledConv.trim())
                }}
              >
                <label htmlFor="convsync-entitled-id" className="block text-xs text-text-2">{t('See which computers may read a synced chat')}</label>
                <div className="flex gap-2">
                  <input id="convsync-entitled-id" type="text" value={entitledConv} onChange={(e) => setEntitledConv(e.target.value)} placeholder="conv-1" className="flex-1 rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                  <button type="submit" disabled={busy || !entitledConv.trim()} className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs font-semibold text-text-0 hover:bg-bg-3 disabled:opacity-50">
                    {t('Check')}
                  </button>
                </div>
                {entitled && (
                  <div className="rounded-lg bg-bg-2 p-2.5 text-xs text-text-1" data-convsync-entitled>
                    {t('Entitled')}: {entitled.entitled.length > 0 ? entitled.entitled.join(', ') : t('None')}
                  </div>
                )}
              </form>
            </div>

            <div className="rounded-xl border border-line bg-bg-1 p-4 space-y-4">
              <h2 className="text-sm font-semibold text-text-0">{t('Check that linked computers are up to date')}</h2>
              <form
                className="space-y-2"
                onSubmit={(e) => {
                  e.preventDefault()
                  onIssueChallenge(freshActionId.trim())
                }}
              >
                <label htmlFor="fresh-action-id" className="block text-xs text-text-2">{t('Action ID')}</label>
                <div className="flex gap-2">
                  <input id="fresh-action-id" type="text" value={freshActionId} onChange={(e) => setFreshActionId(e.target.value)} placeholder="action-1" className="flex-1 rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0" />
                  <button type="submit" disabled={busy || !freshActionId.trim()} className="rounded-lg bg-accent px-3 py-1.5 text-xs font-semibold text-white hover:opacity-90 disabled:opacity-50">
                    {t('Get a one-time check code')}
                  </button>
                </div>
                {challenge && (
                  <div className="rounded-lg bg-bg-2 p-2.5 font-mono text-xs text-success" data-fresh-challenge>
                    {challenge.action_id}: {challenge.nonce}
                  </div>
                )}
              </form>

              <form
                className="space-y-2 border-t border-line pt-3"
                onSubmit={(e) => {
                  e.preventDefault()
                  onVerifyFreshness({
                    actionId: freshActionId.trim(),
                    nonce: (freshNonce || challenge?.nonce || '').trim(),
                    risk: freshRisk,
                  })
                }}
              >
                <div className="grid gap-2 sm:grid-cols-2">
                  <div>
                    <label htmlFor="fresh-nonce" className="block text-xs text-text-2">{t('One-time check code')}</label>
                    <input id="fresh-nonce" type="text" value={freshNonce || challenge?.nonce || ''} onChange={(e) => setFreshNonce(e.target.value)} placeholder={challenge?.nonce ? t('Filled in from the code above') : t('Get a code first')} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 font-mono text-xs text-text-0" />
                  </div>
                  <div>
                    <label htmlFor="fresh-risk" className="block text-xs text-text-2">{t('Risk Level')}</label>
                    <select id="fresh-risk" value={freshRisk} onChange={(e) => setFreshRisk(e.target.value as 'high' | 'medium' | 'medium_process' | 'above_chat')} className="mt-1 w-full rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0">
                      <option value="high">{t('High risk')}</option>
                      <option value="medium">{t('Medium risk')}</option>
                      <option value="medium_process">{t('Medium risk process')}</option>
                      <option value="above_chat">{t('Above chat level')}</option>
                    </select>
                  </div>
                </div>
                <button type="submit" disabled={busy || !freshActionId.trim() || !(freshNonce || challenge?.nonce || '').trim()} className="rounded-lg border border-line bg-bg-2 px-4 py-1.5 text-xs font-semibold text-text-0 hover:bg-bg-3 disabled:opacity-50">
                  {t('Check the code is still valid')}
                </button>
                {freshResult && (
                  <div className="rounded-lg bg-bg-2 p-2.5 text-xs text-text-1" data-fresh-result>
                    {freshResult.ok ? t('Fresh') : t('Stale')} · {readableMessage(freshResult.reason)} ({t('computers needed to agree')}: {freshResult.quorum_size})
                  </div>
                )}
              </form>
            </div>
          </section>
        )}
      </div>
    </div>
  )
}

const TIER_CHOICES = ['trusted', 'shared', 'personal']

/** Display label for a device tier code. The code sent to the server is unchanged. */
function tierLabel(tier: string): string {
  const labels: Record<string, string> = { trusted: 'Trusted', shared: 'Shared', personal: 'Personal' }
  return labels[tier] ? t(labels[tier]) : readableValue(tier)
}

function isLongId(value: string | undefined): boolean {
  return !!value && /^[0-9a-f]{16,}$/i.test(value)
}

/** A long identifier shown in full when asked, with a copy button. The label stays visible. */
function IdValue({ label, value, className, attr }: { label: string; value: string; className: string; attr: string }) {
  const [full, setFull] = useState(false)
  const [copied, setCopied] = useState(false)
  const copy = () => {
    void navigator.clipboard?.writeText(value).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 1500)
    }, () => setCopied(false))
  }
  return (
    <div className="mt-1" {...{ [attr]: value }}>
      <div className={className + (full ? ' break-all' : ' truncate')} title={value} data-id-text>{value}</div>
      <div className="mt-0.5 flex flex-wrap gap-2 text-[11px]">
        <button type="button" className="text-accent hover:underline" aria-expanded={full} onClick={() => setFull((v) => !v)} data-id-toggle>
          {full ? t('Show less') : t('Show full')}
        </button>
        <button type="button" className="text-accent hover:underline" onClick={copy} aria-label={t('Copy {label}', { label })} data-id-copy>
          {copied ? t('Copied') : t('Copy')}
        </button>
      </div>
    </div>
  )
}

function StatCard({ label, value, sub, valueLabel, subLabel }: { label: string; value: string; sub?: string; valueLabel?: string; subLabel?: string }) {
  return (
    <div className="rounded-xl border border-line bg-bg-1 p-3">
      <div className="text-[11px] font-semibold uppercase tracking-wide text-text-2">{label}</div>
      {valueLabel && isLongId(value)
        ? <><div className="mt-1 text-[11px] text-text-2">{valueLabel}</div><IdValue label={valueLabel} value={value} className="text-sm font-bold text-text-0 font-mono" attr="data-household-id" /></>
        : <div className="mt-1 truncate text-lg font-bold text-text-0">{value}</div>}
      {sub && (subLabel && isLongId(sub)
        ? <><div className="mt-1 text-[11px] text-text-2">{subLabel}</div><IdValue label={subLabel} value={sub} className="text-xs text-text-2 font-mono" attr="data-node-id" /></>
        : <div className="mt-0.5 break-words text-xs text-text-2">{sub}</div>)}
    </div>
  )
}

export default function HouseholdPage() {
  const t = useT()
  const [tab, setTab] = useState<HouseholdTab>('onboard')
  const [data, setData] = useState<HouseholdViewData>({ status: null, onboard: null, guardian: null, pins: null })
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [minted, setMinted] = useState<OnboardMintResponse | null>(null)
  const [redeemed, setRedeemed] = useState<OnboardRedeemResponse | null>(null)
  const [pinVerify, setPinVerify] = useState<NodelinkVerifyPinResponse | null>(null)
  const [entitled, setEntitled] = useState<ConvsyncEntitledResponse | null>(null)
  const [challenge, setChallenge] = useState<FreshChallengeResponse | null>(null)
  const [freshResult, setFreshResult] = useState<FreshVerifyResponse | null>(null)

  const refresh = useCallback(async () => {
    setLoading(true)
    setError(null)
    try {
      const [status, onboard, guardian, pins] = await Promise.all([
        fetchHouseholdStatus(),
        fetchOnboardStatus(),
        fetchGuardianConversations(),
        fetchNodelinkPins(),
      ])
      setData({ status, onboard, guardian, pins })
    } catch (err) {
      setError(err instanceof Error ? err.message : t('Failed to load household data'))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const runAction = async (fn: () => Promise<void>, okMsg: string) => {
    setBusy(true)
    setError(null)
    setNotice(null)
    try {
      await fn()
      setNotice(okMsg)
      await refresh()
    } catch (err) {
      setError(err instanceof Error ? err.message : t('Action failed'))
    } finally {
      setBusy(false)
    }
  }

  const companionGuild = useStore((s) => Object.keys(s.guilds)[0] ?? '')

  return (
    <>
    <HouseholdPageBody
      tab={tab}
      onTab={setTab}
      data={data}
      loading={loading}
      busy={busy}
      error={error}
      notice={notice}
      minted={minted}
      redeemed={redeemed}
      pinVerify={pinVerify}
      entitled={entitled}
      challenge={challenge}
      freshResult={freshResult}
      onRefresh={() => void refresh()}
      onMint={(req) =>
        void runAction(async () => {
          const res = await mintOnboardCodes({
            offer_id: req.offerId,
            devices: req.devices,
            account: req.account || undefined,
            allowed_tiers: req.tiers.length > 0 ? req.tiers : undefined,
          })
          setMinted(res)
        }, t('Onboarding codes minted.'))
      }
      onRedeem={(req) =>
        void runAction(async () => {
          const res = await redeemOnboardCode({
            code: req.code,
            account: req.account || undefined,
            tier: req.tier || undefined,
            device: req.device || undefined,
          })
          setRedeemed(res)
        }, t('Onboarding code redeemed.'))
      }
      onRegisterGuardianKey={(req) =>
        void runAction(async () => {
          await registerGuardianKey({ principal: req.principal, kind: req.kind, public_key: req.publicKey })
        }, t('Guardian key stored.'))
      }
      onRegisterPeer={(nodeId, addr) =>
        void runAction(async () => {
          await registerNodelinkPeer({ node_id: nodeId, addr })
        }, t('Peer address saved.'))
      }
      onVerifyPin={(nodeId, tailnetId) =>
        void runAction(async () => {
          const res = await verifyNodelinkPin({ node_id: nodeId, tailnet_id: tailnetId })
          setPinVerify(res)
        }, t('Node pin verified.'))
      }
      onRegisterConvsync={(id, participants) =>
        void runAction(async () => {
          const res = await registerConvsyncConversation({ id, participants })
          setEntitled(res)
        }, t('Conversation registered for sync.'))
      }
      onCheckEntitled={(conversation) =>
        void runAction(async () => {
          const res = await checkConvsyncEntitled(conversation)
          setEntitled(res)
        }, t('Entitlement checked.'))
      }
      onIssueChallenge={(actionId) =>
        void runAction(async () => {
          const res = await issueFreshChallenge(actionId)
          setChallenge(res)
        }, t('Freshness nonce issued.'))
      }
      onVerifyFreshness={(req) =>
        void runAction(async () => {
          const res = await verifyFreshness({ action_id: req.actionId, nonce: req.nonce, risk: req.risk })
          setFreshResult(res)
        }, t('Freshness verified.'))
      }
      t={t}
    />
    {companionGuild && <KidsCompanionPanel guildId={companionGuild} />}
    </>
  )
}
