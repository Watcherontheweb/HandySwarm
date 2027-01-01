import { Check, Laptop, Plus, RefreshCw, ShieldCheck, Wifi, X } from '../lib/icons'
import { useCallback, useEffect, useState } from 'react'
import { useT } from '../lib/i18n'
import {
  fetchLanDiscovery,
  pairLanComputer,
  rotateLanPairCode,
  type LanDiscoveryResponse,
} from '../lib/nodeSwarmOverviewApi'

export default function AddComputerModal({
  onClose,
  onPaired,
  initialAddr = '',
  initialName = '',
}: {
  onClose: () => void
  onPaired?: () => void
  initialAddr?: string
  initialName?: string
}) {
  const t = useT()
  const [info, setInfo] = useState<LanDiscoveryResponse | null>(null)
  const [loading, setLoading] = useState(true)
  const [selectedAddr, setSelectedAddr] = useState(initialAddr)
  const [selectedName, setSelectedName] = useState(initialName)
  const [manualAddr, setManualAddr] = useState(initialAddr)
  const [pairCode, setPairCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [success, setSuccess] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const res = await fetchLanDiscovery()
      setInfo(res)
    } catch {
      // Non-fatal in mock or headless-offline state
    } finally {
      setLoading(false)
    }
  }, [])

  useEffect(() => {
    const close = () => onClose()
    window.addEventListener('handyswarm:tour-stage', close)
    return () => window.removeEventListener('handyswarm:tour-stage', close)
  }, [onClose])

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return
      event.stopPropagation()
      onClose()
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [onClose])

  useEffect(() => {
    void load()
    const id = window.setInterval(() => { void load() }, 5000)
    return () => window.clearInterval(id)
  }, [load])

  const submitPair = async (addr: string) => {
    const cleanAddr = addr.trim()
    const cleanCode = pairCode.trim().toUpperCase()
    if (!cleanAddr || cleanCode.length < 6) {
      setError(t('Enter the 6-character pairing code shown on that computer.'))
      return
    }
    setBusy(true)
    setError(null)
    setSuccess(null)
    try {
      const res = await pairLanComputer(cleanAddr, cleanCode)
      setSuccess(t('Paired with') + ' ' + res.peer.display_name + '!')
      setPairCode('')
      setSelectedAddr('')
      setSelectedName('')
      await load()
      onPaired?.()
    } catch (e) {
      setError(e instanceof Error ? e.message : t('Pairing failed. Check the address and pairing code.'))
    } finally {
      setBusy(false)
    }
  }

  const handleRotate = async () => {
    try {
      const res = await rotateLanPairCode()
      setInfo((prev) => prev ? { ...prev, local: { ...prev.local, pair_code: res.pair_code } } : prev)
    } catch {
      // ignore
    }
  }

  const nearbyUnpaired = (info?.discovered ?? []).filter((d) => !d.paired)

  return (
    <div className="fixed inset-0 z-[200] flex items-center justify-center bg-black/60 p-4" data-add-computer-modal>
      <div className="w-full max-w-xl rounded-2xl border border-line bg-bg-1 shadow-2xl overflow-hidden">
        <div className="flex items-center justify-between border-b border-line px-5 py-4">
          <div className="flex items-center gap-2.5">
            <Laptop size={20} className="text-text-0" />
            <h2 className="text-lg font-bold text-text-0">{t('Add a Computer')}</h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t('Close')}
            className="rounded-lg p-1.5 text-text-2 hover:bg-bg-3 hover:text-text-0"
          >
            <X size={18} />
          </button>
        </div>

        <div className="max-h-[80vh] overflow-y-auto p-5 space-y-5">
          {error && (
            <div role="alert" className="rounded-lg border border-danger/40 bg-danger/10 px-3.5 py-2.5 text-sm text-danger">
              {error}
            </div>
          )}
          {success && (
            <div role="status" className="flex items-center gap-2 rounded-lg border border-success/40 bg-success/10 px-3.5 py-2.5 text-sm text-success">
              <Check size={16} />
              {success}
            </div>
          )}

          <div className="rounded-xl border border-line bg-bg-2 p-4 space-y-2">
            <div className="text-xs font-bold uppercase tracking-wider text-text-2">{t('How it works')}</div>
            <ol className="list-decimal list-inside space-y-1 text-sm text-text-1">
              <li>{t('Install HandySwarm on the other computer on your Wi-Fi or home network.')}</li>
              <li>{t('Click "Confirm & Pair" below (or enter its local address & pairing code).')}</li>
              <li>{t('After pairing, turn on work sharing and model visibility for that computer on its Swarm page before sending jobs there.')}</li>
            </ol>
          </div>

          {info?.local && (
            <div className="rounded-xl border border-line bg-bg-2 p-4 flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="text-xs font-semibold uppercase tracking-wide text-text-2">{t("This computer's pairing code")}</div>
                <div className="mt-1 flex items-center gap-2">
                  <span className="font-mono text-xl font-bold tracking-[0.2em] text-text-0" data-local-pair-code>
                    {info.local.pair_code}
                  </span>
                  <span className="text-xs text-text-2">
                    ({info.local.display_name}{info.local.lan_addrs?.[0] ? ' · ' + info.local.lan_addrs[0] : ''})
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => void handleRotate()}
                className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-bg-1 px-2.5 py-1.5 text-xs font-medium text-text-1 hover:bg-bg-3"
              >
                <RefreshCw size={13} />
                {t('New code')}
              </button>
            </div>
          )}

          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2 text-sm font-semibold text-text-0">
                <Wifi size={15} className="text-text-2" />
                {t('Nearby computers on your network')}
              </div>
              <button
                type="button"
                onClick={() => void load()}
                className="text-xs text-text-2 hover:text-text-0 inline-flex items-center gap-1"
              >
                <RefreshCw size={12} className={loading ? 'animate-spin' : ''} />
                {t('Scan')}
              </button>
            </div>

            {nearbyUnpaired.length === 0 ? (
              <div className="rounded-xl border border-dashed border-line bg-bg-2/60 p-4 text-center text-xs text-text-2">
                {t('Listening for HandySwarm computers on your local network… Make sure HandySwarm is open on the other computer, or use the manual option below.')}
              </div>
            ) : (
              <div className="space-y-2">
                {nearbyUnpaired.map((d) => (
                  <div key={d.node_id} className="rounded-xl border border-line bg-bg-2 p-3 flex flex-wrap items-center justify-between gap-3">
                    <div>
                      <div className="font-semibold text-sm text-text-0">{d.display_name}</div>
                      <div className="text-xs text-text-2 font-mono">{d.addr}</div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedAddr(d.addr)
                        setSelectedName(d.display_name)
                        setManualAddr(d.addr)
                        setError(null)
                      }}
                      className="inline-flex items-center gap-1.5 rounded-lg bg-text-0 px-3 py-1.5 text-xs font-semibold text-bg-0 hover:opacity-90"
                    >
                      <Plus size={14} />
                      {t('Pair')}
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-xl border border-line bg-bg-2 p-4 space-y-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-text-0">
              <ShieldCheck size={15} className="text-text-2" />
              {selectedName ? (t('Pair with') + ' ' + selectedName) : t('Connect by local address & pairing code')}
            </div>
            <div className="grid gap-2.5 sm:grid-cols-2">
              <input
                type="text"
                value={manualAddr}
                onChange={(e) => { setManualAddr(e.target.value); setSelectedAddr(e.target.value) }}
                placeholder={t('Local address of the other computer')}
                className="input text-sm"
                data-pair-addr-input
              />
              <input
                type="text"
                value={pairCode}
                onChange={(e) => setPairCode(e.target.value.toUpperCase())}
                placeholder={t('6-char pairing code')}
                maxLength={7}
                className="input text-sm font-mono uppercase tracking-widest"
                data-pair-code-input
              />
            </div>
            <div className="flex justify-end">
              <button
                type="button"
                disabled={busy}
                onClick={() => void submitPair(selectedAddr || manualAddr)}
                className="inline-flex items-center gap-1.5 rounded-lg bg-text-0 px-4 py-2 text-sm font-semibold text-bg-0 hover:opacity-90 disabled:opacity-50"
                data-pair-submit-btn
              >
                <Check size={15} />
                {busy ? t('Pairing…') : t('Confirm & Pair')}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
