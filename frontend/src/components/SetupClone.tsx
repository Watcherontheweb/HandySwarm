import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { modelButton, modelPrimaryButton } from '../lib/modelDownloadsApi'

interface CloneItem {
  id: string
  app: string
  kind: string
  title: string
  detail?: string
  import_does: string
  checked: boolean
  files: string[]
  models?: string[]
}

interface CloneGroup { app: string; items: CloneItem[] }

interface ScanView {
  scan_id: string
  apps: CloneGroup[]
  files_read: string[]
  count: number
  filter_app?: string
  pending?: boolean
}

interface ImportRecord {
  id: string
  undone?: boolean
  summary?: string[]
}

const msg = (e: unknown) => e instanceof Error ? e.message : String(e)

export const SETUP_CLONE_OPEN = 'handyswarm:setup-clone-open'

export function openSetupCloneReview(): void {
  window.dispatchEvent(new Event(SETUP_CLONE_OPEN))
}

/** Review screen: "We found your AI setup". */
export function SetupCloneReview({ scan, onClose, onImported }: { scan: ScanView; onClose: () => void; onImported?: () => void }) {
  const t = useT()
  const [checked, setChecked] = useState<Record<string, boolean>>(() => {
    const c: Record<string, boolean> = {}
    for (const g of scan.apps ?? []) for (const it of g.items ?? []) c[it.id] = it.checked
    return c
  })
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [summary, setSummary] = useState<string[] | null>(null)
  const [importId, setImportId] = useState('')
  const [undone, setUndone] = useState('')
  const [showFiles, setShowFiles] = useState(false)

  const doImport = async () => {
    setBusy(true)
    setError('')
    try {
      const ids = Object.keys(checked).filter((k) => checked[k])
      const r = await api.post<{ import: ImportRecord; summary: string[] }>('/setup-clone/import', { scan_id: scan.scan_id, ids })
      setSummary(r.summary ?? [])
      setImportId(r['import']?.id ?? '')
      onImported?.()
    } catch (e) {
      setError(msg(e))
    } finally {
      setBusy(false)
    }
  }

  const undo = async () => {
    setBusy(true)
    setError('')
    try {
      const r = await api.post<{ message: string }>('/setup-clone/undo', { import_id: importId })
      setUndone(r.message)
    } catch (e) {
      setError(msg(e))
    } finally {
      setBusy(false)
    }
  }

  if (summary) {
    return (
      <section className="rounded-xl border border-line bg-bg-1 p-4 space-y-3" data-setup-clone-summary>
        <h2 className="text-base font-semibold text-text-0">{t('Import finished')}</h2>
        <ul className="list-disc pl-5 text-sm text-text-1 space-y-1">
          {summary.map((line, i) => <li key={i}>{line}</li>)}
        </ul>
        <p className="text-sm text-text-2">{t('Your other AI apps and their files were not changed.')}</p>
        {undone && <p role="status" className="text-sm text-text-1" data-setup-clone-undone>{undone}</p>}
        {error && <p role="alert" className="text-sm text-danger">{error}</p>}
        <div className="flex flex-wrap gap-2">
          {!undone && <button type="button" className={modelButton} disabled={busy} onClick={() => void undo()} data-setup-clone-undo>{t('Undo import')}</button>}
          <button type="button" className={modelPrimaryButton} onClick={onClose} data-setup-clone-done>{t('Done')}</button>
        </div>
      </section>
    )
  }

  const empty = !scan.apps || scan.apps.length === 0
  return (
    <section className="rounded-xl border border-line bg-bg-1 p-4 space-y-3" data-setup-clone-review>
      <h2 className="text-base font-semibold text-text-0">{t('We found your AI setup')}</h2>
      {scan.filter_app && <p className="text-sm text-text-2">{t('Showing what was found for {app}.', { app: scan.filter_app })}</p>}
      {empty ? (
        <p className="text-sm text-text-1" data-setup-clone-empty>{t('No other AI apps or saved setups were found on this computer.')}</p>
      ) : (
        <p className="text-sm text-text-2">{t('Tick what you want to bring into HandySwarm. Nothing is copied until you choose Import, and your other apps are not changed.')}</p>
      )}
      {(scan.apps ?? []).map((g) => (
        <div key={g.app} className="rounded-lg border border-line p-3 space-y-2" data-setup-clone-app={g.app}>
          <h3 className="text-sm font-semibold text-text-0">{g.app}</h3>
          {(g.items ?? []).map((it) => (
            <label key={it.id} className="flex items-start gap-2 text-sm text-text-1" data-setup-clone-item={it.id} data-setup-clone-kind={it.kind}>
              <input type="checkbox" className="mt-1" checked={!!checked[it.id]} onChange={(e) => setChecked({ ...checked, [it.id]: e.target.checked })} />
              <span>
                <span className="font-medium text-text-0">{it.title}</span>
                {it.detail && <span className="block text-text-2">{it.detail}</span>}
                <span className="block text-text-2">{it.import_does}</span>
              </span>
            </label>
          ))}
        </div>
      ))}
      <div>
        <button type="button" className="text-sm text-accent hover:underline" onClick={() => setShowFiles(!showFiles)} data-setup-clone-files-toggle>
          {showFiles ? t('Hide the files that were read') : t('Show the files that were read')}
        </button>
        {showFiles && (
          <ul className="mt-1 text-xs text-text-2 break-all" data-setup-clone-files>
            {(scan.files_read ?? []).map((f) => <li key={f}>{f}</li>)}
            {(scan.files_read ?? []).length === 0 && <li>{t('No files were read.')}</li>}
          </ul>
        )}
      </div>
      {error && <p role="alert" className="text-sm text-danger">{error}</p>}
      <div className="flex flex-wrap gap-2">
        {!empty && <button type="button" className={modelPrimaryButton} disabled={busy} onClick={() => void doImport()} data-setup-clone-import>{busy ? t('Importing…') : t('Import selected')}</button>}
        <button type="button" className={modelButton} disabled={busy} onClick={onClose} data-setup-clone-cancel>{t('Cancel')}</button>
      </div>
    </section>
  )
}

type FirstRun = 'loading' | 'ask' | 'offer' | 'done'

/**
 * Entry points for "Bring my AI setup".
 * tour: one-time first-run question in the tour's model step.
 * page: quiet button on the Models page.
 */
export default function SetupCloneEntry({ place }: { place: 'tour' | 'page' }) {
  const t = useT()
  const [first, setFirst] = useState<FirstRun>('loading')
  const [scan, setScan] = useState<ScanView | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [lastImport, setLastImport] = useState<ImportRecord | null>(null)

  const loadImports = () => {
    api.get<{ imports: ImportRecord[] }>('/setup-clone/imports').then((r) => {
      const list = (r.imports ?? []).filter((x) => !x.undone)
      setLastImport(list.length ? list[list.length - 1] : null)
    }).catch(() => {})
  }

  useEffect(() => {
    if (place === 'tour') {
      api.get<{ answered: boolean }>('/setup-clone/status').then((r) => setFirst(r.answered ? 'done' : 'ask')).catch(() => setFirst('done'))
    } else {
      setFirst('done')
      loadImports()
    }
    const onOpen = () => {
      if (place !== 'page') return
      api.get<ScanView>('/setup-clone/pending-review').then((r) => { if (r.pending) setScan(r) }).catch(() => {})
    }
    window.addEventListener(SETUP_CLONE_OPEN, onOpen)
    onOpen()
    return () => window.removeEventListener(SETUP_CLONE_OPEN, onOpen)
  }, [place])

  const answer = async (a: 'no' | 'skip' | 'cloned') => {
    try { await api.post('/setup-clone/answer', { answer: a }) } catch { /* the question simply stays away next time if saving failed */ }
    setFirst('done')
  }

  const startScan = async () => {
    setBusy(true)
    setError('')
    try {
      const r = await api.post<ScanView>('/setup-clone/scan', { consent: true })
      if (place === 'tour') {
        try { await api.post('/setup-clone/answer', { answer: 'cloned' }) } catch { /* shown again only if saving failed */ }
        setFirst('done')
      }
      setScan(r)
    } catch (e) {
      setError(msg(e))
    } finally {
      setBusy(false)
    }
  }

  const undoLast = async () => {
    if (!lastImport) return
    setBusy(true)
    try {
      await api.post('/setup-clone/undo', { import_id: lastImport.id })
      loadImports()
    } catch (e) {
      setError(msg(e))
    } finally {
      setBusy(false)
    }
  }

  if (scan) {
    return <SetupCloneReview scan={scan} onClose={() => { setScan(null); if (place === 'tour' && first !== 'done') void answer('cloned'); if (place === 'page') loadImports() }} onImported={loadImports} />
  }

  if (place === 'tour') {
    if (first === 'ask') {
      return (
        <div className="rounded-lg border border-line bg-bg-2 p-3 space-y-2" data-setup-clone-ask>
          <p className="text-sm font-medium text-text-0">{t('Do you already use AI?')}</p>
          <div className="flex flex-wrap gap-2">
            <button type="button" className={modelPrimaryButton} onClick={() => setFirst('offer')} data-setup-clone-yes>{t('Yes')}</button>
            <button type="button" className={modelButton} onClick={() => void answer('no')} data-setup-clone-no>{t('No')}</button>
          </div>
        </div>
      )
    }
    if (first === 'offer') {
      return (
        <div className="rounded-lg border border-line bg-bg-2 p-3 space-y-2" data-setup-clone-offer>
          <p className="text-sm font-medium text-text-0">{t('Would you like us to scan this computer for your AI setup and try to clone it into HandySwarm?')}</p>
          <p className="text-xs text-text-2">{t('HandySwarm only looks at AI apps on this computer, changes nothing in them, and shows you what it found before copying anything.')}</p>
          {error && <p role="alert" className="text-sm text-danger">{error}</p>}
          <div className="flex flex-wrap gap-2">
            <button type="button" className={modelPrimaryButton} disabled={busy} onClick={() => void startScan()} data-setup-clone-scan>{t('Scan and clone')}</button>
            <button type="button" className={modelButton} disabled={busy} onClick={() => void answer('skip')} data-setup-clone-skip>{t('Skip')}</button>
          </div>
        </div>
      )
    }
    return null
  }

  return (
    <div className="flex flex-wrap items-center gap-2" data-setup-clone-page>
      <button type="button" className={modelButton} disabled={busy} onClick={() => void startScan()} data-setup-clone-bring>{t('Bring my AI setup')}</button>
      {lastImport && <button type="button" className={modelButton} disabled={busy} onClick={() => void undoLast()} data-setup-clone-undo-last>{t('Undo import')}</button>}
      {error && <p role="alert" className="text-sm text-danger">{error}</p>}
    </div>
  )
}
