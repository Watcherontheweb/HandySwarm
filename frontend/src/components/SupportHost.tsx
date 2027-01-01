import { useCallback, useEffect, useRef, useState, type ReactNode, type KeyboardEvent } from 'react'
import { createPortal } from 'react-dom'
import { api, BACKEND } from '../lib/api'
import { STORAGE_PREFIX } from '../lib/brand'
import { useT } from '../lib/i18n'
import { useStore } from '../store'
import { captureAppWindow } from '../lib/appScreenshot'
import { captureSupportContext, type SupportContext } from '../lib/supportContext'
import SupportFollowups from './SupportFollowups'
import { clearLogRecording, recordDetailedAppLog, recordingState, startLogRecording, stopLogRecording, useRecording } from '../lib/supportRecording'
import {
  appLog, setRecordingListener, base64Blob, browserGPU, BUILD_VERSION, CODE_URL, downloadBlob, openCodePage, openSupport,
  shouldShowAlphaWarning, SUPPORT_OPEN, type BugReport, type FollowupAnswer, type SupportDetails, type ReportType, type SupportView,
} from '../lib/support'

const primary = 'rounded-lg bg-accent px-4 py-2 text-sm font-semibold text-white hover:brightness-110 disabled:opacity-50'
const secondary = 'rounded-lg border border-line bg-bg-3 px-4 py-2 text-sm font-semibold text-text-0 hover:border-text-0 disabled:opacity-50'
const field = 'mt-1 block w-full rounded-lg border border-line bg-bg-0 px-3 py-2 text-sm text-text-0'
const errorText = (e: unknown) => e instanceof Error ? e.message : String(e)

function Dialog({ title, onClose, children, kind, wide = false, layer = 20010 }: {
  title: ReactNode
  onClose?: () => void
  children: ReactNode
  kind: string
  wide?: boolean
  layer?: number
}) {
  const ref = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const previous = document.activeElement instanceof HTMLElement ? document.activeElement : null
    const target = ref.current?.querySelector<HTMLElement>('[data-autofocus]') ?? ref.current?.querySelector<HTMLElement>('textarea, button, a[href]')
    target?.focus()
    return () => { if (previous?.isConnected) previous.focus() }
  }, [])
  const keyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    e.stopPropagation()
    if (e.key === 'Escape') {
      e.preventDefault()
      onClose?.()
      return
    }
    if (e.key !== 'Tab') return
    const items = Array.from(ref.current?.querySelectorAll<HTMLElement>('button:not(:disabled), a[href], input:not(:disabled), textarea:not(:disabled), select:not(:disabled), [tabindex="0"]') ?? [])
      .filter((el) => el.getClientRects().length > 0)
    if (items.length === 0) return
    const first = items[0], last = items[items.length - 1]
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus() }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus() }
    else if (!ref.current?.contains(document.activeElement)) { e.preventDefault(); first.focus() }
  }
  return createPortal(
    <div className="fixed inset-0 flex items-center justify-center p-4" style={{ zIndex: layer, background: 'rgba(0,0,0,0.76)' }} data-support-overlay={kind}>
      <div ref={ref} role="dialog" aria-modal="true" aria-label={typeof title === 'string' ? title : 'HandySwarm'} onKeyDown={keyDown}
        className="w-full overflow-y-auto rounded-2xl border border-line bg-bg-1 p-6 text-text-0 shadow-2xl"
        style={{ maxWidth: wide ? 680 : 520, maxHeight: 'calc(100vh - 32px)' }}>
        {children}
      </div>
    </div>,
    document.body,
  )
}

export function AlphaWarning({ onDismiss, saving = false }: { onDismiss: () => void; saving?: boolean }) {
  const t = useT()
  return (
    <Dialog title={t('This is an ALPHA build')} kind="alpha" layer={20000}>
      <div className="mb-4 inline-flex rounded-full px-3 py-1 text-xs font-extrabold text-black" style={{ background: "#fbbf24", letterSpacing: "0.08em" }}>ALPHA</div>
      <h2 className="text-2xl font-bold">{t('This is an ALPHA build')}</h2>
      <p className="mt-3 text-base text-text-1">{t('Welcome to HandySwarm! Thanks for trying it early.')}</p>
      <p className="mt-3 rounded-lg border p-3 text-base font-semibold text-text-0" style={{ borderColor: "rgba(251,191,36,0.6)", background: "rgba(251,191,36,0.10)" }}>
        {t('HandySwarm WILL have bugs.')}
      </p>
      <p className="mt-3 text-sm text-text-1" style={{ lineHeight: 1.5 }}>
        {t('Some things may not work as expected. We would love your help: you can contribute ideas or improvements, or just report bugs so we can fix them.')}
      </p>
      <div className="mt-6 flex flex-wrap justify-end gap-2">
        <button type="button" className={secondary} onClick={() => openSupport('bug')} data-alpha-report>{t('Report a bug')}</button>
        <button type="button" className={secondary} onClick={() => openSupport('contribute')} data-alpha-contribute>{t('Contribute')}</button>
        <button type="button" className={primary} disabled={saving} onClick={onDismiss} data-autofocus data-alpha-dismiss>{t('Got it')}</button>
      </div>
    </Dialog>
  )
}

export function ContributePage({ onClose }: { onClose: () => void }) {
  const t = useT()
  const [error, setError] = useState('')
  return (
    <Dialog title={t('Help make HandySwarm better')} onClose={onClose} kind="contribute">
      <h2 className="text-xl font-bold">{t('Help make HandySwarm better')}</h2>
      <p className="mt-2 text-sm text-text-1">{t('You do not need to know how to program. There are many ways to help.')}</p>
      <div className="mt-5 space-y-3">
        <section className="rounded-xl border border-line bg-bg-0/60 p-4">
          <h3 className="font-semibold">{t('Keep using HandySwarm and report bugs')}</h3>
          <p className="mt-1 text-sm text-text-1">{t('Use the app as you normally would. If something goes wrong, tell us right here in the app. You do not need another account.')}</p>
          <button type="button" className={secondary + ' mt-3'} onClick={() => openSupport('bug')}>{t('Report a bug')}</button>
        </section>
        <section className="rounded-xl border border-line bg-bg-0/60 p-4">
          <h3 className="font-semibold">{t('Share your ideas')}</h3>
          <p className="mt-1 text-sm text-text-1">{t('Tell us what would make HandySwarm easier or more useful for you.')}</p>
          <button type="button" className={secondary + ' mt-3'} onClick={() => openSupport('suggestion')}>{t('Share a suggestion')}</button>
        </section>
        <section className="rounded-xl border border-line bg-bg-0/60 p-4">
          <h3 className="font-semibold">{t('Try new test versions')}</h3>
          <p className="mt-1 text-sm text-text-1">{t('When a new test version is available, try it and let us know whether your usual tasks still work.')}</p>
        </section>
        <section className="rounded-xl border border-line bg-bg-0/60 p-4">
          <h3 className="font-semibold">{t('Help improve the code')}</h3>
          <p className="mt-1 text-sm text-text-1">{t('If you write code, you are welcome to look at HandySwarm and help improve it.')}</p>
          <a href={CODE_URL} target="_blank" rel="noopener noreferrer" className={secondary + " mt-3 inline-block underline"}
            onClick={(e) => { setError(''); void openCodePage(e).catch(() => setError(t('Could not open your browser.'))) }}>
            {t('View the HandySwarm code')}
          </a>
          {error && <p role="alert" className="mt-2 text-sm text-danger">{error}</p>}
        </section>
      </div>
      <div className="mt-5 flex justify-end"><button type="button" className={primary} onClick={onClose}>{t('Close')}</button></div>
    </Dialog>
  )
}

interface Result {
  status: 'sent' | 'saved' | 'download'
  report_number?: number
  path?: string
  filename?: string
  zip?: string
  reason?: string
}

const detailLabels: Array<[keyof SupportDetails, string]> = [
  ['screen', 'Screen and app state'],
  ['environment', 'Computer and app details'],
  ['machines', 'Connected computers and models'],
  ['settings', 'Related settings'],
  ['recorded_logs', 'Recorded detailed logs'],
  ['model_diagnostics', 'Model connection details'],
]

export function BugReportForm({ initialType, screenshot, onClose, context, onRecord }: {
  initialType: ReportType
  screenshot: Promise<string>
  onClose: () => void
  context?: SupportContext
  onRecord?: () => void
}) {
  const t = useT()
  const recording = useRecording()
  const [draft] = useState(() => recordingState().draft)
  const [type, setType] = useState<ReportType>(draft?.type ?? initialType)
  const [what, setWhat] = useState(draft?.what ?? '')
  const [trying, setTrying] = useState(draft?.trying ?? '')
  const [email, setEmail] = useState(draft?.email ?? '')
  const [includeLog, setIncludeLog] = useState(draft?.includeLog ?? true)
  const [includeShot, setIncludeShot] = useState(draft?.includeShot ?? true)
  const [excluded, setExcluded] = useState<Partial<Record<keyof SupportDetails, boolean>>>(() => draft?.excluded ?? {})
  const [followups, setFollowups] = useState<FollowupAnswer[]>(() => draft?.followups ?? [])
  const [modelDiagnostics, setModelDiagnostics] = useState(() => draft?.modelDiagnostics ?? '')
  const [followupRequest, setFollowupRequest] = useState(0)
  const [askedFor, setAskedFor] = useState(() => draft?.askedFor ?? '')
  const [startingRecording, setStartingRecording] = useState(false)
  const [initial, setInitial] = useState<BugReport | null>(null)
  const [canSend, setCanSend] = useState(false)
  const [preview, setPreview] = useState<BugReport | null>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<Result | null>(null)
  const gpu = useRef('')

  useEffect(() => {
    let alive = true
      const clientLog = appLog()
    const load = async () => {
      gpu.current = browserGPU()
      if (BACKEND !== 'go') {
        if (alive) setInitial({ schema: 1, type: initialType, what_happened: '', trying_to_do: '', log: 'No log entries recorded.', app_version: BUILD_VERSION, os: navigator.platform, gpu: gpu.current })
        return
      }
      try {
        const p = await api.post<{ report: BugReport; can_send: boolean }>('/support/preview', {
          type: initialType, include_log: true, include_screenshot: false, client_log: clientLog, gpu: gpu.current,
          screen: draft?.screen ?? context?.screen ?? '', client_settings: draft?.clientSettings ?? context?.settings ?? '',
        })
        if (alive) { setInitial(p.report); setCanSend(p.can_send) }
      } catch (e) {
        if (alive) setError(errorText(e))
      }
    }
    void load().finally(() => { if (alive) setLoading(false) })
    void screenshot.then((data) => { if (alive) setShot(data) }).catch(() => {
      if (alive) setCaptureFailed(true)
    })
    return () => { alive = false }
  }, [initialType, screenshot])

  const [shot, setShot] = useState('')
  const [captureFailed, setCaptureFailed] = useState(false)

  // Keep the latest edits from being replaced by an older preview response.
  const revision = useRef(0)
  const changed = () => { revision.current++; setPreview(null) }

  const detailSnapshot = (): SupportDetails => {
    const all: SupportDetails = {
      screen: initial?.screen ?? '',
      environment: initial?.environment ?? '',
      machines: initial?.machines ?? '',
      settings: initial?.settings ?? '',
      recorded_logs: recordingState().log,
      model_diagnostics: modelDiagnostics,
    }
    for (const [key] of detailLabels) {
      if (excluded[key]) delete all[key]
    }
    return all
  }

  const askFollowups = () => {
    const text = what.trim()
    if (text.length < 3) return
    const signature = type + '\n' + text
    if (signature === askedFor) return
    setAskedFor(signature)
    changed()
    setFollowupRequest((n) => n + 1)
  }

  const beginRecording = async () => {
    setStartingRecording(true)
    setError('')
    try {
      setRecordingListener(recordDetailedAppLog)
      await startLogRecording({
        type, what, trying, email, includeLog, includeShot,
        screen: draft?.screen ?? context?.screen ?? '',
        clientSettings: draft?.clientSettings ?? context?.settings ?? '',
        excluded, followups, modelDiagnostics, askedFor,
      }, () => onRecord?.())
      onRecord?.()
    } catch (e) {
      setError(errorText(e))
      setStartingRecording(false)
    }
  }

  const build = async (allowIncomplete = false): Promise<BugReport> => {
    if (!allowIncomplete && !what.trim()) throw new Error(t('Tell us what happened or share your idea.'))
    const image = includeShot ? await screenshot.catch(() => '') : ''
    const input = {
      type, what_happened: what, trying_to_do: trying, email: email.trim(),
      include_log: includeLog && initial !== null,
      include_screenshot: includeShot && image !== '',
      log: initial?.log ?? '',
      screenshot: includeShot && image ? image : undefined,
      gpu: gpu.current,
      details: detailSnapshot(),
      followups,
    }
    if (BACKEND !== 'go') {
      return {
        ...detailSnapshot(), followups,
        schema: 1, type, what_happened: what, trying_to_do: trying,
        email: email.trim() || undefined, log: input.include_log ? initial?.log : undefined,
        screenshot: input.screenshot, app_version: BUILD_VERSION, os: navigator.platform, gpu: gpu.current,
      }
    }
    const p = await api.post<{ report: BugReport; can_send: boolean }>('/support/preview', input)
    setCanSend(p.can_send)
    return p.report
  }

  const showPreview = async () => {
    setBusy(true); setError('')
    const at = revision.current
    try {
      const p = await build(true)
      if (at === revision.current) setPreview(p)
    } catch (e) { setError(errorText(e)) }
    finally { setBusy(false) }
  }

  const send = async () => {
    if (!what.trim()) { setError(t('Tell us what happened or share your idea.')); return }
    setBusy(true); setError('')
    try {
      const p = preview ?? await build()
      if (BACKEND !== 'go') {
        const zip = mockZip(p)
        downloadBlob(zip, 'HandySwarm-report.zip')
        setResult({ status: 'download', filename: 'HandySwarm-report.zip' })
        return
      }
      const r = await api.post<Result>('/support/send', {
        type: p.type, what_happened: p.what_happened, trying_to_do: p.trying_to_do, email: p.email ?? '',
        include_log: !!p.log, include_screenshot: !!p.screenshot,
        log: p.log ?? '', screenshot: p.screenshot, gpu: p.gpu,
        details: {
          screen: p.screen ?? '', environment: p.environment ?? '', machines: p.machines ?? '',
          settings: p.settings ?? '', recorded_logs: p.recorded_logs ?? '', model_diagnostics: p.model_diagnostics ?? '',
        },
        followups: p.followups ?? [],
      })
      if (r.status === 'download' && r.zip) downloadBlob(base64Blob(r.zip, 'application/zip'), r.filename ?? 'HandySwarm-report.zip')
      setResult(r)
    } catch (e) { setError(errorText(e)) }
    finally { setBusy(false) }
  }

  if (result) {
    return (
      <Dialog title={result.status === 'sent' ? t('Thanks, we got it') : t('Save your report')} onClose={onClose} kind="result">
        <div role="status" data-support-result={result.status}>
          {result.status === 'sent' ? <>
            <h2 className="text-xl font-bold">{t('Thanks, we got it')}</h2>
            {!!result.report_number && <p className="mt-3 text-sm text-text-1">{t('Your report number is #{n}.', { n: result.report_number })}</p>}
          </> : <>
            <h2 className="text-xl font-bold">{result.status === 'saved' ? t('Your report was saved on this computer') : t('Your report was downloaded')}</h2>
            <p className="mt-3 text-sm text-text-1">
              {result.reason === 'send_failed'
                ? t('We could not send your report online. You still have a copy to send later.')
                : t('Sending reports online is not available yet. You still have a copy to send later.')}
            </p>
            {result.status === 'saved' && <p className="mt-3 break-all rounded-lg border border-line bg-bg-0 p-3 text-sm" data-support-saved-path>{result.path}</p>}
            {result.status === 'download' && result.zip && (
              <button type="button" className={secondary + ' mt-3'} onClick={() => downloadBlob(base64Blob(result.zip!, 'application/zip'), result.filename ?? 'HandySwarm-report.zip')}>{t('Download again')}</button>
            )}
          </>}
        </div>
        <div className="mt-6 flex justify-end"><button type="button" className={primary} data-autofocus onClick={onClose}>{t('Done')}</button></div>
      </Dialog>
    )
  }

  const title = type === 'suggestion' ? t('Share a suggestion') : t('Report a bug')
  return (
    <Dialog title={title} onClose={busy ? undefined : onClose} kind="report" wide>
      <form onSubmit={(e) => { e.preventDefault(); if (!busy) void send() }}>
        <h2 className="text-xl font-bold">{title}</h2>
        <p className="mt-1 text-sm text-text-1">{t('Tell us in your own words. You do not need another account.')}</p>
        <fieldset disabled={busy} className="mt-4 space-y-4">
          <label className="block text-sm font-semibold">
            {t('What would you like to send?')}
            <select className={field} value={type} onChange={(e) => { changed(); setType(e.target.value as ReportType) }} data-support-type>
              <option value="bug">{t('Bug report')}</option>
              <option value="suggestion">{t('Suggestion')}</option>
            </select>
          </label>
          <label className="block text-sm font-semibold">
            {type === 'suggestion' ? t('What is your idea?') : t('What happened?')}
            <textarea className={field} rows={3} maxLength={2000} required value={what} data-autofocus data-support-what
              onChange={(e) => { changed(); setWhat(e.target.value) }}
              onBlur={(e) => {
                const target = e.relatedTarget as HTMLElement | null
                if (target?.closest('[data-support-preview], [data-support-record], [data-support-cancel], button[type="submit"]')) return
                if (!askedFor && type === 'bug') askFollowups()
              }} />
          </label>
          {!followupRequest && !askedFor && what.trim().length >= 3 && (
            <button type="button" className={secondary} onClick={askFollowups}>{t('Add more details with a few questions')}</button>
          )}
          <SupportFollowups request={followupRequest} type={type} what={what} trying={trying}
            onChange={(v) => { setFollowups(v); changed() }}
            onDiagnostics={(v) => { setModelDiagnostics(v); changed() }}
            primary={primary} secondary={secondary} field={field} />
          {!followupRequest && !!draft?.followups?.length && (
            <dl className="space-y-2 rounded-xl border border-line bg-bg-0/60 p-3 text-sm" data-followups="restored">
              {draft.followups.map((f, i) => <PreviewItem key={i} label={t(f.question)} value={f.answer} />)}
            </dl>
          )}
          {followupRequest > 0 && askedFor !== type + '\n' + what.trim() && what.trim().length >= 3 && (
            <button type="button" className={secondary} onClick={askFollowups}>{t('Ask new questions about my updated description')}</button>
          )}
          <label className="block text-sm font-semibold">
            {t('What were you trying to do?')}
            <textarea className={field} rows={2} maxLength={2000} value={trying} data-support-trying
              onChange={(e) => { changed(); setTrying(e.target.value) }} />
          </label>
          <label className="block text-sm font-semibold">
            {t('Email for follow-up (optional)')}
            <input className={field} type="email" maxLength={254} autoComplete="email" value={email}
              onChange={(e) => { changed(); setEmail(e.target.value) }} />
            <span className="mt-1 block text-xs font-normal text-text-2">{t('Only if you want us to contact you. Your email will not appear in the public report.')}</span>
          </label>
          <div className="space-y-3 rounded-xl border border-line bg-bg-0/60 p-3">
            <label className="flex items-start gap-3 text-sm">
              <input type="checkbox" className="mt-1" checked={includeLog} onChange={(e) => { changed(); setIncludeLog(e.target.checked) }} data-support-log />
              <span><span className="block font-semibold">{t('Attach a cleaned-up log')}</span>
                <span className="block text-xs text-text-2">{t('Recent app activity helps us find the problem. We remove passwords, keys, pairing codes, network addresses, usernames, computer names, and home folders first.')}</span></span>
            </label>
            <label className="flex items-start gap-3 text-sm">
              <input type="checkbox" className="mt-1" checked={includeShot} onChange={(e) => { changed(); setIncludeShot(e.target.checked) }} data-support-shot />
              <span><span className="block font-semibold">{t('Attach a screenshot of the app window')}</span>
                <span className="block text-xs text-text-2">{t('This picture shows only HandySwarm. It may show your conversations or other private information, so check the preview and untick this box if you prefer.')}</span>
                {captureFailed && <span className="block text-xs text-text-2">{t('Could not take a screenshot. Your report can still be sent without one.')}</span>}
              </span>
            </label>
          </div>
          {type === 'bug' && (
            <div className="rounded-xl border border-line bg-bg-0/60 p-3">
              {recording.log ? <>
                <p className="text-sm font-semibold">{recording.expired ? t('Detailed logging stopped automatically after 15 minutes') : t('Detailed logs added to this report')}</p>
                <p className="mt-1 text-xs text-text-2">{t('You can check these logs in the preview. Private information is removed before you see them.')}</p>
                <div className="mt-2 flex flex-wrap gap-2">
                  <button type="button" className={secondary} onClick={() => { clearLogRecording(); changed() }}>{t('Remove recorded logs')}</button>
                </div>
              </> : <>
                <button type="button" className={secondary} disabled={loading || startingRecording || recording.active} onClick={() => void beginRecording()} data-support-record>
                  {t('Record logs')}
                </button>
                <p className="mt-2 text-xs text-text-2">{t('This hides the form and keeps more detailed technical logs while you repeat the problem. It does not record your screen or what you type. Logging stops after 15 minutes.')}</p>
              </>}
              {recording.error && <p role="alert" className="mt-2 text-xs text-danger">{recording.error}</p>}
            </div>
          )}

          <div className="space-y-2 rounded-xl border border-line bg-bg-0/60 p-3">
            <p className="text-sm font-semibold">{t('Include helpful details')}</p>
            <p className="text-xs text-text-2">{t('HandySwarm cleans private information out of these details. Check the preview or untick anything you do not want to send.')}</p>
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              {detailLabels.filter(([key]) => {
                if (key === 'recorded_logs') return !!recording.log
                if (key === 'model_diagnostics') return !!modelDiagnostics
                return !!initial?.[key]
              }).map(([key, label]) => (
                <label key={key} className="flex items-start gap-2 text-xs">
                  <input type="checkbox" checked={!excluded[key]} onChange={(e) => {
                    changed(); setExcluded((old) => ({ ...old, [key]: !e.target.checked }))
                  }} data-support-detail={key} />
                  <span>{t(label)}</span>
                </label>
              ))}
            </div>
          </div>

          <p className="text-xs text-text-2">{t('Your report also includes the app version, operating system, and graphics card. Reports may be published publicly, so leave out anything private.')}</p>
          {!loading && !canSend && <p className="text-xs text-text-2">{t('If your report cannot be sent online, HandySwarm will save a copy on your computer.')}</p>}
          <button type="button" className={secondary} disabled={loading || busy} onClick={() => { if (preview) setPreview(null); else void showPreview() }} data-support-preview>
            {preview ? t('Hide preview') : t('Preview what gets sent')}
          </button>
          {preview && (
            <section className="space-y-3 rounded-xl border border-line bg-bg-0 p-3" aria-label={t('Preview what gets sent')} data-support-preview-content>
              <h3 className="text-sm font-bold">{t('Preview what gets sent')}</h3>
              <dl className="grid grid-cols-1 gap-2 text-sm">
                <PreviewItem label={t('Type')} value={preview.type === 'suggestion' ? t('Suggestion') : t('Bug report')} />
                <PreviewItem label={preview.type === 'suggestion' ? t('What is your idea?') : t('What happened?')} value={preview.what_happened || t('Nothing entered')} />
                <PreviewItem label={t('What were you trying to do?')} value={preview.trying_to_do || t('Nothing entered')} />
                <PreviewItem label={t('Email for follow-up (optional)')} value={preview.email || t('Not included')} />
                <PreviewItem label={t('App version')} value={preview.app_version} />
                <PreviewItem label={t('Operating system')} value={preview.os} />
                <PreviewItem label={t('Graphics card')} value={preview.gpu} />
                {preview.followups?.map((f, i) => <PreviewItem key={i} label={t(f.question)} value={f.answer} />)}
                {detailLabels.map(([key, label]) => preview[key] ? <PreviewItem key={key} label={t(label)} value={preview[key]!} /> : null)}
                <PreviewItem label={t('Cleaned-up log')} value={preview.log || t('Not included')} />
                <PreviewItem label={t('Screenshot')} value={preview.screenshot ? '' : includeShot && !shot && !captureFailed ? t('Taking screenshot…') : t('Not included')} />
                {preview.screenshot && <img src={'data:image/png;base64,' + preview.screenshot} alt={t('Screenshot of the app window')} className="w-full rounded-lg border border-line" />}
              </dl>
            </section>
          )}
        </fieldset>
        {error && <p role="alert" className="mt-3 text-sm text-danger">{error}</p>}
        <div className="mt-5 flex flex-wrap justify-end gap-2">
          <button type="button" className={secondary} disabled={busy} onClick={onClose} data-support-cancel>{t('Cancel')}</button>
          <button type="submit" className={primary} disabled={busy || loading} data-support-send>{busy ? t('Please wait…') : t('Send report')}</button>
        </div>
      </form>
    </Dialog>
  )
}

function PreviewItem({ label, value }: { label: string; value: string }) {
  return <div><dt className="text-xs font-semibold text-text-2">{label}</dt>{value && <dd className="whitespace-pre-wrap break-words text-text-0" style={{ maxHeight: 180, overflowY: 'auto' }}>{value}</dd>}</div>
}

// The offline demo downloads a small uncompressed ZIP containing the report.
function mockZip(report: BugReport): Blob {
  const encoder = new TextEncoder()
  const shot = report.screenshot ? Uint8Array.from(atob(report.screenshot), (c) => c.charCodeAt(0)) : null
  const entries: { name: string; data: Uint8Array }[] = [
    { name: 'report.json', data: encoder.encode(JSON.stringify({ ...report, screenshot: undefined }, null, 2)) },
  ]
  if (shot) entries.push({ name: 'screenshot.png', data: shot })
  const crc32 = (data: Uint8Array) => {
    let c = 0xffffffff
    for (const b of data) {
      c ^= b
      for (let i = 0; i < 8; i++) c = (c >>> 1) ^ (0xedb88320 & -(c & 1))
    }
    return (c ^ 0xffffffff) >>> 0
  }
  const parts: Uint8Array<ArrayBuffer>[] = []
  const central: Uint8Array<ArrayBuffer>[] = []
  let offset = 0
  for (const entry of entries) {
    const name = encoder.encode(entry.name)
    const crc = crc32(entry.data)
    const local = new Uint8Array(30 + name.length)
    const l = new DataView(local.buffer)
    l.setUint32(0, 0x04034b50, true); l.setUint16(4, 20, true)
    l.setUint32(14, crc, true); l.setUint32(18, entry.data.length, true); l.setUint32(22, entry.data.length, true)
    l.setUint16(26, name.length, true); local.set(name, 30)
    const dir = new Uint8Array(46 + name.length)
    const d = new DataView(dir.buffer)
    d.setUint32(0, 0x02014b50, true); d.setUint16(4, 20, true); d.setUint16(6, 20, true)
    d.setUint32(16, crc, true); d.setUint32(20, entry.data.length, true); d.setUint32(24, entry.data.length, true)
    d.setUint16(28, name.length, true); d.setUint32(42, offset, true); dir.set(name, 46)
    parts.push(local, new Uint8Array(entry.data)); central.push(dir)
    offset += local.length + entry.data.length
  }
  const size = central.reduce((n, p) => n + p.length, 0)
  const end = new Uint8Array(22)
  const e = new DataView(end.buffer)
  e.setUint16(8, entries.length, true); e.setUint16(10, entries.length, true)
  e.setUint32(12, size, true); e.setUint32(16, offset, true)
  e.setUint32(0, 0x06054b50, true)
  return new Blob([...parts, ...central, end], { type: 'application/zip' })
}

interface ActiveView {
  view: SupportView
  screenshot: Promise<string>
  id: number
  context?: SupportContext
}

export default function SupportHost({ children }: { children: ReactNode }) {
  const ready = useStore((s) => s.ready)
  const me = useStore((s) => s.meId)
  if (!ready || !me) return null
  return <UserSupport key={me} me={me}>{children}</UserSupport>
}

function UserSupport({ me, children }: { me: string; children: ReactNode }) {
  const t = useT()
  const [gate, setGate] = useState<'loading' | 'warning' | 'done'>('loading')
  const [saving, setSaving] = useState(false)
  const [active, setActive] = useState<ActiveView | null>(null)
  const sequence = useRef(0)
  const key = STORAGE_PREFIX + 'alphaWarning.' + me

  useEffect(() => {
    let alive = true
    const load = async () => {
      try {
        if (BACKEND === 'go') {
          const p = await api.get<{ alpha_warning_dismissed?: boolean; app_version?: string }>('/users/@me/prefs')
          if (alive) setGate(shouldShowAlphaWarning(p.app_version || BUILD_VERSION, p.alpha_warning_dismissed === true) ? 'warning' : 'done')
        } else {
          let dismissed = false
          try { dismissed = localStorage.getItem(key) === 'dismissed' } catch { /* storage unavailable */ }
          if (alive) setGate(shouldShowAlphaWarning(BUILD_VERSION, dismissed) ? 'warning' : 'done')
        }
      } catch {
        // Still show the warning if preferences could not be loaded.
        if (alive) setGate(isCurrentAlpha() ? 'warning' : 'done')
      }
    }
    void load()
    return () => { alive = false }
  }, [key])

  useEffect(() => {
    const open = (event: Event) => {
      const view = (event as CustomEvent<SupportView>).detail
      if (view !== 'bug' && view !== 'suggestion' && view !== 'contribute') return
      const id = ++sequence.current
      if (view === 'contribute') {
        setActive({ view, screenshot: Promise.resolve(''), id })
        return
      }
      let context: SupportContext = { screen: '', settings: '' }
      try { context = captureSupportContext() } catch { /* The form can still open. */ }
      const users = Object.values(useStore.getState().users)
      const names = users.flatMap((u) => [u.username, u.display_name]).filter((n): n is string => typeof n === 'string')
      // Capture synchronously before the report form appears.
      let screenshot: Promise<string>
      try { screenshot = captureAppWindow(names) } catch (e) { screenshot = Promise.reject(e) }
      void screenshot.catch(() => {})
      setActive({ view, screenshot, id, context })
    }
    window.addEventListener(SUPPORT_OPEN, open)
    return () => window.removeEventListener(SUPPORT_OPEN, open)
  }, [])

  const close = useCallback(() => {
    clearLogRecording()
    setActive(null)
  }, [])

  useEffect(() => () => { clearLogRecording() }, [])

  const dismiss = async () => {
    setSaving(true)
    try {
      if (BACKEND === 'go') await api.put('/users/@me/prefs', { alpha_warning_dismissed: true })
      else localStorage.setItem(key, 'dismissed')
    } catch {
      useStore.getState().pushToast(t('Could not save that you saw this notice. It may appear again next time.'))
    } finally {
      setSaving(false)
      setGate('done')
    }
  }

  return <>
    {gate === 'done' && children}
    {gate === 'warning' && !active && <AlphaWarning onDismiss={() => void dismiss()} saving={saving} />}
    {active?.view === 'contribute' && <ContributePage key={active.id} onClose={close} />}
    {(active?.view === 'bug' || active?.view === 'suggestion') &&
      <BugReportForm key={active.id} initialType={active.view} screenshot={active.screenshot} onClose={close}
        context={active.context} onRecord={() => {
          if (recordingState().active) setActive(null)
          else {
            let screenshot: Promise<string> = Promise.resolve('')
            try {
              const names = Object.values(useStore.getState().users).flatMap((u) => [u.username, u.display_name]).filter((n): n is string => typeof n === 'string')
              screenshot = captureAppWindow(names)
            } catch (e) { screenshot = Promise.reject(e) }
            void screenshot.catch(() => {})
            setActive({ view: 'bug', screenshot, id: ++sequence.current, context: captureSupportContext() })
          }
        }} />}
    <RecordingIndicator onStop={() => {
      const reopen = () => {
        let screenshot: Promise<string> = Promise.resolve('')
        try {
          const names = Object.values(useStore.getState().users).flatMap((u) => [u.username, u.display_name]).filter((n): n is string => typeof n === 'string')
          screenshot = captureAppWindow(names)
        } catch (e) { screenshot = Promise.reject(e) }
        void screenshot.catch(() => {})
        setActive({ view: 'bug', screenshot, id: ++sequence.current, context: captureSupportContext() })
      }
      void stopLogRecording().catch(() => {}).finally(reopen)
    }} />
  </>
}

function isCurrentAlpha(): boolean { return shouldShowAlphaWarning(BUILD_VERSION, false) }

function RecordingIndicator({ onStop }: { onStop: () => void }) {
  const t = useT()
  const recording = useRecording()
  if (!recording.active && !recording.stopping) return null
  return createPortal(
    <div role="status" data-support-recording className="fixed bottom-4 right-4 flex items-center gap-3 rounded-full border border-line bg-bg-1 px-4 py-2 text-sm text-text-0 shadow-2xl"
      style={{ zIndex: 30000 }}>
      <span aria-hidden="true" className="inline-block rounded-full" style={{ width: 9, height: 9, background: '#f87171' }} />
      <span>{t('Recording detailed logs')}</span>
      <button type="button" className={primary} disabled={recording.stopping} onClick={onStop} data-support-record-stop>{t('Stop and attach')}</button>
    </div>,
    document.body,
  )
}
