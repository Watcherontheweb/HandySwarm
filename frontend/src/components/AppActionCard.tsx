import { useState } from 'react'
import { api } from '../lib/api'
import { openSetupCloneReview } from './SetupClone'
import { useT } from '../lib/i18n'
import { fetchStartHidden, saveStartHidden } from '../lib/desktopHeadless'
import type { ToolCall } from '../lib/types'
import { ModelDownloadButton } from './ModelDownloads'

interface CardArgs {
  summary?: string
  requester_id?: string
  client_apply?: { kind?: string; enabled?: boolean } | null
  permission?: Record<string, unknown> | null
}

interface CardResult {
  message?: string
  can_undo?: boolean
  download_model?: string
  offer_archive_workspace?: boolean
  can_restore_workspace?: boolean
  client_apply?: { kind?: string; enabled?: boolean }
}

function parse<T>(s: string | undefined): T {
  try {
    return JSON.parse(s || '{}') as T
  } catch {
    return {} as T
  }
}

/** Applies Start hidden through the desktop app, returning the previous value. */
async function applyStartHidden(enabled: boolean): Promise<{ ok: boolean; previous?: boolean; error?: string }> {
  const before = await fetchStartHidden()
  if (!before) return { ok: false, error: 'Start hidden is only available in the HandySwarm desktop app.' }
  try {
    await saveStartHidden(enabled)
    return { ok: true, previous: before.start_hidden }
  } catch {
    return { ok: false, error: 'The desktop app could not save Start hidden.' }
  }
}

/** The "I'm about to … Confirm?" card for a change a chat model offered to make. */
export default function AppActionCard({ call, canDecide }: { call: ToolCall; canDecide: boolean }) {
  const t = useT()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const args = parse<CardArgs>(call.args)
  const result = parse<CardResult>(call.result)
  const base = '/agent-actions/' + encodeURIComponent(call.id)

  const run = async (fn: () => Promise<void>) => {
    setBusy(true)
    setError('')
    try {
      await fn()
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const confirm = () => run(async () => {
    const res = await api.post<{ client_apply?: { kind?: string; enabled?: boolean } }>(base + '/confirm', {})
    if (res && res.client_apply && res.client_apply.kind === 'start_hidden') {
      const applied = await applyStartHidden(res.client_apply.enabled === true)
      await api.post(base + '/client-result', applied)
    }
    if (res && res.client_apply && (res.client_apply as { kind?: string }).kind === 'setup_clone') {
      window.location.assign('/models')
      window.setTimeout(() => openSetupCloneReview(), 800)
    }
  })

  const undoWith = (body: Record<string, boolean>) => run(async () => {
    await api.post(base + '/undo', body)
  })

  const undo = () => run(async () => {
    const res = await api.post<{ client_apply?: { kind?: string; enabled?: boolean } }>(base + '/undo', {})
    if (res && res.client_apply && res.client_apply.kind === 'start_hidden') {
      const applied = await applyStartHidden(res.client_apply.enabled === true)
      await api.post(base + '/client-result', { ok: applied.ok, undo: true })
    }
  })

  const waiting = (call.status as string) === 'confirm'
  return (
    <div className="mt-1.5 max-w-[580px] rounded-lg border border-accent/60 bg-bg-1 px-3 py-2.5 text-sm" data-app-action-card data-app-action-status={call.status}>
      {waiting ? (
        <>
          <div className="text-text-0" data-app-action-question>{t("I'm about to")} {args.summary || ''}. {t('Confirm?')}</div>
          {canDecide ? (
            <div className="mt-2 flex gap-2">
              <button type="button" disabled={busy} onClick={() => void confirm()} className="rounded-md bg-accent px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-60" data-app-action-confirm>{t('Confirm')}</button>
              <button type="button" disabled={busy} onClick={() => void run(async () => { await api.post(base + '/cancel', {}) })} className="rounded-md border border-line px-3 py-1.5 text-xs font-semibold text-text-1 disabled:opacity-60" data-app-action-cancel>{t('Cancel')}</button>
            </div>
          ) : (
            <div className="mt-1 text-xs text-text-2">{t('Waiting for the person who asked.')}</div>
          )}
        </>
      ) : (
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-text-1" data-app-action-result>{result.message || call.status}</span>
          {(call.status as string) === 'done' && result.can_undo && canDecide && (
            <button type="button" disabled={busy} onClick={() => void undo()} className="rounded-md border border-line px-2.5 py-1 text-xs font-semibold text-text-1 hover:border-text-0 disabled:opacity-60" data-app-action-undo>{t('Undo')}</button>
          )}
          {(call.status as string) === 'done' && result.offer_archive_workspace && canDecide && (
            <button type="button" disabled={busy} onClick={() => void undoWith({ archive_workspace: true })} className="rounded-md border border-line px-2.5 py-1 text-xs font-semibold text-text-1 hover:border-text-0 disabled:opacity-60" data-app-action-archive-workspace>{t('Remove the workspace too')}</button>
          )}
          {(call.status as string) === 'undone' && result.can_restore_workspace && canDecide && (
            <button type="button" disabled={busy} onClick={() => void undoWith({ restore_workspace: true })} className="rounded-md border border-line px-2.5 py-1 text-xs font-semibold text-text-1 hover:border-text-0 disabled:opacity-60" data-app-action-restore-workspace>{t('Restore workspace')}</button>
          )}
          {(call.status as string) === 'needs_passkey' && (
            <a href="#/swarm?tab=grants" className="rounded-md border border-line px-2.5 py-1 text-xs font-semibold text-text-1 hover:border-text-0" data-app-action-permissions>{t('Open Permissions')}</a>
          )}
        </div>
      )}
{result.download_model && canDecide && <ModelDownloadButton modelId={result.download_model} />}
      {error && <div className="mt-1 text-xs text-danger" role="alert">{error}</div>}
    </div>
  )
}
