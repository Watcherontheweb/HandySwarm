import { useState } from 'react'
import { createPortal } from 'react-dom'
import { Settings, Plus } from '../lib/icons'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import { useStore } from '../store'
import type { Guild } from '../lib/types'
import Modal from './Modal'
import CreateWorkspaceForm, { type CreateWorkspace } from './CreateWorkspaceForm'

export const OPEN_WORKSPACE_MANAGER = 'handyswarm:open-workspace-manager'

export function openWorkspaceManager(add = false) {
  window.dispatchEvent(new CustomEvent(OPEN_WORKSPACE_MANAGER, { detail: { add } }))
}

export function ManageWorkspacesButton({ onClick, compact = false }: { onClick: () => void; compact?: boolean }) {
  const t = useT()
  return (
    <button type="button" onClick={onClick} aria-label={t('Manage workspaces')} title={t('Manage workspaces')} data-workspace-manage
      className={'inline-flex items-center justify-center gap-1 rounded-lg border border-line bg-bg-1 text-text-1 hover:bg-bg-3 hover:text-text-0 normal-case tracking-normal ' + (compact ? 'px-1.5 py-0.5 text-[10px] font-semibold' : 'px-2 py-0.5 text-xs font-semibold')}>
      <Settings size={compact ? 11 : 13} />{t('Manage')}
    </button>
  )
}

export default function WorkspaceManagerModal({ initialAdd = false, onClose, onCreate }: { initialAdd?: boolean; onClose: () => void; onCreate?: CreateWorkspace }) {
  const t = useT()
  const guilds = useStore((s) => s.guilds)
  const applyEvent = useStore((s) => s.applyEvent)
  const [adding, setAdding] = useState(initialAdd)
  const [renaming, setRenaming] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [deleting, setDeleting] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const list = Object.values(guilds)

  const rename = async (id: string) => {
    const next = name.trim()
    if (!next) return
    setBusy(true); setError('')
    try {
      const g = await api.patch<Guild>('/guilds/' + id, { name: next })
      applyEvent({ t: 'GUILD_UPDATE', d: g })
      setRenaming(null)
    } catch (e) { setError(t((e as Error).message)) }
    setBusy(false)
  }

  const remove = async (id: string) => {
    setBusy(true); setError('')
    try {
      await api.delete('/guilds/' + id)
      const here = window.location.pathname
      if (here === '/channels/' + id || here.startsWith('/channels/' + id + '/') || here.startsWith('/settings/' + id + '/')) window.location.assign('/office')
      else window.location.reload()
    } catch (e) {
      setError(t((e as Error).message))
      setBusy(false)
    }
  }

  const btn = 'rounded-lg border border-line px-2 py-1 text-xs font-semibold text-text-1 hover:bg-bg-3 disabled:opacity-50'
  return createPortal(
    <Modal title={t('Manage workspaces')} onClose={onClose} width="max-w-lg" layer="z-[180]">
      <div className="space-y-3" data-workspace-manager>
        {error && <p role="alert" className="text-sm text-danger">{error}</p>}
        {list.length === 0 && !adding && <p className="text-sm text-text-2" data-manager-empty>{t('No workspaces yet')}</p>}
        {list.map((g) => (
          <div key={g.id} className="rounded-xl border border-line p-3 space-y-2" data-manage-workspace={g.id}>
            {renaming === g.id ? (
              <form className="flex items-center gap-2" onSubmit={(e) => { e.preventDefault(); void rename(g.id) }}>
                <input autoFocus required maxLength={40} value={name} onChange={(e) => setName(e.target.value)} aria-label={t('Workspace name')} disabled={busy}
                  className="flex-1 min-w-0 bg-bg-0 border border-line rounded-lg px-2 py-1 text-sm text-text-0" data-workspace-rename-input />
                <button type="submit" disabled={busy || !name.trim()} className="rounded-lg bg-accent px-2 py-1 text-xs font-semibold text-white disabled:opacity-50" data-workspace-rename-save>{t('Save')}</button>
                <button type="button" disabled={busy} className={btn} onClick={() => setRenaming(null)}>{t('Cancel')}</button>
              </form>
            ) : (
              <div className="flex items-center gap-2">
                <span className="h-6 w-6 shrink-0 rounded-lg flex items-center justify-center text-[10px] font-bold text-white" style={{ background: g.icon_color }}>{g.name.slice(0, 1).toUpperCase()}</span>
                <span className="flex-1 min-w-0 truncate text-sm font-semibold">{g.name}</span>
                <button type="button" className={btn} disabled={busy} onClick={() => { setRenaming(g.id); setName(g.name); setDeleting(null); setError('') }} data-workspace-rename>{t('Rename')}</button>
                <button type="button" className={btn + ' text-danger'} disabled={busy} onClick={() => { setDeleting(g.id); setRenaming(null); setError('') }} data-workspace-delete>{t('Delete')}</button>
              </div>
            )}
            {deleting === g.id && (
              <div className="space-y-2">
                <p className="text-xs text-danger">{t('Delete {name} and all of its rooms and messages? Your bots and direct messages will stay.', { name: g.name })}</p>
                <div className="flex gap-2">
                  <button type="button" disabled={busy} className="rounded-lg bg-danger px-2 py-1 text-xs font-semibold text-white disabled:opacity-50" onClick={() => void remove(g.id)} data-workspace-delete-confirm>{t('Delete workspace')}</button>
                  <button type="button" disabled={busy} className={btn} onClick={() => setDeleting(null)}>{t('Cancel')}</button>
                </div>
              </div>
            )}
          </div>
        ))}
        {adding && onCreate ? (
          <CreateWorkspaceForm onCreate={onCreate} onCancel={() => setAdding(false)} onDone={() => setAdding(false)} />
        ) : onCreate ? (
          <button type="button" onClick={() => setAdding(true)} className="flex items-center gap-2 px-2 py-1.5 rounded-xl hover:bg-bg-3 text-success text-sm font-semibold" data-manager-add>
            <Plus size={16} />{t('Add workspace')}
          </button>
        ) : null}
      </div>
    </Modal>,
    document.body,
  )
}
