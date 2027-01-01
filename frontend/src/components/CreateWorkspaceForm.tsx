import { useState } from 'react'
import { useT } from '../lib/i18n'

export type NewWorkspaceType = 'family' | 'team' | 'project' | 'personal' | 'blank'
export type CreateWorkspace = (name: string, type: NewWorkspaceType, addBots: boolean) => Promise<string | void> | void

const TYPES: Array<{ id: NewWorkspaceType; label: string; rooms: string }> = [
  { id: 'family', label: 'Family', rooms: 'Rooms: family, meals-and-chores, homework, agent-lab' },
  { id: 'team', label: 'Team/Work', rooms: 'Rooms: general, announcements' },
  { id: 'project', label: 'Project', rooms: 'Rooms: project, tasks' },
  { id: 'personal', label: 'Personal', rooms: 'No rooms are added' },
  { id: 'blank', label: 'Blank/Other', rooms: 'No rooms are added' },
]

export default function CreateWorkspaceForm({ onCreate, onDone, onCancel }: {
  onCreate: CreateWorkspace
  onDone: (id: string | void) => void
  onCancel: () => void
}) {
  const t = useT()
  const [name, setName] = useState('')
  const [type, setType] = useState<NewWorkspaceType | ''>('')
  const [addBots, setAddBots] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const ready = name.trim() !== '' && type !== '' && !busy

  const submit = async () => {
    if (!ready || !type) return
    setBusy(true)
    setError(null)
    try {
      onDone(await onCreate(name.trim(), type, addBots))
    } catch (e) {
      setError(t((e as Error).message))
      setBusy(false)
    }
  }

  return (
    <form className="flex flex-col gap-3 p-2" data-workspace-form onSubmit={(e) => { e.preventDefault(); void submit() }}>
      <div className="text-sm font-semibold text-text-0">{t('Create a new workspace')}</div>
      <label className="flex flex-col gap-1 text-sm text-text-1">
        {t('Workspace name')}
        <input autoFocus required maxLength={40} value={name} onChange={(e) => setName(e.target.value)} disabled={busy}
          className="w-full min-w-0 bg-bg-0 border border-line rounded-lg px-2 py-1 text-sm text-text-0" data-workspace-name />
      </label>
      <fieldset className="flex flex-col gap-1" disabled={busy}>
        <legend className="mb-1 text-sm text-text-1">{t('What kind of workspace is this?')}</legend>
        {TYPES.map((x) => (
          <label key={x.id} className={['flex items-start gap-2 rounded-lg border px-2 py-1.5 cursor-pointer', type === x.id ? 'border-accent bg-bg-3' : 'border-line hover:bg-bg-3'].join(' ')}>
            <input type="radio" name="new-workspace-type" value={x.id} checked={type === x.id} onChange={() => setType(x.id)} className="mt-1" data-workspace-type={x.id} />
            <span className="flex flex-col">
              <span className="text-sm font-semibold text-text-0">{t(x.label)}</span>
              <span className="text-xs text-text-2">{t(x.rooms)}</span>
            </span>
          </label>
        ))}
      </fieldset>
      <label className="flex items-center gap-2 text-sm text-text-1">
        <input type="checkbox" checked={addBots} onChange={(e) => setAddBots(e.target.checked)} disabled={busy} data-workspace-add-bots />
        {t('Add my existing bots to this workspace')}
      </label>
      {error && <p className="text-xs text-danger" role="alert" data-workspace-error>{error}</p>}
      <div className="flex justify-end gap-2">
        <button type="button" onClick={onCancel} disabled={busy} className="rounded-lg border border-line px-3 py-1 text-sm text-text-1">{t('Cancel')}</button>
        <button type="submit" disabled={!ready} aria-label={t('Create workspace')} className="rounded-lg bg-accent px-3 py-1 text-sm font-semibold text-white disabled:opacity-50" data-workspace-create>{t('Create workspace')}</button>
      </div>
    </form>
  )
}
