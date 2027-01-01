import { useState } from 'react'
import Modal from './Modal'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'
import type { Channel } from '../lib/types'

export function CreateRoomDialog({ guildId, parentId, categories, onClose }: {
  guildId: string
  parentId?: string | null
  categories: Channel[]
  onClose: () => void
}) {
  const t = useT()
  const [name, setName] = useState('')
  const [kind, setKind] = useState<'text' | 'category'>('text')
  const [parent, setParent] = useState(parentId ?? '')
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const create = async () => {
    if (busy) return
    setBusy(true)
    try {
      await api.post('/guilds/' + guildId + '/channels', {
        name,
        kind,
        parent_id: kind === 'text' && parent ? parent : undefined,
      })
      onClose()
    } catch (error) {
      setErr((error as Error).message)
      setBusy(false)
    }
  }

  return (
    <Modal
      title={t('Create room')}
      onClose={onClose}
      footer={
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-ghost bg-bg-3 px-3 py-1.5" onClick={onClose}>{t('Cancel')}</button>
          <button type="button" className="rounded-md bg-accent px-3 py-1.5 font-semibold text-white disabled:opacity-50" disabled={!name.trim() || busy} onClick={() => void create()} data-create-room-submit>{t('Create room')}</button>
        </div>
      }
    >
      <div className="space-y-3" data-create-room>
        <fieldset className="flex gap-4 text-sm">
          <label className="flex items-center gap-1"><input type="radio" checked={kind === 'text'} onChange={() => setKind('text')} data-room-kind="text" /> {t('Text room')}</label>
          <label className="flex items-center gap-1"><input type="radio" checked={kind === 'category'} onChange={() => setKind('category')} data-room-kind="category" /> {t('Category')}</label>
        </fieldset>
        <label className="block text-sm">{t('Room name')}<input autoFocus value={name} onChange={(event) => setName(event.target.value)} className="input mt-1" data-room-name /></label>
        {kind === 'text' && categories.length > 0 && (
          <label className="block text-sm">{t('Category')}
            <select value={parent} onChange={(event) => setParent(event.target.value)} className="input mt-1" data-room-parent>
              <option value="">{t('No category')}</option>
              {categories.map((category) => <option key={category.id} value={category.id}>{category.name}</option>)}
            </select>
          </label>
        )}
        {err && <p className="text-sm text-danger" role="alert">{err}</p>}
      </div>
    </Modal>
  )
}

export function EditRoomDialog({ room, onClose }: { room: Channel; onClose: () => void }) {
  const t = useT()
  const [name, setName] = useState(room.name)
  const [topic, setTopic] = useState(room.topic ?? '')
  const [err, setErr] = useState<string | null>(null)

  const save = async () => {
    try {
      await api.patch('/channels/' + room.id, { name, topic })
      onClose()
    } catch (error) {
      setErr((error as Error).message)
    }
  }

  return (
    <Modal
      title={t('Edit room')}
      onClose={onClose}
      footer={
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-ghost bg-bg-3 px-3 py-1.5" onClick={onClose}>{t('Cancel')}</button>
          <button type="button" className="rounded-md bg-accent px-3 py-1.5 font-semibold text-white" onClick={() => void save()} data-edit-room-save>{t('Save')}</button>
        </div>
      }
    >
      <div className="space-y-3" data-edit-room>
        <label className="block text-sm">{t('Room name')}<input value={name} onChange={(event) => setName(event.target.value)} className="input mt-1" data-edit-room-name /></label>
        {room.kind === 'text' && <label className="block text-sm">{t('Topic')}<input value={topic} onChange={(event) => setTopic(event.target.value)} className="input mt-1" data-edit-room-topic /></label>}
        {err && <p className="text-sm text-danger" role="alert">{err}</p>}
      </div>
    </Modal>
  )
}
