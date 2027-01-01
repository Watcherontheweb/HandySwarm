import { useEffect, useState } from 'react'
import { useT } from '../lib/i18n'
import { Link, useNavigate } from '../lib/router'
import { api } from '../lib/api'
import type { Channel, User } from '../lib/types'
import { useStore } from '../store'
import Modal from './Modal'
import { fetchModelServers, modelServerPost, type LocalModelProfile } from '../lib/modelServersApi'
import { modelButton, modelPrimaryButton, type ModelDownload } from '../lib/modelDownloadsApi'

interface Props {
  download?: ModelDownload
  profile?: LocalModelProfile
  benchmarkModel?: string
  primary?: boolean
}

function limitName(s: string): string {
  let out = ''
  for (const c of s) {
    if (new TextEncoder().encode(out + c).length > 40) break
    out += c
  }
  return out.trim() || 'Assistant'
}

export default function ModelChatButton(props: Props) {
  const t = useT()
  const [open, setOpen] = useState(false)
  return (
    <>
      <button type="button" className={props.primary ? modelPrimaryButton : modelButton} data-model-chat onClick={() => setOpen(true)}>
        {t('Chat with this model')}
      </button>
      {open && <ModelChatDialog {...props} onClose={() => setOpen(false)} />}
    </>
  )
}

function ModelChatDialog({ download, profile, benchmarkModel, onClose }: Props & { onClose: () => void }) {
  const t = useT()
  const navigate = useNavigate()
  const users = useStore((s) => s.users)
  const bots = Object.values(users).filter((u) => u.account_type === 'agent' && !u.agent?.archived &&
    (!u.agent?.agent_software || (u.agent.agent_software as string) === 'direct'))
  const [server, setServer] = useState<LocalModelProfile | null>(profile ?? null)
  const [loading, setLoading] = useState(true)
  const [choice, setChoice] = useState('new')
  const [name, setName] = useState(() => limitName(profile?.name || download?.name || benchmarkModel || 'Assistant'))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [created, setCreated] = useState('')

  useEffect(() => {
    let alive = true
    let timer: ReturnType<typeof setTimeout> | undefined
    const load = async () => {
      try {
        const data = await fetchModelServers()
        if (!alive) return
        const found = data.profiles.find((p) =>
          (download && p.download_id === download.id) ||
          (profile && p.id === profile.id) ||
          (!download && !profile && p.served_model === benchmarkModel))
        setServer(found ?? null)
      } catch (e) {
        if (alive && (download || profile)) setError(e instanceof Error ? e.message : String(e))
      } finally {
        if (alive) setLoading(false)
      }
      if (alive) timer = setTimeout(() => void load(), 1500)
    }
    void load()
    return () => { alive = false; if (timer) clearTimeout(timer) }
  }, [download?.id, profile?.id, benchmarkModel])

  const model = server?.served_model ?? (download ? '' : benchmarkModel ?? '')
  const unavailable = loading || (!!download && !server) || (!!server && server.status !== 'running') || !model
  const selected = bots.find((b) => b.id === choice)

  const start = async () => {
    setBusy(true); setError('')
    try {
      if (server) {
        await modelServerPost('start', { id: server.id })
      } else if (download) {
        const data = await fetchModelServers()
        const saved = await modelServerPost<LocalModelProfile>('save', {
          download_id: download.id,
          name: Array.from(download.name || 'Local model').filter((c) => /[\p{L}\p{N} ._()-]/u.test(c)).slice(0, 80).join('').trim() || 'Local model',
          engine: 'llama.cpp',
          port: 0,
          settings: data.defaults,
        })
        setServer({ ...saved, status: 'starting', endpoint: '', served_model: saved.id })
        await modelServerPost('start', { id: saved.id })
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    if (unavailable || busy) return
    setBusy(true); setError('')
    try {
      let id = created || choice
      if (id === 'new') {
        const trimmed = name.trim()
        if (!trimmed || new TextEncoder().encode(trimmed).length > 40) {
          throw new Error(t('Enter a bot name of up to 40 bytes.'))
        }
        const bot = await api.post<User>('/agents', { display_name: trimmed, title: 'Personal Assistant (Lead model)', model, agent_software: 'direct' })
        useStore.setState((s) => ({ users: { ...s.users, [bot.id]: bot } }))
        id = bot.id
        setCreated(id)
      } else if (!created && selected?.agent?.model !== model) {
        const bot = await api.patch<User>('/agents/' + encodeURIComponent(id), { model })
        useStore.setState((s) => ({ users: { ...s.users, [bot.id]: bot } }))
      }
      const ch = await api.post<Channel>('/users/@me/channels', { recipient_id: id })
      onClose()
      navigate('/channels/@me/' + ch.id)
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal title={t('Chat with this model')} subtitle={server?.name ?? download?.name ?? benchmarkModel} onClose={onClose}>
      <form className="space-y-3" onSubmit={(e) => void submit(e)} data-model-chat-dialog>
        <label className="block text-sm">
          <span className="block text-xs text-text-2">{t('Model')}</span>
          <input className="input w-full" readOnly value={server ? server.name : model} data-model-chat-model />
        </label>
        {loading && <p role="status" className="text-sm text-text-2">{t('Checking the model server…')}</p>}
        {!loading && (download || server) && unavailable && (
          <div className="space-y-2 rounded-lg border border-line bg-bg-2 p-3 text-sm">
            <p role="status">{server?.status === 'starting' ? t('Starting the model server…') :
              server ? t('This model server is not running.') : t('This model is not set up yet. Starting it uses the default CPU settings in a sandbox.')}</p>
            {server?.error && <p role="alert" className="text-danger">{t(server.error)}</p>}
            <div className="flex flex-wrap gap-2">
              <button type="button" className={modelButton} disabled={busy || server?.status === 'starting'} onClick={() => void start()}>{t('Start model server')}</button>
              <Link className={modelButton} to="/models?tab=downloads" onClick={onClose}>{t('Model and server setup')}</Link>
            </div>
          </div>
        )}
        {!loading && !download && !server && (
          <p className="text-sm text-text-2">{t('This benchmark used a model that is not managed here. The bot will use the default engine.')}</p>
        )}
        <label className="block text-sm">
          <span className="block text-xs text-text-2">{t('Bot')}</span>
          <select className="input w-full" value={created || choice} disabled={busy || !!created} onChange={(e) => setChoice(e.target.value)} data-model-chat-bot>
            <option value={created || 'new'}>{created ? name : t('Create a new bot')}</option>
            {bots.filter((b) => b.id !== created).map((b) => <option key={b.id} value={b.id}>{b.display_name}</option>)}
          </select>
        </label>
        {choice === 'new' && !created && (
          <label className="block text-sm">
            <span className="block text-xs text-text-2">{t('Bot name')}</span>
            <input className="input w-full" required maxLength={40} value={name} disabled={busy} onChange={(e) => setName(e.target.value)} />
          </label>
        )}
        {selected && !created && selected.agent?.model !== model && (
          <p className="text-sm text-text-2">{t('Opening this chat will change the selected bot to use this model.')}</p>
        )}
        {error && <p role="alert" className="text-sm text-danger">{t(error)}</p>}
        <div className="flex flex-wrap gap-2">
          <button type="submit" className={modelPrimaryButton} disabled={busy || unavailable}>{t('Open chat')}</button>
          <button type="button" className={modelButton} onClick={onClose}>{t('Cancel')}</button>
          <Link className={modelButton} to="/bots" onClick={onClose}>{t('Manage bots')}</Link>
        </div>
      </form>
    </Modal>
  )
}
