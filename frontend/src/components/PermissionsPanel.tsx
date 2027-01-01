import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import { base64url } from '../lib/sessionKey'
import { fromBase64url } from '../lib/approvalRelay'
import { fetchStandingGrants, type StandingGrantItem } from '../lib/nodeControlApi'
import { KeyRound, Plus } from '../lib/icons'
import { useStore } from '../store'

type Tool = 'write_file' | 'generate_image' | 'run_command'

const toolLabels: Record<string, string> = {
  write_file: 'Write files',
  generate_image: 'Generate images',
  run_command: 'Run a specific command',
  read_file: 'Read files',
  list_dir: 'List files',
  search_files: 'Search files',
}

const button = 'inline-flex items-center gap-2 rounded-lg bg-accent px-3 py-1.5 text-sm font-medium text-white hover:opacity-90 disabled:opacity-50'
const secondary = 'rounded-lg border border-line bg-bg-1 px-3 py-1.5 text-sm font-medium text-text-0 hover:bg-bg-3 disabled:opacity-50'
const field = 'mt-1 block w-full rounded-lg border border-line bg-bg-2 px-3 py-2 text-sm text-text-0'

interface Prepared { ticket: string; challenge: string; credentials: string[] }

export function permissionCommand(text: string): string[] {
  return text.split('\n').map((s) => s.trim()).filter((s) => s.length > 0)
}

export default function PermissionsPanel({ initial, loading, t, onChanged }: {
  initial: StandingGrantItem[]
  loading: boolean
  t: (s: string) => string
  onChanged: () => void
}) {
  const users = useStore((s) => s.users)
  const meId = useStore((s) => s.meId)
  const me = meId ? users?.[meId] : undefined
  const admin = me?.account_profile === 'administrator'
  const child = !!me && (me.is_minor || me.account_profile === 'kid')
  const bots = Object.values(users ?? {}).filter((u) => u.account_type === 'agent' && !u.agent?.archived && (!u.owner_id || u.owner_id === meId || admin))
  const [grants, setGrants] = useState<StandingGrantItem[]>(initial)
  const [open, setOpen] = useState(false)
  const [subject, setSubject] = useState<string | null>(null)
  const [tool, setTool] = useState<Tool>('write_file')
  const [folder, setFolder] = useState('')
  const [command, setCommand] = useState('')
  const [duration, setDuration] = useState(1440)
  const [once, setOnce] = useState(false)
  const [calls, setCalls] = useState(100)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  useEffect(() => { setGrants(initial) }, [initial])

  const chosen = subject ?? (bots[0]?.id || '')
  const nameOf = (id: string) => {
    const u = users?.[id]
    return u?.display_name || u?.username || id
  }

  const start = () => {
    setError('')
    setNotice('')
    setOpen(true)
  }

  const signed = async (body: Record<string, unknown>, action: 'create' | 'revoke') => {
    setBusy(true)
    setError('')
    setNotice('')
    try {
      const p = await api.post<Prepared>('/node/v1/tool/permission-manage/prepare', body)
      if (typeof navigator === 'undefined' || !navigator.credentials) throw new Error(t('This browser cannot use a passkey.'))
      let cred: PublicKeyCredential | null
      try {
        cred = await navigator.credentials.get({
          publicKey: {
            challenge: fromBase64url(p.challenge) as BufferSource,
            allowCredentials: p.credentials.map((id) => ({ type: 'public-key' as const, id: fromBase64url(id) as BufferSource })),
            userVerification: 'required',
          },
        }) as PublicKeyCredential | null
      } catch {
        throw new Error(t('The passkey prompt was canceled. Nothing was changed.'))
      }
      if (!cred) throw new Error(t('The passkey prompt was canceled. Nothing was changed.'))
      const r = cred.response as AuthenticatorAssertionResponse
      const enc = (b: ArrayBuffer) => base64url(new Uint8Array(b))
      await api.post('/node/v1/tool/permission-manage/commit', {
        ticket: p.ticket,
        assertion: {
          credential_id: enc(cred.rawId),
          client_data_json: enc(r.clientDataJSON),
          authenticator_data: enc(r.authenticatorData),
          signature: enc(r.signature),
        },
      })
      setOpen(false)
      setFolder('')
      setCommand('')
      setNotice(t(action === 'create' ? 'Permission created.' : 'Permission revoked.'))
      try {
        const list = await fetchStandingGrants()
        setGrants(list.grants ?? [])
      } catch {
        setError(t('The change was saved, but the list could not be refreshed.'))
      }
      onChanged()
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e)
      setError(t(msg))
    } finally {
      setBusy(false)
    }
  }

  const submit = (ev: { preventDefault: () => void }) => {
    ev.preventDefault()
    const args = tool === 'run_command' ? permissionCommand(command) : []
    if (tool === 'run_command' && args.length === 0) {
      setError(t('Enter the exact command to allow.'))
      return
    }
    void signed({
      action: 'create',
      subject: chosen,
      tool,
      root: '/work',
      folder: tool === 'write_file' ? folder.trim() : '',
      args,
      duration_minutes: duration,
      max_calls: once ? 1 : calls,
    }, 'create')
  }

  const describe = (g: StandingGrantItem) => {
    const label = toolLabels[g.tool] ? t(toolLabels[g.tool]) : g.tool
    const args = g.argv_summary ?? []
    if (g.tool === 'run_command') return label + ': ' + (args[0] === '--' ? args.slice(1) : args).join(' ')
    if (g.tool === 'write_file') return label + ': ' + (args.length > 1 ? args.slice(1).join(' ') : t('The whole bot workspace'))
    if (toolLabels[g.tool]) {
      const rest = args[0] === g.tool ? args.slice(1) : args
      return rest.length ? label + ': ' + rest.join(' ') : label
    }
    return [label, ...args].filter(Boolean).join(' ')
  }

  const create = !child && (
    <button type="button" className={button} onClick={start} disabled={busy} data-permission-new>
      <Plus size={16} />{t('New permission')}
    </button>
  )

  return (
    <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-swarm-grants-panel>
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="flex items-center gap-2 text-base font-semibold text-text-0">
          <KeyRound size={18} className="text-accent" />
          {t('Permissions')}
        </h2>
        {!open && grants.length > 0 && create}
      </div>
      <p className="text-sm text-text-2">
        {t('A permission approves an action ahead of time. It lets the chosen bot write files, create images or run one command when you ask it to, without asking you again each time. It applies only to the place and time you choose. To stop one, select Revoke. Creating or revoking a permission requires your passkey.')}
      </p>

      {open && (
        <form onSubmit={submit} className="rounded-xl border border-line bg-bg-2 p-4 space-y-4" data-permission-form>
          <h3 className="text-sm font-semibold text-text-0">{t('New permission')}</h3>
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="block text-sm text-text-1">
              {t('Who gets this permission?')}
              <select className={field} value={chosen} onChange={(e) => setSubject(e.target.value)} disabled={busy} name="subject">
                {bots.map((b) => <option key={b.id} value={b.id}>{b.display_name || b.username}</option>)}
                <option value="">{t('Me (myself)')}</option>
              </select>
            </label>
            <label className="block text-sm text-text-1">
              {t('What is allowed?')}
              <select className={field} value={tool} onChange={(e) => setTool(e.target.value as Tool)} disabled={busy} name="tool">
                <option value="write_file">{t('Write files')}</option>
                <option value="generate_image">{t('Generate images')}</option>
                <option value="run_command">{t('Run a specific command')}</option>
              </select>
            </label>
          </div>
          {tool === 'write_file' && (
            <label className="block text-sm text-text-1">
              {t('File or folder (optional)')}
              <input className={field} value={folder} onChange={(e) => setFolder(e.target.value)} disabled={busy} name="folder" />
              <span className="mt-1 block text-xs text-text-2">{t('Enter a file or folder inside the bot workspace. Leave empty to allow the whole workspace.')}</span>
            </label>
          )}
          {tool === 'run_command' && (
            <label className="block text-sm text-text-1">
              {t('Command and arguments')}
              <textarea className={field} rows={3} value={command} onChange={(e) => setCommand(e.target.value)} disabled={busy} name="command" required />
              <span className="mt-1 block text-xs text-text-2">{t('Put the program on the first line and each argument on its own line. Only this exact command is allowed. Shells and interpreters always ask first.')}</span>
            </label>
          )}
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
            <label className="block text-sm text-text-1">
              {t('How long?')}
              <select className={field} value={duration} onChange={(e) => setDuration(Number(e.target.value))} disabled={busy} name="duration">
                <option value={60}>{t('1 hour')}</option>
                <option value={1440}>{t('1 day')}</option>
                <option value={10080}>{t('7 days')}</option>
                <option value={43200}>{t('30 days')}</option>
                <option value={0}>{t('Until I revoke it (up to 1 year)')}</option>
              </select>
            </label>
            <label className="block text-sm text-text-1">
              {t('Maximum number of uses')}
              <input type="number" min={1} max={1000} required className={field} value={once ? 1 : calls} onChange={(e) => setCalls(Number(e.target.value))} disabled={busy || once} name="calls" />
            </label>
          </div>
          <label className="flex items-center gap-2 text-sm text-text-1">
            <input type="checkbox" checked={once} onChange={(e) => setOnce(e.target.checked)} disabled={busy} />
            {t('Allow only once')}
          </label>
          <p className="text-xs text-text-2">{t('Blocked actions stay blocked. Permissions apply only to your own requests.')}</p>
          <div className="flex flex-wrap gap-2">
            <button type="submit" className={button} disabled={busy}>{t('Create and confirm with passkey')}</button>
            <button type="button" className={secondary} disabled={busy} onClick={() => { setOpen(false); setError('') }}>{t('Cancel')}</button>
          </div>
        </form>
      )}

      {error && <p role="alert" className="text-sm text-text-0">{error}</p>}
      {notice && <p role="status" className="text-sm text-text-1">{notice}</p>}

      {grants.length === 0 ? (
        <div className="rounded-xl border border-dashed border-line bg-bg-2 p-6 text-center space-y-3" data-permission-empty>
          <p className="text-base font-semibold text-text-0">{t('You have no permissions set yet')}</p>
          <p className="text-sm text-text-2">{loading ? t('Loading…') : t('Create a permission to let a bot do a trusted action without asking you first.')}</p>
          {!open && create}
        </div>
      ) : (
        <ul className="space-y-2" data-permission-list>
          {grants.map((g) => {
            const expired = g.expires_at_ms > 0 && g.expires_at_ms <= Date.now()
            return (
              <li key={g.id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-line bg-bg-2 p-3" data-permission-id={g.id}>
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-text-0">{nameOf(g.agent)}</div>
                  <div className="break-words text-sm text-text-1">{describe(g)}</div>
                  <div className="mt-1 text-xs text-text-2">
                    {expired ? t('Expired') : g.expires_at_ms > 0 ? <>{t('Expires')}: {new Date(g.expires_at_ms).toLocaleString()}</> : null}
                    {' · '}{t('Uses left')}: {g.calls_left}
                  </div>
                </div>
                {!child && (
                  <button type="button" className={secondary} disabled={busy} onClick={() => void signed({ action: 'revoke', grant_id: g.id }, 'revoke')} data-permission-revoke={g.id}>
                    {t('Revoke')}
                  </button>
                )}
              </li>
            )
          })}
        </ul>
      )}
    </section>
  )
}
