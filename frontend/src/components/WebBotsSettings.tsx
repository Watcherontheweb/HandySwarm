import { useCallback, useEffect, useState } from 'react'
import { useT } from '../lib/i18n'
import { api, BACKEND } from '../lib/api'

interface Header { name: string; value: string }
interface WebBot {
  id: string
  name: string
  handle?: string
  preset: string
  url: string
  secret_set?: boolean
  auth?: string
  signature_header?: string
  signature_format?: string
  headers?: Header[]
  body_template?: string
  rate_per_hour?: number
}
interface Preset {
  id: string
  name: string
  description: string
  auth: string
  signature_header: string
  signature_format: string
  body_template: string
  body_editable: boolean
  auth_editable: boolean
}
interface AuditEntry { time: string; bot: string; user: string; source: string; status: string; http_status?: number; detail?: string }
interface Outcome { ok: boolean; status: string; reply?: string; detail?: string; bot: string }

interface Draft {
  id: string
  name: string
  handle: string
  preset: string
  url: string
  secret: string
  secretSet: boolean
  auth: string
  signature_header: string
  signature_format: string
  headers: string
  body_template: string
  rate_per_hour: number
}

const input = 'w-full rounded-lg border border-line bg-bg-3 px-3 py-1.5 text-sm text-text-0 outline-none focus:border-text-2'
const btn = 'rounded-lg border border-line bg-bg-4 px-3 py-1.5 text-sm text-text-0 hover:bg-text-0 hover:text-bg-0 disabled:opacity-40'

function headersToText(h?: Header[]): string {
  return (h ?? []).map((x) => x.name + ': ' + x.value).join('\n')
}
function textToHeaders(s: string): Header[] {
  return s.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => {
    const i = l.indexOf(':')
    return i < 0 ? { name: l, value: '' } : { name: l.slice(0, i).trim(), value: l.slice(i + 1).trim() }
  })
}

/** Web bots: outside bots and agents reachable at a webhook address, such as Grok Bots. */
export default function WebBotsSettings() {
  const t = useT()
  const [bots, setBots] = useState<WebBot[]>([])
  const [presets, setPresets] = useState<Preset[]>([])
  const [canManage, setCanManage] = useState(false)
  const [draft, setDraft] = useState<Draft | null>(null)
  const [note, setNote] = useState('')
  const [audit, setAudit] = useState<AuditEntry[]>([])
  const [showAudit, setShowAudit] = useState(false)
  const [busy, setBusy] = useState(false)

  const refresh = useCallback(async () => {
    if (BACKEND !== 'go') return
    try {
      const r = await api.get<{ contacts: WebBot[]; presets: Preset[]; can_manage: boolean }>('/webbots')
      setBots(r.contacts ?? [])
      setPresets(r.presets ?? [])
      setCanManage(r.can_manage === true)
    } catch { /* not available */ }
  }, [])
  useEffect(() => { void refresh() }, [refresh])

  const presetOf = (id: string) => presets.find((p) => p.id === id)

  const startNew = () => {
    const p = presetOf('grokbot')
    setNote('')
    setDraft({ id: '', name: '', handle: '', preset: 'grokbot', url: '', secret: '', secretSet: false, auth: p?.auth ?? 'hmac',
      signature_header: p?.signature_header ?? 'X-Hub-Signature-256', signature_format: p?.signature_format ?? 'sha256=<hex>',
      headers: '', body_template: p?.body_template ?? '', rate_per_hour: 30 })
  }
  const startEdit = (b: WebBot) => {
    setNote('')
    setDraft({ id: b.id, name: b.name, handle: b.handle ?? '', preset: b.preset, url: b.url, secret: '', secretSet: b.secret_set === true,
      auth: b.auth ?? 'none', signature_header: b.signature_header ?? 'X-Hub-Signature-256', signature_format: b.signature_format ?? 'sha256=<hex>',
      headers: headersToText(b.headers), body_template: b.body_template ?? '', rate_per_hour: b.rate_per_hour ?? 30 })
  }
  const changePreset = (id: string) => {
    if (!draft) return
    const p = presetOf(id)
    setDraft({ ...draft, preset: id, auth: p?.auth ?? draft.auth, signature_header: p?.signature_header ?? draft.signature_header,
      signature_format: p?.signature_format ?? draft.signature_format, body_template: p?.body_template ?? draft.body_template })
  }

  const save = async () => {
    if (!draft) return
    setBusy(true)
    setNote('')
    try {
      const body: Record<string, unknown> = {
        id: draft.id, name: draft.name, handle: draft.handle, preset: draft.preset, url: draft.url.trim(), auth: draft.auth,
        signature_header: draft.signature_header, signature_format: draft.signature_format, headers: textToHeaders(draft.headers),
        body_template: draft.body_template, rate_per_hour: Number(draft.rate_per_hour) || 30,
      }
      if (draft.secret !== '') body.secret = draft.secret
      await api.post('/webbots', body)
      setDraft(null)
      await refresh()
    } catch (e) { setNote((e as Error).message) } finally { setBusy(false) }
  }
  const remove = async (b: WebBot) => {
    setBusy(true)
    try { await api.delete('/webbots/' + b.id); await refresh() } catch (e) { setNote((e as Error).message) } finally { setBusy(false) }
  }
  const test = async (b: WebBot) => {
    setBusy(true)
    setNote(t('Sending a test to {name}…', { name: b.name }))
    try {
      const o = await api.post<Outcome>('/webbots/' + b.id + '/test', {})
      if (o.ok && o.reply) setNote(t('Test sent to {name}. It answered: {reply}', { name: b.name, reply: o.reply }))
      else if (o.ok) setNote(t('Test sent to {name}.', { name: b.name }))
      else setNote(t('Test to {name} failed: {detail}', { name: b.name, detail: o.detail ?? '' }))
    } catch (e) { setNote((e as Error).message) } finally { setBusy(false); if (showAudit) void loadAudit() }
  }
  const loadAudit = async () => {
    try { const r = await api.get<{ entries: AuditEntry[] }>('/webbots/audit'); setAudit(r.entries ?? []) } catch { /* ignore */ }
  }

  if (BACKEND !== 'go') return null
  const p = draft ? presetOf(draft.preset) : undefined
  const generic = draft ? draft.preset !== 'grokbot' : false

  return (
    <section className="rounded-xl border border-line bg-bg-1 p-5 space-y-4" data-webbots-settings>
      <div className="flex items-center justify-between gap-2">
        <h2 className="text-sm font-bold text-text-0">{t('Web Bots')}</h2>
        {canManage && !draft && <button type="button" className={btn} onClick={startNew} data-webbot-add>{t('Add web bot')}</button>}
      </div>
      <p className="text-xs text-text-2">{t('Outside bots and agents that can be reached at a web address, such as your Grok Bots. Start a chat message with @ and the bot name to send it there.')}</p>
      {!canManage && <p className="text-xs text-text-2">{t('Only an administrator can change web bots.')}</p>}
      {bots.length === 0 && <p className="text-sm text-text-2" data-webbots-empty>{t('No web bots yet.')}</p>}
      <ul className="space-y-2">
        {bots.map((b) => (
          <li key={b.id} className="flex flex-wrap items-center gap-2 rounded-lg border border-line bg-bg-2 px-3 py-2" data-webbot={b.name}>
            <span className="font-semibold text-text-0">@{b.handle || b.name}</span>
            {b.handle && b.handle !== b.name && <span className="text-xs text-text-2">{b.name}</span>}
            <span className="rounded bg-bg-4 px-1.5 py-0.5 text-xs text-text-1">{presetOf(b.preset)?.name ?? b.preset}</span>
            {canManage && <span className="flex-1 truncate text-xs text-text-2">{b.url}</span>}
            {canManage && (
              <span className="flex gap-1.5">
                <button type="button" className={btn} disabled={busy} onClick={() => void test(b)} data-webbot-test>{t('Send test')}</button>
                <button type="button" className={btn} disabled={busy} onClick={() => startEdit(b)}>{t('Edit')}</button>
                <button type="button" className={btn} disabled={busy} onClick={() => void remove(b)}>{t('Delete')}</button>
              </span>
            )}
          </li>
        ))}
      </ul>
      {draft && (
        <div className="space-y-3 rounded-lg border border-line bg-bg-2 p-4" data-webbot-form>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="text-xs text-text-2">{t('Preset')}
              <select className={input} value={draft.preset} onChange={(e) => changePreset(e.target.value)} data-webbot-preset>
                {presets.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
              </select>
            </label>
            <label className="text-xs text-text-2">{t('Name')}
              <input className={input} value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} data-webbot-name />
            </label>
            <label className="text-xs text-text-2">{t('Handle (optional)')}
              <input className={input} value={draft.handle} onChange={(e) => setDraft({ ...draft, handle: e.target.value })} placeholder="@" />
            </label>
            <label className="text-xs text-text-2">{t('Web address (https)')}
              <input className={input} value={draft.url} onChange={(e) => setDraft({ ...draft, url: e.target.value })} placeholder="https://" data-webbot-url />
            </label>
            {generic && (
              <label className="text-xs text-text-2">{t('Authentication')}
                <select className={input} value={draft.auth} onChange={(e) => setDraft({ ...draft, auth: e.target.value })}>
                  <option value="none">{t('None')}</option>
                  <option value="bearer">{t('Bearer token')}</option>
                  <option value="hmac">{t('HMAC signature')}</option>
                </select>
              </label>
            )}
            {(draft.preset === 'grokbot' || draft.auth !== 'none') && (
              <label className="text-xs text-text-2">{draft.auth === 'bearer' && generic ? t('Bearer token') : t('Signing secret')}
                <input className={input} type="password" autoComplete="new-password" value={draft.secret} onChange={(e) => setDraft({ ...draft, secret: e.target.value })}
                  placeholder={draft.secretSet ? t('Saved. Leave blank to keep it.') : ''} data-webbot-secret />
              </label>
            )}
            {(draft.preset === 'grokbot' || draft.auth === 'hmac') && (
              <>
                <label className="text-xs text-text-2">{t('Signature header')}
                  <input className={input} value={draft.signature_header} onChange={(e) => setDraft({ ...draft, signature_header: e.target.value })} />
                </label>
                <label className="text-xs text-text-2">{t('Signature format')}
                  <input className={input} value={draft.signature_format} onChange={(e) => setDraft({ ...draft, signature_format: e.target.value })} />
                </label>
              </>
            )}
            <label className="text-xs text-text-2">{t('Sends allowed per hour')}
              <input className={input} type="number" min={1} value={draft.rate_per_hour} onChange={(e) => setDraft({ ...draft, rate_per_hour: Number(e.target.value) })} />
            </label>
          </div>
          {generic && (
            <>
              <label className="block text-xs text-text-2">{t('Extra headers (one per line, Name: value)')}
                <textarea className={input} rows={2} value={draft.headers} onChange={(e) => setDraft({ ...draft, headers: e.target.value })} />
              </label>
              <label className="block text-xs text-text-2">{t('JSON body. Use {{message}}, {{user}}, {{conversation_id}}, {{bot}}, {{machine}}, {{sent_at}}; {{json message}} writes a quoted value.')}
                <textarea className={`${input} font-mono`} rows={4} value={draft.body_template} onChange={(e) => setDraft({ ...draft, body_template: e.target.value })} />
              </label>
            </>
          )}
          {p && <p className="text-xs text-text-2">{p.description}</p>}
          <div className="flex gap-2">
            <button type="button" className={btn} disabled={busy} onClick={() => void save()} data-webbot-save>{t('Save')}</button>
            <button type="button" className={btn} disabled={busy} onClick={() => setDraft(null)}>{t('Cancel')}</button>
          </div>
        </div>
      )}
      {note && <p className="text-sm text-text-1" data-webbot-note>{note}</p>}
      {canManage && (
        <div>
          <button type="button" className="text-xs text-text-2 underline" onClick={() => { setShowAudit((v) => !v); if (!showAudit) void loadAudit() }}>{showAudit ? t('Hide send log') : t('Show send log')}</button>
          {showAudit && (
            <ul className="mt-2 space-y-1 text-xs text-text-2" data-webbot-audit>
              {audit.length === 0 && <li>{t('Nothing sent yet.')}</li>}
              {audit.map((a, i) => <li key={i}>{new Date(a.time).toLocaleString()} · {a.bot} · {a.status}{a.http_status ? ' (' + a.http_status + ')' : ''}{a.detail ? ' · ' + a.detail : ''}</li>)}
            </ul>
          )}
        </div>
      )}
    </section>
  )
}
