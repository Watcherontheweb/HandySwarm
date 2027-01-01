import { serverMessageText } from '../lib/agentStatusText'
import { useEffect, useState } from 'react'
import { Check, Copy, KeyRound } from '../lib/icons'
import { api } from '../lib/api'
import { useT } from '../lib/i18n'

interface Generated { id: string; words: string[]; check_positions: number[] }

/**
 * Backup key walkthrough: generate, show, and confirm by typing back a few words. The words are made by the local
 * engine with the same 34-word format the node's recovery uses; they are shown once and never stored by the app.
 */
export default function BackupKeySetup({ onDone, doneLabel }: { onDone: () => void; doneLabel?: string }) {
  const t = useT()
  const [gen, setGen] = useState<Generated | null>(null)
  const [phase, setPhase] = useState<'intro' | 'show' | 'confirm' | 'done'>('intro')
  const [answers, setAnswers] = useState<string[]>([])
  const [saved, setSaved] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [copied, setCopied] = useState(false)
  const [linkWords, setLinkWords] = useState('')
  const [linkNote, setLinkNote] = useState<string | null>(null)
  const [linked, setLinked] = useState<boolean | null>(null)

  useEffect(() => {
    let active = true
    void Promise.resolve().then(() => api.get<{ linked_to_node?: boolean }>('/setup/backupkey')).then((st) => {
      if (active && st?.linked_to_node) setLinked(true)
    }).catch(() => undefined)
    return () => { active = false }
  }, [])

  const generate = async () => {
    setLinked(null); setLinkNote(null)
    setBusy(true); setErr(null)
    try {
      const g = await api.post<Generated>('/setup/backupkey/generate', {})
      setGen(g); setAnswers(g.check_positions.map(() => '')); setSaved(false); setPhase('show')
    } catch (e) { setErr(serverMessageText((e as Error).message)) } finally { setBusy(false) }
  }
  const confirm = async () => {
    if (!gen) return
    setBusy(true); setErr(null)
    try {
      const result = await api.post<{ linked_to_node?: boolean; reason?: string }>('/setup/backupkey/confirm', { id: gen.id, answers })
      setLinked(Boolean(result?.linked_to_node))
      setLinkNote(result?.linked_to_node ? t('This Backup key is linked to the swarm security log.') : (result?.reason ? t(result.reason) : null))
      setGen(null); setPhase('done')
    } catch (e) { setErr(serverMessageText((e as Error).message)) } finally { setBusy(false) }
  }
  const copy = () => {
    if (!gen || typeof navigator === 'undefined' || !navigator.clipboard) return
    void navigator.clipboard.writeText(gen.words.map((w, i) => (i + 1) + '. ' + w).join('\n')).then(() => setCopied(true)).catch(() => undefined)
  }

  return (
    <div className="space-y-4" data-backupkey-setup={phase}>
      <div className="flex items-center gap-2 text-text-0">
        <KeyRound size={20} className="text-accent" />
        <h2 className="text-lg font-bold">{t('Your Backup key')}</h2>
      </div>
      {phase === 'intro' && (
        <>
          <p className="text-sm text-text-1">{t('Your Backup key is a list of words you write down and keep somewhere safe, like a wallet recovery phrase. Keep it private: anyone who has it could try to use it.')}</p>
          <button type="button" disabled={busy} onClick={() => void generate()} className="w-full rounded-md bg-accent py-2 font-semibold text-white hover:brightness-110 disabled:opacity-60" data-backupkey-generate>
            {t('Generate my Backup key')}
          </button>
        </>
      )}
      {phase === 'show' && gen && (
        <>
          <p className="text-sm text-text-1">{t('Write these {n} words down in order, on paper. They are shown only now.', { n: gen.words.length })}</p>
          <ol className="grid grid-cols-2 sm:grid-cols-3 gap-1.5 rounded-lg border border-line bg-bg-0 p-3" data-backupkey-words>
            {gen.words.map((w, i) => (
              <li key={i} className="flex items-baseline gap-1.5 text-sm"><span className="w-6 text-right text-xs text-text-2">{i + 1}.</span><span className="font-mono text-text-0">{w}</span></li>
            ))}
          </ol>
          <div className="flex flex-wrap items-center gap-3">
            <button type="button" onClick={copy} className="flex items-center gap-1.5 rounded-md border border-line px-2.5 py-1 text-xs text-text-1 hover:bg-bg-3"><Copy size={13} /> {copied ? t('Copied') : t('Copy words')}</button>
            <label className="flex items-center gap-2 text-sm text-text-1">
              <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} data-backupkey-saved /> {t('I have written down my Backup key')}
            </label>
          </div>
          <button type="button" disabled={!saved} onClick={() => setPhase('confirm')} className="w-full rounded-md bg-accent py-2 font-semibold text-white hover:brightness-110 disabled:opacity-50" data-backupkey-next>
            {t('Continue')}
          </button>
        </>
      )}
      {phase === 'confirm' && gen && (
        <>
          <p className="text-sm text-text-1">{t('Check your written copy: type these words from your Backup key.')}</p>
          <div className="space-y-2">
            {gen.check_positions.map((pos, i) => (
              <label key={pos} className="flex items-center gap-2 text-sm">
                <span className="w-20 shrink-0 text-text-2">{t('Word #{n}', { n: pos })}</span>
                <input value={answers[i] ?? ''} onChange={(e) => setAnswers(answers.map((a, j) => (j === i ? e.target.value : a)))} autoComplete="off" spellCheck={false} autoCapitalize="none"
                  className="flex-1 rounded-md border border-line bg-bg-0 px-3 py-1.5 text-text-0 outline-none focus:border-accent" data-backupkey-answer={pos} />
              </label>
            ))}
          </div>
          <div className="flex gap-2">
            <button type="button" onClick={() => { setErr(null); setPhase('show') }} className="rounded-md border border-line px-3 py-2 text-sm text-text-1 hover:bg-bg-3">{t('Show my Backup key again')}</button>
            <button type="button" disabled={busy || answers.some((a) => !a.trim())} onClick={() => void confirm()} className="flex-1 rounded-md bg-accent py-2 font-semibold text-white hover:brightness-110 disabled:opacity-50" data-backupkey-confirm>
              {t('Confirm Backup key')}
            </button>
          </div>
        </>
      )}
      {phase === 'done' && (
        <>
          <p className="flex items-center gap-2 text-sm text-success" data-backupkey-done><Check size={16} /> {t('Your Backup key is confirmed. Keep your written copy somewhere safe.')}</p>
          <button type="button" onClick={onDone} className="w-full rounded-md bg-accent py-2 font-semibold text-white hover:brightness-110" data-backupkey-continue>{doneLabel ?? t('Continue')}</button>
        </>
      )}
      <div className="space-y-2 rounded-lg border border-line bg-bg-0 p-3" data-backupkey-link>
        <p className="text-xs text-text-2" data-backupkey-note>{linked ? t('This Backup key is linked to the swarm security log.') : t('Link your confirmed Backup key to the swarm security log by typing its words. The words are checked against the security log and are not stored.')}</p>
        {!linked && (
          <>
            <textarea value={linkWords} onChange={(e) => setLinkWords(e.target.value)} rows={3} placeholder={t('Type your Backup key words, separated by spaces')} className="input text-sm" autoComplete="off" spellCheck={false} data-backupkey-link-words />
            <button type="button" disabled={!linkWords.trim()} onClick={() => {
              const words = linkWords.trim().split(/[\s,]+/).map((w) => w.replace(/^\d+[.)]?$/, '')).filter(Boolean)
              void api.post<{ linked_to_node: boolean; reason?: string }>('/setup/backupkey/link', { words }).then((r) => {
                setLinked(r.linked_to_node)
                setLinkNote(r.linked_to_node ? t('This Backup key is linked to the swarm security log.') : (r.reason ? t(r.reason) : t('This Backup key is not linked to the swarm security log.')))
                setLinkWords('')
              }).catch((e: Error) => setLinkNote(serverMessageText(e.message)))
            }} className="rounded-md border border-line px-3 py-1.5 text-xs text-text-0 hover:bg-bg-3 disabled:opacity-50" data-backupkey-link-btn>{t('Link Backup key to the security log')}</button>
          </>
        )}
        {linkNote && !(linked && linkNote === t('This Backup key is linked to the swarm security log.')) && <p className="text-xs text-text-1" role="status" data-backupkey-link-note>{linkNote}</p>}
      </div>
      {err && <p className="text-sm text-danger" role="alert" data-backupkey-error>{err}</p>}
    </div>
  )
}
