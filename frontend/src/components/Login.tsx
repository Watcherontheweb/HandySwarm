import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { LifeBuoy, Ticket, UserPlus } from '../lib/icons'
import { APP_NAME } from '../lib/brand'
import { bootstrapOwner, devSignIn, recoverOwner, redeemInvite, session, signIn } from '../lib/session'
import RecoveryBanner from './RecoveryBanner'
import Avatar from './Avatar'
import PasskeySignIn, { passkeyAvailable } from './PasskeySignIn'
import HandySwarmLogo from './HandySwarmLogo'
import { setLocale, SUPPORTED_LOCALES, useLocale, useT, type LocaleCode } from '../lib/i18n'
import { markFirstRunPending } from './FirstRunFinish'
import { Globe } from '../lib/icons'
import { validateLoginForm, type FieldErrors } from '../lib/loginValidation'

type Mode = 'signin' | 'invite' | 'setup' | 'recover'

/**
 * Go-mode sign-in: username + password; first-run owner setup when the server has no people yet (with the one-time
 * setup code printed by `skein-shim bootstrap-owner` on the server); redeeming an invite (single-use link or code
 * from a workspace member); and completing a break-glass owner recovery (`skein-shim recover-owner`) once its
 * code is issued (it works at once). Agents never sign in here. Development builds of the shim may also offer the seed
 * personas, below the form.
 */
export default function Login() {
  const t = useT()
  const lang = useLocale()
  const initialInvite = new URLSearchParams(location.search).get('invite') ?? ''
  const [mode, setMode] = useState<Mode>(session.probe.needs_bootstrap ? 'setup' : initialInvite ? 'invite' : 'signin')
  const [f, setF] = useState({ username: '', password: '', confirm: '', display_name: '', workspace_name: '', invite_token: initialInvite, setup_code: '', recovery_code: '' })
  const recovery = session.probe.recovery?.pending ? session.probe.recovery : null
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (mode !== 'recover' || !recovery) return
    const id = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(id)
  }, [mode, recovery])
  // opens_at is the start time of the recovery now (no waiting period), so this is 0 or negative and the button never waits.
  const waitMs = recovery ? Date.parse(recovery.opens_at) - now : 0
  const [err, setErr] = useState<string | null>(null)
  const [passkeyError, setPasskeyError] = useState(false)
  const [busy, setBusy] = useState(false)
  const [fieldErrs, setFieldErrs] = useState<FieldErrors>({})
  const set = (k: keyof typeof f) => (e: { target: { value: string } }) => setF((prev) => ({ ...prev, [k]: e.target.value }))

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setErr(null)
    setPasskeyError(false)
    const problems = validateLoginForm(mode, f as unknown as Record<string, string>, session.probe.direct_bootstrap === false)
    setFieldErrs(problems)
    if (Object.keys(problems).length > 0) return
    setBusy(true)
    try {
      if (mode === 'signin') await signIn(f.username, f.password)
      else if (mode === 'setup') { await bootstrapOwner({ ...(f.setup_code.trim() ? { setup_code: f.setup_code.trim() } : {}), username: f.username, display_name: f.display_name, password: f.password }); markFirstRunPending() }
      else if (mode === 'recover') await recoverOwner({ recovery_code: f.recovery_code.trim(), password: f.password })
      else await redeemInvite({ invite_token: f.invite_token.trim(), username: f.username, display_name: f.display_name, password: f.password })
    } catch (x) { setErr((x as Error).message); setBusy(false) }
  }

  const title = mode === 'setup' ? t('Set up {app}', { app: APP_NAME }) : mode === 'invite' ? t('Join with an invite')
    : mode === 'recover' ? t('Owner recovery') : t('Sign in to {app}', { app: APP_NAME })
  const sub = mode === 'setup' ? t('No one has an account here yet. Create the owner account. You can add workspaces later with Add workspace.')
    : mode === 'invite' ? t('Paste the invite code you were given and choose your sign-in details.')
      : mode === 'recover' ? t('Enter the recovery code printed on the server and choose a new owner password.')
        : t('People sign in here. Agents never do: they act for the person who owns them.')
  const needsName = mode === 'setup' || mode === 'invite'
  return (
    <div className="auth-page h-full overflow-y-auto flex items-center justify-center bg-bg-0 text-text-0 p-4" data-login={mode}>
      <form noValidate onSubmit={(e) => void submit(e)} className="auth-card w-full rounded-2xl border border-line bg-bg-1" data-login-form data-passkey-layout={mode === 'signin' && passkeyAvailable() ? '' : undefined}>
        {recovery && <RecoveryBanner recovery={recovery} compact />}
        <div className="auth-brand">
          <div className="flex items-center gap-3 text-text-0">
            <HandySwarmLogo size={36} />
            <span className="text-base font-bold">{APP_NAME}</span>
            {mode === 'setup' ? <UserPlus size={18} className="text-text-2" /> : mode === 'invite' ? <Ticket size={18} className="text-text-2" /> : mode === 'recover' ? <LifeBuoy size={18} className="text-text-2" /> : null}
          </div>
          {mode !== 'setup' && (
            <div className="auth-language">
              <Globe size={15} aria-hidden="true" />
              <select value={lang} onChange={(e) => setLocale(e.target.value as LocaleCode)} aria-label={t('Language')} data-login-language>
                {SUPPORTED_LOCALES.map((loc) => <option key={loc.code} value={loc.code}>{loc.nativeName}</option>)}
              </select>
            </div>
          )}
        </div>
        <h1 className="mt-6 text-2xl font-bold tracking-tight">{title}</h1>
        <p className="mt-2 text-sm leading-relaxed text-text-2">{sub}</p>
        {mode === 'signin' && <PasskeySignIn onError={(message) => { setErr(message); setPasskeyError(message !== null) }} />}
        {err && passkeyError && mode === 'signin' && <p className="auth-error mt-3 text-sm text-danger" role="alert" data-login-error data-passkey-error>{t(err)}</p>}
        <div className="auth-password">
        {mode === 'signin' && passkeyAvailable() && <div className="auth-divider"><span>{t('or sign in with your password')}</span></div>}
        <div className="mt-4 space-y-3">
          {mode === 'invite' && <Field label={t('Invite code')}><input value={f.invite_token} onChange={set('invite_token')} required autoComplete="off" spellCheck={false} className={input} aria-label={t('Invite code')} data-field="invite_token" /><FieldError name="invite_token" errors={fieldErrs} /></Field>}
          {mode === 'setup' && session.probe.direct_bootstrap === false && <Field label={t('Setup code')} hint={t('Enter the one-time setup code issued on your host.')}><input value={f.setup_code} onChange={set('setup_code')} required autoComplete="off" spellCheck={false} className={input} data-field="setup_code" /><FieldError name="setup_code" errors={fieldErrs} /></Field>}
          {mode === 'recover' && <Field label={t('Recovery code')} hint={t('Printed by the HandySwarm recovery command on the server.')}><input value={f.recovery_code} onChange={set('recovery_code')} required autoComplete="off" spellCheck={false} className={input} data-field="recovery_code" /><FieldError name="recovery_code" errors={fieldErrs} /></Field>}
          {mode === 'setup' && (
            <Field label={t('Language')}>
              <div className="relative">
                <Globe size={15} className="pointer-events-none absolute start-3 top-1/2 -translate-y-1/2 text-text-2" />
                <select value={lang} onChange={(e) => setLocale(e.target.value as LocaleCode)} aria-label={t('Language')} className={input + ' ps-9'} data-field="language" data-setup-language>
                  {SUPPORTED_LOCALES.map((loc) => <option key={loc.code} value={loc.code}>{loc.nativeName}</option>)}
                </select>
              </div>
            </Field>
          )}
          {needsName && <Field label={t('Display name')}><input value={f.display_name} onChange={set('display_name')} required maxLength={40} className={input} data-field="display_name" /><FieldError name="display_name" errors={fieldErrs} /></Field>}
          {mode !== 'recover' && <Field label={t('Username')} hint={mode !== 'signin' ? t('3–32 characters: lowercase letters, digits, hyphens or underscores') : undefined}>
            <input value={f.username} onChange={set('username')} required autoComplete="username" autoCapitalize="none" spellCheck={false} className={input} data-field="username" /><FieldError name="username" errors={fieldErrs} />
          </Field>}
          <Field label={t('Password')} hint={mode !== 'signin' ? t('At least 12 characters. A few unrelated words work well.') : undefined}>
            <input type="password" value={f.password} onChange={set('password')} required minLength={mode === 'signin' ? 1 : 12} autoComplete={mode === 'signin' ? 'current-password' : 'new-password'} className={input} data-field="password" /><FieldError name="password" errors={fieldErrs} />
          </Field>
          {mode !== 'signin' && <Field label={t('Confirm password')}><input type="password" value={f.confirm} onChange={set('confirm')} required autoComplete="new-password" className={input} data-field="confirm" /><FieldError name="confirm" errors={fieldErrs} /></Field>}
        </div>
        {err && !(passkeyError && mode === 'signin') && <p className="auth-error mt-3 text-sm text-danger" role="alert" data-login-error>{t(err)}</p>}
        <button type="submit" disabled={busy || (mode === 'recover' && waitMs > 0)} className={'mt-4 w-full ' + (mode === 'signin' && passkeyAvailable() ? 'auth-secondary' : 'auth-primary')} data-login-submit>
          {mode === 'setup' ? t('Create owner account') : mode === 'invite' ? t('Join workspace')
            : mode === 'recover' ? (waitMs > 0 ? t('Available in {time}', { time: countdown(waitMs) }) : t('Reset owner password')) : passkeyAvailable() && mode === 'signin' ? t('Sign in with password') : t('Sign in')}
        </button>
        {mode !== 'setup' && (
          <button type="button" onClick={() => { setErr(null); setFieldErrs({}); setMode(mode === 'signin' ? 'invite' : 'signin') }} className="mt-3 w-full text-center text-sm text-text-1 underline underline-offset-2 hover:text-text-0" data-login-switch>
            {mode === 'signin' ? t('I have an invite code') : t('I already have an account')}
          </button>
        )}
        {recovery && mode === 'signin' && (
          <button type="button" onClick={() => { setErr(null); setFieldErrs({}); setMode('recover') }} className="mt-2 w-full text-center text-sm text-text-1 underline underline-offset-2 hover:text-text-0" data-login-recover>
            {t('I have the owner recovery code')}
          </button>
        )}
        {session.devPersonas && mode === 'signin' && (
          <div className="mt-5 border-t border-line pt-4" data-dev-personas>
            <p className="text-xs font-bold uppercase tracking-wider text-warn">{t('Development build: seed personas')}</p>
            <div className="mt-2 space-y-1">
              {session.devPersonas.map((p) => (
                <button key={p.id} type="button" className="w-full flex items-center gap-3 rounded-md px-2 py-1.5 text-left hover:bg-bg-3" data-persona={p.id}
                  onClick={() => devSignIn(p.id).catch((e: Error) => setErr(e.message))}>
                  <Avatar user={{ display_name: p.display_name, avatar_color: p.avatar_color, account_type: 'human' }} size={28} />
                  <span className="flex-1 text-sm font-medium">{p.display_name}</span>
                  {p.is_minor && <span className="text-xs text-text-2">{t('minor')}</span>}
                </button>
              ))}
            </div>
          </div>
        )}
        </div>
      </form>
    </div>
  )
}

function countdown(ms: number): string {
  const s = Math.max(0, Math.ceil(ms / 1000))
  const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), sec = s % 60
  return h ? `${h}h ${m}m` : m ? `${m}m ${sec}s` : `${sec}s`
}

const input = 'w-full rounded-lg border border-line bg-bg-0 px-3 py-2.5 text-[15px] outline-none focus:border-accent'
function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="block">
      <span className="auth-label mb-1.5 block text-sm font-medium text-text-1">{label}</span>
      {children}
      {hint && <span className="mt-1 block text-xs text-text-2">{hint}</span>}
    </label>
  )
}

function FieldError({ name, errors }: { name: keyof FieldErrors; errors: FieldErrors }) {
  const t = useT()
  const msg = errors[name]
  if (!msg) return null
  return <p className="mt-1 text-xs text-danger" role="alert" data-field-error={name}>{t(msg)}</p>
}
