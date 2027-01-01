import { useEffect, useState } from 'react'
import { Globe, KeyRound, LogOut, Moon, ShieldCheck, Sparkles, Sun } from '../lib/icons'
import Modal from './Modal'
import IntakeSettingsPanel from './IntakeSettingsPanel'
import IdleLockSetting from './IdleLockSetting'
import BackupKeySetup from './BackupKeySetup'
import PasskeySetup from './PasskeySetup'
import { api, BACKEND } from '../lib/api'
import { setLocale, SUPPORTED_LOCALES, useLocale, useT, type LocaleCode } from '../lib/i18n'
import { setTheme, useTheme } from '../lib/theme'
import DesktopTraySettings from './DesktopTraySettings'
import { restartTour } from '../lib/featureTour'
import { Link } from '../lib/router'
import { signOut } from '../lib/session'
import { openSupportLater } from '../lib/supportNavigation'

/** General Settings: app-wide preferences only. Specialized settings stay on their own pages. */
export default function GeneralSettingsModal({ onClose }: { onClose: () => void }) {
  const t = useT()
  const lang = useLocale()
  const theme = useTheme()
  const [backupOpen, setBackupOpen] = useState(false)
  const [bkConfirmed, setBkConfirmed] = useState<boolean | null>(null)
  const [tor, setTor] = useState<boolean | null>(null)
  const [signOutError, setSignOutError] = useState<string | null>(null)
  const [signingOut, setSigningOut] = useState(false)
  const go = BACKEND === 'go'

  useEffect(() => {
    if (!go) return
    api.get<{ confirmed: boolean }>('/setup/backupkey').then((s) => setBkConfirmed(s.confirmed)).catch(() => setBkConfirmed(null))
    api.get<{ fetch_route?: string }>('/node/v1/models/policy').then((p) => setTor(p.fetch_route === 'tor')).catch(() => setTor(null))
  }, [go, backupOpen])

  return (
    <Modal title={t('General Settings')} onClose={onClose} width="max-w-lg">
      <div className="space-y-5 p-1" data-general-settings>
        <section className="space-y-2" data-general-language>
          <h3 className="flex items-center gap-2 text-sm font-semibold text-text-0"><Globe size={16} className="text-text-2" /> {t('Language')}</h3>
          <select aria-label={t('Language')} value={lang} onChange={(e) => setLocale(e.target.value as LocaleCode)} className="w-full rounded-md border border-line bg-bg-0 px-3 py-2 text-sm text-text-0">
            {SUPPORTED_LOCALES.map((loc) => <option key={loc.code} value={loc.code}>{loc.nativeName}</option>)}
          </select>
        </section>

        <section className="space-y-2" data-general-appearance>
          <h3 className="text-sm font-semibold text-text-0">{t('Appearance')}</h3>
          <div className="flex gap-2">
            <button type="button" onClick={() => setTheme('dark')} aria-pressed={theme === 'dark'} className={'flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm ' + (theme === 'dark' ? 'border-accent bg-bg-3 text-text-0' : 'border-line text-text-2 hover:text-text-0')}><Moon size={14} /> {t('Dark theme')}</button>
            <button type="button" onClick={() => setTheme('light')} aria-pressed={theme === 'light'} className={'flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm ' + (theme === 'light' ? 'border-accent bg-bg-3 text-text-0' : 'border-line text-text-2 hover:text-text-0')}><Sun size={14} /> {t('Light theme')}</button>
          </div>
        </section>

        <DesktopTraySettings onClose={onClose} />

        <section className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-line bg-bg-0/60 p-3" data-general-support>
          <h3 className="text-sm font-semibold text-text-0">{t('Help and feedback')}</h3>
          <div className="flex flex-wrap gap-2">
            <button type="button" data-settings-report-bug onClick={() => { onClose(); openSupportLater('bug') }} className="rounded-md border border-line bg-bg-3 px-3 py-1.5 text-xs font-semibold text-text-0">{t('Report a bug')}</button>
            <button type="button" data-settings-contribute onClick={() => { onClose(); openSupportLater('contribute') }} className="rounded-md border border-line bg-bg-3 px-3 py-1.5 text-xs font-semibold text-text-0">{t('Contribute')}</button>
          </div>
        </section>

        <section className="flex items-center justify-between gap-4 rounded-lg border border-line bg-bg-0/60 p-3">
          <h3 className="text-sm font-semibold text-text-0">{t('Feature tour')}</h3>
          <button type="button" data-restart-tour onClick={() => { onClose(); restartTour() }} className="shrink-0 rounded-md border border-line bg-bg-3 px-3 py-1.5 text-xs font-semibold text-text-0 hover:border-text-0">{t('Restart the tour')}</button>
        </section>

        {go && (
          <section className="space-y-2 rounded-lg border border-line bg-bg-0/60 p-3" data-general-security>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-text-0"><ShieldCheck size={16} className="text-text-2" /> {t('Security')}</h3>
            <IdleLockSetting />
            <div className="flex items-center justify-between gap-3 pt-1">
              <div className="text-sm text-text-1 flex items-center gap-2"><KeyRound size={14} /> {t('Backup key')}
                {bkConfirmed !== null && <span className={'text-xs ' + (bkConfirmed ? 'text-success' : 'text-warn')}>{bkConfirmed ? t('Confirmed') : t('Not set up yet')}</span>}
              </div>
              <button type="button" onClick={() => setBackupOpen((v) => !v)} className="rounded-md border border-line px-2.5 py-1 text-xs text-text-0 hover:bg-bg-3" data-general-backupkey-btn>
                {bkConfirmed ? t('Make a new backup key') : t('Set up backup key')}
              </button>
            </div>
            {backupOpen && <div className="rounded-lg border border-line bg-bg-1 p-3"><BackupKeySetup onDone={() => setBackupOpen(false)} doneLabel={t('Done')} /></div>}
            <PasskeySetup />
          </section>
        )}


        {go && (
          <section className="flex items-center justify-between gap-4 rounded-lg border border-line bg-bg-0/60 p-3" data-general-sign-out-section>
            <div>
              <h3 className="flex items-center gap-2 text-sm font-semibold text-text-0"><LogOut size={16} className="text-text-2" /> {t('Sign out')}</h3>
              {signOutError && <p className="mt-0.5 text-xs text-danger" role="alert" data-general-sign-out-error>{signOutError}</p>}
            </div>
            <button type="button" disabled={signingOut} onClick={() => {
              setSigningOut(true)
              setSignOutError(null)
              void signOut().catch(() => { setSigningOut(false); setSignOutError(t('Sign-out is unavailable right now. Try again.')) })
            }} className="shrink-0 rounded-md border border-line px-2.5 py-1 text-xs font-semibold text-text-0 hover:bg-bg-3 disabled:opacity-60" data-general-sign-out>
              {t('Sign out')}
            </button>
          </section>
        )}

        <section className="flex items-center justify-between gap-4 rounded-lg border border-line bg-bg-0/60 p-3" data-general-setup-wizard>
          <div>
            <h3 className="flex items-center gap-2 text-sm font-semibold text-text-0"><Sparkles size={16} className="text-text-2" /> {t('Setup Wizard')}</h3>
            <p className="mt-0.5 text-xs text-text-2">{t('Run the guided setup again to review or change your choices.')}</p>
          </div>
          <Link to="/setup" onClick={onClose} className="shrink-0 rounded-md border border-line px-2.5 py-1 text-xs text-text-0 hover:bg-bg-3" data-general-setup-link>{t('Open Setup Wizard')}</Link>
        </section>

        {go && (
          <section className="flex items-center justify-between gap-4 rounded-lg border border-line bg-bg-0/60 p-3" data-general-tor>
            <div>
              <h3 className="text-sm font-semibold text-text-0">{t('Advanced: Tor for model downloads')}</h3>
              <p className="mt-0.5 text-xs text-text-2">{tor === null ? t('Status unknown') : tor ? t('Advanced: Tor enabled') : t('Direct HTTPS (default)')}. {t('Change this on the Model Library page, under Advanced Settings.')}</p>
            </div>
            <Link to="/models" onClick={onClose} className="shrink-0 rounded-md border border-line px-2.5 py-1 text-xs text-text-0 hover:bg-bg-3">{t('Model Library')}</Link>
          </section>
        )}
      </div>
      <IntakeSettingsPanel />
    </Modal>
  )
}
