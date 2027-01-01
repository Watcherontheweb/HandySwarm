import { useEffect, useState } from 'react'
import { api } from '../lib/api'
import PasskeySetup from './PasskeySetup'
import { Fingerprint } from '../lib/icons'
import HandySwarmLogo from './HandySwarmLogo'
import BackupKeySetup from './BackupKeySetup'
import { StartChoice } from './CloudSetup'
import { STORAGE_PREFIX } from '../lib/brand'
import { useT } from '../lib/i18n'

export const FIRST_RUN_KEY = STORAGE_PREFIX + 'firstRunFinish'

export function firstRunPending(): boolean {
  try { return localStorage.getItem(FIRST_RUN_KEY) === 'pending' } catch { return false }
}
export function markFirstRunPending() { try { localStorage.setItem(FIRST_RUN_KEY, 'pending') } catch { /* ignore */ } }
function clearFirstRun() { try { localStorage.removeItem(FIRST_RUN_KEY) } catch { /* ignore */ } }

/** After the owner account is created: backupKey walkthrough, then the passkey offer. */
export default function FirstRunFinish({ onDone }: { onDone: () => void }) {
  const t = useT()
  const [step, setStep] = useState<'backupkey' | 'passkey' | 'start'>('backupkey')
  useEffect(() => {
    void api.get<{ confirmed?: boolean }>('/setup/backupkey').then((st) => {
      if (st?.confirmed) setStep((current) => current === 'backupkey' ? 'passkey' : current)
    }).catch(() => undefined)
  }, [])
  const webauthn = typeof window !== 'undefined' && typeof window.PublicKeyCredential !== 'undefined'
  const finish = () => { clearFirstRun(); onDone() }
  const afterPasskey = () => setStep('start')
  return (
    <div className="h-full overflow-y-auto flex items-center justify-center bg-bg-0 text-text-0 p-4" data-first-run-finish={step}>
      <div className={(step === 'start' ? 'w-full max-w-3xl ' : 'w-[520px] ') + 'max-w-full rounded-2xl border border-line bg-bg-1 p-6 shadow-2xl'}>
        <div className="mb-4 flex items-center gap-2.5"><HandySwarmLogo size={32} /><span className="text-xs font-bold uppercase tracking-wider text-text-2">{step === 'start' ? t('AI setup') : step === 'backupkey' ? t('Step 2 of 3') : t('Step 3 of 3')}</span></div>
        {step === 'start' ? (
          <StartChoice onDone={finish} />
        ) : step === 'backupkey' ? (
          <BackupKeySetup onDone={() => setStep('passkey')} />
        ) : (
          <div className="space-y-4" data-passkey-offer>
            <div className="flex items-center gap-2"><Fingerprint size={20} className="text-text-1" /><h2 className="text-lg font-bold">{t('Set up a passkey')}</h2></div>
            <p className="text-sm text-text-1">{t('A passkey lets you sign in with your fingerprint, face, PIN or a security key instead of typing your password.')}</p>
            {webauthn ? (
              <div data-passkey-offer-note><PasskeySetup /></div>
            ) : (
              <p className="rounded-lg border border-line bg-bg-0 p-3 text-xs text-text-2" data-passkey-offer-note>{t('This device does not offer passkeys. You can keep using your password.')}</p>
            )}
            <button type="button" onClick={afterPasskey} className="w-full rounded-md bg-accent py-2 font-semibold text-white hover:brightness-110" data-passkey-later>{t('Set up later in General Settings')}</button>
            <button type="button" onClick={afterPasskey} className="w-full text-center text-sm text-text-1 underline hover:text-text-0" data-first-run-done>{t('Finish setup')}</button>
          </div>
        )}
      </div>
    </div>
  )
}
