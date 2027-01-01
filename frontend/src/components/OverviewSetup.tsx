import { useState } from 'react'
import { useT } from '../lib/i18n'
import { modelButton, modelPrimaryButton } from '../lib/modelDownloadsApi'
import ModelQuickSetup from './ModelQuickSetup'

export default function OverviewSetup() {
  const t = useT()
  const [action, setAction] = useState<'scan' | 'setup' | ''>('')
  return (
    <section className="rounded-xl border border-line bg-bg-1 p-4 space-y-3 text-center" style={{ width: 'min(640px, 100%)' }} data-overview-setup>
      <h1 className="text-xl font-semibold text-text-0">{t('Set up a model to start Overview')}</h1>
      <p className="text-sm text-text-1">{t('Connect an AI model to this computer to start chatting and see how your computer is working.')}</p>
      <div className="flex flex-wrap justify-center gap-2">
        <button type="button" className={modelPrimaryButton} onClick={() => setAction('scan')} data-overview-scan data-overview-action="scan">{t('Scan this computer for running models and model servers')}</button>
        <button type="button" className={modelButton} onClick={() => setAction('setup')} data-overview-new data-overview-action="setup">{t('Set up a new model and server')}</button>
      </div>
      {action && <div style={{ textAlign: 'left' }}><ModelQuickSetup key={action} initialAction={action} /></div>}
    </section>
  )
}
