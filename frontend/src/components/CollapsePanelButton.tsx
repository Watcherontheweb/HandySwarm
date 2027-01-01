import { useT } from '../lib/i18n'
import { setSecondaryPanel } from '../lib/secondaryPanel'

export function CollapsePanelButton() {
  const t = useT()
  return (
    <button type="button" onClick={() => setSecondaryPanel('')} className="secondary-collapse rounded p-1 text-text-1 hover:bg-bg-3"
      aria-label={t('Collapse the side panel')} title={t('Collapse the side panel')} data-secondary-collapse>
      <svg aria-hidden width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="m15 18-6-6 6-6" /></svg>
    </button>
  )
}
