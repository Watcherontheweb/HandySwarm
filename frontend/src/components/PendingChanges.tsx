import { fillText } from '../lib/translatedMessage'
import { readableValue } from '../lib/displayLabels'
import { APPROVE_FROM_PHONE, rowActions, type PendingView } from '../lib/pending'

/**
 * The pending changes and notices panel (G3-58). It lists what the node says the person may approve and the notices
 * they have; approve and decline hand the entry to the caller, which opens the existing signing popup flow (this
 * component never opens a window or navigates). On a shared-tier session there are no buttons, only the phone text.
 * Mounting it in the sidebar is the lander's step.
 */
function ageLabel(age: string, t: (s: string) => string): string {
  const m = /^(\d+) offers? since$/.exec(age)
  if (!m) return age
  return m[1] === '1' ? t('1 offer since') : fillText(t('{n} offers since'), { n: m[1] })
}

export function PendingChangesView({ view, onApprove, onDecline, t }: {
  view: PendingView; onApprove: (entry: string) => void; onDecline: (entry: string) => void; t: (s: string) => string
}) {
  return (
    <div className="flex flex-col gap-2 text-sm" data-pending-panel>
      {view.banners.map((n) => (
        <div key={n.id} className="rounded-md border border-line bg-bg-2 p-2 font-semibold" data-pending-banner role="status">{n.text}</div>
      ))}
      {view.rows.length === 0 && <p className="text-muted">{t('Nothing is waiting for you.')}</p>}
      <ul className="flex flex-col gap-2">
        {view.rows.map((r) => {
          const act = rowActions(view, r)
          return (
            <li key={r.entry} className="flex flex-col gap-1 rounded-md border border-line p-2" data-pending-row={r.entry}>
              <span className="font-semibold">{readableValue(r.kind)}</span>
              <span>{fillText(t('From {author} for {subject}'), { author: r.author, subject: r.subject })}</span>
              <span className="text-muted" data-pending-age>{ageLabel(r.age, t)}</span>
              {act.kind === 'buttons' ? (
                <div className="flex gap-2">
                  <button type="button" onClick={() => onApprove(r.entry)} className="rounded-md bg-accent px-2 py-1 font-semibold text-white" data-pending-approve>{t('Approve')}</button>
                  <button type="button" onClick={() => onDecline(r.entry)} className="rounded-md border border-line px-2 py-1" data-pending-decline>{t('Decline')}</button>
                </div>
              ) : (
                <span data-pending-phone>{t('This is a shared device:')} {t(APPROVE_FROM_PHONE)}</span>
              )}
            </li>
          )
        })}
      </ul>
      {view.notices.filter((n) => !n.banner).map((n) => <p key={n.id} data-pending-notice>{n.text}</p>)}
    </div>
  )
}
