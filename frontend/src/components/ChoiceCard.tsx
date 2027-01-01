import type { MouseEvent, ReactNode } from 'react'

/**
 * One shared choice card. Three places use it:
 *  - an agent's ask_user question (AskUserCard),
 *  - the tool approval card's approve / deny choices (ToolApprovalCard),
 *  - the setup wizard's step questions (SetupTwoPath).
 *
 * The card only draws the choices it is given and reports clicks. Every rule about
 * what a click may do (passkey checks, offered options, limits) stays with the caller.
 */
export interface ChoiceItem {
  id: string
  label: ReactNode
  description?: ReactNode
  disabled?: boolean
  /** Marks the current pick (aria-pressed) for questions that keep a selection. */
  pressed?: boolean
  /** Extra attributes kept for existing tests and styling hooks, e.g. data-tool-approve. */
  attrs?: Record<string, string | undefined>
  className?: string
  onPick: (ev: MouseEvent<HTMLButtonElement>) => void
  /** Rendered beside the button, e.g. the minutes picker. */
  aside?: ReactNode
  /** Rendered under the button, e.g. why an option is not offered. */
  note?: ReactNode
  wrapperClassName?: string
}

export default function ChoiceCard({
  title, subtitle, choices, layout = 'row', header, footer, className, attrs, choicesClassName, choicesAttrs, buttonClassName,
}: {
  title?: ReactNode
  subtitle?: ReactNode
  choices: ChoiceItem[]
  layout?: 'row' | 'grid'
  header?: ReactNode
  footer?: ReactNode
  className?: string
  attrs?: Record<string, string | undefined>
  choicesClassName?: string
  choicesAttrs?: Record<string, string | undefined>
  buttonClassName?: string
}) {
  const list = layout === 'grid' ? 'grid gap-2 sm:grid-cols-2' : 'flex flex-wrap items-start gap-2'
  return (
    <div className={className ?? 'flex flex-col gap-2 rounded-md border border-line bg-bg-2 p-3 text-sm'} data-choice-card {...attrs}>
      {title && <p className="font-semibold text-text-0" data-choice-title>{title}</p>}
      {subtitle && <p className="text-xs text-text-2">{subtitle}</p>}
      {header}
      <div className={choicesClassName ?? list} data-choice-list {...choicesAttrs}>
        {choices.map((c) => (
          <div key={c.id} className={c.wrapperClassName ?? (layout === 'grid' ? 'contents' : 'flex flex-col gap-0.5')}>
            <div className={c.aside ? 'flex items-center gap-1' : 'contents'}>
              <button
                type="button"
                disabled={c.disabled}
                aria-pressed={c.pressed}
                onClick={c.onPick}
                className={c.className ?? buttonClassName ?? 'rounded-md border border-line bg-bg-1 px-2.5 py-1 text-left hover:border-accent disabled:opacity-40'}
                {...c.attrs}
              >
                {c.label}
                {c.description && <span className="mt-0.5 block text-xs text-text-2">{c.description}</span>}
              </button>
              {c.aside}
            </div>
            {c.note}
          </div>
        ))}
      </div>
      {footer}
    </div>
  )
}

