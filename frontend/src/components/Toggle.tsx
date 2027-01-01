import type { ButtonHTMLAttributes } from 'react'

/** On/off switch used by settings controls. */
export default function Toggle({
  checked,
  disabled,
  onChange,
  label,
  className = '',
  ...rest
}: {
  checked: boolean
  disabled?: boolean
  onChange: (v: boolean) => void
  label?: string
} & Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'onChange' | 'role' | 'aria-checked'>) {
  const track = checked ? 'bg-success' : 'bg-bg-4'
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked ? 'true' : 'false'}
      aria-label={label}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`relative h-6 w-10 shrink-0 rounded-full transition ${track} disabled:opacity-40 disabled:cursor-not-allowed ${className}`}
      {...rest}
    >
      <span
        aria-hidden="true"
        className="absolute h-5 w-5 rounded-full bg-white shadow transition-all"
        style={{ top: 2, left: checked ? 18 : 2 }}
      />
    </button>
  )
}
