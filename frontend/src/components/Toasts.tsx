import { useStore } from '../store'

export default function Toasts() {
  const toasts = useStore((s) => s.toasts)
  return (
    <div className="pointer-events-none fixed bottom-6 left-1/2 z-[60] flex -translate-x-1/2 flex-col items-center gap-2" aria-live="polite">
      {toasts.map((t) => (
        <div key={t.id} className={`pop pointer-events-auto rounded-lg px-4 py-2 text-sm font-medium shadow-2xl border ${t.kind === 'error' ? 'bg-danger text-white border-danger' : 'bg-bg-0 text-text-0 border-line'}`} data-toast={t.kind}>{t.text}</div>
      ))}
    </div>
  )
}
