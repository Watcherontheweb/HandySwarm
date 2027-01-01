import type { ChestSlot, MakerId } from './chestLogo'

/**
 * Simple maker marks for the chest logo slot. These are plain drawn badges, not the companies'
 * trademark artwork; a real logo file can replace a badge by setting LOGO_IMAGES[maker].
 */
export const LOGO_IMAGES: Partial<Record<MakerId, string>> = {}

const BADGE: Record<MakerId, { bg: string; fg: string; text: string }> = {
  meta: { bg: '#0866ff', fg: '#ffffff', text: 'M' },
  qwen: { bg: '#6a4cff', fg: '#ffffff', text: 'Q' },
  nvidia: { bg: '#76b900', fg: '#0b0f0a', text: 'N' },
  google: { bg: '#ffffff', fg: '#4285f4', text: 'G' },
  mistral: { bg: '#ff7000', fg: '#ffffff', text: 'M' },
  deepseek: { bg: '#4d6bfe', fg: '#ffffff', text: 'D' },
  openai: { bg: '#10a37f', fg: '#ffffff', text: 'O' },
  grok: { bg: '#111111', fg: '#ffffff', text: 'X' },
  microsoft: { bg: '#f25022', fg: '#ffffff', text: 'M' },
  neutral: { bg: '#3a3f4b', fg: '#e6e8ee', text: '' },
}

export function ChestLogo({ maker, slot, facing = 'right' }: { maker: MakerId; slot: ChestSlot; facing?: 'left' | 'right' }) {
  const b = BADGE[maker] ?? BADGE.neutral
  const img = LOGO_IMAGES[maker]
  const pct = (v: number) => (v * 100).toFixed(2) + '%'
  return (
    <span
      className="ov-chest-logo"
      data-chest-logo={maker}
      aria-hidden="true"
      style={{
        position: 'absolute',
        left: pct(slot.x),
        top: pct(slot.y),
        width: pct(slot.size),
        aspectRatio: '1 / 1',
        transform: 'translate(-50%, -50%)' + (facing === 'left' ? ' scaleX(-1)' : ''),
        zIndex: 3,
        pointerEvents: 'none',
        display: 'block',
      }}
    >
      {img ? (
        <img src={img} alt="" draggable={false} style={{ width: '100%', height: '100%', objectFit: 'contain', display: 'block' }} />
      ) : (
        <svg viewBox="0 0 32 32" width="100%" height="100%" style={{ display: 'block' }}>
          <circle cx="16" cy="16" r="14.5" fill={b.bg} stroke="#ffffff" strokeOpacity="0.85" strokeWidth="1.6" />
          {b.text ? (
            <text x="16" y="21.5" textAnchor="middle" fontFamily="ui-sans-serif, system-ui, sans-serif" fontWeight="700" fontSize="16" fill={b.fg}>{b.text}</text>
          ) : (
            <path d="M16 7.5l2.6 5.6 6.1.7-4.5 4.1 1.2 6-5.4-3-5.4 3 1.2-6-4.5-4.1 6.1-.7z" fill={b.fg} />
          )}
        </svg>
      )}
    </span>
  )
}
