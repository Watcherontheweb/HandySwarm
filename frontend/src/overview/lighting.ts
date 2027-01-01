/** Local-clock lighting for Overview habitats. Pure and easy to test. */

export type DayPhase = 'dawn' | 'morning' | 'midday' | 'golden-hour' | 'dusk' | 'night'

export interface Lighting {
  phase: DayPhase
  tint: string
  tintOpacity: number
  beam: string
  beamOpacity: number
  beamAngle: number
  lampGlow: number
  mist: number
}

export function dayPhase(date: Date): DayPhase {
  const h = date.getHours() + date.getMinutes() / 60
  if (h >= 5 && h < 7) return 'dawn'
  if (h >= 7 && h < 11) return 'morning'
  if (h >= 11 && h < 16) return 'midday'
  if (h >= 16 && h < 19) return 'golden-hour'
  if (h >= 19 && h < 21) return 'dusk'
  return 'night'
}

const PHASES: Record<DayPhase, Omit<Lighting, 'phase'>> = {
  dawn: { tint: 'linear-gradient(180deg, rgba(255,176,150,0.28), rgba(255,214,186,0.12) 55%, rgba(120,90,110,0.16))', tintOpacity: 0.85, beam: 'linear-gradient(115deg, rgba(255,196,170,0.0) 30%, rgba(255,206,176,0.38) 48%, rgba(255,196,170,0) 62%)', beamOpacity: 0.55, beamAngle: -18, lampGlow: 0.35, mist: 0.45 },
  morning: { tint: 'linear-gradient(160deg, rgba(255,236,190,0.22), rgba(255,255,255,0.04) 60%, rgba(255,220,160,0.08))', tintOpacity: 0.7, beam: 'linear-gradient(125deg, rgba(255,244,210,0) 28%, rgba(255,246,214,0.42) 46%, rgba(255,244,210,0) 64%)', beamOpacity: 0.7, beamAngle: -28, lampGlow: 0.12, mist: 0.08 },
  midday: { tint: 'linear-gradient(180deg, rgba(255,250,230,0.16), rgba(255,255,255,0.02) 70%)', tintOpacity: 0.55, beam: 'linear-gradient(180deg, rgba(255,252,235,0.28), rgba(255,252,235,0) 55%)', beamOpacity: 0.4, beamAngle: 0, lampGlow: 0.05, mist: 0 },
  'golden-hour': { tint: 'linear-gradient(150deg, rgba(255,170,70,0.30), rgba(255,140,60,0.10) 55%, rgba(120,60,30,0.16))', tintOpacity: 0.8, beam: 'linear-gradient(118deg, rgba(255,186,80,0) 26%, rgba(255,196,90,0.5) 46%, rgba(255,170,70,0) 66%)', beamOpacity: 0.85, beamAngle: -32, lampGlow: 0.28, mist: 0.05 },
  dusk: { tint: 'linear-gradient(180deg, rgba(78,62,140,0.34), rgba(46,40,96,0.22) 60%, rgba(28,24,64,0.28))', tintOpacity: 0.85, beam: 'linear-gradient(140deg, rgba(150,140,220,0) 30%, rgba(168,156,230,0.28) 50%, rgba(150,140,220,0) 68%)', beamOpacity: 0.5, beamAngle: 16, lampGlow: 0.78, mist: 0.12 },
  night: { tint: 'linear-gradient(180deg, rgba(12,18,52,0.46), rgba(8,12,36,0.34) 65%, rgba(6,8,24,0.42))', tintOpacity: 0.9, beam: 'linear-gradient(150deg, rgba(170,196,255,0) 32%, rgba(186,210,255,0.26) 50%, rgba(170,196,255,0) 66%)', beamOpacity: 0.55, beamAngle: 22, lampGlow: 1, mist: 0.06 },
}

export function lightingFor(date: Date): Lighting {
  const phase = dayPhase(date)
  return { phase, ...PHASES[phase] }
}
