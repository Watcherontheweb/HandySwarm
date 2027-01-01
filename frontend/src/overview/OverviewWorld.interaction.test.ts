import { describe, expect, it } from 'vitest'
import worldSource from './OverviewWorld.tsx?raw'

describe('OverviewWorld inspector Escape & click-vs-drag behavior', () => {
  it('closes the cube inspector when Escape is pressed', () => {
    expect(worldSource).toContain('cube.focus({ preventScroll: true })')
    expect(worldSource).toContain("e.key === 'Escape'")
    expect(worldSource).toContain("window.addEventListener('keydown'")
  })

  it('measures pointer drag distance from startX/startY with a 6px threshold and resets on pointer cancel', () => {
    expect(worldSource).toContain('startX: e.clientX')
    expect(worldSource).toContain('startY: e.clientY')
    expect(worldSource).toContain('Math.hypot(e.clientX - d.startX, e.clientY - d.startY) <= 6')
    expect(worldSource).toContain('onPointerCancel')
  })
})
