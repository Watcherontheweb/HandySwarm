import { describe, expect, it } from 'vitest'
import source from './OverviewWorld.tsx?raw'

describe('Overview CPU reading', () => {
  it('says Unknown instead of a bare dash when no CPU temperature is available', () => {
    expect(source).toContain("data-cpu-temp-unknown")
    expect(source).toContain("t('Unknown')")
    expect(source).not.toContain("stats?.cpu_temp_c != null ? Math.round(stats.cpu_temp_c) + '°' : '—'")
  })

  it('says Unknown instead of a bare dash when no GPU temperature is available', () => {
    expect(source).toContain("stats?.gpu_temp_c != null ? Math.round(stats.gpu_temp_c) + '°' : t('Unknown')")
    expect(source).not.toContain("stats?.gpu_temp_c != null ? Math.round(stats.gpu_temp_c) + '°' : '—'")
  })
})
