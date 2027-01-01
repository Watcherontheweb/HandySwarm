import { describe, expect, it } from 'vitest'
import { rawGlob } from '../testRaw'

const sources = rawGlob(import.meta.url, ['./api.ts', './session.ts'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const code = (s: string) => s.replace(/^\s*(\/\/|\*|\/\*\*).*$/gm, '')

describe('password sign-in after a leftover passkey session key', () => {
  it('TestPasswordLogin_DoesNotAskForAProofNonce', () => {
    const api = code(sources['./api.ts'])
    expect(api).toMatch(/path === '\/auth\/login'/)
  })

  it('TestPasswordLogin_DropsALeftoverSessionKeyFirst', () => {
    const session = code(sources['./session.ts'])
    const start = session.indexOf('export async function signIn')
    const body = session.slice(start, session.indexOf('location.reload()', start))
    expect(start).toBeGreaterThan(-1)
    expect(body.indexOf('dropSessionKey')).toBeGreaterThan(-1)
    expect(body.indexOf('dropSessionKey')).toBeLessThan(body.indexOf("api.post('/auth/login'"))
  })
})
