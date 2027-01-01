import { describe, expect, it } from 'vitest'
import { signingOrigin, signingScheme } from './passkeySignIn'

describe('G2-60: the development-node build reaches a .localhost signing host over http', () => {
  it('release builds always use https, even for .localhost', () => {
    expect(signingScheme('skein.localhost:8443', false)).toBe('https://')
    expect(signingOrigin('skein.localhost:8443', false)).toBe('https://skein.localhost:8443')
    expect(signingScheme('signer.tailnet-example', false)).toBe('https://')
  })
  it('a development-node build uses http only for names under .localhost', () => {
    expect(signingScheme('skein.localhost:8443', true)).toBe('http://')
    expect(signingOrigin('skein.localhost:8443', true)).toBe('http://skein.localhost:8443')
    expect(signingScheme('signer.tailnet-example:8443', true)).toBe('https://')
    expect(signingScheme('localhost.example', true)).toBe('https://')
    expect(signingScheme('evil-localhost.example', true)).toBe('https://')
  })
  it('the test build is not a development-node build', () => {
    expect(signingOrigin('skein.localhost:8443')).toBe('https://skein.localhost:8443')
  })
})
