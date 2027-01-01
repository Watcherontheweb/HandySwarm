import { describe, expect, it } from 'vitest'
import settingsSource from './GeneralSettingsModal.tsx?raw'
import sessionSource from '../lib/session.ts?raw'
import locales from '../lib/locales.ts?raw'

describe('General Settings sign out', () => {
  it('shows a plainly labelled Sign out that ends the server session', () => {
    expect(settingsSource).toContain('data-general-sign-out')
    expect(settingsSource).toContain("{t('Sign out')}")
    expect(settingsSource).toContain('void signOut()')
    expect(sessionSource).toContain("api.post('/auth/logout')")
  })

  it('keeps the existing Sign out translation in all six languages', () => {
    for (const word of ['退出登录', 'Se déconnecter', 'サインアウト', '로그아웃', 'Cerrar sesión', 'Abmelden']) {
      expect(locales).toContain(`'Sign out': '${word}'`)
    }
  })
})
