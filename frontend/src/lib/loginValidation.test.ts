import { describe, expect, it } from 'vitest'
import { validateLoginForm } from './loginValidation'

describe('login form inline validation', () => {
  it('reports display name before username on a blank first-run submit', () => {
    const e = validateLoginForm('setup', { display_name: '', username: '', password: '', confirm: '' }, false)
    expect(Object.keys(e)[0]).toBe('display_name')
    expect(e.username).toBeTruthy()
    expect(e.password).toBeTruthy()
  })
  it('flags a short new password and a mismatch', () => {
    expect(validateLoginForm('setup', { display_name: 'A', username: 'a', password: 'short', confirm: 'short' }, false).password).toMatch(/12/)
    expect(validateLoginForm('invite', { invite_token: 'x', display_name: 'A', username: 'a', password: 'LongPassword123', confirm: 'OtherPassword1' }, false).confirm).toMatch(/match/)
  })
  it('accepts a complete sign-in and flags blanks', () => {
    expect(validateLoginForm('signin', { username: 'owner', password: 'x' }, false)).toEqual({})
    expect(Object.keys(validateLoginForm('signin', { username: '', password: '' }, false))).toEqual(['username', 'password'])
  })
})
