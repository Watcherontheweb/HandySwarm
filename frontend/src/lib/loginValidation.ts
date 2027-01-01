// Inline checks for the sign-in, first-run setup, invite and recovery forms.
// The browser's own validation bubbles are turned off (noValidate); each problem is shown under its own field,
// and fields are checked in the order they appear on the form.

export type LoginMode = 'signin' | 'invite' | 'setup' | 'recover'
export type FieldErrors = Partial<Record<'setup_code' | 'recovery_code' | 'invite_token' | 'display_name' | 'username' | 'password' | 'confirm', string>>

export function validateLoginForm(mode: LoginMode, f: Record<string, string>, needsSetupCode: boolean): FieldErrors {
  const e: FieldErrors = {}
  const blank = (k: string) => !(f[k] ?? '').trim()
  if (mode === 'invite' && blank('invite_token')) e.invite_token = 'Enter the invite code you were given.'
  if (mode === 'setup' && needsSetupCode && blank('setup_code')) e.setup_code = 'Enter the one-time setup code.'
  if (mode === 'recover' && blank('recovery_code')) e.recovery_code = 'Enter the recovery code.'
  if ((mode === 'setup' || mode === 'invite') && blank('display_name')) e.display_name = 'Enter a display name.'
  if (mode !== 'recover' && blank('username')) e.username = 'Enter a username.'
  if (!f.password) e.password = 'Enter a password.'
  else if (mode !== 'signin' && f.password.length < 12) e.password = 'Use at least 12 characters.'
  if (mode !== 'signin') {
    if (!f.confirm) e.confirm = 'Type the password again.'
    else if (f.password && f.password !== f.confirm) e.confirm = 'The passwords do not match.'
  }
  return e
}
