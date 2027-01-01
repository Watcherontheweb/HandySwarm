/** True when this window itself runs on Windows. Used only for example paths in forms. */
export function isWindowsClient(): boolean {
  if (typeof navigator === 'undefined') return false
  const nav = navigator as Navigator & { userAgentData?: { platform?: string } }
  return /windows/i.test(nav.userAgentData?.platform || navigator.platform || navigator.userAgent || '')
}
