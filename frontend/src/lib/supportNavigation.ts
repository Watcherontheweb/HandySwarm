import { openSupport, type SupportView } from './support'

// Wait for Help or Settings to close before capturing the app window.
export function openSupportLater(view: SupportView): void {
  window.requestAnimationFrame(() => window.requestAnimationFrame(() => openSupport(view)))
}
