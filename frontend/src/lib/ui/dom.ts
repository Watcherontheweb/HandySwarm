import { createPortalMarker } from './react'
export function createPortal(children: any, container: Element) {
  return createPortalMarker(children, container)
}
export default { createPortal }
