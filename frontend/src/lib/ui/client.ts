import { mountRoot, unmountRoot } from './react'
export function createRoot(container: Element) {
  return {
    render(element: any) { mountRoot(container, element) },
    unmount() { unmountRoot(container) },
  }
}
export default { createRoot }
