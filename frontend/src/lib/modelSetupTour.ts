export const MODEL_SETUP_EVENT = 'handyswarm:model-setup'
export const TOUR_MODEL_EVENT = 'handyswarm:tour-model-step'

export type ModelSetupEvent = 'scan' | 'setup' | 'chosen' | 'started' | 'tested'
export type TourModelStep = '' | 'model-choice' | 'model-existing' | 'model-new' | 'model-start' | 'model-test'

let current: TourModelStep = ''
let pendingScan = false
export function requestTourScan(): void { pendingScan = true }
export function consumeTourScan(): boolean {
  const p = pendingScan
  pendingScan = false
  return p
}

export function notifyModelSetup(event: ModelSetupEvent): void {
  window.dispatchEvent(new CustomEvent<ModelSetupEvent>(MODEL_SETUP_EVENT, { detail: event }))
}

export function setTourModelStep(id: string): void {
  const next = (['model-choice', 'model-existing', 'model-new', 'model-start', 'model-test'].includes(id) ? id : '') as TourModelStep
  current = next
  window.dispatchEvent(new CustomEvent(TOUR_MODEL_EVENT, { detail: next }))
}

export function getTourModelStep(): TourModelStep {
  return current
}
