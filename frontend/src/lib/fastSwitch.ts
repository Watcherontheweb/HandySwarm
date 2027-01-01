// Fast model switching: pure helpers shared by the offer pop-up and the
// per-machine toggle on the Models page.

export const FAST_SWITCH_PATH = '/node/v1/models/fast-switch'

export interface FastSwitchSuggestion {
  machine_id: string
  machine_name: string
  models: string[]
  runtime: string
  technique: string
  technique_description: string
  supported: boolean
}

export interface FastSwitchMachine {
  machine_id: string
  machine_name?: string
  runtime?: string
  enabled: boolean
  technique: string
  technique_description: string
  supported: boolean
}

export interface FastSwitchView {
  admin: boolean
  suggestions: FastSwitchSuggestion[]
  machines: FastSwitchMachine[]
}

/** Chat-only Standard Users and Kids never ask for this admin information. */
export function shouldFetchFastSwitch(chatOnly: boolean): boolean {
  return !chatOnly
}

export function pendingOffer(suggestions: FastSwitchSuggestion[], handled: string[]): FastSwitchSuggestion | null {
  return suggestions.find((s) => !handled.includes(s.machine_id)) ?? null
}

export function shouldShowFastSwitchOffer(chatOnly: boolean, admin: boolean, suggestions: FastSwitchSuggestion[], handled: string[]): boolean {
  return !chatOnly && admin && pendingOffer(suggestions, handled) !== null
}

export function fastSwitchOfferText(machineName: string): string {
  return `We've noticed that on ${machineName} in your swarm you're switching between these models constantly for your current task. Would you like us to enable fast model switching so you can swap between them quicker?`
}

export function modelsLine(models: string[]): string {
  return `Models being swapped: ${models.join(', ')}`
}

export function techniqueLine(s: { supported: boolean; technique: string; technique_description: string }): string {
  if (!s.supported) return s.technique_description || 'This model server does not offer a known fast model switching option.'
  return `This turns on ${s.technique}.`
}

export function enableBody(s: FastSwitchSuggestion) {
  return { machine_id: s.machine_id, enabled: true }
}

export function dismissBody(s: FastSwitchSuggestion) {
  return { machine_id: s.machine_id, dismiss: true, models: s.models }
}

export function toggleBody(machineId: string, enabled: boolean) {
  return { machine_id: machineId, enabled }
}
