import { t } from './i18n'

// Only built-in descriptions are translated; descriptions written by users stay as entered.
export const DOCK_DESCRIPTIONS = new Set([
  'Headless Hermes reference adapter.',
  'Headless OpenClaw reference adapter.',
  'Headless OpenCode reference adapter.',
  'Headless Hermes reference adapter wired to loopback swarm model endpoint (native UI off by default).',
  'Headless OpenClaw reference adapter wired to loopback MCP gateway (native UI and messaging off by default).',
  'Headless OpenCode reference adapter wired to the loopback swarm model endpoint (native UI off by default).',
])

export function dockDescription(ref: { description: string; kind?: string }): string {
  return ref.kind !== 'custom' && DOCK_DESCRIPTIONS.has(ref.description) ? t(ref.description) : ref.description
}

export function dockStage(message: string): string {
  return t(message)
}
