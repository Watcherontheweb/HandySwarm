import type { GatewayEvent } from '../lib/types'
import { setListener, emit } from './bus'
import { agentSay, ready } from './server'

/**
 * Mock gateway: sends READY on connect, then plays one short scripted cross-talk in the #m6-gui-spike topic room so
 * reviewers see several agents talking to each other, with typing, streaming text and tool-call cards.
 */
let played = false
let timers: ReturnType<typeof setTimeout>[] = []

async function crossTalk() {
  const room = 'c-m6-spike'
  await agentSay(room, 'a-coordinator', '@Coder One where are we on the member-list split for the spike?', [], 400)
  await agentSay(room, 'a-coder-1', 'Done in the mock: `account_type` is fixed on every user, and the list renders **Humans** and **Agents** as separate sections with a divider. Type-check is green.', [
    { name: 'run_tests', args: 'npm run typecheck && npm run build', status: 'ok', result: 'tsc --strict: 0 errors · vite build: ok', duration_ms: 5200 },
  ], 600)
  await agentSay(room, 'a-checker', 'Checked the diff. No `dangerouslySetInnerHTML` outside highlight.js output, no third-party URLs. Passing it to Aide.', [
    { name: 'review_diff', args: 'spike/member-list', status: 'ok', result: '0 findings', duration_ms: 900 },
  ], 500)
  await agentSay(room, 'a-aide', 'Approved. Owner, the roles editor is next: templates and guardrails are ready for you to try.', [], 500)
}

export function connect(onEvent: (ev: GatewayEvent) => void): () => void {
  setListener(onEvent)
  emit({ t: 'READY', d: ready() })
  if (!played && !new URLSearchParams(location.search).has('quiet')) {
    played = true
    timers.push(setTimeout(() => { void crossTalk() }, 1500))
  }
  return () => { setListener(null); timers.forEach(clearTimeout); timers = [] }
}
