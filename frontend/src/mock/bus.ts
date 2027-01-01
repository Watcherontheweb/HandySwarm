import type { GatewayEvent } from '../lib/types'

/** The mock gateway's event bus: the mock server emits, the connected client receives (asynchronously, like a socket). */
type Listener = (ev: GatewayEvent) => void
let listener: Listener | null = null
export const setListener = (l: Listener | null) => { listener = l }
export const emit = (ev: GatewayEvent) => { const l = listener; if (l) setTimeout(() => l(ev), 0) }
