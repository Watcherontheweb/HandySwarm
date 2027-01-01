/** OpenRouter routing helpers. The API key is never part of these objects. */

export interface OpenRouterRouting {
  only?: string[]
  order?: string[]
  zdr?: boolean
  data_collection?: '' | 'deny' | 'allow'
  allow_fallbacks?: boolean
}

export const OPENROUTER_ID = 'openrouter'

export function cleanProviderSlugs(raw: string | string[] | undefined): string[] {
  const parts = Array.isArray(raw) ? raw : String(raw ?? '').split(/[\s,]+/)
  const out: string[] = []
  const seen = new Set<string>()
  for (const part of parts) {
    const s = part.trim().toLowerCase()
    if (!s || seen.has(s)) continue
    seen.add(s)
    out.push(s)
  }
  return out
}

/** One-click strict pin: zero data retention, no data collection, no fallbacks. */
export function strictUSZDRPreset(only: string[] = []): OpenRouterRouting {
  const pins = cleanProviderSlugs(only)
  const routing: OpenRouterRouting = {
    zdr: true,
    data_collection: 'deny',
    allow_fallbacks: false,
  }
  if (pins.length) routing.only = pins
  return routing
}

export function routingPayload(routing: OpenRouterRouting): OpenRouterRouting {
  const out: OpenRouterRouting = {}
  const only = cleanProviderSlugs(routing.only)
  const order = cleanProviderSlugs(routing.order)
  if (only.length) out.only = only
  if (order.length) out.order = order
  if (typeof routing.zdr === 'boolean') out.zdr = routing.zdr
  const dc = (routing.data_collection ?? '').trim().toLowerCase()
  if (dc === 'deny' || dc === 'allow') out.data_collection = dc
  if (typeof routing.allow_fallbacks === 'boolean') out.allow_fallbacks = routing.allow_fallbacks
  return out
}

export function openRouterSavePatch(input: { apiKey?: string; routing: OpenRouterRouting }): {
  api_keys?: Record<string, string>
  openrouter: OpenRouterRouting
} {
  const patch: { api_keys?: Record<string, string>; openrouter: OpenRouterRouting } = {
    openrouter: routingPayload(input.routing),
  }
  const key = (input.apiKey ?? '').trim()
  if (key) patch.api_keys = { openrouter: key }
  return patch
}
