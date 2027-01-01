import { useEffect, useState } from 'react'
import {
  cleanProviderSlugs,
  openRouterSavePatch,
  strictUSZDRPreset,
  type OpenRouterRouting,
} from '../lib/openrouter'

export function OpenRouterSettings({
  routing,
  apiKeySet,
  busy = false,
  onSave,
  t = (s) => s,
}: {
  routing?: OpenRouterRouting
  apiKeySet?: boolean
  busy?: boolean
  onSave?: (patch: ReturnType<typeof openRouterSavePatch>) => void
  t?: (s: string) => string
}) {
  const [key, setKey] = useState('')
  const [only, setOnly] = useState((routing?.only ?? []).join(', '))
  const [order, setOrder] = useState((routing?.order ?? []).join(', '))
  const [zdr, setZdr] = useState(routing?.zdr === true)
  const [deny, setDeny] = useState(routing?.data_collection === 'deny')
  const [allowData, setAllowData] = useState(routing?.data_collection === 'allow')
  const [noFallbacks, setNoFallbacks] = useState(routing?.allow_fallbacks === false)
  const [allowFallbacks, setAllowFallbacks] = useState(routing?.allow_fallbacks === true)

  useEffect(() => {
    setOnly((routing?.only ?? []).join(', '))
    setOrder((routing?.order ?? []).join(', '))
    setZdr(routing?.zdr === true)
    setDeny(routing?.data_collection === 'deny')
    setAllowData(routing?.data_collection === 'allow')
    setNoFallbacks(routing?.allow_fallbacks === false)
    setAllowFallbacks(routing?.allow_fallbacks === true)
  }, [routing])

  const current = (): OpenRouterRouting => {
    const out: OpenRouterRouting = {}
    const pins = cleanProviderSlugs(only)
    const pref = cleanProviderSlugs(order)
    if (pins.length) out.only = pins
    if (pref.length) out.order = pref
    if (zdr) out.zdr = true
    if (deny) out.data_collection = 'deny'
    else if (allowData) out.data_collection = 'allow'
    if (noFallbacks) out.allow_fallbacks = false
    else if (allowFallbacks) out.allow_fallbacks = true
    return out
  }

  const save = (next: OpenRouterRouting, apiKey = key) => {
    onSave?.(openRouterSavePatch({ apiKey, routing: next }))
    setKey('')
  }

  return (
    <div className="rounded-lg border border-line bg-bg-1 p-3 space-y-3" data-openrouter-settings>
      <div className="text-sm font-medium text-text-0">{t('OpenRouter (optional cloud)')}</div>
      <p className="text-xs text-text-2">
        {t('OpenRouter is optional. It sends chat to OpenRouter using your own API key. The key is stored on this computer and is never shown again.')}
      </p>
      <label className="block space-y-1 text-xs text-text-1">
        <span>{apiKeySet ? t('API key saved. Enter a new key only if you want to replace it.') : t('Your OpenRouter API key')}</span>
        <input
          type="password"
          autoComplete="off"
          value={key}
          onChange={(e) => setKey(e.target.value)}
          placeholder={apiKeySet ? t('Saved') : t('Paste your OpenRouter API key')}
          data-openrouter-key
          className="w-full rounded-lg border border-line bg-bg-2 px-2 py-1.5 text-xs text-text-0"
        />
      </label>
      <button
        type="button"
        disabled={busy}
        data-openrouter-preset
        onClick={() => {
          const preset = strictUSZDRPreset(cleanProviderSlugs(only).length ? cleanProviderSlugs(only) : ['fireworks', 'together', 'deepinfra'])
          setOnly((preset.only ?? []).join(', '))
          setZdr(true)
          setDeny(true)
          setAllowData(false)
          setNoFallbacks(true)
          setAllowFallbacks(false)
          save(preset)
        }}
        className="rounded-lg bg-accent px-3 py-1.5 text-xs font-medium text-white disabled:opacity-50"
      >
        {t('Use strict US zero-retention hosts')}
      </button>
      <p className="text-xs text-text-2" data-openrouter-preset-help>
        {t('This keeps requests on hosts that promise not to keep your data, refuses hosts that collect data, and does not fall back to another host. If you have not named hosts, it pins Fireworks, Together, and DeepInfra.')}
      </p>
      <label className="block space-y-1 text-xs text-text-1">
        <span>{t('Only use these hosts (optional)')}</span>
        <input value={only} onChange={(e) => setOnly(e.target.value)} data-openrouter-only className="w-full rounded-lg border border-line bg-bg-2 px-2 py-1.5 text-xs text-text-0" placeholder="fireworks, together, deepinfra" />
      </label>
      <label className="block space-y-1 text-xs text-text-1">
        <span>{t('Prefer these hosts, in order (optional)')}</span>
        <input value={order} onChange={(e) => setOrder(e.target.value)} data-openrouter-order className="w-full rounded-lg border border-line bg-bg-2 px-2 py-1.5 text-xs text-text-0" />
      </label>
      <label className="flex items-center gap-2 text-xs text-text-1">
        <input type="checkbox" checked={zdr} onChange={(e) => setZdr(e.target.checked)} data-openrouter-zdr />
        {t('Only use hosts that do not keep your data')}
      </label>
      <label className="flex items-center gap-2 text-xs text-text-1">
        <input type="checkbox" checked={deny} onChange={(e) => { setDeny(e.target.checked); if (e.target.checked) setAllowData(false) }} data-openrouter-deny />
        {t('Refuse hosts that collect data')}
      </label>
      <label className="flex items-center gap-2 text-xs text-text-1">
        <input type="checkbox" checked={noFallbacks} onChange={(e) => { setNoFallbacks(e.target.checked); if (e.target.checked) setAllowFallbacks(false) }} data-openrouter-nofallback />
        {t('Do not fall back to a different host')}
      </label>
      <button
        type="button"
        disabled={busy}
        data-openrouter-save
        onClick={() => save(current())}
        className="rounded-lg border border-line bg-bg-2 px-3 py-1.5 text-xs text-text-0 disabled:opacity-50"
      >
        {t('Save OpenRouter settings')}
      </button>
    </div>
  )
}
